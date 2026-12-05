// Package gitutil wraps the git plumbing the gateway needs to describe a push.
//
// It shells out to the git binary rather than using a pure-Go implementation:
// the gateway already requires git on PATH to run git-receive-pack, and the
// plumbing commands used here are stable across every git version we support.
package gitutil

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

// ZeroOID is the all-zero object id git sends for a created or deleted ref.
const ZeroOID = "0000000000000000000000000000000000000000"

// Commit is one new commit introduced by a push.
type Commit struct {
	Hash      string
	Author    string
	Email     string
	Subject   string
	Signature SignatureState
}

// SignatureState mirrors the %G? format of git-log.
type SignatureState string

const (
	SigGood        SignatureState = "good"
	SigBad         SignatureState = "bad"
	SigUnknownKey  SignatureState = "unknown-key"
	SigNoSignature SignatureState = "none"
)

// ChangedFile is one path touched by a push, with the blob id of its new
// content. Blob is empty when Status is "D" (deleted).
type ChangedFile struct {
	Path   string
	Status string // A, M, D, R...
	Blob   string
}

// Repo is a git repository plus the object directories to read it with.
//
// ObjectDir matters because git-receive-pack has a quarantine of its own:
// since git 2.11 incoming objects land in a temporary directory and are only
// migrated into the repository after the pre-receive hook passes. A separate
// process -- which is what the gateway is -- cannot see them unless it is
// told where they are. The hook reads GIT_QUARANTINE_PATH from its own
// environment and passes it through; without it every plumbing command here
// fails with "bad object" on exactly the commits we need to scan.
type Repo struct {
	// Path is the bare repository.
	Path string
	// ObjectDir overrides GIT_OBJECT_DIRECTORY. Empty uses the repo's own.
	ObjectDir string
	// AlternateObjectDirs are additional object stores to read, colon
	// separated, as GIT_ALTERNATE_OBJECT_DIRECTORIES expects.
	AlternateObjectDirs string
}

// At returns a Repo for a path, with no object directory overrides.
func At(path string) Repo { return Repo{Path: path} }

// env builds the environment for a plumbing command.
func (r Repo) env() []string {
	// LC_ALL=C keeps git's messages in English, which callers match on
	// (for example to recognise a non-fast-forward rejection).
	env := append(os.Environ(), "LC_ALL=C")
	if r.ObjectDir != "" {
		env = append(env, "GIT_OBJECT_DIRECTORY="+r.ObjectDir)
	}
	if r.AlternateObjectDirs != "" {
		env = append(env, "GIT_ALTERNATE_OBJECT_DIRECTORIES="+r.AlternateObjectDirs)
	}
	return env
}

// Run executes a git plumbing command inside the repo and returns stdout.
func Run(ctx context.Context, repo Repo, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "git", append([]string{"-C", repo.Path}, args...)...)
	cmd.Env = repo.env()
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("git %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}

// NewCommits lists the commits reachable from newRev but not from oldRev --
// exactly the commits this push is responsible for. A zero oldRev (branch
// creation) is treated as "everything not already on another ref".
func NewCommits(ctx context.Context, repo Repo, oldRev, newRev string) ([]Commit, error) {
	const sep = "\x1f"
	format := "--format=%H" + sep + "%an" + sep + "%ae" + sep + "%G?" + sep + "%s"

	var rangeArg []string
	if oldRev == "" || oldRev == ZeroOID {
		rangeArg = []string{newRev, "--not", "--all"}
	} else {
		rangeArg = []string{oldRev + ".." + newRev}
	}

	args := append([]string{"rev-list", format}, rangeArg...)
	out, err := Run(ctx, repo, args...)
	if err != nil {
		return nil, err
	}

	var commits []Commit
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if line == "" {
			continue
		}
		// rev-list --format prefixes each record with a "commit <sha>"
		// header line. --no-commit-header would suppress it but only
		// exists in git 2.33+, so it is skipped here instead.
		if strings.HasPrefix(line, "commit ") && !strings.Contains(line, sep) {
			continue
		}
		parts := strings.SplitN(line, sep, 5)
		if len(parts) != 5 {
			return nil, fmt.Errorf("unexpected rev-list output: %q", line)
		}
		commits = append(commits, Commit{
			Hash:      parts[0],
			Author:    parts[1],
			Email:     parts[2],
			Signature: parseSignature(parts[3]),
			Subject:   parts[4],
		})
	}
	return commits, nil
}

func parseSignature(g string) SignatureState {
	switch g {
	case "G", "U":
		return SigGood
	case "B":
		return SigBad
	case "E", "X", "Y", "R":
		return SigUnknownKey
	default:
		return SigNoSignature
	}
}

// emptyTree is the id of the empty tree object, which git always knows.
const emptyTree = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"

// ChangedFiles lists the paths the push touches, with the blob id of the new
// content so scanners can read a file version without checking out a worktree.
//
// For an update this is the net diff old..new. For a new ref it is the diff
// against the point where the new history leaves history git already has
// (see newRefChanges), not just the tip's own tree.
//
// It is the net result of the push; a blob that was added and removed within
// the push does not appear. Use PushedBlobs to see every introduced blob.
func ChangedFiles(ctx context.Context, repo Repo, oldRev, newRev string) ([]ChangedFile, error) {
	if oldRev == "" || oldRev == ZeroOID {
		return newRefChanges(ctx, repo, newRev)
	}
	out, err := Run(ctx, repo, "diff-tree", "-r", "--no-commit-id", "--raw", "-z", oldRev, newRev)
	if err != nil {
		return nil, err
	}
	return parseRawDiff(out)
}

// newRefChanges diffs a new ref against the commits it branches from.
//
// Boundary commits are the already-known parents of the new history (found
// with `--not --all`, which excludes every existing ref). Each is diffed
// against newRev and the results are unioned by path; when the same path
// appears more than once, the entry from the first boundary listed (the most
// recent) wins. With no boundary the history is wholly new and the diff is
// against the empty tree.
func newRefChanges(ctx context.Context, repo Repo, newRev string) ([]ChangedFile, error) {
	out, err := Run(ctx, repo, "rev-list", "--boundary", newRev, "--not", "--all")
	if err != nil {
		return nil, err
	}
	var bases []string
	for _, line := range strings.Split(string(out), "\n") {
		if strings.HasPrefix(line, "-") {
			bases = append(bases, strings.TrimPrefix(line, "-"))
		}
	}
	if len(bases) == 0 {
		bases = []string{emptyTree}
	}

	var files []ChangedFile
	seen := make(map[string]bool)
	for _, base := range bases {
		raw, err := Run(ctx, repo, "diff-tree", "-r", "--no-commit-id", "--raw", "-z", base, newRev)
		if err != nil {
			return nil, err
		}
		changed, err := parseRawDiff(raw)
		if err != nil {
			return nil, err
		}
		for _, f := range changed {
			if !seen[f.Path] {
				seen[f.Path] = true
				files = append(files, f)
			}
		}
	}
	return files, nil
}

// PushedBlobs returns every blob this push introduces, exactly once, however
// the history in between looks: a blob added in one commit and removed in the
// next is still returned, because it is still in the objects being pushed.
//
// "Introduced" means reachable from newRev but not from oldRev or any
// existing ref. This relies on refs not having moved yet, which holds in
// pre-receive: the ref update only happens after the hook accepts the push,
// and the quarantine repo carries the mirror's refs (quarantine.Begin).
//
// Each blob is reported with the first path git found it under and Status
// "A". The blob filter still lets commits through, and they are the only
// objects listed without a path, so path-less lines are skipped. A blob
// reachable without any path (a bare tagged blob) is therefore not scanned.
func PushedBlobs(ctx context.Context, repo Repo, oldRev, newRev string) ([]ChangedFile, error) {
	args := []string{"rev-list", "--objects", "--filter=object:type=blob", newRev, "--not", "--all"}
	if oldRev != "" && oldRev != ZeroOID {
		args = append(args, "^"+oldRev)
	}
	out, err := Run(ctx, repo, args...)
	if err != nil {
		return nil, err
	}

	var blobs []ChangedFile
	seen := make(map[string]bool)
	for _, line := range strings.Split(string(out), "\n") {
		if line == "" {
			continue
		}
		oid, path, hasPath := strings.Cut(line, " ")
		if !hasPath || seen[oid] {
			continue
		}
		seen[oid] = true
		blobs = append(blobs, ChangedFile{Path: path, Status: "A", Blob: oid})
	}
	return blobs, nil
}

// parseRawDiff reads `diff-tree --raw -z` records, each of the shape
// ":<srcmode> <dstmode> <srcsha> <dstsha> <status>\x00<path>\x00".
func parseRawDiff(out []byte) ([]ChangedFile, error) {
	fields := strings.Split(string(out), "\x00")
	var files []ChangedFile
	for i := 0; i < len(fields); i++ {
		meta := fields[i]
		if !strings.HasPrefix(meta, ":") {
			continue
		}
		cols := strings.Fields(strings.TrimPrefix(meta, ":"))
		if len(cols) < 5 {
			return nil, fmt.Errorf("unexpected diff-tree record: %q", meta)
		}
		status := cols[4]
		i++
		if i >= len(fields) {
			return nil, fmt.Errorf("diff-tree record %q has no path", meta)
		}
		path := fields[i]
		// Renames and copies carry a second path; the destination is what
		// we scan.
		if strings.HasPrefix(status, "R") || strings.HasPrefix(status, "C") {
			i++
			if i >= len(fields) {
				return nil, fmt.Errorf("diff-tree rename %q has no destination", meta)
			}
			path = fields[i]
		}
		blob := cols[3]
		if blob == ZeroOID || strings.HasPrefix(status, "D") {
			blob = ""
		}
		files = append(files, ChangedFile{Path: path, Status: status, Blob: blob})
	}
	return files, nil
}

// ReadBlob returns the contents of a blob by object id.
func ReadBlob(ctx context.Context, repo Repo, blob string) ([]byte, error) {
	return Run(ctx, repo, "cat-file", "blob", blob)
}

// BlobSize returns the size of a blob in bytes without reading it, so scanners
// can skip files above a configured limit.
func BlobSize(ctx context.Context, repo Repo, blob string) (int64, error) {
	out, err := Run(ctx, repo, "cat-file", "-s", blob)
	if err != nil {
		return 0, err
	}
	return strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64)
}

// ReadCommit returns a commit object's raw bytes: headers, a blank line,
// then the message. Use CommitMessage to split them.
func ReadCommit(ctx context.Context, repo Repo, hash string) ([]byte, error) {
	return Run(ctx, repo, "cat-file", "commit", hash)
}

// CommitMessage returns the message part of a raw commit object.
//
// Reading the raw object is deliberate: the message is length-delimited
// there, whereas `git log --format=%B` has to be framed with separator
// bytes that a commit message is free to contain.
func CommitMessage(raw []byte) []byte {
	// Headers end at the first empty line. A signature header continues
	// over lines that start with a space, never an empty one.
	if i := bytes.Index(raw, []byte("\n\n")); i >= 0 {
		return raw[i+2:]
	}
	return nil
}

// CommitIdentities returns the author and committer of a raw commit object as
// "Name <email>", without the timestamp. Reading the object's own headers
// covers the committer, which NewCommits does not list, and is exact: the
// headers are length-delimited, not framed with separator bytes. Either value
// is empty when the header is absent.
func CommitIdentities(raw []byte) (author, committer string) {
	headers := raw
	if i := bytes.Index(raw, []byte("\n\n")); i >= 0 {
		headers = raw[:i]
	}
	for _, line := range strings.Split(string(headers), "\n") {
		switch {
		case author == "" && strings.HasPrefix(line, "author "):
			author = identity(strings.TrimPrefix(line, "author "))
		case committer == "" && strings.HasPrefix(line, "committer "):
			committer = identity(strings.TrimPrefix(line, "committer "))
		}
	}
	return author, committer
}

// identity drops the trailing " <unix time> <zone>" of a header value.
func identity(v string) string {
	for n := 0; n < 2; n++ {
		i := strings.LastIndexByte(v, ' ')
		if i < 0 {
			return v
		}
		v = v[:i]
	}
	return v
}

// Tag is an annotated tag object the push introduces.
type Tag struct {
	Hash    string
	Tagger  string // "Name <email>", empty when the tag has no tagger
	Message string
}

// maxTagDepth bounds how many tag-of-tag layers PushedTags will follow.
const maxTagDepth = 16

// PushedTags returns the annotated tag objects reachable from newRev by
// peeling: newRev itself when it is a tag, then the tag it points at, and so
// on until a non-tag object. A push of a plain commit or a deletion has none.
func PushedTags(ctx context.Context, repo Repo, newRev string) ([]Tag, error) {
	var tags []Tag
	oid := newRev
	for depth := 0; depth < maxTagDepth && oid != "" && oid != ZeroOID; depth++ {
		typ, err := Run(ctx, repo, "cat-file", "-t", oid)
		if err != nil {
			return tags, err
		}
		if strings.TrimSpace(string(typ)) != "tag" {
			break
		}
		raw, err := Run(ctx, repo, "cat-file", "tag", oid)
		if err != nil {
			return tags, err
		}
		t := Tag{Hash: oid}
		headers, msg := string(raw), ""
		if i := strings.Index(headers, "\n\n"); i >= 0 {
			headers, msg = headers[:i], headers[i+2:]
		}
		t.Message = msg
		next := ""
		for _, line := range strings.Split(headers, "\n") {
			switch {
			case strings.HasPrefix(line, "object "):
				next = strings.TrimPrefix(line, "object ")
			case t.Tagger == "" && strings.HasPrefix(line, "tagger "):
				t.Tagger = identity(strings.TrimPrefix(line, "tagger "))
			}
		}
		tags = append(tags, t)
		oid = next
	}
	return tags, nil
}
