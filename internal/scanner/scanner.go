// Package scanner defines the one interface every detection plugin implements,
// plus the worker pool that runs the registered plugins over a single push.
package scanner

import (
	"context"
	"errors"
	"fmt"

	"github.com/BibekTripathy/SecOpsPipeline/internal/finding"
	"github.com/BibekTripathy/SecOpsPipeline/internal/gitutil"
)

// Target is everything a scanner is allowed to see about one quarantined push.
// The repo at RepoPath is a bare repo holding the pushed objects and nothing
// has been forwarded upstream yet.
type Target struct {
	// Repo is the logical repository name, e.g. "acme/api".
	Repo string
	// Repo is the on-disk quarantine bare repo, including the object
	// directories needed to read this push's objects.
	Git gitutil.Repo
	// Ref being updated, e.g. "refs/heads/main".
	Ref string
	// OldRev is the upstream tip before the push (ZeroOID for a new ref).
	OldRev string
	// NewRev is the tip the client is pushing.
	NewRev string

	Commits []gitutil.Commit
	// Tags is the annotated tag objects the push introduces (a tag push
	// peeled to its commit). Nil for a branch push and for hand-built
	// targets.
	Tags []gitutil.Tag
	// Files is the net diff of the push (old..new, or against the branch
	// point for a new ref). Scanners that judge the resulting state, such
	// as IaC and dependency checks, use it.
	Files []gitutil.ChangedFile
	// NewBlobs is every blob the push introduces, including ones added and
	// later removed within the push. Scanners that must see all pushed
	// content, such as secrets, use it. Nil means "not computed", for
	// hand-built targets; such scanners fall back to Files.
	NewBlobs []gitutil.ChangedFile

	// Blobs streams file contents from one long-lived git process shared
	// by every plugin. When nil, ReadFile falls back to a process per
	// read, which is correct but much slower; the gateway always sets it.
	Blobs *gitutil.BlobReader

	// Secrets tunes the secrets scanner for this push, resolved by the
	// gateway from the repository's policy. Nil means the scanner's own
	// defaults.
	Secrets *SecretsOptions

	// MaxFileBytes holds the per-scanner file size limits resolved from the
	// repository's policy, keyed by scanner name ("iac", "deps"). A missing
	// or non-positive entry means the scanner's own default. The secrets
	// scanner keeps its richer Secrets options.
	MaxFileBytes map[string]int64
}

// Limit returns the size limit the policy sets for the named scanner, or
// def when it sets none.
func (t *Target) Limit(scannerName string, def int64) int64 {
	if n := t.MaxFileBytes[scannerName]; n > 0 {
		return n
	}
	return def
}

// SecretsOptions is the per-repository tuning the secrets scanner accepts.
// A zero field means "use the scanner's default", so a policy that sets
// nothing changes nothing.
type SecretsOptions struct {
	// MaxFileBytes is how much of one file is scanned; the rest is
	// reported as skipped rather than dropped silently.
	MaxFileBytes int64
	// SkipGlobs are basename globs of files that are expected to be
	// binary. They no longer exempt text content; see secrets.Scanner.
	// Nil means the built-in list, empty non-nil means none.
	SkipGlobs []string
}

// ReadFile returns a changed file's new content, or nil when the file was
// deleted or exceeds maxBytes.
//
// Scanners should use this rather than reaching for gitutil directly, so
// they all share the one batch process the gateway opened for the push.
func (t *Target) ReadFile(ctx context.Context, f gitutil.ChangedFile, maxBytes int64) ([]byte, error) {
	if f.Blob == "" {
		return nil, nil
	}

	if t.Blobs != nil {
		content, err := t.Blobs.Read(f.Blob, maxBytes)
		var tooLarge *gitutil.ErrBlobTooLarge
		if errors.As(err, &tooLarge) {
			return nil, nil
		}
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", f.Path, err)
		}
		return content, nil
	}

	// Fallback: two process spawns, used only by tests that build a
	// Target by hand.
	if maxBytes > 0 {
		size, err := gitutil.BlobSize(ctx, t.Git, f.Blob)
		if err != nil {
			return nil, fmt.Errorf("size of %s: %w", f.Path, err)
		}
		if size > maxBytes {
			return nil, nil
		}
	}
	content, err := gitutil.ReadBlob(ctx, t.Git, f.Blob)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", f.Path, err)
	}
	return content, nil
}

// ReadFileSized returns a changed file's new content like ReadFile, but
// always reports the file's true size, so a caller can tell "too large" from
// "deleted". Content is nil for a deleted file and for one larger than
// maxBytes; an oversized file is never held in memory. A maxBytes of zero or
// less reads everything.
//
// Scanners that must not parse a truncated file (JSON, YAML, go.mod) use
// this: they either get the whole file or a size to report.
func (t *Target) ReadFileSized(ctx context.Context, f gitutil.ChangedFile, maxBytes int64) ([]byte, int64, error) {
	if f.Blob == "" {
		return nil, 0, nil
	}

	if t.Blobs != nil {
		content, err := t.Blobs.Read(f.Blob, maxBytes)
		var tooLarge *gitutil.ErrBlobTooLarge
		if errors.As(err, &tooLarge) {
			return nil, tooLarge.Size, nil
		}
		if err != nil {
			return nil, 0, fmt.Errorf("read %s: %w", f.Path, err)
		}
		return content, int64(len(content)), nil
	}

	// Hand-built targets: ask for the size before reading the content.
	size, err := gitutil.BlobSize(ctx, t.Git, f.Blob)
	if err != nil {
		return nil, 0, fmt.Errorf("size of %s: %w", f.Path, err)
	}
	if maxBytes > 0 && size > maxBytes {
		return nil, size, nil
	}
	content, err := gitutil.ReadBlob(ctx, t.Git, f.Blob)
	if err != nil {
		return nil, 0, fmt.Errorf("read %s: %w", f.Path, err)
	}
	return content, size, nil
}

// ReadFilePrefix returns the first maxBytes of a changed file's new content
// and the file's full size. Unlike ReadFile it never discards an oversized
// file: the caller sees the prefix and can tell from size that it was cut.
// A maxBytes of zero or less reads everything. Content is nil for a deleted
// file.
func (t *Target) ReadFilePrefix(ctx context.Context, f gitutil.ChangedFile, maxBytes int64) ([]byte, int64, error) {
	if f.Blob == "" {
		return nil, 0, nil
	}
	if t.Blobs != nil {
		content, size, err := t.Blobs.ReadPrefix(f.Blob, maxBytes)
		if err != nil {
			return nil, 0, fmt.Errorf("read %s: %w", f.Path, err)
		}
		return content, size, nil
	}

	// Fallback for hand-built targets: reads the whole blob and cuts it.
	// Production always sets Blobs, so memory use is bounded there.
	content, err := gitutil.ReadBlob(ctx, t.Git, f.Blob)
	if err != nil {
		return nil, 0, fmt.Errorf("read %s: %w", f.Path, err)
	}
	size := int64(len(content))
	if maxBytes > 0 && size > maxBytes {
		content = content[:maxBytes]
	}
	return content, size, nil
}

// ReadCommitMessage returns the message of one of the push's commits, cut to
// maxBytes, and its full length.
func (t *Target) ReadCommitMessage(ctx context.Context, hash string, maxBytes int64) ([]byte, int64, error) {
	msg, size, _, _, err := t.ReadCommit(ctx, hash, maxBytes)
	return msg, size, err
}

// ReadCommit returns one of the push's commits: its message cut to maxBytes
// and the message's full length, and the author and committer as
// "Name <email>". The object is read once.
func (t *Target) ReadCommit(ctx context.Context, hash string, maxBytes int64) (msg []byte, size int64, author, committer string, err error) {
	var raw []byte
	if t.Blobs != nil {
		// The batch reader serves any object type. Read the commit whole:
		// git has no way to ask for just the message.
		raw, _, err = t.Blobs.ReadPrefix(hash, 0)
	} else {
		raw, err = gitutil.ReadCommit(ctx, t.Git, hash)
	}
	if err != nil {
		return nil, 0, "", "", fmt.Errorf("read commit %s: %w", hash, err)
	}
	msg = gitutil.CommitMessage(raw)
	size = int64(len(msg))
	if maxBytes > 0 && size > maxBytes {
		msg = msg[:maxBytes]
	}
	author, committer = gitutil.CommitIdentities(raw)
	return msg, size, author, committer, nil
}

// Scanner is one detection plugin. Implementations must be safe for concurrent
// use: the pool may run the same instance against several pushes at once.
//
// A Scanner returns findings, not verdicts. Deciding what a finding means is
// the policy engine's job.
type Scanner interface {
	// Name is the stable identifier policy rules match on, e.g. "secrets".
	Name() string
	Scan(ctx context.Context, t *Target) ([]finding.Finding, error)
}
