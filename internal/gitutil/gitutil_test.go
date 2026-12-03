package gitutil

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// testRepo is a throwaway repo whose commits are made on a scratch branch,
// then detached from every ref, so tests can reproduce what pre-receive
// sees: new objects present, refs not yet moved.
type testRepo struct {
	t    *testing.T
	repo Repo
}

func newTestRepo(t *testing.T) *testRepo {
	t.Helper()
	dir := t.TempDir()
	r := &testRepo{t: t, repo: At(dir)}
	r.git("init", "-q", "-b", "work")
	r.git("config", "user.email", "t@example.com")
	r.git("config", "user.name", "T")
	r.git("config", "commit.gpgsign", "false")
	return r
}

func (r *testRepo) git(args ...string) string {
	r.t.Helper()
	cmd := exec.Command("git", append([]string{"-C", r.repo.Path}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null")
	out, err := cmd.CombinedOutput()
	if err != nil {
		r.t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out))
}

func (r *testRepo) write(path, content string) {
	r.t.Helper()
	full := filepath.Join(r.repo.Path, path)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		r.t.Fatal(err)
	}
}

// commit stages everything and returns the new commit id.
func (r *testRepo) commit(msg string) string {
	r.t.Helper()
	r.git("add", "-A")
	r.git("commit", "-q", "--allow-empty", "-m", msg)
	return r.git("rev-parse", "HEAD")
}

// unref removes every ref so all commits look unpushed.
func (r *testRepo) unref() {
	r.t.Helper()
	r.git("symbolic-ref", "HEAD", "refs/heads/none")
	r.git("branch", "-q", "-D", "work")
}

func blobPaths(t *testing.T, got []ChangedFile) []string {
	t.Helper()
	var paths []string
	seen := map[string]bool{}
	for _, f := range got {
		if f.Status != "A" || f.Blob == "" {
			t.Errorf("unexpected entry %+v", f)
		}
		if seen[f.Blob] {
			t.Errorf("blob %s returned twice", f.Blob)
		}
		seen[f.Blob] = true
		paths = append(paths, f.Path)
	}
	sort.Strings(paths)
	return paths
}

func equal(a, b []string) bool { return strings.Join(a, "\x00") == strings.Join(b, "\x00") }

func TestPushedBlobsAddedThenRemoved(t *testing.T) {
	r := newTestRepo(t)
	r.write("a.txt", "base\n")
	base := r.commit("base")
	r.write("a.txt", "secret\n")
	r.commit("add secret")
	r.write("a.txt", "base\n") // back to the original content
	tip := r.commit("remove secret")
	r.git("update-ref", "refs/heads/old", base)
	r.git("symbolic-ref", "HEAD", "refs/heads/old")
	r.git("branch", "-q", "-D", "work")

	got, err := PushedBlobs(context.Background(), r.repo, base, tip)
	if err != nil {
		t.Fatal(err)
	}
	// The net diff is empty, yet the intermediate blob was pushed.
	if want := []string{"a.txt"}; !equal(blobPaths(t, got), want) {
		t.Fatalf("blobs = %+v, want one blob at a.txt", got)
	}
	if net, _ := ChangedFiles(context.Background(), r.repo, base, tip); len(net) != 0 {
		t.Errorf("net diff = %+v, want empty", net)
	}
}

func TestPushedBlobsNewRefExcludesExistingHistory(t *testing.T) {
	r := newTestRepo(t)
	r.write("old.txt", "old\n")
	base := r.commit("base")
	r.git("update-ref", "refs/heads/main", base)
	r.write("new.txt", "new\n")
	tip := r.commit("feature")
	r.git("symbolic-ref", "HEAD", "refs/heads/main")
	r.git("branch", "-q", "-D", "work")

	got, err := PushedBlobs(context.Background(), r.repo, ZeroOID, tip)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"new.txt"}; !equal(blobPaths(t, got), want) {
		t.Fatalf("blobs = %+v, want only new.txt", got)
	}

	// ChangedFiles for a new ref diffs against the branch point.
	files, err := ChangedFiles(context.Background(), r.repo, ZeroOID, tip)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 1 || files[0].Path != "new.txt" {
		t.Errorf("ChangedFiles = %+v, want only new.txt", files)
	}
}

func TestChangedFilesNewRefWithoutHistoryDiffsEmptyTree(t *testing.T) {
	r := newTestRepo(t)
	r.write("one.txt", "1\n")
	r.commit("one")
	r.write("two.txt", "2\n")
	tip := r.commit("two")
	r.unref()

	files, err := ChangedFiles(context.Background(), r.repo, ZeroOID, tip)
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	for _, f := range files {
		paths = append(paths, f.Path)
	}
	sort.Strings(paths)
	if want := []string{"one.txt", "two.txt"}; !equal(paths, want) {
		t.Errorf("paths = %v, want %v", paths, want)
	}
}

func TestPushedBlobsMergeCommit(t *testing.T) {
	r := newTestRepo(t)
	r.write("base.txt", "base\n")
	base := r.commit("base")
	r.git("checkout", "-q", "-b", "side")
	r.write("side.txt", "side\n")
	r.commit("side")
	r.git("checkout", "-q", "work")
	r.write("main.txt", "main\n")
	r.commit("main")
	r.git("merge", "-q", "--no-ff", "-m", "merge", "side")
	tip := r.git("rev-parse", "HEAD")
	r.git("update-ref", "refs/heads/old", base)
	r.git("symbolic-ref", "HEAD", "refs/heads/old")
	r.git("branch", "-q", "-D", "work", "side")

	got, err := PushedBlobs(context.Background(), r.repo, base, tip)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"main.txt", "side.txt"}; !equal(blobPaths(t, got), want) {
		t.Errorf("blobs = %+v, want main.txt and side.txt", got)
	}
}

func TestPushedBlobsDedupSameContentTwoPaths(t *testing.T) {
	r := newTestRepo(t)
	r.write("base.txt", "base\n")
	base := r.commit("base")
	r.write("x/one.txt", "same\n")
	r.write("y/two.txt", "same\n")
	tip := r.commit("two copies")
	r.git("update-ref", "refs/heads/old", base)
	r.git("symbolic-ref", "HEAD", "refs/heads/old")
	r.git("branch", "-q", "-D", "work")

	got, err := PushedBlobs(context.Background(), r.repo, base, tip)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("blobs = %+v, want exactly one", got)
	}
	if got[0].Path != "x/one.txt" && got[0].Path != "y/two.txt" {
		t.Errorf("path = %q, want one of the two paths", got[0].Path)
	}
}

func TestPushedBlobsPureRenameIntroducesNothing(t *testing.T) {
	r := newTestRepo(t)
	r.write("before.txt", "content\n")
	base := r.commit("base")
	r.git("mv", "before.txt", "after.txt")
	tip := r.commit("rename")
	r.git("update-ref", "refs/heads/old", base)
	r.git("symbolic-ref", "HEAD", "refs/heads/old")
	r.git("branch", "-q", "-D", "work")

	got, err := PushedBlobs(context.Background(), r.repo, base, tip)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Errorf("blobs = %+v, want none for a pure rename", got)
	}
}

func TestReadPrefixKeepsTheStreamAligned(t *testing.T) {
	r := newTestRepo(t)
	r.write("big.txt", strings.Repeat("a", 5000))
	r.write("small.txt", "tail\n")
	r.commit("c")
	big := r.git("rev-parse", "HEAD:big.txt")
	small := r.git("rev-parse", "HEAD:small.txt")

	br, err := NewBlobReader(context.Background(), r.repo)
	if err != nil {
		t.Fatal(err)
	}
	defer br.Close()

	got, size, err := br.ReadPrefix(big, 100)
	if err != nil || size != 5000 || len(got) != 100 {
		t.Fatalf("ReadPrefix = %d bytes, size %d, err %v; want 100 of 5000", len(got), size, err)
	}
	// The next read only works if the remainder of the first was drained.
	got, size, err = br.ReadPrefix(small, 100)
	if err != nil || string(got) != "tail\n" || size != 5 {
		t.Fatalf("second read = %q size %d err %v", got, size, err)
	}
	// Zero means everything.
	if got, _, _ = br.ReadPrefix(big, 0); len(got) != 5000 {
		t.Errorf("unbounded read returned %d bytes", len(got))
	}
}

func TestCommitMessageIsReadWhole(t *testing.T) {
	r := newTestRepo(t)
	msg := "subject\n\nbody with \x1f and \x1e separators\ncommit deadbeef"
	r.write("f", "1")
	hash := r.commit(msg)

	raw, err := ReadCommit(context.Background(), r.repo, hash)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimRight(string(CommitMessage(raw)), "\n"); got != msg {
		t.Errorf("message = %q, want %q", got, msg)
	}
	if CommitMessage([]byte("tree x\nauthor y")) != nil {
		t.Error("an object with no message must yield nil")
	}
}
