package upstream

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-c", "commit.gpgsign=false", "-C", dir}, args...)...)
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com",
		"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func commitIn(t *testing.T, repo, file string) string {
	t.Helper()
	if err := os.WriteFile(filepath.Join(repo, file), []byte(file+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	git(t, repo, "add", ".")
	git(t, repo, "commit", "-m", file)
	return git(t, repo, "rev-parse", "HEAD")
}

func TestPushClassifiesNonFastForward(t *testing.T) {
	dir := t.TempDir()
	up := filepath.Join(dir, "up.git")
	git(t, dir, "init", "--bare", up)

	// Upstream has history the quarantine repo does not build on.
	a := filepath.Join(dir, "a")
	git(t, dir, "init", a)
	commitIn(t, a, "one")
	git(t, a, "push", up, "HEAD:refs/heads/main")

	b := filepath.Join(dir, "b")
	git(t, dir, "init", b)
	diverged := commitIn(t, b, "two")

	p := &Pusher{}
	err := p.Push(context.Background(), b, up, "refs/heads/main", diverged)
	if !errors.Is(err, ErrNonFastForward) {
		t.Fatalf("Push error = %v, want ErrNonFastForward", err)
	}
	if got := git(t, up, "rev-parse", "refs/heads/main"); got == diverged {
		t.Error("upstream was force-updated")
	}
}

func TestPushFailureIsNotNonFastForward(t *testing.T) {
	dir := t.TempDir()
	b := filepath.Join(dir, "b")
	git(t, dir, "init", b)
	rev := commitIn(t, b, "one")

	err := (&Pusher{}).Push(context.Background(), b, filepath.Join(dir, "missing.git"), "refs/heads/main", rev)
	if err == nil || errors.Is(err, ErrNonFastForward) {
		t.Fatalf("Push error = %v, want a plain failure", err)
	}
}
