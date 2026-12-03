package quarantine

import (
	"context"
	"net"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	full := append([]string{"-C", dir, "-c", "commit.gpgsign=false", "-c", "user.name=t", "-c", "user.email=t@example.com"}, args...)
	out, err := exec.Command("git", full...).CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return string(out)
}

// newUpstream creates a bare upstream plus a work clone with one commit
// pushed to main. commit adds another commit and pushes it.
func newUpstream(t *testing.T) (url string, commit func() string) {
	t.Helper()
	dir := t.TempDir()
	url = filepath.Join(dir, "up.git")
	work := filepath.Join(dir, "work")
	git(t, dir, "init", "--bare", "--quiet", "--initial-branch=main", url)
	git(t, dir, "init", "--quiet", "--initial-branch=main", work)
	commit = func() string {
		git(t, work, "commit", "--allow-empty", "--quiet", "-m", "c")
		git(t, work, "push", "--quiet", url, "main")
		return trim(git(t, work, "rev-parse", "HEAD"))
	}
	commit()
	return url, commit
}

func trim(s string) string {
	for len(s) > 0 && (s[len(s)-1] == '\n' || s[len(s)-1] == '\r') {
		s = s[:len(s)-1]
	}
	return s
}

func mirrorMain(t *testing.T, m *Manager, repo string) string {
	t.Helper()
	out, err := exec.Command("git", "-C", m.MirrorPath(repo), "rev-parse", "--verify", "--quiet", "refs/heads/main").Output()
	if err != nil {
		return ""
	}
	return trim(string(out))
}

func newManager(t *testing.T, opts Options) (*Manager, *time.Time) {
	t.Helper()
	m, err := New(t.TempDir(), opts)
	if err != nil {
		t.Fatal(err)
	}
	clock := time.Unix(1_000_000, 0)
	m.now = func() time.Time { return clock }
	return m, &clock
}

func TestEnsureMirrorDoesNotFetch(t *testing.T) {
	url, _ := newUpstream(t)
	m, _ := newManager(t, Options{})
	if _, err := m.EnsureMirror(context.Background(), "r", url); err != nil {
		t.Fatal(err)
	}
	if got := mirrorMain(t, m, "r"); got != "" {
		t.Errorf("EnsureMirror fetched: mirror main = %q", got)
	}
}

func TestRefreshHonoursMinInterval(t *testing.T) {
	ctx := context.Background()
	url, commit := newUpstream(t)
	m, clock := newManager(t, Options{FetchMinInterval: time.Minute})
	if _, err := m.EnsureMirror(ctx, "r", url); err != nil {
		t.Fatal(err)
	}
	if err := m.Refresh(ctx, "r"); err != nil {
		t.Fatal(err)
	}
	first := mirrorMain(t, m, "r")
	if first == "" {
		t.Fatal("first Refresh did not fetch")
	}

	second := commit()
	*clock = clock.Add(30 * time.Second)
	if err := m.Refresh(ctx, "r"); err != nil {
		t.Fatal(err)
	}
	if got := mirrorMain(t, m, "r"); got != first {
		t.Errorf("Refresh within interval fetched: got %q, want %q", got, first)
	}

	*clock = clock.Add(31 * time.Second)
	if err := m.Refresh(ctx, "r"); err != nil {
		t.Fatal(err)
	}
	if got := mirrorMain(t, m, "r"); got != second {
		t.Errorf("Refresh after interval: got %q, want %q", got, second)
	}
}

func TestRefreshTimesOutAndReleasesLock(t *testing.T) {
	// An upstream that accepts connections and never answers.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { c.Close() })
		}
	}()

	const timeout = 200 * time.Millisecond
	ctx := context.Background()
	m, clock := newManager(t, Options{FetchTimeout: timeout, FetchMinInterval: time.Minute})
	if _, err := m.EnsureMirror(ctx, "r", "git://"+ln.Addr().String()+"/x"); err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	if err := m.Refresh(ctx, "r"); err == nil {
		t.Fatal("Refresh against a hung upstream returned nil")
	}
	if d := time.Since(start); d > timeout+3*time.Second {
		t.Errorf("Refresh took %v, want about %v", d, timeout)
	}

	// The failed attempt counts: within the interval nothing is retried.
	start = time.Now()
	if err := m.Refresh(ctx, "r"); err != nil {
		t.Errorf("Refresh within interval = %v, want skip", err)
	}
	if time.Since(start) > timeout/2 {
		t.Error("Refresh within interval hit upstream again")
	}

	// The lock was released: after the interval a new attempt proceeds (and
	// times out again) instead of blocking.
	*clock = clock.Add(2 * time.Minute)
	done := make(chan error, 1)
	go func() { done <- m.Refresh(ctx, "r") }()
	select {
	case err := <-done:
		if err == nil {
			t.Error("second Refresh against a hung upstream returned nil")
		}
	case <-time.After(timeout + 5*time.Second):
		t.Fatal("second Refresh blocked; lock not released")
	}
}

func TestCheckNames(t *testing.T) {
	for _, pair := range [][2]string{
		{"acme/api", "acme_api"},
		{"a.b", "a_b"},
		{"acme/api", "acme/api.git"},
	} {
		for _, names := range [][]string{{pair[0], pair[1]}, {pair[1], pair[0]}} {
			err := CheckNames(names)
			if err == nil {
				t.Fatalf("CheckNames(%q) = nil, want collision error", names)
			}
			msg := err.Error()
			for _, want := range []string{strconv.Quote(pair[0]), strconv.Quote(pair[1]), strconv.Quote(SafeName(pair[0])), "rename one"} {
				if !strings.Contains(msg, want) {
					t.Errorf("CheckNames(%q) = %q, missing %s", names, msg, want)
				}
			}
		}
	}
	// Deterministic wording regardless of input order.
	a := CheckNames([]string{"acme_api", "acme/api"})
	want := `repos "acme/api" and "acme_api" would share the mirror directory "acme_api"; rename one`
	if a == nil || a.Error() != want {
		t.Errorf("got %v, want %q", a, want)
	}
}

func TestCheckNamesNoCollision(t *testing.T) {
	if err := CheckNames([]string{"acme/api", "acme/web", "other/api", "solo", "a.b-c"}); err != nil {
		t.Errorf("unexpected error: %v", err)
	}
	if err := CheckNames([]string{"x", "x"}); err != nil {
		t.Errorf("same name twice is not a collision: %v", err)
	}
	if err := CheckNames(nil); err != nil {
		t.Errorf("nil: %v", err)
	}
}
