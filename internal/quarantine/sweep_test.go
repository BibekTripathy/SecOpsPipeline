package quarantine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	idA = "0123456789abcdef"
	idB = "fedcba9876543210"
	idC = "00112233445566ff"
)

// sweepFixture returns a manager whose clock is real, so directory mtimes
// created by the test are comparable with it.
func sweepFixture(t *testing.T) (*Manager, string) {
	t.Helper()
	m, _ := newManager(t, Options{})
	m.now = time.Now
	return m, filepath.Join(m.root, "pushes")
}

// mkPush creates a push-like directory with a nested file, aged by age.
func mkPush(t *testing.T, pushes, id string, age time.Duration) string {
	t.Helper()
	dir := filepath.Join(pushes, id+".git")
	if err := os.MkdirAll(filepath.Join(dir, "objects", "ab"), 0o700); err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(dir, "objects", "ab", "obj")
	if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-age)
	for _, p := range []string{f, filepath.Join(dir, "objects", "ab"), filepath.Join(dir, "objects"), dir} {
		if err := os.Chtimes(p, old, old); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func exists(p string) bool { _, err := os.Lstat(p); return err == nil }

func TestSweepRemovesOrphanKeepsReferenced(t *testing.T) {
	m, pushes := sweepFixture(t)
	orphan := mkPush(t, pushes, idA, time.Hour)
	ref := mkPush(t, pushes, idB, time.Hour)

	res, err := m.Sweep(map[string]bool{idB: true}, 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if exists(orphan) || !exists(ref) {
		t.Errorf("orphan exists=%v referenced exists=%v, want false/true", exists(orphan), exists(ref))
	}
	if len(res.Removed) != 1 || res.Removed[0] != idA || res.Referenced != 1 || res.Recent != 0 {
		t.Errorf("result = %+v", res)
	}
}

func TestSweepKeepsRecentDirectories(t *testing.T) {
	m, pushes := sweepFixture(t)
	fresh := mkPush(t, pushes, idA, time.Hour)
	// The top directory is old, but an object inside was written just now:
	// that does not move the top directory's mtime.
	if err := os.WriteFile(filepath.Join(fresh, "objects", "ab", "new"), []byte("y"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-time.Hour)
	for _, p := range []string{filepath.Join(fresh, "objects", "ab"), filepath.Join(fresh, "objects"), fresh} {
		os.Chtimes(p, old, old)
	}

	res, err := m.Sweep(nil, 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if !exists(fresh) || res.Recent != 1 || len(res.Removed) != 0 {
		t.Errorf("recent dir removed or miscounted: exists=%v result=%+v", exists(fresh), res)
	}

	// Same directory with no grace period is removed.
	if res, _ = m.Sweep(nil, 0); exists(fresh) || len(res.Removed) != 1 {
		t.Errorf("zero grace did not remove: %+v", res)
	}
}

func TestSweepIgnoresNonMatchingEntries(t *testing.T) {
	m, pushes := sweepFixture(t)
	outside := t.TempDir()
	victim := filepath.Join(outside, "victim")
	if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Directories with wrong names.
	var keepers []string
	for _, name := range []string{"notes", "0123456789ABCDEF.git", idA, idA + ".git.bak", "0123.git", strings.Repeat("a", 18) + ".git"} {
		d := filepath.Join(pushes, name)
		os.MkdirAll(d, 0o700)
		old := time.Now().Add(-time.Hour)
		os.Chtimes(d, old, old)
		keepers = append(keepers, d)
	}
	// A plain file named like a push dir.
	file := filepath.Join(pushes, idB+".git")
	os.WriteFile(file, []byte("f"), 0o600)
	keepers = append(keepers, file)
	// A symlink named like a push dir, pointing outside the root.
	link := filepath.Join(pushes, idC+".git")
	if err := os.Symlink(outside, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	keepers = append(keepers, link)
	// A mirror that must never be touched.
	mirror := filepath.Join(m.root, "mirrors", idA+".git")
	os.MkdirAll(mirror, 0o700)
	keepers = append(keepers, mirror)

	res, err := m.Sweep(nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range keepers {
		if !exists(k) {
			t.Errorf("%s was removed", k)
		}
	}
	if !exists(victim) {
		t.Fatal("symlink target outside the root was deleted")
	}
	if len(res.Removed) != 0 || res.Ignored != len(keepers)-1 { // mirror is not under pushes/
		t.Errorf("result = %+v, want nothing removed and %d ignored", res, len(keepers)-1)
	}
}

func TestSweepSymlinkInsideOrphanIsNotFollowed(t *testing.T) {
	m, pushes := sweepFixture(t)
	outside := t.TempDir()
	victim := filepath.Join(outside, "victim")
	os.WriteFile(victim, []byte("keep"), 0o600)

	dir := mkPush(t, pushes, idA, time.Hour)
	link := filepath.Join(dir, "evil")
	if err := os.Symlink(outside, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	// The link's own mtime is fresh and cannot be aged portably, so use
	// zero grace to reach the removal.
	if _, err := m.Sweep(nil, 0); err != nil {
		t.Fatal(err)
	}
	if exists(dir) {
		t.Error("orphan with an inner symlink was not removed")
	}
	if !exists(victim) {
		t.Fatal("RemoveAll followed an inner symlink out of the root")
	}
}

func TestPushID(t *testing.T) {
	for path, want := range map[string]string{
		"/data/quarantine/pushes/" + idA + ".git":  idA,
		"/data/quarantine/pushes/" + idA + ".git/": idA,
		"relative/" + idB + ".git":                 idB,
	} {
		if got, ok := PushID(path); !ok || got != want {
			t.Errorf("PushID(%q) = %q, %v; want %q", path, got, ok, want)
		}
	}
	for _, path := range []string{"", "/tmp/xyz", "/x/" + idA, "/x/ZZZZZZZZZZZZZZZZ.git"} {
		if id, ok := PushID(path); ok {
			t.Errorf("PushID(%q) = %q, want no match", path, id)
		}
	}
}

func TestSweepIDsMatchBegin(t *testing.T) {
	m, _ := sweepFixture(t)
	p, err := m.Begin(t.Context(), "acme/api", "")
	if err != nil {
		t.Fatal(err)
	}
	id, ok := PushID(p.Path)
	if !ok || id != p.ID {
		t.Fatalf("PushID(%q) = %q, %v; want %q (Begin and Sweep disagree on the name format)", p.Path, id, ok, p.ID)
	}
	res, err := m.Sweep(map[string]bool{p.ID: true}, 0)
	if err != nil || res.Referenced != 1 || !exists(p.Path) {
		t.Errorf("Begin'd dir not kept when referenced: %+v %v", res, err)
	}
}
