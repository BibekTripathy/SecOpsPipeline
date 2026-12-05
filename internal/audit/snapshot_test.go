package audit

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// padded returns an entry whose line is large (tens of KB). A small line is
// written in one memcpy and a racing unlocked reader almost never sees half of
// it; a multi-page line widens the window so the tests are meaningful.
func padded(id string, padKB int) Entry {
	return Entry{PushID: id, Verdict: "release", Reasons: []string{strings.Repeat("x", padKB*1024)}}
}

// verifyUnlocked is the pre-snapshot reader: read to EOF with no lock. It
// exists only to show the tests below can fail; nothing else uses it.
func verifyUnlocked(path string) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	return walkReader(f, nil)
}

// hammer runs writers appending padded entries through separately opened Logs
// (separate open file descriptions contend like separate processes) while
// readers call read in a loop. It returns the number of reads and the number
// that failed or went backwards.
func hammer(t *testing.T, path string, writers, each, padKB, readers int, read func(string) (int, error)) (reads, bad int64) {
	t.Helper()
	var wwg, rwg sync.WaitGroup
	done := make(chan struct{})
	logs := make([]*Log, writers)
	for w := range logs { // open first: readers need the file to exist
		l, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		logs[w] = l
	}
	for r := 0; r < readers; r++ {
		rwg.Add(1)
		go func() {
			defer rwg.Done()
			last := 0
			for {
				select {
				case <-done:
					return
				default:
				}
				n, err := read(path)
				atomic.AddInt64(&reads, 1)
				if err != nil || n < last {
					if atomic.AddInt64(&bad, 1) == 1 {
						t.Logf("first bad read: n=%d last=%d err=%v", n, last, err)
					}
					continue
				}
				last = n
			}
		}()
	}
	for w := 0; w < writers; w++ {
		l := logs[w]
		wwg.Add(1)
		go func(w int) {
			defer wwg.Done()
			for i := 0; i < each; i++ {
				if _, err := l.Append(padded(fmt.Sprintf("w%d-%d", w, i), padKB)); err != nil {
					t.Errorf("Append: %v", err)
					return
				}
			}
		}(w)
	}
	wwg.Wait()
	close(done)
	rwg.Wait()
	return reads, bad
}

func TestConcurrentVerifyAndWalkDuringAppends(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	const writers, each = 4, 25
	walk := func(p string) (int, error) {
		seen := 0
		n, err := Walk(p, func(seq int, _ Entry) { seen = seq })
		if err == nil && seen != n {
			return n, fmt.Errorf("visited %d entries, Walk returned %d", seen, n)
		}
		return n, err
	}
	var turn atomic.Int64
	read := func(p string) (int, error) {
		if turn.Add(1)%2 == 0 {
			return Verify(p)
		}
		return walk(p)
	}
	reads, bad := hammer(t, path, writers, each, 48, 4, read)
	if bad != 0 {
		t.Errorf("%d of %d reads failed or went backwards", bad, reads)
	}
	if reads < 10 {
		t.Errorf("only %d reads overlapped the writers; test is not exercising the race", reads)
	}
	if n, err := Verify(path); err != nil || n != writers*each {
		t.Fatalf("final Verify = %d, %v; want %d, nil", n, err, writers*each)
	}
}

// TestUnlockedReaderFalseFailures is the control for the test above: the same
// workload through the old reader. It is a measurement, not a guarantee (the
// race is timing dependent), so it only runs on request and only reports.
//
//	AUDIT_DEMO_UNLOCKED=1 go test ./internal/audit -run UnlockedReader -v
func TestUnlockedReaderFalseFailures(t *testing.T) {
	if os.Getenv("AUDIT_DEMO_UNLOCKED") == "" {
		t.Skip("demonstration only; set AUDIT_DEMO_UNLOCKED=1")
	}
	for run := 1; run <= 5; run++ {
		path := filepath.Join(t.TempDir(), "audit.jsonl")
		reads, bad := hammer(t, path, 4, 25, 48, 4, verifyUnlocked)
		t.Logf("run %d: unlocked reader failed %d of %d reads", run, bad, reads)
	}
}

// TestHelperPaddedAppender is the child process of TestVerifyWhileOtherProcessAppends.
func TestHelperPaddedAppender(t *testing.T) {
	path := os.Getenv("AUDIT_HELPER_PADDED_PATH")
	if path == "" {
		t.Skip("helper process only")
	}
	count, _ := strconv.Atoi(os.Getenv("AUDIT_HELPER_COUNT"))
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	for i := 0; i < count; i++ {
		if _, err := l.Append(padded(fmt.Sprintf("p%d-%d", os.Getpid(), i), 48)); err != nil {
			t.Fatal(err)
		}
	}
}

func TestVerifyWhileOtherProcessAppends(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	const procs, each = 2, 60
	var cmds []*exec.Cmd
	var outs []*strings.Builder
	for i := 0; i < procs; i++ {
		cmd := exec.Command(os.Args[0], "-test.run=^TestHelperPaddedAppender$")
		cmd.Env = append(os.Environ(), "AUDIT_HELPER_PADDED_PATH="+path, "AUDIT_HELPER_COUNT="+strconv.Itoa(each))
		out := &strings.Builder{}
		cmd.Stdout, cmd.Stderr = out, out
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		cmds, outs = append(cmds, cmd), append(outs, out)
	}
	exited := make(chan struct{})
	go func() {
		for i, cmd := range cmds {
			if err := cmd.Wait(); err != nil {
				t.Errorf("helper %d: %v\n%s", i, err, outs[i])
			}
		}
		close(exited)
	}()

	reads, last := 0, 0
	for running := true; running; {
		select {
		case <-exited:
			running = false
		default:
		}
		if _, err := os.Stat(path); err != nil {
			continue // child has not created the log yet
		}
		n, err := Verify(path)
		reads++
		if err != nil || n < last {
			t.Fatalf("read %d: Verify = %d (previous %d), %v", reads, n, last, err)
		}
		last = n
	}
	t.Logf("%d verifications overlapped the appenders", reads)
	if n, err := Verify(path); err != nil || n != procs*each {
		t.Fatalf("final Verify = %d, %v; want %d, nil", n, err, procs*each)
	}
}

// A reader must wait for a writer's exclusive lock, in-process or not.
func TestSnapshotWaitsForWriterLock(t *testing.T) {
	path := writeChain(t, "one", "two")
	w, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if err := syscall.Flock(int(w.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := Verify(path); done <- err }()
	select {
	case err := <-done:
		t.Fatalf("Verify returned (%v) while a writer held LOCK_EX", err)
	case <-time.After(200 * time.Millisecond):
	}
	syscall.Flock(int(w.Fd()), syscall.LOCK_UN)
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Verify after unlock: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Verify did not proceed after the writer unlocked")
	}
}

// Bytes beyond the snapshot are never read: a partial line appended after the
// snapshot cannot fail the walk, but is reported to a reader that snapshots
// after it (see TestTornTailAtSnapshotIsStillAnError).
func TestWalkSnapshotIgnoresBytesAfterSnapshot(t *testing.T) {
	path := writeChain(t, "one", "two", "three")
	snap, err := Snapshot(path)
	if err != nil {
		t.Fatal(err)
	}
	appendRaw(t, path, `{"push_id":"half-writ`)
	var seen []string
	n, err := WalkSnapshot(path, snap, func(_ int, e Entry) { seen = append(seen, e.PushID) })
	if err != nil || n != 3 || strings.Join(seen, ",") != "one,two,three" {
		t.Fatalf("WalkSnapshot = %d %v %v; want 3 entries, nil", n, seen, err)
	}
}

// Pins today's behaviour: readers do not repair. A torn final line already in
// the file when the snapshot is taken (crash residue) is an error naming the
// next entry, with the valid prefix still counted and visited.
func TestTornTailAtSnapshotIsStillAnError(t *testing.T) {
	path := writeChain(t, "one", "two")
	appendRaw(t, path, `{"push_id":"torn`)
	before, _ := os.ReadFile(path)

	var seen int
	n, err := Walk(path, func(int, Entry) { seen++ })
	if err == nil || !strings.Contains(err.Error(), "entry 3") || n != 2 || seen != 2 {
		t.Errorf("Walk = %d (visited %d), %v; want 2 valid entries and an error naming entry 3", n, seen, err)
	}
	if vn, verr := Verify(path); vn != 2 || verr == nil || verr.Error() != err.Error() {
		t.Errorf("Verify = %d, %v; want the same as Walk", vn, verr)
	}
	after, _ := os.ReadFile(path)
	if string(before) != string(after) {
		t.Error("a reader modified the log; only Open/Append/Head repair")
	}
}

func TestTamperDetectedAfterConcurrentWrites(t *testing.T) {
	build := func(t *testing.T) string {
		path := filepath.Join(t.TempDir(), "audit.jsonl")
		hammer(t, path, 3, 10, 1, 0, nil)
		if n, err := Verify(path); err != nil || n != 30 {
			t.Fatalf("setup Verify = %d, %v", n, err)
		}
		return path
	}

	t.Run("modified byte", func(t *testing.T) {
		path := build(t)
		b, _ := os.ReadFile(path)
		lines := strings.Split(string(b), "\n")
		lines[14] = strings.Replace(lines[14], `"release"`, `"blocked"`, 1)
		os.WriteFile(path, []byte(strings.Join(lines, "\n")), 0o600)
		n, err := Verify(path)
		if err == nil || !strings.Contains(err.Error(), "entry 15") || n != 14 {
			t.Errorf("Verify = %d, %v; want 14 and an error naming entry 15", n, err)
		}
	})
	t.Run("deleted middle line", func(t *testing.T) {
		path := build(t)
		b, _ := os.ReadFile(path)
		lines := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
		lines = append(lines[:9], lines[10:]...)
		os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600)
		n, err := Verify(path)
		if err == nil || !strings.Contains(err.Error(), "entry 10") || n != 9 {
			t.Errorf("Verify = %d, %v; want 9 and an error naming entry 10", n, err)
		}
	})
}

func TestSnapshotMissingFile(t *testing.T) {
	_, err := Snapshot(filepath.Join(t.TempDir(), "nope"))
	if !errors.Is(err, os.ErrNotExist) {
		t.Errorf("Snapshot of a missing log = %v, want not-exist", err)
	}
}
