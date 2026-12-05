package audit

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
)

func TestChainVerifies(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	log, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	for _, v := range []string{"release", "block", "hold"} {
		if _, err := log.Append(Entry{PushID: v, Verdict: v}); err != nil {
			t.Fatalf("Append: %v", err)
		}
	}
	log.Close()

	n, err := Verify(path)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if n != 3 {
		t.Errorf("verified %d entries, want 3", n)
	}
}

func TestChainSurvivesReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	log, _ := Open(path)
	log.Append(Entry{PushID: "one", Verdict: "release"})
	log.Close()

	log2, err := Open(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	log2.Append(Entry{PushID: "two", Verdict: "block"})
	log2.Close()

	if n, err := Verify(path); err != nil || n != 2 {
		t.Errorf("Verify = (%d, %v), want (2, nil)", n, err)
	}
}

func TestVerifyDetectsTampering(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	log, _ := Open(path)
	log.Append(Entry{PushID: "one", Verdict: "block"})
	log.Append(Entry{PushID: "two", Verdict: "block"})
	log.Close()

	// Rewrite a past verdict, as an attacker covering a blocked push would.
	b, _ := os.ReadFile(path)
	tampered := strings.Replace(string(b), `"verdict":"block"`, `"verdict":"release"`, 1)
	os.WriteFile(path, []byte(tampered), 0o600)

	if _, err := Verify(path); err == nil {
		t.Error("Verify returned nil on a tampered log, want error")
	}
}

func TestVerifyDetectsDeletedEntry(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	log, _ := Open(path)
	log.Append(Entry{PushID: "one"})
	log.Append(Entry{PushID: "two"})
	log.Append(Entry{PushID: "three"})
	log.Close()

	b, _ := os.ReadFile(path)
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	os.WriteFile(path, []byte(lines[0]+"\n"+lines[2]+"\n"), 0o600)

	if _, err := Verify(path); err == nil {
		t.Error("Verify returned nil after an entry was removed, want error")
	}
}

func TestTwoLogsInterleaveAppends(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	a, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()

	for i := 0; i < 6; i++ {
		l := a
		if i%2 == 1 {
			l = b
		}
		if _, err := l.Append(Entry{PushID: fmt.Sprint(i), Verdict: "release"}); err != nil {
			t.Fatalf("Append %d: %v", i, err)
		}
	}
	if n, err := Verify(path); err != nil || n != 6 {
		t.Fatalf("Verify = %d, %v; want 6, nil", n, err)
	}
}

func TestConcurrentAppendsAcrossLogs(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	var logs []*Log
	for i := 0; i < 2; i++ {
		l, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		logs = append(logs, l)
	}

	const workers, each = 8, 25
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < each; i++ {
				if _, err := logs[w%2].Append(Entry{PushID: fmt.Sprintf("%d-%d", w, i), Verdict: "release"}); err != nil {
					t.Errorf("Append: %v", err)
					return
				}
			}
		}(w)
	}
	wg.Wait()

	if n, err := Verify(path); err != nil || n != workers*each {
		t.Fatalf("Verify = %d, %v; want %d, nil", n, err, workers*each)
	}
}

// TestHelperAppender is not a test: it is the body of the child processes
// started by TestConcurrentAppendsAcrossProcesses.
func TestHelperAppender(t *testing.T) {
	path := os.Getenv("AUDIT_HELPER_PATH")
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
		if _, err := l.Append(Entry{PushID: fmt.Sprintf("p%d-%d", os.Getpid(), i), Verdict: "release"}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestConcurrentAppendsAcrossProcesses(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	const procs, each = 4, 40

	var cmds []*exec.Cmd
	var outs []*strings.Builder
	for i := 0; i < procs; i++ {
		cmd := exec.Command(os.Args[0], "-test.run=^TestHelperAppender$")
		cmd.Env = append(os.Environ(), "AUDIT_HELPER_PATH="+path, "AUDIT_HELPER_COUNT="+strconv.Itoa(each))
		out := &strings.Builder{}
		cmd.Stdout, cmd.Stderr = out, out
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		cmds, outs = append(cmds, cmd), append(outs, out)
	}
	for i, cmd := range cmds {
		if err := cmd.Wait(); err != nil {
			t.Errorf("helper %d: %v\n%s", i, err, outs[i])
		}
	}

	if n, err := Verify(path); err != nil || n != procs*each {
		t.Fatalf("Verify = %d, %v; want %d, nil", n, err, procs*each)
	}
}

// writeChain creates a log with the given push ids and returns its path.
func writeChain(t *testing.T, ids ...string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	log, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	for _, id := range ids {
		if _, err := log.Append(Entry{PushID: id, Verdict: "block"}); err != nil {
			t.Fatalf("Append: %v", err)
		}
	}
	log.Close()
	return path
}

func sidecars(t *testing.T, path string) []string {
	t.Helper()
	m, err := filepath.Glob(path + ".torn-*")
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func appendRaw(t *testing.T, path, s string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(s); err != nil {
		t.Fatal(err)
	}
}

func TestOpenRepairsTornLastLine(t *testing.T) {
	path := writeChain(t, "one", "two")
	good, _ := os.ReadFile(path)
	const torn = `{"time":"2026-01-01T00:00:00Z","push_id":"thr`
	appendRaw(t, path, torn)

	log, err := Open(path)
	if err != nil {
		t.Fatalf("Open on torn tail: %v", err)
	}
	defer log.Close()

	if got, _ := os.ReadFile(path); string(got) != string(good) {
		t.Errorf("log not truncated to last complete line:\n got %q\nwant %q", got, good)
	}
	sc := sidecars(t, path)
	if len(sc) != 1 {
		t.Fatalf("sidecars = %v, want exactly one", sc)
	}
	if b, _ := os.ReadFile(sc[0]); string(b) != torn {
		t.Errorf("sidecar = %q, want the torn bytes %q", b, torn)
	}
	if n, err := Verify(path); err != nil || n != 2 {
		t.Fatalf("Verify after repair = (%d, %v), want (2, nil)", n, err)
	}

	e, err := log.Append(Entry{PushID: "three", Verdict: "release"})
	if err != nil {
		t.Fatalf("Append: %v", err)
	}
	if n, err := Verify(path); err != nil || n != 3 {
		t.Errorf("Verify after append = (%d, %v), want (3, nil)", n, err)
	}
	// Chained from the last good entry, not from the torn one.
	lines := strings.Split(strings.TrimSpace(string(good)), "\n")
	var prev Entry
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &prev); err != nil {
		t.Fatal(err)
	}
	if e.PrevHash != prev.Hash {
		t.Errorf("PrevHash = %s, want %s", e.PrevHash, prev.Hash)
	}
}

func TestOpenRepairsTornOnlyLine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	appendRaw(t, path, `{"time":`)
	log, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer log.Close()
	if fi, _ := os.Stat(path); fi.Size() != 0 {
		t.Errorf("log size = %d, want 0", fi.Size())
	}
	if len(sidecars(t, path)) != 1 {
		t.Errorf("want one sidecar, got %v", sidecars(t, path))
	}
	e, err := log.Append(Entry{PushID: "first"})
	if err != nil || e.PrevHash != GenesisHash {
		t.Errorf("Append = (%+v, %v), want chain from genesis", e, err)
	}
}

// A log that another process tore while this one was already open is repaired
// by Append in the same way, not chained onto.
func TestAppendRepairsTornTailFromOtherWriter(t *testing.T) {
	path := writeChain(t, "one")
	log, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	appendRaw(t, path, `{"push_id":"half`)

	if _, err := log.Append(Entry{PushID: "two"}); err != nil {
		t.Fatalf("Append: %v", err)
	}
	if len(sidecars(t, path)) != 1 {
		t.Errorf("want one sidecar, got %v", sidecars(t, path))
	}
	if n, err := Verify(path); err != nil || n != 2 {
		t.Errorf("Verify = (%d, %v), want (2, nil)", n, err)
	}
}

// A complete (newline-terminated) but unparseable last line cannot come from
// a crash mid-write, since a crash cannot produce the newline after bad bytes.
// It is corruption or tampering, so it must not be quietly repaired.
func TestOpenRejectsTerminatedInvalidLastLine(t *testing.T) {
	path := writeChain(t, "one")
	appendRaw(t, path, "{not json}\n")
	before, _ := os.ReadFile(path)

	if log, err := Open(path); err == nil {
		log.Close()
		t.Fatal("Open succeeded on a corrupt terminated last line, want error")
	}
	if after, _ := os.ReadFile(path); string(after) != string(before) {
		t.Error("log was modified despite the corruption")
	}
	if len(sidecars(t, path)) != 0 {
		t.Error("sidecar created for a corrupt terminated line")
	}
	if _, err := Verify(path); err == nil {
		t.Error("Verify passed on a corrupt last line")
	}
}

func TestCorruptMiddleLineIsNeverRepaired(t *testing.T) {
	path := writeChain(t, "one", "two", "three")
	b, _ := os.ReadFile(path)
	lines := strings.Split(string(b), "\n")
	lines[1] = lines[1][:len(lines[1])/2] // truncate the middle entry
	os.WriteFile(path, []byte(strings.Join(lines, "\n")), 0o600)
	before, _ := os.ReadFile(path)

	if _, err := Verify(path); err == nil {
		t.Error("Verify passed with a corrupt middle line")
	}
	// Even with a torn tail on top, the middle damage must stay loud.
	appendRaw(t, path, `{"push_id":"x`)
	if log, err := Open(path); err == nil {
		log.Close()
	}
	if _, err := Verify(path); err == nil {
		t.Error("Verify passed with a corrupt middle line after tail repair")
	}
	after, _ := os.ReadFile(path)
	if !strings.HasPrefix(string(before), string(after)) || len(after) == 0 {
		t.Error("repair altered more than the final line")
	}
}

func TestWalkVisitsValidEntriesAndStopsAtABreak(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	for _, id := range []string{"a", "b", "c"} {
		if _, err := l.Append(Entry{PushID: id, Verdict: "release"}); err != nil {
			t.Fatal(err)
		}
	}

	var seen []string
	n, err := Walk(path, func(seq int, e Entry) { seen = append(seen, fmt.Sprint(seq, e.PushID)) })
	if err != nil || n != 3 || strings.Join(seen, ",") != "1a,2b,3c" {
		t.Fatalf("Walk = %d %v %v", n, seen, err)
	}

	b, _ := os.ReadFile(path)
	lines := strings.Split(string(b), "\n")
	lines[1] = strings.Replace(lines[1], `"release"`, `"block"`, 1)
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")), 0o600); err != nil {
		t.Fatal(err)
	}
	seen = nil
	n, err = Walk(path, func(_ int, e Entry) { seen = append(seen, e.PushID) })
	if err == nil || n != 1 || strings.Join(seen, ",") != "a" {
		t.Errorf("tampered Walk = %d %v %v, want 1 entry visited and an error", n, seen, err)
	}
	if vn, verr := Verify(path); vn != n || verr == nil || verr.Error() != err.Error() {
		t.Errorf("Verify (%d, %v) disagrees with Walk (%d, %v)", vn, verr, n, err)
	}
}
