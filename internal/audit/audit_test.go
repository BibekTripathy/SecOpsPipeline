package audit

import (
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
