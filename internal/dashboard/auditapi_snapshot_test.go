package dashboard

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/BibekTripathy/SecOpsPipeline/internal/audit"
)

type auditResp struct {
	Verification struct {
		OK      bool
		Entries int
		Error   *string
	}
	Total int
}

// getAudit calls the GET /api/audit handler directly (no auth fixture needed:
// a request without a principal sees every repo).
func getAudit(t testing.TB, s *Server) auditResp {
	t.Helper()
	rec := httptest.NewRecorder()
	s.listAudit(rec, httptest.NewRequest(http.MethodGet, "/api/audit?per_page=1", nil))
	var v auditResp
	if rec.Code != http.StatusOK {
		t.Errorf("status %d: %s", rec.Code, rec.Body)
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Errorf("decode: %v", err)
	}
	return v
}

func newAuditServer(path string) *Server {
	return &Server{audit: auditCache{path: path}, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
}

func TestAuditAPIDuringConcurrentAppends(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	const writers, each = 3, 25
	logs := make([]*audit.Log, writers)
	for i := range logs {
		l, err := audit.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		logs[i] = l
	}
	s := newAuditServer(path)

	var wg, rwg sync.WaitGroup
	done := make(chan struct{})
	var reads atomic.Int64
	for r := 0; r < 3; r++ {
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
				v := getAudit(t, s)
				reads.Add(1)
				if !v.Verification.OK || v.Verification.Entries < last {
					t.Errorf("verification = %+v (previous %d entries)", v.Verification, last)
					return
				}
				last = v.Verification.Entries
			}
		}()
	}
	for w, l := range logs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < each; i++ {
				e := audit.Entry{PushID: fmt.Sprintf("w%d-%d", w, i), Verdict: "release", Reasons: []string{strings.Repeat("x", 32*1024)}}
				if _, err := l.Append(e); err != nil {
					t.Errorf("Append: %v", err)
					return
				}
			}
		}()
	}
	wg.Wait()
	close(done)
	rwg.Wait()
	t.Logf("%d /api/audit reads overlapped the writers", reads.Load())

	if v := getAudit(t, s); !v.Verification.OK || v.Verification.Entries != writers*each || v.Total != writers*each {
		t.Errorf("final verification = %+v total=%d, want ok with %d entries", v.Verification, v.Total, writers*each)
	}
}

// The cache key comes from the locked snapshot: an unchanged log is walked
// once, and an append (even after the cache was filled) is picked up.
func TestAuditCacheKeyedOnSnapshot(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := audit.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	app := func(id string) {
		if _, err := l.Append(audit.Entry{PushID: id, Verdict: "release"}); err != nil {
			t.Fatal(err)
		}
	}
	app("a")
	app("b")
	s := newAuditServer(path)
	for i := 0; i < 3; i++ {
		getAudit(t, s)
	}
	if s.audit.walks != 1 {
		t.Errorf("walks = %d for an unchanged log, want 1", s.audit.walks)
	}
	app("c")
	if v := getAudit(t, s); v.Verification.Entries != 3 || s.audit.walks != 2 {
		t.Errorf("after append: entries=%d walks=%d, want 3 and 2", v.Verification.Entries, s.audit.walks)
	}
}

func TestAuditAPIReportsTamperingAfterConcurrentWrites(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	var logs []*audit.Log
	for i := 0; i < 3; i++ {
		l, err := audit.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		logs = append(logs, l)
	}
	var wg sync.WaitGroup
	for w, l := range logs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 8; i++ {
				if _, err := l.Append(audit.Entry{PushID: fmt.Sprintf("w%d-%d", w, i), Verdict: "release"}); err != nil {
					t.Errorf("Append: %v", err)
				}
			}
		}()
	}
	wg.Wait()
	s := newAuditServer(path)
	if v := getAudit(t, s); !v.Verification.OK || v.Verification.Entries != 24 {
		t.Fatalf("setup verification = %+v", v.Verification)
	}
	orig, _ := os.ReadFile(path)
	lines := strings.Split(strings.TrimSuffix(string(orig), "\n"), "\n")

	check := func(t *testing.T, content string, wantEntries int, wantErr string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		v := getAudit(t, newAuditServer(path))
		if v.Verification.OK || v.Verification.Error == nil || !strings.Contains(*v.Verification.Error, wantErr) {
			t.Errorf("verification = %+v, want ok=false naming %q", v.Verification, wantErr)
		}
		if v.Verification.Entries != wantEntries || v.Total != wantEntries {
			t.Errorf("entries=%d total=%d, want the %d valid ones", v.Verification.Entries, v.Total, wantEntries)
		}
	}
	t.Run("modified byte", func(t *testing.T) {
		mod := append([]string(nil), lines...)
		mod[11] = strings.Replace(mod[11], `"release"`, `"blocked"`, 1)
		check(t, strings.Join(mod, "\n")+"\n", 11, "entry 12")
	})
	t.Run("deleted middle line", func(t *testing.T) {
		del := append(append([]string(nil), lines[:5]...), lines[6:]...)
		check(t, strings.Join(del, "\n")+"\n", 5, "entry 6")
	})
	t.Run("torn tail at snapshot", func(t *testing.T) {
		check(t, string(orig)+`{"push_id":"torn`, 24, "entry 25")
	})
}
