package gateway

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/audit"
	"github.com/BibekTripathy/SecOpsPipeline/internal/auth"
	"github.com/BibekTripathy/SecOpsPipeline/internal/config"
	"github.com/BibekTripathy/SecOpsPipeline/internal/hook"
	"github.com/BibekTripathy/SecOpsPipeline/internal/metrics"
	"github.com/BibekTripathy/SecOpsPipeline/internal/quarantine"
	"github.com/BibekTripathy/SecOpsPipeline/internal/store"
)

// fakePusher records what each Push saw and fails the refs it is told to.
type fakePusher struct {
	mu       sync.Mutex
	failRefs map[string]error
	pushed   []string
	ctxErr   []error
	deadline []bool
}

func (f *fakePusher) Push(ctx context.Context, _, _, ref, _ string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ctxErr = append(f.ctxErr, ctx.Err())
	_, hasDeadline := ctx.Deadline()
	f.deadline = append(f.deadline, hasDeadline)
	if err := f.failRefs[ref]; err != nil {
		return err
	}
	f.pushed = append(f.pushed, ref)
	return nil
}

// fail makes every push of ref fail with err; a nil err makes it succeed.
func (f *fakePusher) fail(ref string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failRefs == nil {
		f.failRefs = map[string]error{}
	}
	f.failRefs[ref] = err
}

func (f *fakePusher) pushedRefs() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.pushed...)
}

func readAudit(t *testing.T, path string) []audit.Entry {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []audit.Entry
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var e audit.Entry
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			t.Fatal(err)
		}
		out = append(out, e)
	}
	return out
}

func newForwardGateway(t *testing.T, p Pusher) (*Gateway, *store.DB, string) {
	t.Helper()
	logPath := filepath.Join(t.TempDir(), "audit.jsonl")
	log, err := audit.Open(logPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { log.Close() })
	db, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "gateway.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	cfg := &config.Config{
		Repos: map[string]config.Repo{"acme/api": {URL: "git@example.com:acme/api.git"}},
		Upstream: config.UpstreamConfig{
			ForwardTimeout:     time.Minute,
			ForwardMaxAttempts: 3,
		},
	}
	g := New(&Gateway{
		Config:   cfg,
		Pusher:   p,
		Audit:    log,
		Forwards: db,
		Metrics:  metrics.New(),
		Log:      slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	return g, db, logPath
}

func forwardState(refs ...string) *inflightPush {
	s := &inflightPush{identity: auth.Identity{User: auth.User{Username: "dev"}}}
	for _, r := range refs {
		s.updates = append(s.updates, hook.RefUpdate{Ref: r, OldRev: strings.Repeat("0", 40), NewRev: strings.Repeat("a", 40)})
	}
	return s
}

// A client that disconnects after git reported success cancels the request
// context. Forwarding must carry on regardless, and stay bounded.
func TestReleaseSurvivesCancelledRequestContext(t *testing.T) {
	p := &fakePusher{}
	g, db, _ := newForwardGateway(t, p)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	push := &quarantine.Push{ID: "p1", Repo: "acme/api", Path: t.TempDir()}
	g.release(ctx, push, "acme/api", forwardState("refs/heads/main"))

	if got := p.pushedRefs(); len(got) != 1 {
		t.Fatalf("pushed %v, want the one ref", got)
	}
	if p.ctxErr[0] != nil {
		t.Errorf("Pusher saw a cancelled context: %v", p.ctxErr[0])
	}
	if !p.deadline[0] {
		t.Errorf("Pusher context has no deadline; forward_timeout was not applied")
	}
	if _, err := os.Stat(push.Path); !os.IsNotExist(err) {
		t.Errorf("quarantine repo should be removed after delivery, stat err = %v", err)
	}
	if n, _ := db.CountForwards(context.Background(), store.ForwardPending); n != 0 {
		t.Errorf("%d rows left after a successful forward", n)
	}
}

func TestReleaseAuditsEachOutcome(t *testing.T) {
	p := &fakePusher{}
	p.fail("refs/heads/bad", errors.New("connection reset"))
	g, _, logPath := newForwardGateway(t, p)

	push := &quarantine.Push{ID: "p1", Repo: "acme/api", Path: t.TempDir()}
	g.release(context.Background(), push, "acme/api", forwardState("refs/heads/good", "refs/heads/bad"))

	entries := readAudit(t, logPath)
	if len(entries) != 2 {
		t.Fatalf("got %d audit entries, want 2: %+v", len(entries), entries)
	}
	if e := entries[0]; e.Verdict != "forwarded" || e.Ref != "refs/heads/good" || e.PushID != "p1" || e.Attempt != 1 || e.Actor != "dev" {
		t.Errorf("success entry = %+v", e)
	}
	e := entries[1]
	if e.Verdict != "forward_failed" || e.Ref != "refs/heads/bad" || e.Attempt != 1 {
		t.Errorf("failure entry = %+v", e)
	}
	if len(e.Reasons) != 1 || !strings.Contains(e.Reasons[0], "connection reset") {
		t.Errorf("failure reasons = %v, want the error", e.Reasons)
	}
	if _, err := audit.Verify(logPath); err != nil {
		t.Errorf("audit chain: %v", err)
	}

	out := g.Metrics.Render()
	for _, want := range []string{`secops_forward_total{result="ok"} 1`, `secops_forward_total{result="failed"} 1`} {
		if !strings.Contains(out, want) {
			t.Errorf("metrics missing %q", want)
		}
	}
}
