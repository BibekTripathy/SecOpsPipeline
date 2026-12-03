package main

import (
	"bytes"
	"context"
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
	"github.com/BibekTripathy/SecOpsPipeline/internal/config"
	"github.com/BibekTripathy/SecOpsPipeline/internal/gateway"
	"github.com/BibekTripathy/SecOpsPipeline/internal/store"
)

type stubPusher struct {
	mu   sync.Mutex
	err  error
	seen []string
}

func (p *stubPusher) Push(_ context.Context, _, _, ref, _ string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.seen = append(p.seen, ref)
	return p.err
}

func retryFixture(t *testing.T, pusher gateway.Pusher) (*gateway.Outbox, *store.DB) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	db, err := store.Open(ctx, filepath.Join(dir, "gateway.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	log, err := audit.Open(filepath.Join(dir, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { log.Close() })

	ob := &gateway.Outbox{
		Config: &config.Config{
			Repos:    map[string]config.Repo{"acme/api": {URL: "git@example.com:acme/api.git"}},
			Upstream: config.UpstreamConfig{ForwardTimeout: time.Minute, ForwardMaxAttempts: 5},
		},
		Store:  db,
		Pusher: pusher,
		Audit:  log,
		Log:    slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	return ob, db
}

func queue(t *testing.T, db *store.DB, id string, state store.ForwardState, due time.Time) string {
	t.Helper()
	path := t.TempDir()
	err := db.CreateForward(context.Background(), store.PendingForward{
		PushID: id, Repo: "acme/api", QuarantinePath: path, State: state,
		Refs:          []store.ForwardRef{{Ref: "refs/heads/" + id, NewRev: strings.Repeat("a", 40)}},
		CreatedAt:     time.Now().Add(-time.Hour),
		NextAttemptAt: due,
	})
	if err != nil {
		t.Fatal(err)
	}
	return path
}

func TestRetryDefaultsToDuePendingPushesOnly(t *testing.T) {
	p := &stubPusher{}
	ob, db := retryFixture(t, p)
	past, future := time.Now().Add(-time.Minute), time.Now().Add(time.Hour)
	queue(t, db, "due", store.ForwardPending, past)
	queue(t, db, "notdue", store.ForwardPending, future)
	queue(t, db, "dead", store.ForwardDead, past)

	var out bytes.Buffer
	if err := retryForwards(context.Background(), &out, ob, gateway.RetryFilter{}); err != nil {
		t.Fatalf("retryForwards: %v\n%s", err, out.String())
	}
	if len(p.seen) != 1 || p.seen[0] != "refs/heads/due" {
		t.Errorf("pushed %v, want only the due push", p.seen)
	}
	if !strings.Contains(out.String(), "due") || !strings.Contains(out.String(), "forwarded") ||
		strings.Contains(out.String(), "notdue") {
		t.Errorf("output:\n%s", out.String())
	}
	if d, _ := db.ForwardByID(context.Background(), "dead"); d.State != store.ForwardDead {
		t.Errorf("dead push was re-queued without -all: %+v", d)
	}
}

func TestRetryAllRequeuesDeadPushes(t *testing.T) {
	p := &stubPusher{}
	ob, db := retryFixture(t, p)
	path := queue(t, db, "dead", store.ForwardDead, time.Now().Add(-time.Minute))

	var out bytes.Buffer
	if err := retryForwards(context.Background(), &out, ob, gateway.RetryFilter{IncludeDead: true}); err != nil {
		t.Fatalf("retryForwards: %v\n%s", err, out.String())
	}
	if len(p.seen) != 1 {
		t.Errorf("pushed %v, want the dead push re-sent", p.seen)
	}
	if _, err := db.ForwardByID(context.Background(), "dead"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("row still present after delivery (err = %v)", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("quarantine repo not cleaned up (err = %v)", err)
	}
}

func TestRetrySpecificPushIgnoresDueTimeAndReportsFailure(t *testing.T) {
	p := &stubPusher{err: errors.New("upstream unreachable")}
	ob, db := retryFixture(t, p)
	queue(t, db, "later", store.ForwardPending, time.Now().Add(time.Hour))
	queue(t, db, "other", store.ForwardPending, time.Now().Add(-time.Minute))

	var out bytes.Buffer
	err := retryForwards(context.Background(), &out, ob, gateway.RetryFilter{PushID: "later"})
	if err == nil || !strings.Contains(err.Error(), "not delivered") {
		t.Fatalf("error = %v, want a not-delivered error", err)
	}
	if len(p.seen) != 1 || p.seen[0] != "refs/heads/later" {
		t.Errorf("pushed %v, want only the named push", p.seen)
	}
	if !strings.Contains(out.String(), "failed") || !strings.Contains(out.String(), "upstream unreachable") {
		t.Errorf("output lacks the failure:\n%s", out.String())
	}
}

func TestRetryUnknownPushAndEmptyQueue(t *testing.T) {
	ob, _ := retryFixture(t, &stubPusher{})

	var out bytes.Buffer
	if err := retryForwards(context.Background(), &out, ob, gateway.RetryFilter{}); err != nil ||
		!strings.Contains(out.String(), "nothing to retry") {
		t.Errorf("empty queue: err = %v, output %q", err, out.String())
	}
	if err := retryForwards(context.Background(), &out, ob, gateway.RetryFilter{PushID: "nope"}); err == nil {
		t.Error("unknown push id returned no error")
	}
}
