package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/auth"
	"github.com/BibekTripathy/SecOpsPipeline/internal/config"
	"github.com/BibekTripathy/SecOpsPipeline/internal/gateway"
	"github.com/BibekTripathy/SecOpsPipeline/internal/quarantine"
	"github.com/BibekTripathy/SecOpsPipeline/internal/store"
	"github.com/BibekTripathy/SecOpsPipeline/internal/upstream"
)

func discardLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// gitOut runs git in dir and returns trimmed stdout.
func gitOut(t *testing.T, dir string, args ...string) string {
	t.Helper()
	full := append([]string{"-C", dir, "-c", "commit.gpgsign=false",
		"-c", "user.name=t", "-c", "user.email=t@example.com"}, args...)
	out, err := exec.Command("git", full...).CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func gone(p string) bool { _, err := os.Stat(p); return os.IsNotExist(err) }

// TestSweepKeepsEverythingReferencedAndRemovesOrphans runs the startup sweep
// against a held push, a failed forward, a dead forward and an orphan, then
// checks the survivors can still be approved and retried.
func TestSweepKeepsEverythingReferencedAndRemovesOrphans(t *testing.T) {
	ctx := context.Background()
	failing := &stubPusher{err: errors.New("upstream unreachable")}
	ob, db := retryFixture(t, failing)
	qm, err := quarantine.New(t.TempDir(), quarantine.Options{})
	if err != nil {
		t.Fatal(err)
	}
	begin := func() *quarantine.Push {
		p, err := qm.Begin(ctx, "acme/api", "")
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	rev := strings.Repeat("a", 40)

	orphan, held, failed, dead := begin(), begin(), begin(), begin()

	// The held push carries a real commit and approves into a real bare
	// upstream, so Approve exercises the objects the sweep must not touch.
	upstreamDir := filepath.Join(t.TempDir(), "up.git")
	gitOut(t, t.TempDir(), "init", "--bare", "--quiet", upstreamDir)
	ob.Config.Repos = map[string]config.Repo{"acme/api": {URL: upstreamDir}}
	tree := gitOut(t, held.Path, "hash-object", "-t", "tree", "-w", "--stdin")
	heldRev := gitOut(t, held.Path, "commit-tree", tree, "-m", "held")

	user, err := db.CreateUser(ctx, auth.User{Username: "dev"})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.CreateHeldPush(ctx, store.HeldPush{
		ID: held.ID, Repo: "acme/api", Ref: "refs/heads/held", NewRev: heldRev,
		ActorUserID: user.ID, QuarantinePath: held.Path,
	}); err != nil {
		t.Fatal(err)
	}

	// A forward that failed once, via the real outbox.
	row := store.PendingForward{
		PushID: failed.ID, Repo: "acme/api", QuarantinePath: failed.Path, State: store.ForwardPending,
		Refs: []store.ForwardRef{{Ref: "refs/heads/failed", NewRev: rev}},
	}
	if err := db.CreateForward(ctx, row); err != nil {
		t.Fatal(err)
	}
	if out := ob.Attempt(ctx, row, true); out.Result != gateway.ResultFailed {
		t.Fatalf("attempt = %+v, want a failed forward", out)
	}
	if err := db.CreateForward(ctx, store.PendingForward{
		PushID: dead.ID, Repo: "acme/api", QuarantinePath: dead.Path, State: store.ForwardDead,
		Refs: []store.ForwardRef{{Ref: "refs/heads/dead", NewRev: rev}},
	}); err != nil {
		t.Fatal(err)
	}

	if err := sweepQuarantine(ctx, db, qm, 0, discardLog()); err != nil {
		t.Fatalf("sweep: %v", err)
	}
	if !gone(orphan.Path) {
		t.Error("orphan directory survived the sweep")
	}
	for name, p := range map[string]*quarantine.Push{"held": held, "failed forward": failed, "dead forward": dead} {
		if gone(p.Path) {
			t.Fatalf("%s directory was removed by the sweep", name)
		}
	}

	// The held push can still be approved (and its directory is then
	// reclaimed by the normal path).
	// Approval is delivered through an outbox that shares the store and
	// audit log but pushes for real, unlike ob's failing stub.
	realOutbox := *ob
	realOutbox.Pusher = &upstream.Pusher{}
	r := &gateway.Reviewer{Config: ob.Config, DB: db, Audit: ob.Audit, Outbox: &realOutbox}
	who := gateway.ReviewerIdentity{ID: user.ID, Username: user.Username}
	if _, err := r.Approve(ctx, held.ID, who, "test", "ok"); err != nil {
		t.Fatalf("approve after sweep: %v", err)
	}
	if got := gitOut(t, upstreamDir, "rev-parse", "refs/heads/held"); got != heldRev {
		t.Errorf("upstream refs/heads/held = %s, want %s", got, heldRev)
	}

	// The pending and dead forwards can still be retried.
	ob.Pusher = &stubPusher{}
	out, err := ob.Retry(ctx, gateway.RetryFilter{IncludeDead: true, Now: time.Now().Add(2 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 2 {
		t.Fatalf("retry outcomes = %+v, want the failed and the dead push", out)
	}
	for _, o := range out {
		if o.Result != gateway.ResultForwarded {
			t.Errorf("retry of %s = %s (%s), want forwarded", o.PushID, o.Result, o.Detail)
		}
	}
}

func TestSweepSkippedWhenStoreFails(t *testing.T) {
	ctx := context.Background()
	_, db := retryFixture(t, &stubPusher{})
	qm, err := quarantine.New(t.TempDir(), quarantine.Options{})
	if err != nil {
		t.Fatal(err)
	}
	orphanLooking, err := qm.Begin(ctx, "acme/api", "")
	if err != nil {
		t.Fatal(err)
	}

	db.Close() // every query now fails
	if err := sweepQuarantine(ctx, db, qm, 0, discardLog()); err == nil {
		t.Fatal("sweep reported success although the store could not be read")
	}
	if gone(orphanLooking.Path) {
		t.Fatal("directory deleted although references could not be determined")
	}
}

// An approved hold whose first delivery failed is protected by its outbox
// row, so the sweep must keep its quarantine directory.
func TestSweepKeepsAnApprovedHoldQueuedInTheOutbox(t *testing.T) {
	ctx := context.Background()
	ob, db := retryFixture(t, &stubPusher{err: errors.New("upstream unreachable")})
	qm, err := quarantine.New(t.TempDir(), quarantine.Options{})
	if err != nil {
		t.Fatal(err)
	}
	held, err := qm.Begin(ctx, "acme/api", "")
	if err != nil {
		t.Fatal(err)
	}
	user, err := db.CreateUser(ctx, auth.User{Username: "dev"})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.CreateHeldPush(ctx, store.HeldPush{
		ID: held.ID, Repo: "acme/api", Ref: "refs/heads/held", NewRev: strings.Repeat("a", 40),
		ActorUserID: user.ID, QuarantinePath: held.Path,
	}); err != nil {
		t.Fatal(err)
	}
	r := &gateway.Reviewer{Config: ob.Config, DB: db, Audit: ob.Audit, Outbox: ob}
	who := gateway.ReviewerIdentity{ID: user.ID, Username: user.Username}
	if _, err := r.Approve(ctx, held.ID, who, "test", "ok"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ForwardByID(ctx, held.ID); err != nil {
		t.Fatalf("approved hold has no outbox row: %v", err)
	}

	if err := sweepQuarantine(ctx, db, qm, 0, discardLog()); err != nil {
		t.Fatal(err)
	}
	if gone(held.Path) {
		t.Fatal("sweep removed the quarantine of an approved, undelivered push")
	}
}
