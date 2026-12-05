package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

func forwardFixture(t *testing.T, db *DB, ctx context.Context, id string, created time.Time) PendingForward {
	t.Helper()
	f := PendingForward{
		PushID: id, Repo: "acme/api", QuarantinePath: "/tmp/q/" + id, Actor: "dev",
		Refs:      []ForwardRef{{Ref: "refs/heads/main", OldRev: "aaa", NewRev: "bbb"}},
		CreatedAt: created,
	}
	if err := db.CreateForward(ctx, f); err != nil {
		t.Fatalf("CreateForward: %v", err)
	}
	return f
}

func TestForwardRoundTrip(t *testing.T) {
	db, ctx := testDB(t)
	forwardFixture(t, db, ctx, "p1", time.Now())

	got, err := db.ForwardByID(ctx, "p1")
	if err != nil {
		t.Fatalf("ForwardByID: %v", err)
	}
	if got.State != ForwardPending || got.Attempts != 0 || got.ClaimedUntil != nil {
		t.Errorf("new row = %+v, want pending, 0 attempts, unclaimed", got)
	}
	if len(got.Refs) != 1 || got.Refs[0].NewRev != "bbb" || got.Refs[0].Done {
		t.Errorf("refs = %+v", got.Refs)
	}
	if _, err := db.ForwardByID(ctx, "missing"); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing row error = %v, want ErrNotFound", err)
	}
}

func TestListForwardsOldestFirstAndByState(t *testing.T) {
	db, ctx := testDB(t)
	base := time.Now().Add(-time.Hour)
	// Insert out of order, and with timestamps whose fractional seconds
	// have trailing zeros, which trimmed RFC3339Nano text would misorder.
	forwardFixture(t, db, ctx, "newer", base.Add(2*time.Second))
	forwardFixture(t, db, ctx, "oldest", base.Truncate(time.Second))
	forwardFixture(t, db, ctx, "middle", base.Truncate(time.Second).Add(500*time.Millisecond))

	all, err := db.ListForwards(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, f := range all {
		ids = append(ids, f.PushID)
	}
	if want := []string{"oldest", "middle", "newer"}; len(ids) != 3 || ids[0] != want[0] || ids[1] != want[1] || ids[2] != want[2] {
		t.Errorf("order = %v, want %v", ids, want)
	}

	f, _ := db.ForwardByID(ctx, "middle")
	f.State = ForwardDead
	if err := db.UpdateForward(ctx, f); err != nil {
		t.Fatal(err)
	}
	if n, _ := db.CountForwards(ctx, ForwardPending); n != 2 {
		t.Errorf("pending count = %d, want 2", n)
	}
	dead, _ := db.ListForwards(ctx, ForwardDead)
	if len(dead) != 1 || dead[0].PushID != "middle" {
		t.Errorf("dead = %+v", dead)
	}
}

func TestClaimForwardIsExclusiveUntilLeaseLapses(t *testing.T) {
	db, ctx := testDB(t)
	forwardFixture(t, db, ctx, "p1", time.Now())
	now := time.Now()

	if ok, err := db.ClaimForward(ctx, "p1", now, now.Add(time.Minute)); err != nil || !ok {
		t.Fatalf("first claim = %v, %v; want it granted", ok, err)
	}
	if ok, _ := db.ClaimForward(ctx, "p1", now, now.Add(time.Minute)); ok {
		t.Error("second claim granted while the lease is live")
	}
	if ok, _ := db.ClaimForward(ctx, "p1", now.Add(2*time.Minute), now.Add(3*time.Minute)); !ok {
		t.Error("claim refused after the lease lapsed")
	}
	if ok, _ := db.ClaimForward(ctx, "missing", now, now.Add(time.Minute)); ok {
		t.Error("claimed a row that does not exist")
	}
}

func TestUpdateRequeueAndDeleteForward(t *testing.T) {
	db, ctx := testDB(t)
	forwardFixture(t, db, ctx, "p1", time.Now())
	now := time.Now()
	db.ClaimForward(ctx, "p1", now, now.Add(time.Minute))

	f, _ := db.ForwardByID(ctx, "p1")
	f.Refs[0].Done = true
	f.Attempts = 3
	f.LastError = "boom"
	f.State = ForwardDead
	f.NextAttemptAt = now.Add(time.Hour)
	if err := db.UpdateForward(ctx, f); err != nil {
		t.Fatal(err)
	}
	got, _ := db.ForwardByID(ctx, "p1")
	if !got.Refs[0].Done || got.Attempts != 3 || got.LastError != "boom" || got.State != ForwardDead || got.ClaimedUntil != nil {
		t.Errorf("after update = %+v", got)
	}

	if err := db.RequeueForward(ctx, "p1", now); err != nil {
		t.Fatal(err)
	}
	got, _ = db.ForwardByID(ctx, "p1")
	if got.State != ForwardPending || got.Attempts != 0 || got.NextAttemptAt.After(now.Add(time.Second)) {
		t.Errorf("after requeue = %+v", got)
	}

	if err := db.DeleteForward(ctx, "p1"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ForwardByID(ctx, "p1"); !errors.Is(err, ErrNotFound) {
		t.Errorf("after delete error = %v, want ErrNotFound", err)
	}
}

func TestQuarantineRefsListsOnlyWhatStillNeedsTheRepo(t *testing.T) {
	db, ctx := testDB(t)
	now := time.Now()

	heldPending := heldFixture(t, db, ctx, "h-pending")
	heldApproved := heldFixture(t, db, ctx, "h-approved")
	heldFixture(t, db, ctx, "h-rejected")
	heldFixture(t, db, ctx, "h-expired")
	for id, st := range map[string]HeldState{"h-approved": HeldApproved, "h-rejected": HeldRejected, "h-expired": HeldExpired} {
		if err := db.ResolveHeldPush(ctx, id, st, "", "n"); err != nil {
			t.Fatal(err)
		}
	}

	forwardFixture(t, db, ctx, "f-pending", now)
	forwardFixture(t, db, ctx, "f-dead", now)
	forwardFixture(t, db, ctx, "f-delivered", now)
	dead, _ := db.ForwardByID(ctx, "f-dead")
	dead.State = ForwardDead
	if err := db.UpdateForward(ctx, dead); err != nil {
		t.Fatal(err)
	}
	if err := db.DeleteForward(ctx, "f-delivered"); err != nil {
		t.Fatal(err)
	}

	refs, err := db.QuarantineRefs(ctx)
	if err != nil {
		t.Fatalf("QuarantineRefs: %v", err)
	}
	got := map[string]string{}
	for _, r := range refs {
		got[r.Source+":"+r.ID] = r.Path
	}
	want := map[string]string{
		"held:h-pending":    heldPending.QuarantinePath,
		"held:h-approved":   heldApproved.QuarantinePath,
		"forward:f-pending": "/tmp/q/f-pending",
		"forward:f-dead":    "/tmp/q/f-dead",
	}
	if len(got) != len(want) {
		t.Fatalf("refs = %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("refs[%s] = %q, want %q", k, got[k], v)
		}
	}
}

func TestEnqueueForwardIgnoresADuplicatePushID(t *testing.T) {
	db, ctx := testDB(t)
	f := PendingForward{PushID: "p1", Repo: "acme/api", QuarantinePath: "/q/p1",
		Refs: []ForwardRef{{Ref: "refs/heads/a", NewRev: "1"}}}

	if created, err := db.EnqueueForward(ctx, f); err != nil || !created {
		t.Fatalf("first enqueue = (%v, %v), want created", created, err)
	}
	f.Refs = []ForwardRef{{Ref: "refs/heads/other", NewRev: "2"}}
	if created, err := db.EnqueueForward(ctx, f); err != nil || created {
		t.Fatalf("duplicate enqueue = (%v, %v), want a silent no-op", created, err)
	}
	rows, _ := db.ListForwards(ctx, "")
	if len(rows) != 1 || rows[0].Refs[0].Ref != "refs/heads/a" {
		t.Errorf("rows = %+v, want the original untouched", rows)
	}
	// CreateForward keeps reporting a duplicate as an error.
	if err := db.CreateForward(ctx, f); err == nil {
		t.Error("CreateForward of an existing id succeeded")
	}
}

func TestQuarantineInUse(t *testing.T) {
	db, ctx := testDB(t)
	inUse := func(path string) bool {
		t.Helper()
		used, err := db.QuarantineInUse(ctx, path)
		if err != nil {
			t.Fatal(err)
		}
		return used
	}
	if inUse("/q/x") {
		t.Fatal("unknown path reported in use")
	}
	if err := db.CreateForward(ctx, PendingForward{PushID: "f1", Repo: "r", QuarantinePath: "/q/x"}); err != nil {
		t.Fatal(err)
	}
	if !inUse("/q/x") {
		t.Error("a queued forward does not hold its quarantine")
	}
	if err := db.DeleteForward(ctx, "f1"); err != nil {
		t.Fatal(err)
	}
	if inUse("/q/x") {
		t.Error("path still in use after the forward was deleted")
	}
}
