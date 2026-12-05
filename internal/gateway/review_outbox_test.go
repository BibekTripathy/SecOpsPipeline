package gateway

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/store"
)

// verdicts lists the audit verdicts in order.
func (e *reviewEnv) verdicts(t *testing.T) []string {
	t.Helper()
	var out []string
	for _, en := range e.entries(t) {
		out = append(out, en.Verdict)
	}
	return out
}

func (e *reviewEnv) forwards(t *testing.T) []store.PendingForward {
	t.Helper()
	rows, err := e.db.ListForwards(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

func (e *reviewEnv) holdState(t *testing.T, id string) store.HeldState {
	t.Helper()
	h, err := e.db.HeldPushByID(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return h.State
}

func wantVerdicts(t *testing.T, got []string, want ...string) {
	t.Helper()
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("audit verdicts = %v, want %v", got, want)
	}
}

func exists(path string) bool { _, err := os.Stat(path); return err == nil }

func TestApproveForwardsThroughTheOutbox(t *testing.T) {
	e := newReviewEnv(t)
	res, err := e.r.Approve(context.Background(), "p1", e.who, "cli", "ok")
	if err != nil {
		t.Fatal(err)
	}
	if !res.Forwarded() {
		t.Errorf("result = %+v, want the first attempt to have forwarded", res)
	}
	if !e.pushedUpstream() {
		t.Error("upstream does not have the ref")
	}
	// Decision and delivery are separate entries.
	wantVerdicts(t, e.verdicts(t), "approved", "forwarded")
	if n := len(e.forwards(t)); n != 0 {
		t.Errorf("%d outbox rows left after delivery, want 0", n)
	}
	if exists(e.hold.QuarantinePath) {
		t.Error("quarantine kept after the outbox delivered")
	}
}

func TestApproveFailedForwardStaysQueuedAndRetryDelivers(t *testing.T) {
	e := newReviewEnv(t)
	fp := &fakePusher{}
	fp.fail("refs/heads/main", errors.New("upstream down"))
	e.r.Outbox.Pusher = fp

	res, err := e.r.Approve(context.Background(), "p1", e.who, "cli", "ok")
	if err != nil {
		t.Fatalf("a failed first attempt must not fail the approval: %v", err)
	}
	if res.Forwarded() || !res.Attempted || res.Forward.Result != ResultFailed {
		t.Errorf("result = %+v, want an attempted, failed forward", res)
	}
	wantVerdicts(t, e.verdicts(t), "approved", "forward_failed")
	if got := e.holdState(t, "p1"); got != store.HeldApproved {
		t.Errorf("hold state = %q, want approved", got)
	}
	rows := e.forwards(t)
	if len(rows) != 1 || rows[0].State != store.ForwardPending || rows[0].PushID != "p1" {
		t.Fatalf("outbox rows = %+v, want one pending row for p1", rows)
	}
	if !exists(e.hold.QuarantinePath) {
		t.Fatal("quarantine removed although the push is not delivered")
	}

	fp.fail("refs/heads/main", nil)
	out, err := e.r.Outbox.Retry(context.Background(), RetryFilter{Now: time.Now().Add(2 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 1 || out[0].Result != ResultForwarded {
		t.Fatalf("retry outcomes = %+v, want one forwarded", out)
	}
	wantVerdicts(t, e.verdicts(t), "approved", "forward_failed", "forwarded")
	if n := len(e.forwards(t)); n != 0 {
		t.Errorf("%d outbox rows after a successful retry, want 0", n)
	}
	if exists(e.hold.QuarantinePath) {
		t.Error("quarantine kept after the retry delivered")
	}
}

// cancelingPusher cancels the caller's context as the push starts, the way
// a disconnecting HTTP client would, and records what its own context saw.
type cancelingPusher struct {
	cancel      context.CancelFunc
	ctxErr      error
	hasDeadline bool
}

func (p *cancelingPusher) Push(ctx context.Context, _, _, _, _ string) error {
	p.cancel()
	p.ctxErr = ctx.Err()
	_, p.hasDeadline = ctx.Deadline()
	return nil
}

func TestApproveDeliveryIgnoresCallerCancellation(t *testing.T) {
	e := newReviewEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cp := &cancelingPusher{cancel: cancel}
	e.r.Outbox.Pusher = cp

	res, err := e.r.Approve(ctx, "p1", e.who, "cli", "ok")
	if err != nil {
		t.Fatal(err)
	}
	if ctx.Err() == nil {
		t.Fatal("test did not cancel the caller's context")
	}
	if cp.ctxErr != nil {
		t.Errorf("the push saw a cancelled context: %v", cp.ctxErr)
	}
	if !cp.hasDeadline {
		t.Error("the push has no forward timeout")
	}
	if !res.Forwarded() {
		t.Errorf("result = %+v, want forwarded despite the cancelled caller", res)
	}
	wantVerdicts(t, e.verdicts(t), "approved", "forwarded")
}

func TestApproveTwiceIsANoOp(t *testing.T) {
	for name, fail := range map[string]bool{"forwarded": false, "queued": true} {
		t.Run(name, func(t *testing.T) {
			e := newReviewEnv(t)
			fp := &fakePusher{}
			if fail {
				fp.fail("refs/heads/main", errors.New("upstream down"))
			}
			e.r.Outbox.Pusher = fp
			ctx := context.Background()

			if _, err := e.r.Approve(ctx, "p1", e.who, "cli", "first"); err != nil {
				t.Fatal(err)
			}
			before := e.verdicts(t)
			rowsBefore := len(e.forwards(t))

			_, err := e.r.Approve(ctx, "p1", e.who, "cli", "second")
			if !errors.Is(err, ErrAlreadyApproved) {
				t.Fatalf("second Approve error = %v, want ErrAlreadyApproved", err)
			}
			if want := "push p1 was already approved; it is queued/forwarded"; err.Error() != want {
				t.Errorf("message = %q, want %q", err, want)
			}
			if errors.Is(err, ErrHoldConflict) {
				t.Error("already-approved must not look like a conflict")
			}
			wantVerdicts(t, e.verdicts(t), before...)
			if n := strings.Count(strings.Join(e.verdicts(t), ","), "approved"); n != 1 {
				t.Errorf("%d approved entries, want exactly 1", n)
			}
			if n := len(e.forwards(t)); n != rowsBefore || (fail && n != 1) {
				t.Errorf("%d outbox rows, want %d (one when still queued)", n, rowsBefore)
			}
			if len(fp.pushedRefs()) > 1 {
				t.Errorf("pushed %v, want at most one delivery", fp.pushedRefs())
			}
		})
	}
}

func TestApproveRejectedOrExpiredHoldIsAConflict(t *testing.T) {
	e := newReviewEnv(t)
	ctx := context.Background()
	if err := e.r.Reject(ctx, "p1", e.who, "cli", "no"); err != nil {
		t.Fatal(err)
	}
	_, err := e.r.Approve(ctx, "p1", e.who, "cli", "yes")
	if !errors.Is(err, ErrHoldConflict) || errors.Is(err, ErrAlreadyApproved) {
		t.Fatalf("error = %v, want ErrHoldConflict", err)
	}
	wantVerdicts(t, e.verdicts(t), "rejected")
	if n := len(e.forwards(t)); n != 0 {
		t.Errorf("%d outbox rows for a rejected hold, want 0", n)
	}
}

func TestApproveAuditFailureLeavesNoOutboxRow(t *testing.T) {
	e := newReviewEnv(t)
	e.closeAudit(t)
	if _, err := e.r.Approve(context.Background(), "p1", e.who, "cli", "ok"); err == nil {
		t.Fatal("Approve succeeded with a broken audit log")
	}
	e.assertUntouched(t)
	if n := len(e.forwards(t)); n != 0 {
		t.Errorf("%d outbox rows after a rolled-back approval, want 0", n)
	}
}

func TestApproveNeedsAnOutbox(t *testing.T) {
	e := newReviewEnv(t)
	e.r.Outbox = nil
	if _, err := e.r.Approve(context.Background(), "p1", e.who, "cli", "ok"); err == nil {
		t.Fatal("Approve succeeded with no outbox to deliver it")
	}
	e.assertUntouched(t)
}

// addSibling adds a second hold of the same push (id p1-1) for another ref,
// sharing the quarantine directory, as recordHold does for multi-ref pushes.
func (e *reviewEnv) addSibling(t *testing.T) {
	t.Helper()
	h := e.hold
	h.ID, h.Ref = "p1-1", "refs/heads/dev"
	if err := e.db.CreateHeldPush(context.Background(), h); err != nil {
		t.Fatal(err)
	}
}

func TestMultiRefApprovalsShareQuarantineWithoutDoubleForwarding(t *testing.T) {
	e := newReviewEnv(t)
	e.addSibling(t)
	fp := &fakePusher{}
	e.r.Outbox.Pusher = fp
	ctx := context.Background()

	if _, err := e.r.Approve(ctx, "p1", e.who, "cli", "ok"); err != nil {
		t.Fatal(err)
	}
	if !exists(e.hold.QuarantinePath) {
		t.Fatal("quarantine removed while the sibling ref is still pending review")
	}
	if got := fp.pushedRefs(); len(got) != 1 || got[0] != "refs/heads/main" {
		t.Fatalf("pushed %v after the first approval, want only main", got)
	}

	if _, err := e.r.Approve(ctx, "p1-1", e.who, "cli", "ok"); err != nil {
		t.Fatal(err)
	}
	if got := fp.pushedRefs(); len(got) != 2 || got[1] != "refs/heads/dev" {
		t.Errorf("pushed %v, want main then dev, each once", got)
	}
	if exists(e.hold.QuarantinePath) {
		t.Error("quarantine kept after the last sibling was delivered")
	}
	if n := len(e.forwards(t)); n != 0 {
		t.Errorf("%d outbox rows left, want 0", n)
	}
}

func TestRejectingASiblingKeepsQuarantineForAnUndeliveredApproval(t *testing.T) {
	e := newReviewEnv(t)
	e.addSibling(t)
	fp := &fakePusher{}
	fp.fail("refs/heads/main", errors.New("upstream down"))
	e.r.Outbox.Pusher = fp
	ctx := context.Background()

	if _, err := e.r.Approve(ctx, "p1", e.who, "cli", "ok"); err != nil {
		t.Fatal(err)
	}
	if err := e.r.Reject(ctx, "p1-1", e.who, "cli", "no"); err != nil {
		t.Fatal(err)
	}
	if !exists(e.hold.QuarantinePath) {
		t.Fatal("rejecting a sibling deleted the quarantine an approved push still needs")
	}

	fp.fail("refs/heads/main", nil)
	if _, err := e.r.Outbox.Retry(ctx, RetryFilter{Now: time.Now().Add(2 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if exists(e.hold.QuarantinePath) {
		t.Error("quarantine kept after the last user of it finished")
	}
}

// Approvals from two processes (the CLI and the dashboard) race on the same
// hold: exactly one row, exactly one delivery.
func TestConcurrentApprovalsQueueOneRow(t *testing.T) {
	e := newReviewEnv(t)
	fp := &fakePusher{}
	fp.fail("refs/heads/main", errors.New("upstream down"))
	e.r.Outbox.Pusher = fp

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			e.r.Approve(context.Background(), "p1", e.who, "cli", "ok")
		}()
	}
	wg.Wait()
	if n := len(e.forwards(t)); n != 1 {
		t.Errorf("%d outbox rows, want 1", n)
	}
	if got := len(fp.pushedRefs()) + len(fp.ctxErr); got != 1 {
		t.Errorf("%d delivery attempts, want 1", got)
	}
}
