package gateway

import (
	"context"
	"errors"
	"fmt"
	"github.com/BibekTripathy/SecOpsPipeline/internal/config"
	"github.com/BibekTripathy/SecOpsPipeline/internal/hook"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/quarantine"
	"github.com/BibekTripathy/SecOpsPipeline/internal/store"
	"github.com/BibekTripathy/SecOpsPipeline/internal/upstream"
)

// releaseFailing releases a push whose forward fails, and returns it.
func releaseFailing(t *testing.T, g *Gateway, p *fakePusher, id string, refs ...string) *quarantine.Push {
	t.Helper()
	for _, r := range refs {
		p.fail(r, errors.New("upstream unreachable"))
	}
	push := &quarantine.Push{ID: id, Repo: "acme/api", Path: t.TempDir()}
	g.release(context.Background(), push, "acme/api", forwardState(refs...))
	return push
}

func later() time.Time { return time.Now().Add(2 * time.Hour) }

func mustForward(t *testing.T, db *store.DB, id string) store.PendingForward {
	t.Helper()
	f, err := db.ForwardByID(context.Background(), id)
	if err != nil {
		t.Fatalf("ForwardByID(%s): %v", id, err)
	}
	return f
}

func TestFailedForwardKeepsQuarantineAndRow(t *testing.T) {
	p := &fakePusher{}
	g, db, logPath := newForwardGateway(t, p)
	push := releaseFailing(t, g, p, "p1", "refs/heads/main")

	if _, err := os.Stat(push.Path); err != nil {
		t.Fatalf("quarantine repo was deleted after a failed forward: %v", err)
	}
	row := mustForward(t, db, "p1")
	if row.State != store.ForwardPending || row.Attempts != 1 || !strings.Contains(row.LastError, "unreachable") {
		t.Errorf("row = %+v, want pending, 1 attempt, the error", row)
	}
	if !row.NextAttemptAt.After(time.Now().Add(10 * time.Second)) {
		t.Errorf("next attempt %v is not backed off", row.NextAttemptAt)
	}
	entries := readAudit(t, logPath)
	if len(entries) != 1 || entries[0].Verdict != "forward_failed" || entries[0].Attempt != 1 {
		t.Errorf("audit = %+v, want one forward_failed", entries)
	}
}

func TestRetrySucceedsLaterAndCleansUp(t *testing.T) {
	p := &fakePusher{}
	g, db, logPath := newForwardGateway(t, p)
	push := releaseFailing(t, g, p, "p1", "refs/heads/main")

	// Not due yet: nothing happens.
	out, err := g.Outbox().Retry(context.Background(), RetryFilter{})
	if err != nil || len(out) != 0 {
		t.Fatalf("early Retry = %v, %v; want nothing due", out, err)
	}

	p.fail("refs/heads/main", nil) // the upstream recovers
	out, err = g.Outbox().Retry(context.Background(), RetryFilter{Now: later()})
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 1 || out[0].Result != ResultForwarded || out[0].Attempts != 2 {
		t.Fatalf("outcomes = %+v, want one forwarded on attempt 2", out)
	}
	if _, err := os.Stat(push.Path); !os.IsNotExist(err) {
		t.Errorf("quarantine repo not cleaned up, stat err = %v", err)
	}
	if n, _ := db.CountForwards(context.Background(), store.ForwardPending); n != 0 {
		t.Errorf("%d pending rows left", n)
	}
	entries := readAudit(t, logPath)
	if last := entries[len(entries)-1]; last.Verdict != "forwarded" || last.Attempt != 2 {
		t.Errorf("last audit entry = %+v, want forwarded on attempt 2", last)
	}
}

func TestRetryOnlySendsRefsThatHaveNotLanded(t *testing.T) {
	p := &fakePusher{}
	g, _, _ := newForwardGateway(t, p)
	p.fail("refs/heads/b", errors.New("boom"))
	push := &quarantine.Push{ID: "p1", Repo: "acme/api", Path: t.TempDir()}
	g.release(context.Background(), push, "acme/api", forwardState("refs/heads/a", "refs/heads/b"))

	p.fail("refs/heads/b", nil)
	if _, err := g.Outbox().Retry(context.Background(), RetryFilter{Now: later()}); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(p.pushedRefs(), ","); got != "refs/heads/a,refs/heads/b" {
		t.Errorf("pushed %q, want a once then b once", got)
	}
}

func TestMaxAttemptsMarksPushDead(t *testing.T) {
	p := &fakePusher{}
	g, db, logPath := newForwardGateway(t, p) // max attempts 3
	push := releaseFailing(t, g, p, "p1", "refs/heads/main")

	for i := 0; i < 2; i++ {
		if _, err := g.Outbox().Retry(context.Background(), RetryFilter{Now: later()}); err != nil {
			t.Fatal(err)
		}
	}
	row := mustForward(t, db, "p1")
	if row.State != store.ForwardDead || row.Attempts != 3 {
		t.Fatalf("row = %+v, want dead after 3 attempts", row)
	}
	if _, err := os.Stat(push.Path); err != nil {
		t.Errorf("dead push lost its quarantine repo: %v", err)
	}
	entries := readAudit(t, logPath)
	last := entries[len(entries)-1]
	if last.Verdict != "forward_abandoned" || last.Attempt != 3 || !strings.Contains(strings.Join(last.Reasons, " "), "gave up after 3 attempts") {
		t.Errorf("last audit entry = %+v", last)
	}
	if !strings.Contains(g.Metrics.Render(), `secops_forward_total{result="abandoned"} 1`) {
		t.Errorf("abandoned counter not incremented:\n%s", g.Metrics.Render())
	}

	// A dead push is left alone by an ordinary retry, and re-queued by
	// IncludeDead with a fresh attempt budget.
	n := len(p.ctxErr)
	if out, _ := g.Outbox().Retry(context.Background(), RetryFilter{Now: later()}); len(out) != 0 || len(p.ctxErr) != n {
		t.Errorf("dead push was retried: %+v", out)
	}
	p.fail("refs/heads/main", nil)
	out, err := g.Outbox().Retry(context.Background(), RetryFilter{IncludeDead: true})
	if err != nil || len(out) != 1 || out[0].Result != ResultForwarded || out[0].Attempts != 1 {
		t.Errorf("re-queue outcomes = %+v, %v; want forwarded on a fresh attempt 1", out, err)
	}
}

func TestNonFastForwardIsDeadImmediately(t *testing.T) {
	p := &fakePusher{}
	g, db, logPath := newForwardGateway(t, p)
	p.fail("refs/heads/main", fmt.Errorf("forward: %w", upstream.ErrNonFastForward))
	push := &quarantine.Push{ID: "p1", Repo: "acme/api", Path: t.TempDir()}
	g.release(context.Background(), push, "acme/api", forwardState("refs/heads/main"))

	row := mustForward(t, db, "p1")
	if row.State != store.ForwardDead || row.Attempts != 1 {
		t.Fatalf("row = %+v, want dead on the first attempt", row)
	}
	if _, err := os.Stat(push.Path); err != nil {
		t.Errorf("quarantine repo removed: %v", err)
	}
	entries := readAudit(t, logPath)
	if len(entries) != 1 || entries[0].Verdict != "forward_abandoned" ||
		!strings.Contains(strings.Join(entries[0].Reasons, " "), "never force-pushes") {
		t.Errorf("audit = %+v, want one forward_abandoned explaining why", entries)
	}
}

func TestMissingQuarantineAbandonsPush(t *testing.T) {
	p := &fakePusher{}
	g, db, logPath := newForwardGateway(t, p)
	push := releaseFailing(t, g, p, "p1", "refs/heads/main")
	os.RemoveAll(push.Path)

	out, _ := g.Outbox().Retry(context.Background(), RetryFilter{Now: later()})
	if len(out) != 1 || out[0].Result != ResultAbandoned {
		t.Fatalf("outcomes = %+v, want abandoned", out)
	}
	if row := mustForward(t, db, "p1"); row.State != store.ForwardDead {
		t.Errorf("state = %s, want dead", row.State)
	}
	entries := readAudit(t, logPath)
	if last := entries[len(entries)-1]; last.Verdict != "forward_abandoned" {
		t.Errorf("last audit entry = %+v", last)
	}
}

// A newer push to a ref waits while an older push to the same ref is still
// pending, so the ref cannot move backwards. Other refs are not held up.
func TestForwardsAreOrderedPerRef(t *testing.T) {
	p := &fakePusher{}
	g, db, _ := newForwardGateway(t, p)
	ctx := context.Background()

	older := releaseFailing(t, g, p, "a-older", "refs/heads/main")
	_ = older

	// A newer push to the same ref, released while the older one is stuck:
	// it must not overtake it, even though it would succeed.
	p.fail("refs/heads/main", nil)
	newer := &quarantine.Push{ID: "b-newer", Repo: "acme/api", Path: t.TempDir()}
	g.release(ctx, newer, "acme/api", forwardState("refs/heads/main"))
	if got := mustForward(t, db, "b-newer"); got.Attempts != 0 {
		t.Errorf("newer push attempted past an older one: %+v", got)
	}
	if _, err := os.Stat(newer.Path); err != nil {
		t.Errorf("newer quarantine removed: %v", err)
	}

	// A push to a different ref is free to go.
	other := &quarantine.Push{ID: "c-other", Repo: "acme/api", Path: t.TempDir()}
	g.release(ctx, other, "acme/api", forwardState("refs/heads/dev"))
	if _, err := db.ForwardByID(ctx, "c-other"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("push to another ref was held up (err = %v)", err)
	}

	// Once the upstream recovers, both go, older first.
	p.mu.Lock()
	p.pushed = nil
	p.mu.Unlock()
	out, err := g.Outbox().Retry(ctx, RetryFilter{Now: later()})
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 2 || out[0].PushID != "a-older" || out[1].PushID != "b-newer" ||
		out[0].Result != ResultForwarded || out[1].Result != ResultForwarded {
		t.Fatalf("outcomes = %+v, want older then newer, both forwarded", out)
	}
}

// A dead older push no longer holds back newer ones.
func TestDeadPushDoesNotBlockNewerOnes(t *testing.T) {
	p := &fakePusher{}
	g, db, _ := newForwardGateway(t, p)
	p.fail("refs/heads/main", fmt.Errorf("x: %w", upstream.ErrNonFastForward))
	dead := &quarantine.Push{ID: "a-dead", Repo: "acme/api", Path: t.TempDir()}
	g.release(context.Background(), dead, "acme/api", forwardState("refs/heads/main"))

	p.fail("refs/heads/main", nil)
	newer := &quarantine.Push{ID: "b-newer", Repo: "acme/api", Path: t.TempDir()}
	g.release(context.Background(), newer, "acme/api", forwardState("refs/heads/main"))
	if _, err := db.ForwardByID(context.Background(), "b-newer"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("newer push was blocked by a dead one (err = %v)", err)
	}
}

// failingCreate is a store whose queue write fails.
type failingCreate struct{ *store.DB }

func (failingCreate) CreateForward(context.Context, store.PendingForward) error {
	return errors.New("database is locked")
}

func TestForwardStillAttemptedWhenRowCannotBeWritten(t *testing.T) {
	p := &fakePusher{}
	g, _, _ := newForwardGateway(t, p)
	g.Forwards = failingCreate{g.Forwards.(*store.DB)}

	ok := &quarantine.Push{ID: "p1", Repo: "acme/api", Path: t.TempDir()}
	g.release(context.Background(), ok, "acme/api", forwardState("refs/heads/main"))
	if len(p.pushedRefs()) != 1 {
		t.Errorf("push was not attempted without a row")
	}
	if _, err := os.Stat(ok.Path); !os.IsNotExist(err) {
		t.Errorf("delivered push should be cleaned up, stat err = %v", err)
	}

	p.fail("refs/heads/dev", errors.New("down"))
	lost := &quarantine.Push{ID: "p2", Repo: "acme/api", Path: t.TempDir()}
	g.release(context.Background(), lost, "acme/api", forwardState("refs/heads/dev"))
	if _, err := os.Stat(lost.Path); err != nil {
		t.Errorf("quarantine deleted after a failed, unrecorded forward: %v", err)
	}
}

// The same flow with real git: the upstream does not exist when the push is
// released, appears later, and the retry delivers the exact scanned commit.
func TestRetryDeliversToARealUpstreamThatAppearsLater(t *testing.T) {
	dir := t.TempDir()
	quar := filepath.Join(dir, "quarantine.git")
	gitRun(t, dir, "init", "--bare", quar)
	work := filepath.Join(dir, "work")
	gitRun(t, dir, "init", work)
	if err := os.WriteFile(filepath.Join(work, "a.txt"), []byte("hi\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	gitRun(t, work, "add", ".")
	gitRun(t, work, "commit", "-m", "c")
	gitRun(t, work, "push", quar, "HEAD:refs/heads/main")
	head := gitRun(t, work, "rev-parse", "HEAD")

	g, db, _ := newForwardGateway(t, &upstream.Pusher{})
	up := filepath.Join(dir, "upstream.git")
	g.Config.Repos["acme/api"] = config.Repo{URL: up}

	push := &quarantine.Push{ID: "p1", Repo: "acme/api", Path: quar}
	state := &inflightPush{updates: []hook.RefUpdate{{Ref: "refs/heads/main", OldRev: strings.Repeat("0", 40), NewRev: head}}}
	g.release(context.Background(), push, "acme/api", state)
	if row := mustForward(t, db, "p1"); row.Attempts != 1 || row.State != store.ForwardPending {
		t.Fatalf("row = %+v, want pending after one failed attempt", row)
	}

	gitRun(t, dir, "init", "--bare", up)
	out, err := g.Outbox().Retry(context.Background(), RetryFilter{Now: later()})
	if err != nil || len(out) != 1 || out[0].Result != ResultForwarded {
		t.Fatalf("Retry = %+v, %v; want forwarded", out, err)
	}
	if got := gitRun(t, up, "rev-parse", "refs/heads/main"); got != head {
		t.Errorf("upstream main = %s, want %s", got, head)
	}
}
