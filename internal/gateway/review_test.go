package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/audit"
	"github.com/BibekTripathy/SecOpsPipeline/internal/auth"
	"github.com/BibekTripathy/SecOpsPipeline/internal/config"
	"github.com/BibekTripathy/SecOpsPipeline/internal/store"
	"github.com/BibekTripathy/SecOpsPipeline/internal/upstream"
)

// reviewEnv is a held push with a real quarantine repository and a real
// bare upstream, so "nothing was forwarded" can be checked against git.
type reviewEnv struct {
	r         *Reviewer
	db        *store.DB
	who       ReviewerIdentity
	hold      store.HeldPush
	upstream  string
	auditPath string
}

func newReviewEnv(t *testing.T) *reviewEnv {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()

	db, err := store.Open(ctx, filepath.Join(dir, "gateway.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	u, err := db.CreateUser(ctx, auth.User{Username: "alice"})
	if err != nil {
		t.Fatal(err)
	}

	up := filepath.Join(dir, "up.git")
	gitRun(t, dir, "init", "--bare", "--quiet", up)
	quar := filepath.Join(dir, "quarantine")
	gitRun(t, dir, "init", "--bare", "--quiet", quar)
	tree := gitRun(t, quar, "hash-object", "-t", "tree", "-w", "--stdin")
	rev := gitRun(t, quar, "commit-tree", tree, "-m", "held")

	hold := store.HeldPush{
		ID: "p1", Repo: "acme/api", Ref: "refs/heads/main", NewRev: rev,
		ActorUserID: u.ID, QuarantinePath: quar, CreatedAt: time.Now().Add(-48 * time.Hour),
	}
	if err := db.CreateHeldPush(ctx, hold); err != nil {
		t.Fatal(err)
	}

	auditPath := filepath.Join(dir, "audit.jsonl")
	log, err := audit.Open(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { log.Close() })

	cfg := &config.Config{
		Repos:    map[string]config.Repo{"acme/api": {URL: up}},
		Upstream: config.UpstreamConfig{ForwardTimeout: time.Minute, ForwardMaxAttempts: 5},
	}
	return &reviewEnv{
		r: &Reviewer{
			Config: cfg,
			DB:     db, Audit: log,
			Outbox: &Outbox{
				Config: cfg, Store: db, Pusher: &upstream.Pusher{}, Audit: log,
				Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
			},
		},
		db: db, who: ReviewerIdentity{ID: u.ID, Username: "alice"},
		hold: hold, upstream: up, auditPath: auditPath,
	}
}

// closeAudit makes every later audit append fail.
func (e *reviewEnv) closeAudit(t *testing.T) {
	t.Helper()
	if err := e.r.Audit.Close(); err != nil {
		t.Fatal(err)
	}
}

func (e *reviewEnv) entries(t *testing.T) []audit.Entry {
	t.Helper()
	b, err := os.ReadFile(e.auditPath)
	if err != nil {
		t.Fatal(err)
	}
	var out []audit.Entry
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if line == "" {
			continue
		}
		var en audit.Entry
		if err := json.Unmarshal([]byte(line), &en); err != nil {
			t.Fatal(err)
		}
		out = append(out, en)
	}
	return out
}

func (e *reviewEnv) pushedUpstream() bool {
	return exec.Command("git", "-C", e.upstream, "rev-parse", "--verify", "--quiet", e.hold.Ref).Run() == nil
}

// assertUntouched checks the failed-decision invariants: still pending,
// quarantine kept, nothing forwarded, nothing audited.
func (e *reviewEnv) assertUntouched(t *testing.T) {
	t.Helper()
	got, err := e.db.HeldPushByID(context.Background(), e.hold.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.State != store.HeldPending {
		t.Errorf("state = %q, want pending", got.State)
	}
	if _, err := os.Stat(e.hold.QuarantinePath); err != nil {
		t.Errorf("quarantine dir gone: %v", err)
	}
	if e.pushedUpstream() {
		t.Error("push reached upstream")
	}
	if n := len(e.entries(t)); n != 0 {
		t.Errorf("%d audit entries written, want none", n)
	}
}

func TestReviewFailsClosedWhenAuditWriteFails(t *testing.T) {
	ctx := context.Background()
	cases := map[string]func(e *reviewEnv) error{
		"approve": func(e *reviewEnv) error {
			_, err := e.r.Approve(ctx, "p1", e.who, "cli", "ok")
			return err
		},
		"reject": func(e *reviewEnv) error { return e.r.Reject(ctx, "p1", e.who, "cli", "no") },
		"expire": func(e *reviewEnv) error {
			stale, err := e.r.Expire(ctx, time.Hour)
			if len(stale) != 0 {
				t.Errorf("expire reported %d resolved pushes, want 0", len(stale))
			}
			return err
		},
	}
	for name, run := range cases {
		t.Run(name, func(t *testing.T) {
			e := newReviewEnv(t)
			e.closeAudit(t)

			err := run(e)
			if err == nil {
				t.Fatal("decision succeeded although the audit entry could not be written")
			}
			if !strings.Contains(err.Error(), "not recorded") || !strings.Contains(err.Error(), "nothing changed") {
				t.Errorf("error = %q, want it to say the decision was not recorded and nothing changed", err)
			}
			e.assertUntouched(t)
		})
	}
}

func TestReviewWithoutAuditLogFailsClosed(t *testing.T) {
	e := newReviewEnv(t)
	e.r.Audit = nil
	if err := e.r.Reject(context.Background(), "p1", e.who, "cli", "no"); err == nil {
		t.Fatal("Reject succeeded with no audit log")
	}
	e.assertUntouched(t)
}

func TestConcurrentApproveHasExactlyOneWinner(t *testing.T) {
	e := newReviewEnv(t)
	ctx := context.Background()

	const n = 2
	errs := make([]error, n)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, errs[i] = e.r.Approve(ctx, "p1", e.who, "cli", "ok")
		}()
	}
	close(start)
	wg.Wait()

	wins := 0
	for _, err := range errs {
		if err == nil {
			wins++
		}
	}
	if wins != 1 {
		t.Fatalf("%d approvals succeeded (%v), want exactly 1", wins, errs)
	}
	approved := 0
	for _, en := range e.entries(t) {
		if en.Verdict == "approved" {
			approved++
		}
	}
	if approved != 1 {
		t.Errorf("%d approved audit entries, want exactly 1", approved)
	}
}

func TestApproveAuditEntryNamesReviewerNoteAndChannel(t *testing.T) {
	e := newReviewEnv(t)
	if _, err := e.r.Approve(context.Background(), "p1", e.who, "cli", "  accepted risk  "); err != nil {
		t.Fatal(err)
	}
	if !e.pushedUpstream() {
		t.Error("approved push was not forwarded")
	}
	// The decision, then the outbox's separate delivery entry.
	got := e.entries(t)
	if len(got) != 2 || got[1].Verdict != "forwarded" {
		t.Fatalf("audit entries = %+v, want approved then forwarded", got)
	}
	en := got[0]
	if en.Verdict != "approved" || en.Actor != "alice" {
		t.Errorf("actor = %q, want the username", en.Actor)
	}
	want := []string{"review: approved", "note: accepted risk", "via: cli"}
	if strings.Join(en.Reasons, "|") != strings.Join(want, "|") {
		t.Errorf("reasons = %v, want %v", en.Reasons, want)
	}
	h, _ := e.db.HeldPushByID(context.Background(), "p1")
	if h.ResolvedBy != e.who.ID {
		t.Errorf("resolved_by = %q, want the user id %q", h.ResolvedBy, e.who.ID)
	}
}

func TestRejectAuditEntry(t *testing.T) {
	e := newReviewEnv(t)
	if err := e.r.Reject(context.Background(), "p1", e.who, "dashboard token t1", "rotate it"); err != nil {
		t.Fatal(err)
	}
	en := e.entries(t)[0]
	want := []string{"review: rejected", "note: rotate it", "via: dashboard token t1"}
	if en.Actor != "alice" || en.Verdict != "rejected" || strings.Join(en.Reasons, "|") != strings.Join(want, "|") {
		t.Errorf("entry = %+v", en)
	}
}

func TestApproveAndRejectRequireANote(t *testing.T) {
	ctx := context.Background()
	for _, note := range []string{"", "   ", "\t\n"} {
		e := newReviewEnv(t)
		_, err := e.r.Approve(ctx, "p1", e.who, "cli", note)
		if err == nil || err.Error() != "a note is required: say why this push is approved" {
			t.Errorf("Approve(%q) error = %v", note, err)
		}
		err = e.r.Reject(ctx, "p1", e.who, "cli", note)
		if err == nil || err.Error() != "a note is required: say why this push is rejected" {
			t.Errorf("Reject(%q) error = %v", note, err)
		}
		e.assertUntouched(t)
	}
}

func TestExpireNeedsNoNoteAndAuditsAsSystem(t *testing.T) {
	e := newReviewEnv(t)
	stale, err := e.r.Expire(context.Background(), time.Hour)
	if err != nil || len(stale) != 1 {
		t.Fatalf("Expire = (%d, %v), want one expired push", len(stale), err)
	}
	if _, err := os.Stat(e.hold.QuarantinePath); !os.IsNotExist(err) {
		t.Error("quarantine should be reclaimed after expiry")
	}
	en := e.entries(t)[0]
	want := []string{"review: expired", "note: expired without review"}
	if en.Actor != "system" || en.Verdict != "expired" || strings.Join(en.Reasons, "|") != strings.Join(want, "|") {
		t.Errorf("entry = %+v", en)
	}
}

func TestResolvedHoldIsNotAuditedAgain(t *testing.T) {
	e := newReviewEnv(t)
	ctx := context.Background()
	if err := e.r.Reject(ctx, "p1", e.who, "cli", "no"); err != nil {
		t.Fatal(err)
	}
	if err := e.r.Reject(ctx, "p1", e.who, "cli", "again"); err == nil {
		t.Fatal("second reject should fail")
	}
	if n := len(e.entries(t)); n != 1 {
		t.Errorf("%d audit entries, want 1", n)
	}
}

// Front ends map decisions to status codes with errors.Is, not by matching
// message text, so the typed errors must survive the wrapping in decide.
func TestReviewErrorsAreTyped(t *testing.T) {
	ctx := context.Background()
	e := newReviewEnv(t)

	if _, err := e.r.Approve(ctx, "p1", e.who, "cli", "  "); !errors.Is(err, ErrNoteRequired) {
		t.Errorf("Approve with a blank note = %v, want ErrNoteRequired", err)
	}
	if err := e.r.Reject(ctx, "p1", e.who, "cli", ""); !errors.Is(err, ErrNoteRequired) {
		t.Errorf("Reject with no note = %v, want ErrNoteRequired", err)
	}

	e.closeAudit(t)
	if _, err := e.r.Approve(ctx, "p1", e.who, "cli", "ok"); !errors.Is(err, ErrAuditUnavailable) {
		t.Errorf("Approve with a dead audit log = %v, want ErrAuditUnavailable", err)
	}
	if err := e.r.Reject(ctx, "p1", e.who, "cli", "no"); !errors.Is(err, ErrAuditUnavailable) {
		t.Errorf("Reject with a dead audit log = %v, want ErrAuditUnavailable", err)
	}
	e.r.Audit = nil
	if err := e.r.Reject(ctx, "p1", e.who, "cli", "no"); !errors.Is(err, ErrAuditUnavailable) {
		t.Errorf("Reject with no audit log = %v, want ErrAuditUnavailable", err)
	}
	e.assertUntouched(t)
}
