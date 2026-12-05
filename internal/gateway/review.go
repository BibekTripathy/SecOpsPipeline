package gateway

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/audit"
	"github.com/BibekTripathy/SecOpsPipeline/internal/config"
	"github.com/BibekTripathy/SecOpsPipeline/internal/store"
	"github.com/BibekTripathy/SecOpsPipeline/internal/upstream"
)

// Reviewer resolves pushes parked by a hold verdict.
//
// It works directly against the database, the quarantine repositories on
// disk and the upstream remote, so a review can be carried out by the
// CLI without the gateway process being involved. That matters: a held
// push must still be approvable after the gateway has been restarted.
type Reviewer struct {
	Config *config.Config
	DB     *store.DB
	Pusher *upstream.Pusher
	Audit  *audit.Log
}

// Pending lists pushes awaiting a decision.
func (r *Reviewer) Pending(ctx context.Context) ([]store.HeldPush, error) {
	return r.DB.ListHeldPushes(ctx, store.HeldPending)
}

// Get returns one held push.
func (r *Reviewer) Get(ctx context.Context, id string) (store.HeldPush, error) {
	return r.DB.HeldPushByID(ctx, id)
}

// Approve forwards a held push upstream and marks it approved.
//
// The decision is claimed and audited as one unit (see decide): if the
// audit entry cannot be written the push stays pending and nothing is
// forwarded. Only after the commit is the push forwarded. If forwarding
// then fails the push is left approved with the failure reported, rather
// than rolled back to pending: a retry is safe, but a second reviewer
// picking up a push that may already be halfway upstream is not.
//
// A note is required: both the CLI and the dashboard come through here, so
// the rule cannot be bypassed by one front end.
func (r *Reviewer) Approve(ctx context.Context, id string, who ReviewerIdentity, via, note string) error {
	note, err := requireNote(who, note, "approved")
	if err != nil {
		return err
	}
	h, err := r.DB.HeldPushByID(ctx, id)
	if err != nil {
		return err
	}
	if h.State != store.HeldPending {
		return fmt.Errorf("push %s is already %s", id, h.State)
	}

	url := r.upstreamURL(h.Repo)
	if url == "" {
		return fmt.Errorf("repo %q has no upstream configured", h.Repo)
	}
	if _, err := os.Stat(h.QuarantinePath); err != nil {
		return fmt.Errorf("quarantine for %s is gone, so the scanned objects cannot be forwarded: %w", id, err)
	}

	if err := r.decide(ctx, h, store.HeldApproved, who.ID, who.Username, via, note); err != nil {
		return err
	}
	if err := r.Pusher.Push(ctx, h.QuarantinePath, url, h.Ref, h.NewRev); err != nil {
		return fmt.Errorf("push %s was approved but could not be forwarded: %w", id, err)
	}

	r.cleanup(ctx, h)
	return nil
}

// Reject discards a held push. Nothing is forwarded. A note is required,
// for the same reason as in Approve.
func (r *Reviewer) Reject(ctx context.Context, id string, who ReviewerIdentity, via, note string) error {
	note, err := requireNote(who, note, "rejected")
	if err != nil {
		return err
	}
	h, err := r.DB.HeldPushByID(ctx, id)
	if err != nil {
		return err
	}
	if err := r.decide(ctx, h, store.HeldRejected, who.ID, who.Username, via, note); err != nil {
		return err
	}
	r.cleanup(ctx, h)
	return nil
}

// Expire resolves pushes older than age and reclaims their quarantine
// repositories, so an unreviewed hold does not keep disk forever.
//
// Each push is audited and resolved on its own. If the audit entry cannot
// be written, that push (and the rest) stays pending and Expire returns
// the pushes it did resolve together with the error; the next call
// retries. No note is needed: the system is the actor.
func (r *Reviewer) Expire(ctx context.Context, age time.Duration) ([]store.HeldPush, error) {
	stale, err := r.DB.PendingHeldPushesOlderThan(ctx, age)
	if err != nil {
		return nil, err
	}
	var done []store.HeldPush
	for _, h := range stale {
		err := r.decide(ctx, h, store.HeldExpired, "", "system", "", "expired without review")
		if errors.Is(err, store.ErrNotFound) {
			continue // someone resolved it since we listed it
		}
		if err != nil {
			return done, err
		}
		r.cleanup(ctx, h)
		done = append(done, h)
	}
	return done, nil
}

// requireNote checks the inputs every human decision needs and returns the
// trimmed note. It runs before anything touches the database.
func requireNote(who ReviewerIdentity, note, verb string) (string, error) {
	if who.Username == "" {
		return "", errors.New("a reviewer is required, so the decision is attributable")
	}
	note = strings.TrimSpace(note)
	if note == "" {
		return "", fmt.Errorf("a note is required: say why this push is %s", verb)
	}
	return note, nil
}

// decide claims the hold and writes the audit entry in one transaction.
//
// The audit entry is appended while the claim is open and the commit comes
// last, so a decision the log cannot record is rolled back: the hold stays
// pending and the caller does nothing further (no forward, no cleanup).
// This is the same fail-closed rule the push path follows.
//
// Remaining edge: if the COMMIT itself fails after the append, the log says
// decided but the row is still pending. It is logged loudly; see
// store.ResolveHeldPushWith.
func (r *Reviewer) decide(ctx context.Context, h store.HeldPush, state store.HeldState, byUserID, actor, via, note string) error {
	err := r.DB.ResolveHeldPushWith(ctx, h.ID, state, byUserID, note, func() error {
		return r.record(h, string(state), actor, via, note)
	})
	switch {
	case err == nil:
		return nil
	case errors.Is(err, store.ErrNotFound):
		return fmt.Errorf("push %s is already resolved or does not exist: %w", h.ID, err)
	case errors.Is(err, store.ErrCommitFailed):
		slog.Error("review decision was audited but could not be committed; the audit log says "+
			string(state)+" while the push is still pending",
			"push", h.ID, "error", err)
		return err
	default:
		return err
	}
}

// cleanup removes a quarantine repository once no pending push needs it.
//
// Several refs of one push share a directory, so it is only safe to
// remove when nothing else still points at it.
func (r *Reviewer) cleanup(ctx context.Context, h store.HeldPush) {
	pending, err := r.DB.ListHeldPushes(ctx, store.HeldPending)
	if err != nil {
		return
	}
	for _, other := range pending {
		if other.QuarantinePath == h.QuarantinePath {
			return
		}
	}
	os.RemoveAll(h.QuarantinePath)
}

// record appends the review decision to the audit log, so the trail
// shows who released a held push and not just that it was held. The actor
// is the reviewer's username, so a person can be identified from the log.
//
// A failure is returned, never swallowed: the caller is mid-transaction and
// rolls the decision back.
func (r *Reviewer) record(h store.HeldPush, verdict, actor, via, note string) error {
	if r.Audit == nil {
		return errors.New("audit log unavailable; the decision was not recorded and nothing changed")
	}
	reasons := []string{"review: " + verdict}
	if note != "" {
		reasons = append(reasons, "note: "+note)
	}
	if via != "" {
		reasons = append(reasons, "via: "+via)
	}
	if _, err := r.Audit.Append(audit.Entry{
		PushID:       h.ID,
		Repo:         h.Repo,
		Ref:          h.Ref,
		OldRev:       h.OldRev,
		NewRev:       h.NewRev,
		Actor:        actor,
		Verdict:      verdict,
		FindingCount: len(h.Findings),
		Reasons:      reasons,
	}); err != nil {
		return fmt.Errorf("audit log unavailable; the decision was not recorded and nothing changed: %w", err)
	}
	return nil
}

func (r *Reviewer) upstreamURL(repo string) string {
	if cfg, ok := r.Config.Repos[repo]; ok {
		return cfg.URL
	}
	return ""
}
