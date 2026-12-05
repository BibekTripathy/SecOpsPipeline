package gateway

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/finding"
	"github.com/BibekTripathy/SecOpsPipeline/internal/store"
)

// This file is the single definition of how review-related data is turned
// into text for humans. The push terminal output (Render), the
// `gateway review` CLI and any web dashboard must all use these helpers, so
// a finding reads, and is redacted, identically everywhere.

// FindingLocation says where a finding is: "file:line", "file", the
// abbreviated commit id, or "-" when nothing is known.
func FindingLocation(f finding.Finding) string {
	switch {
	case f.File != "" && f.Line > 0:
		return fmt.Sprintf("%s:%d", f.File, f.Line)
	case f.File != "":
		return f.File
	case f.Commit != "":
		return ShortRev(f.Commit)
	default:
		return "-"
	}
}

// FindingSummary is the human-readable text of a finding: its message,
// followed by " [<redacted excerpt>]" when there is one.
//
// This is the only place a finding's text is composed for humans. It uses
// only Message and Redacted and never raw content, so every surface that
// goes through it shows findings redacted exactly the same way.
func FindingSummary(f finding.Finding) string {
	if f.Redacted == "" {
		return f.Message
	}
	return f.Message + " [" + f.Redacted + "]"
}

// ShortRev abbreviates a commit id to its first 8 characters.
func ShortRev(rev string) string {
	if len(rev) > 8 {
		return rev[:8]
	}
	return rev
}

// Waited formats how long something has been waiting: "just now", "5m",
// "3h" or "2d" (the largest whole unit, truncated).
func Waited(d time.Duration) string {
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	case d < 24*time.Hour:
		return fmt.Sprintf("%dh", int(d.Hours()))
	default:
		return fmt.Sprintf("%dd", int(d.Hours()/24))
	}
}

// ReviewerIdentity is the user making a review decision.
type ReviewerIdentity struct {
	ID       string
	Username string
}

// ResolveReviewer looks up the reviewer by username.
//
// A decision with no name attached is worth very little in an audit log,
// so an empty username is an error rather than defaulted.
func ResolveReviewer(ctx context.Context, db *store.DB, username string) (ReviewerIdentity, error) {
	if username == "" {
		return ReviewerIdentity{}, fmt.Errorf("-as <username> is required, so the decision is attributable")
	}
	u, err := db.UserByUsername(ctx, username)
	if errors.Is(err, store.ErrNotFound) {
		return ReviewerIdentity{}, fmt.Errorf("no such user %q", username)
	}
	if err != nil {
		return ReviewerIdentity{}, err
	}
	return ReviewerIdentity{ID: u.ID, Username: u.Username}, nil
}
