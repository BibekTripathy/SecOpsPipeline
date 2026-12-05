package gateway

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/BibekTripathy/SecOpsPipeline/internal/finding"
	"github.com/BibekTripathy/SecOpsPipeline/internal/scanner/secrets"
)

// MaxNoteLength is the longest review note, in characters (runes) after
// surrounding whitespace is trimmed.
const MaxNoteLength = 2000

// ErrNoteTooLong is returned by Approve and Reject when the note is longer
// than MaxNoteLength characters. Nothing is recorded.
var ErrNoteTooLong = errors.New("the note is too long")

// ErrNoteContainsSecret matches (errors.Is) the *NoteSecretError returned by
// Approve and Reject when the note looks like it contains a credential. The
// note goes into the audit log and the dashboard, which both outlive the
// decision, so it must not carry one.
var ErrNoteContainsSecret = errors.New("the note contains a credential")

// NoteSecretError says which credential rules fired on a note. It holds only
// what the scanner already redacts (rule id and masked excerpt): neither the
// note nor a raw match is ever kept in it.
type NoteSecretError struct {
	Findings []finding.Finding
}

// Error names each rule with the redacted form of its match, exactly as the
// scanner masks it for terminals and reports (for example
// AKIA************MPLE).
func (e *NoteSecretError) Error() string {
	seen := map[string]bool{}
	var parts []string
	for _, f := range e.Findings {
		p := f.RuleID
		if f.Redacted != "" {
			p += ": " + f.Redacted
		}
		if !seen[p] {
			seen[p] = true
			parts = append(parts, p)
		}
	}
	return "the note looks like it contains a credential (" + strings.Join(parts, ", ") +
		"); remove it and try again — nothing was recorded"
}

// Is makes errors.Is(err, ErrNoteContainsSecret) match.
func (e *NoteSecretError) Is(target error) bool { return target == ErrNoteContainsSecret }

// NewSecretsScanner builds the secrets scanner every path uses: the gateway's
// push scan and the review-note check. The push path has no config-driven
// rule, allowlist or entropy settings (per-repo policy only sets size limits
// and skip globs, which do not apply to a short note), so this is the one
// place such settings would be added. v is the optional credential verifier;
// never pass one for review notes, as verification sends the match to a
// third party.
func NewSecretsScanner(v secrets.Verifier) *secrets.Scanner {
	return secrets.New(v)
}

// validateNote is the single check a human decision's note goes through, for
// both Approve and Reject. It returns the trimmed note, or the first problem
// in this order: blank (ErrNoteRequired), too long (ErrNoteTooLong),
// credential (*NoteSecretError). It runs before anything is written.
func validateNote(note, verb string) (string, error) {
	note = strings.TrimSpace(note)
	if note == "" {
		return "", fmt.Errorf("%w: say why this push is %s", ErrNoteRequired, verb)
	}
	if n := utf8.RuneCountInString(note); n > MaxNoteLength {
		return "", fmt.Errorf("%w: at most %d characters (this one has %d)", ErrNoteTooLong, MaxNoteLength, n)
	}
	// A NUL byte would make the scanner treat the note as binary and report
	// a skip instead of scanning it. No credential contains one, so scan the
	// note without them.
	text := strings.ReplaceAll(note, "\x00", "")
	var hits []finding.Finding
	for _, f := range NewSecretsScanner(nil).ScanContent(context.Background(), "review-note", []byte(text)) {
		if _, skip := finding.SkipScanner(f.RuleID); skip {
			continue // a notice, not a detection
		}
		// Keep only the redacted view: nothing raw can leave through here.
		hits = append(hits, finding.Finding{
			RuleID: f.RuleID, Scanner: f.Scanner, Severity: f.Severity,
			Message: f.Message, Redacted: f.Redacted,
		})
	}
	if len(hits) > 0 {
		return "", &NoteSecretError{Findings: hits}
	}
	return note, nil
}
