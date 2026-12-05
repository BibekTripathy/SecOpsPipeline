package gateway

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/BibekTripathy/SecOpsPipeline/internal/audit"
	"github.com/BibekTripathy/SecOpsPipeline/internal/store"
	"github.com/BibekTripathy/SecOpsPipeline/test/redteam"
)

// corpusSecret returns the planted credential of a real red-team corpus
// case, together with the rule that corpus expects to fire on it.
func corpusSecret(t *testing.T, name string) (secret, rule string) {
	t.Helper()
	for _, c := range redteam.Positives() {
		if c.Name == name {
			if c.Secret == "" {
				t.Fatalf("corpus case %s has no secret", name)
			}
			return c.Secret, c.WantRule
		}
	}
	t.Fatalf("no corpus case %q", name)
	return "", ""
}

// syncBuf is a goroutine-safe log sink.
type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

// captureLogs routes both the Reviewer's logger and the default one to a buffer.
func (e *reviewEnv) captureLogs(t *testing.T) *syncBuf {
	t.Helper()
	buf := &syncBuf{}
	h := slog.NewTextHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug})
	e.r.Outbox.Log = slog.New(h)
	old := slog.Default()
	slog.SetDefault(slog.New(h))
	t.Cleanup(func() { slog.SetDefault(old) })
	return buf
}

// seedAudit gives the log some content, so "unchanged" compares real bytes.
func (e *reviewEnv) seedAudit(t *testing.T) {
	t.Helper()
	if _, err := e.r.Audit.Append(audit.Entry{PushID: "earlier", Repo: "acme/api", Verdict: "released", Actor: "bob"}); err != nil {
		t.Fatal(err)
	}
}

func (e *reviewEnv) auditBytes(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile(e.auditPath)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func (e *reviewEnv) assertNothingRecorded(t *testing.T, before []byte) {
	t.Helper()
	if after := e.auditBytes(t); !bytes.Equal(before, after) {
		t.Errorf("audit log changed:\nbefore: %q\nafter:  %q", before, after)
	}
	if got := e.holdState(t, "p1"); got != store.HeldPending {
		t.Errorf("hold state = %q, want pending", got)
	}
	if rows := e.forwards(t); len(rows) != 0 {
		t.Errorf("%d pending_forwards rows, want none", len(rows))
	}
	if e.pushedUpstream() {
		t.Error("push reached upstream")
	}
	if _, err := os.Stat(e.hold.QuarantinePath); err != nil {
		t.Errorf("quarantine gone: %v", err)
	}
}

func TestNoteWithCredentialIsRefusedBeforeAnythingIsWritten(t *testing.T) {
	ctx := context.Background()
	cases := []struct{ corpus, mask string }{
		{"aws-key-in-dotenv", "AKIA"},
		{"github-token-ghp", "ghp_"},
	}
	for _, c := range cases {
		secret, rule := corpusSecret(t, c.corpus)
		for _, verb := range []string{"approve", "reject"} {
			t.Run(c.corpus+"/"+verb, func(t *testing.T) {
				e := newReviewEnv(t)
				e.seedAudit(t)
				before := e.auditBytes(t)
				logs := e.captureLogs(t)

				note := "rotated, old value was " + secret + " ok"
				var err error
				if verb == "approve" {
					_, err = e.r.Approve(ctx, "p1", e.who, "cli", note)
				} else {
					err = e.r.Reject(ctx, "p1", e.who, "cli", note)
				}

				if !errors.Is(err, ErrNoteContainsSecret) {
					t.Fatalf("error = %v, want ErrNoteContainsSecret", err)
				}
				var nse *NoteSecretError
				if !errors.As(err, &nse) || len(nse.Findings) == 0 {
					t.Fatalf("error %T is not a *NoteSecretError with findings", err)
				}
				msg := err.Error()
				if !strings.Contains(msg, rule+": "+c.mask) || !strings.Contains(msg, "*") {
					t.Errorf("message %q should name %s with a masked excerpt", msg, rule)
				}
				if !strings.HasSuffix(msg, "remove it and try again — nothing was recorded") {
					t.Errorf("message = %q", msg)
				}
				for _, leak := range []string{secret, secret[4:], secret[:len(secret)-2]} {
					if strings.Contains(msg, leak) {
						t.Errorf("error leaks the match: %q", msg)
					}
				}
				if strings.Contains(logs.String(), secret) {
					t.Errorf("log leaks the secret:\n%s", logs)
				}
				e.assertNothingRecorded(t, before)
			})
		}
	}
}

func TestNoteErrorMatchesTheScannerMasking(t *testing.T) {
	secret := "AKIA" + "IOSFODNN7EXAMPLE"
	_, err := validateNote("key "+secret, "approved")
	want := "the note looks like it contains a credential (aws-access-key-id: AKIA************MPLE); " +
		"remove it and try again — nothing was recorded"
	if err == nil || err.Error() != want {
		t.Errorf("error = %v\nwant    %s", err, want)
	}
}

// A NUL byte makes the scanner call the content binary and skip it; the note
// check must not be bypassable that way, nor by splitting the key with one.
func TestNoteCredentialCheckSurvivesNULBytes(t *testing.T) {
	secret := "AKIA" + "IOSFODNN7EXAMPLE"
	for _, note := range []string{"\x00 " + secret, "AKIA\x00IOSFODNN7EXAMPLE"} {
		if _, err := validateNote(note, "approved"); !errors.Is(err, ErrNoteContainsSecret) {
			t.Errorf("validateNote(%q) = %v, want ErrNoteContainsSecret", note, err)
		}
	}
}

func TestNoteLengthLimit(t *testing.T) {
	ctx := context.Background()
	if MaxNoteLength != 2000 {
		t.Fatalf("MaxNoteLength = %d, want 2000", MaxNoteLength)
	}
	long := strings.Repeat("a", MaxNoteLength+1)
	// Counted in runes, not bytes: 2000 three-byte characters are fine.
	exactRunes := strings.Repeat("é", MaxNoteLength)
	tooManyRunes := exactRunes + "é"

	for _, note := range []string{long, tooManyRunes, "  " + long + "  "} {
		for _, verb := range []string{"approve", "reject"} {
			e := newReviewEnv(t)
			e.seedAudit(t)
			before := e.auditBytes(t)
			var err error
			if verb == "approve" {
				_, err = e.r.Approve(ctx, "p1", e.who, "cli", note)
			} else {
				err = e.r.Reject(ctx, "p1", e.who, "cli", note)
			}
			if !errors.Is(err, ErrNoteTooLong) {
				t.Errorf("%s of a %d-rune note = %v, want ErrNoteTooLong", verb, len([]rune(note)), err)
			}
			e.assertNothingRecorded(t, before)
		}
	}

	// Surrounding whitespace is trimmed before counting, so exactly the limit
	// is accepted, as bytes or as runes.
	for _, note := range []string{strings.Repeat("a", MaxNoteLength), "  " + exactRunes + "\n"} {
		e := newReviewEnv(t)
		if _, err := e.r.Approve(ctx, "p1", e.who, "cli", note); err != nil {
			t.Errorf("a note of exactly %d characters = %v, want accepted", MaxNoteLength, err)
		}
		e = newReviewEnv(t)
		if err := e.r.Reject(ctx, "p1", e.who, "cli", note); err != nil {
			t.Errorf("reject with a note of exactly %d characters = %v", MaxNoteLength, err)
		}
	}
}

// Validation order: blank, then too long, then credential.
func TestNoteValidationOrder(t *testing.T) {
	secret := "AKIA" + "IOSFODNN7EXAMPLE"
	if _, err := validateNote("   ", "approved"); !errors.Is(err, ErrNoteRequired) {
		t.Errorf("blank = %v", err)
	}
	if _, err := validateNote(secret+strings.Repeat(" x", MaxNoteLength), "approved"); !errors.Is(err, ErrNoteTooLong) {
		t.Errorf("long note with a secret = %v, want ErrNoteTooLong first", err)
	}
	if _, err := validateNote(secret, "approved"); !errors.Is(err, ErrNoteContainsSecret) {
		t.Errorf("secret = %v", err)
	}
}

func TestOrdinaryNotesAreNotMistakenForCredentials(t *testing.T) {
	notes := []string{
		"checked with the team, test fixture only",
		"password rotated, new one is in the vault",
		"false positive: the token is a placeholder, see TICKET-4821",
		"fixed in commit 3f2a9c1d5b7e0a4c8d6f1b2e9a7c5d3f0b8e6a41",
		"approved per SEC-1234; secret scan hit is the documented example key format",
		"API key rotation tracked in JIRA-77 (d41d8cd98f00b204e9800998ecf8427e)",
		"see https://example.com/runbooks/auth-token-rotation for the details",
		"rejected: auth: needs a second approver",
	}
	ctx := context.Background()
	for _, n := range notes {
		if _, err := validateNote(n, "approved"); err != nil {
			t.Errorf("validateNote(%q) = %v", n, err)
		}
		e := newReviewEnv(t)
		if _, err := e.r.Approve(ctx, "p1", e.who, "cli", n); err != nil {
			t.Errorf("Approve(%q) = %v", n, err)
		}
		e = newReviewEnv(t)
		if err := e.r.Reject(ctx, "p1", e.who, "cli", n); err != nil {
			t.Errorf("Reject(%q) = %v", n, err)
		}
	}
}

func TestExpiryNeedsNoNoteValidation(t *testing.T) {
	e := newReviewEnv(t)
	if _, err := e.r.Expire(context.Background(), 0+1); err != nil {
		t.Fatal(err)
	}
	wantVerdicts(t, e.verdicts(t), "expired")
}
