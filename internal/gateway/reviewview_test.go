package gateway

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/auth"
	"github.com/BibekTripathy/SecOpsPipeline/internal/finding"
	"github.com/BibekTripathy/SecOpsPipeline/internal/scanner/secrets"
	"github.com/BibekTripathy/SecOpsPipeline/internal/store"
)

func TestFindingLocation(t *testing.T) {
	tests := []struct {
		name string
		f    finding.Finding
		want string
	}{
		{"file and line", finding.Finding{File: "a.go", Line: 7, Commit: "0123456789"}, "a.go:7"},
		{"file only", finding.Finding{File: "a.go", Commit: "0123456789"}, "a.go"},
		{"file with zero line", finding.Finding{File: "a.go", Line: 0}, "a.go"},
		{"long commit", finding.Finding{Commit: "0123456789abcdef"}, "01234567"},
		{"short commit", finding.Finding{Commit: "abc"}, "abc"},
		{"nothing", finding.Finding{}, "-"},
	}
	for _, tc := range tests {
		if got := FindingLocation(tc.f); got != tc.want {
			t.Errorf("%s: FindingLocation = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestFindingSummary(t *testing.T) {
	if got := FindingSummary(finding.Finding{Message: "msg"}); got != "msg" {
		t.Errorf("no redaction: %q", got)
	}
	if got := FindingSummary(finding.Finding{Message: "msg", Redacted: "AK****"}); got != "msg [AK****]" {
		t.Errorf("redacted: %q", got)
	}
	// Only Message and Redacted may appear; other fields must not leak in.
	got := FindingSummary(finding.Finding{Message: "m", RuleID: "rule-x", File: "secret.txt", Commit: "deadbeefdeadbeef"})
	if got != "m" {
		t.Errorf("summary used fields other than Message/Redacted: %q", got)
	}
}

func TestShortRev(t *testing.T) {
	for in, want := range map[string]string{"": "", "abc": "abc", "12345678": "12345678", "123456789": "12345678"} {
		if got := ShortRev(in); got != want {
			t.Errorf("ShortRev(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestWaited(t *testing.T) {
	tests := map[time.Duration]string{
		0:                               "just now",
		59 * time.Second:                "just now",
		time.Minute:                     "1m",
		59*time.Minute + 59*time.Second: "59m",
		time.Hour:                       "1h",
		23*time.Hour + 59*time.Minute:   "23h",
		24 * time.Hour:                  "1d",
		49 * time.Hour:                  "2d",
	}
	for d, want := range tests {
		if got := Waited(d); got != want {
			t.Errorf("Waited(%s) = %q, want %q", d, got, want)
		}
	}
}

func TestResolveReviewer(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "gateway.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	u, err := db.CreateUser(ctx, auth.User{Username: "alice"})
	if err != nil {
		t.Fatal(err)
	}

	got, err := ResolveReviewer(ctx, db, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != u.ID || got.Username != "alice" {
		t.Errorf("got %+v, want id %q username alice", got, u.ID)
	}

	if _, err := ResolveReviewer(ctx, db, ""); err == nil || !strings.Contains(err.Error(), "-as <username> is required") {
		t.Errorf("empty username: err = %v", err)
	}
	if _, err := ResolveReviewer(ctx, db, "nobody"); err == nil || err.Error() != `no such user "nobody"` {
		t.Errorf("unknown user: err = %v", err)
	}
}

func TestFindingSummaryVerification(t *testing.T) {
	const (
		suffixLive     = " (verified live)"
		suffixRejected = " (provider rejected it)"
		suffixUnsure   = " (verification inconclusive)"
	)
	tests := []struct {
		name   string
		v      finding.Verification
		reason string
		want   string
	}{
		{"none", finding.VerificationNone, "", ""},
		{"none with stray reason", finding.VerificationNone, "provider", ""},
		{"verified provider", finding.VerificationVerified, secrets.VerifyProvider, suffixLive},
		{"verified cached", finding.VerificationVerified, secrets.VerifyCached, suffixLive},
		{"unverified provider", finding.VerificationUnverified, secrets.VerifyProvider, suffixRejected},
		{"unverified cached", finding.VerificationUnverified, secrets.VerifyCached, suffixRejected},
		{"unknown disabled", finding.VerificationUnknown, secrets.VerifyDisabled, ""},
		{"unknown no_provider", finding.VerificationUnknown, secrets.VerifyNoProvider, ""},
		{"unknown error", finding.VerificationUnknown, secrets.VerifyError, suffixUnsure},
		{"unknown timeout", finding.VerificationUnknown, secrets.VerifyTimeout, suffixUnsure},
		{"unknown rate_limited", finding.VerificationUnknown, secrets.VerifyRateLimited, suffixUnsure},
		{"unknown push_cap", finding.VerificationUnknown, secrets.VerifyPushCap, suffixUnsure},
		{"unknown push_deadline", finding.VerificationUnknown, secrets.VerifyPushDeadline, suffixUnsure},
		{"unknown missing_pair", finding.VerificationUnknown, secrets.VerifyMissingPair, suffixUnsure},
		{"unknown no reason", finding.VerificationUnknown, "", suffixUnsure},
	}
	for _, redacted := range []string{"", "ghp_****abcd"} {
		for _, tc := range tests {
			f := finding.Finding{Message: "msg", Redacted: redacted, Verification: tc.v}
			base := "msg"
			if redacted != "" {
				base = "msg [" + redacted + "]"
			}
			if tc.reason != "" {
				// The reason code and unrelated metadata must never leak into the text.
				f.Metadata = map[string]string{"verification_reason": tc.reason, "raw": "METADATA-MARKER"}
			}
			got := FindingSummary(f)
			if got != base+tc.want {
				t.Errorf("%s (redacted=%q): %q, want %q", tc.name, redacted, got, base+tc.want)
			}
			if strings.Contains(got, "METADATA-MARKER") {
				t.Errorf("%s: metadata leaked into %q", tc.name, got)
			}
		}
	}
	// A reason that is not one of the codes still yields only the fixed phrase.
	f := finding.Finding{Message: "m", Verification: finding.VerificationUnknown,
		Metadata: map[string]string{"verification_reason": "SOMETHING-ELSE"}}
	if got := FindingSummary(f); got != "m"+suffixUnsure {
		t.Errorf("odd reason: %q", got)
	}
}
