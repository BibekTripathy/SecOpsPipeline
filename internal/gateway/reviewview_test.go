package gateway

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/auth"
	"github.com/BibekTripathy/SecOpsPipeline/internal/finding"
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
