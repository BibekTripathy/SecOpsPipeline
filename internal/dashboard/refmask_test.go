package dashboard

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/finding"
	"github.com/BibekTripathy/SecOpsPipeline/internal/store"
)

// A credential-shaped branch name is stored raw (forwarding needs it) and
// shown masked everywhere the dashboard prints a ref.
func TestHoldRefIsMaskedInListAndDetail(t *testing.T) {
	const (
		secret = "AKIAIOSFODNN7EXAMPLE"
		masked = "AKIA************MPLE"
	)
	d := newDataFixture(t, 0)
	d.addHold("pr", holdRepo, "refs/heads/release/"+secret, gitZero, d.commits[2], time.Hour)

	rita := d.as("rita", nil)
	for _, path := range []string{"/api/holds", "/api/holds/pr"} {
		rr := rita.get(path)
		if rr.Code != http.StatusOK {
			t.Fatalf("%s = %d: %s", path, rr.Code, rr.Body)
		}
		body := rr.Body.String()
		if strings.Contains(body, secret) {
			t.Errorf("%s shows the raw ref secret: %s", path, body)
		}
		if !strings.Contains(body, "refs/heads/release/"+masked) {
			t.Errorf("%s does not show the masked ref: %s", path, body)
		}
	}
}

// Only a finding on the commit MESSAGE withholds a subject. An author,
// committer or ref finding masks that value instead.
func TestWithheldSubjectsOnlyForMessageFindings(t *testing.T) {
	sha := strings.Repeat("a", 40)
	other := strings.Repeat("b", 40)
	h := store.HeldPush{Findings: []finding.Finding{
		{File: "author:" + sha, Commit: sha},
		{File: "committer:" + sha, Commit: sha},
		{File: "ref:refs/heads/x", Commit: ""},
		{File: "tagger:" + sha, Commit: sha},
		{File: "commit:" + other, Commit: other},
		{File: "src/app.go", Line: 3, Commit: sha},
	}}
	got := withheldSubjects(h)
	if got[sha] {
		t.Errorf("an author/committer/tagger/file finding withheld the subject of %s", sha)
	}
	if !got[other] || len(got) != 1 {
		t.Errorf("withheld = %v, want only the commit-message finding's commit", got)
	}
}
