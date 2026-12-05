package e2e

// TestRefAndAuthorSecretsNeverRecorded: secrets in the commit author name and
// in the branch (ref) name. The scanner does not read either, yet both reach
// the dashboard and the audit log. Helpers (ServeFixture, collector, forbidden,
// checkOutputs) live in serve_fixture_test.go and dashboard_redaction_test.go.

import (
	"net/http"
	"strings"
	"testing"
)

// ---- secrets in push metadata: ref names and commit authors -------------------
//
// The secrets scanner reads file contents, commit messages, ref names and the
// author/committer/tagger identities. A match there is a normal finding, so
// policy holds (here) or blocks (default policy) the push and it never reaches
// upstream; everywhere a ref or author is shown it is masked. Requirements:
// the raw value appears nowhere, the push is held and not forwarded, the
// dashboard answers 200 (no guard 500, no "response withheld" log line) and
// shows the MASKED ref/author with a finding that points at it.
func TestRefAndAuthorSecretsNeverRecorded(t *testing.T) {
	cPW := corpusCase(t, "password-assignment")
	variants := []struct {
		name   string
		secret secretSpec
		branch string // "%s" is replaced by the raw secret
		author string // "" keeps the default author
		files  map[string]string
	}{
		{"author-name", corpusSpec(t, "github-token-gho"), "adv-author", "%s", map[string]string{cPW.Path: cPW.Content}},
		{"branch-name+held-file", corpusSpec(t, "aws-key-in-terraform"), "release/%s", "", map[string]string{cPW.Path: cPW.Content}},
		{"branch-name+clean-file", corpusSpec(t, "github-token-ghs"), "hotfix/%s", "", map[string]string{"docs/notes.txt": "nothing to see\n"}},
	}
	for _, v := range variants {
		t.Run(v.name, func(t *testing.T) {
			f := newServeFixture(t)
			wt := f.NewWorkTree(t)
			pw := newSecretSpec(t, cPW)
			fb := forbidden{specs: []secretSpec{v.secret, pw}, tokens: map[string]string{
				"review-token": f.ReviewToken, "push-token": f.PushToken}}
			f.Plant(v.secret.Raw, pw.Raw)

			wt.Commit(t, "initial scaffold", map[string]string{"README.md": "# api\n"})
			if out, err := wt.Push("main"); err != nil {
				t.Fatalf("clean push of main refused: %v\n%s", err, out)
			}
			branch := strings.ReplaceAll(v.branch, "%s", v.secret.Raw)
			wt.Git(t, "checkout", "--quiet", "-b", branch)
			head := wt.CommitAs(t, strings.ReplaceAll(v.author, "%s", v.secret.Raw), "tweak settings", v.files)
			out, pushErr := wt.Push(branch)
			// Only the gateway's own text ("remote:" lines): the git client
			// also echoes the branch name the developer typed.
			for _, l := range fb.find("git push output (remote: lines)", grepLines(out, "remote:")) {
				t.Errorf("LEAK: %s", l)
			}
			// Held, not released: git rejects the push and nothing reaches
			// upstream under that name (nor does anything under any other).
			if pushErr == nil {
				t.Errorf("push of %s was accepted; it must be held", branch)
			}
			if got := f.UpstreamRev("refs/heads/" + branch); got != "" {
				t.Errorf("upstream has refs/heads/%s = %s; a held push must not reach upstream", branch, got)
			}

			s := f.Login(t)
			// allowWithheld is false: the guard must never have to fire.
			c := &collector{t: t, s: s, fb: fb}
			get := func(label, path string) *Response {
				r := c.do(label, Request{Method: "GET", Path: path}, http.StatusOK)
				t.Logf("%-26s -> %d withheld=%v shows-masked-form=%v", label, r.Status, isWithheld(r),
					strings.Contains(string(r.Body), v.secret.Masked))
				return r
			}
			hr := get("GET /api/holds", "/api/holds")
			holds := decode[holdsList](t, hr).Holds
			wantRef := "refs/heads/" + strings.ReplaceAll(v.branch, "%s", v.secret.Masked)
			var row *holdRow
			for i := range holds {
				if holds[i].Ref == wantRef {
					row = &holds[i]
				}
			}
			if row == nil {
				t.Fatalf("holds list has no row with the masked ref %q; rows: %+v", wantRef, holds)
			}

			dr := get("GET /api/holds/<id>", "/api/holds/"+row.ID)
			d := decode[holdDetailJSON](t, dr)
			if d.Ref != wantRef {
				t.Errorf("hold detail ref = %q, want the masked %q", d.Ref, wantRef)
			}
			if d.State != "pending" {
				t.Errorf("hold state = %q, want pending", d.State)
			}
			wantLoc, wantCommitAuthor := "ref name", ""
			if v.author != "" {
				wantLoc, wantCommitAuthor = "author of commit", v.secret.Masked
			}
			var hit *findingJSON
			for i := range d.Findings {
				if strings.HasPrefix(d.Findings[i].Location, wantLoc) && d.Findings[i].RuleID == v.secret.Rule {
					hit = &d.Findings[i]
				}
			}
			if hit == nil {
				t.Errorf("no %q finding for rule %s in the hold detail: %+v", wantLoc, v.secret.Rule, d.Findings)
			} else if !strings.Contains(hit.Summary, v.secret.Masked) {
				t.Errorf("finding summary %q does not show the masked value %q", hit.Summary, v.secret.Masked)
			}
			if wantCommitAuthor != "" {
				var found bool
				for _, cm := range d.Commits {
					if cm.SHA == head {
						found = true
						if cm.Author != wantCommitAuthor {
							t.Errorf("commit author = %q, want the masked %q", cm.Author, wantCommitAuthor)
						}
						if cm.SubjectWithheld || cm.Subject == nil {
							t.Errorf("an author finding must not withhold the subject: %+v", cm)
						}
					}
				}
				if !found {
					t.Errorf("hold detail lists no commit %s: %+v", head, d.Commits)
				}
			}
			get("GET /dashboard/holds/<id>", "/dashboard/holds/"+row.ID)
			ar := get("GET /api/audit", "/api/audit?per_page=50")
			var sawHeld bool
			for _, e := range decode[auditPage](t, ar).Entries {
				if e.Ref == wantRef && e.Verdict == "hold" {
					sawHeld = true
				}
			}
			if !sawHeld {
				t.Errorf("audit has no hold entry with the masked ref %q: %s", wantRef, ar.Body)
			}
			get("GET /api/overview", "/api/overview")
			get("GET /dashboard/", "/dashboard/")

			checkOutputs(t, f, fb, false)
			if g := grepLines(f.Logs(), "response withheld"); g != "" {
				t.Errorf("the response guard fired:\n%s", g)
			}
		})
	}
}

// TestRefAndAuthorSecretsBlockedByDefaultPolicy: under the built-in default
// policy (no policy file) a secret in the branch name or the author is a
// finding like any other, so the push is BLOCKED, never forwarded, and the
// audit log records the masked ref only.
func TestRefAndAuthorSecretsBlockedByDefaultPolicy(t *testing.T) {
	for _, v := range []struct {
		name, branch, author string
		secret               secretSpec
	}{
		{"author-name", "adv-author", "%s", corpusSpec(t, "github-token-gho")},
		{"branch-name", "release/%s", "", corpusSpec(t, "aws-key-in-terraform")},
	} {
		t.Run(v.name, func(t *testing.T) {
			f := newServeFixtureWithPolicy(t, "")
			wt := f.NewWorkTree(t)
			fb := forbidden{specs: []secretSpec{v.secret}, tokens: map[string]string{
				"review-token": f.ReviewToken, "push-token": f.PushToken}}
			f.Plant(v.secret.Raw)

			wt.Commit(t, "initial scaffold", map[string]string{"README.md": "# api\n"})
			if out, err := wt.Push("main"); err != nil {
				t.Fatalf("clean push of main refused: %v\n%s", err, out)
			}
			branch := strings.ReplaceAll(v.branch, "%s", v.secret.Raw)
			wt.Git(t, "checkout", "--quiet", "-b", branch)
			wt.CommitAs(t, strings.ReplaceAll(v.author, "%s", v.secret.Raw), "tweak settings",
				map[string]string{"docs/notes.txt": "nothing to see\n"})
			out, err := wt.Push(branch)
			remote := grepLines(out, "remote:")
			for _, l := range fb.find("git push output (remote: lines)", remote) {
				t.Errorf("LEAK: %s", l)
			}
			if err == nil {
				t.Fatalf("push was accepted under the default policy; it must be blocked\n%s", out)
			}
			if !strings.Contains(remote, "BLOCKED") {
				t.Errorf("gateway output does not say BLOCKED:\n%s", remote)
			}
			if got := f.UpstreamRev("refs/heads/" + branch); got != "" {
				t.Errorf("upstream has the blocked branch at %s", got)
			}

			s := f.Login(t)
			c := &collector{t: t, s: s, fb: fb}
			ar := c.do("GET /api/audit", Request{Method: "GET", Path: "/api/audit?per_page=50"}, http.StatusOK)
			wantRef := "refs/heads/" + strings.ReplaceAll(v.branch, "%s", v.secret.Masked)
			var sawBlock bool
			for _, e := range decode[auditPage](t, ar).Entries {
				if e.Verdict == "block" && e.Ref == wantRef {
					sawBlock = true
				}
			}
			if !sawBlock {
				t.Errorf("audit has no block entry with ref %q: %s", wantRef, ar.Body)
			}
			c.do("GET /dashboard/", Request{Method: "GET", Path: "/dashboard/"}, http.StatusOK)
			checkOutputs(t, f, fb, false)
		})
	}
}
