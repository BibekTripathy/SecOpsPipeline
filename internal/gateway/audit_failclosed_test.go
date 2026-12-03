package gateway

import (
	"context"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BibekTripathy/SecOpsPipeline/internal/audit"
	"github.com/BibekTripathy/SecOpsPipeline/internal/auth"
	"github.com/BibekTripathy/SecOpsPipeline/internal/config"
	"github.com/BibekTripathy/SecOpsPipeline/internal/finding"
	"github.com/BibekTripathy/SecOpsPipeline/internal/hook"
	"github.com/BibekTripathy/SecOpsPipeline/internal/policy"
	"github.com/BibekTripathy/SecOpsPipeline/internal/quarantine"
	"github.com/BibekTripathy/SecOpsPipeline/internal/scanner"
)

// fixedScanner always reports the same findings.
type fixedScanner struct{ fs []finding.Finding }

func (fixedScanner) Name() string { return "fixed" }
func (s fixedScanner) Scan(context.Context, *scanner.Target) ([]finding.Finding, error) {
	return s.fs, nil
}

func gitRun(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-c", "commit.gpgsign=false", "-C", dir}, args...)...)
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com",
		"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// A push whose audit entry cannot be written must be rejected with an error
// and must not be marked decided (which is what lets Receive forward it),
// for every verdict.
func TestDecideFailsClosedWhenAuditWriteFails(t *testing.T) {
	zero := strings.Repeat("0", 40)
	cases := []struct {
		name     string
		verdict  policy.Verdict
		findings []finding.Finding
	}{
		{"release", policy.Release, nil},
		{"hold", policy.Hold, []finding.Finding{{RuleID: "r", Scanner: "fixed", Severity: finding.SeverityLow}}},
		{"block", policy.Block, []finding.Finding{{RuleID: "r", Scanner: "fixed", Severity: finding.SeverityLow}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			repo := filepath.Join(dir, "repo.git")
			gitRun(t, dir, "init", "--bare", repo)
			work := filepath.Join(dir, "work")
			gitRun(t, dir, "init", work)
			if err := os.WriteFile(filepath.Join(work, "a.txt"), []byte("hi\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			gitRun(t, work, "add", ".")
			gitRun(t, work, "commit", "-m", "c")
			gitRun(t, work, "push", repo, "HEAD:refs/heads/main")
			head := gitRun(t, work, "rev-parse", "HEAD")

			log, err := audit.Open(filepath.Join(dir, "audit.jsonl"))
			if err != nil {
				t.Fatal(err)
			}
			if err := log.Close(); err != nil { // closed file: Append must fail
				t.Fatal(err)
			}

			pol := &policy.Policy{Version: 1, Default: tc.verdict, FailClosed: true}
			cfg := &config.Config{}
			g := New(&Gateway{
				Config:   cfg,
				Policies: policy.NewSet(pol),
				Scanners: scanner.NewRegistry(fixedScanner{tc.findings}),
				Audit:    log,
				Log:      slog.New(slog.NewTextHandler(io.Discard, nil)),
			})
			p := &quarantine.Push{ID: "p1", Repo: "acme/api", Path: repo}
			g.register(p, auth.Identity{})

			resp := g.Decide(context.Background(), hook.Request{
				PushID:  "p1",
				Updates: []hook.RefUpdate{{Ref: "refs/heads/main", OldRev: zero, NewRev: head}},
			})

			if resp.Err == "" {
				t.Fatalf("Decide returned no error; resp = %+v", resp)
			}
			if !strings.Contains(resp.Err, "audit log unavailable") {
				t.Errorf("Err = %q, want it to mention the audit log", resp.Err)
			}
			if resp.Accept() {
				t.Errorf("push was accepted despite audit failure")
			}
			if st := g.lookup("p1"); st == nil || st.decided {
				t.Errorf("push was marked decided; Receive would forward or park it")
			}
		})
	}
}
