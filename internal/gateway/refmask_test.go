package gateway

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/audit"
	"github.com/BibekTripathy/SecOpsPipeline/internal/auth"
	"github.com/BibekTripathy/SecOpsPipeline/internal/config"
	"github.com/BibekTripathy/SecOpsPipeline/internal/finding"
	"github.com/BibekTripathy/SecOpsPipeline/internal/hook"
	"github.com/BibekTripathy/SecOpsPipeline/internal/policy"
	"github.com/BibekTripathy/SecOpsPipeline/internal/quarantine"
	"github.com/BibekTripathy/SecOpsPipeline/internal/scanner"
	"github.com/BibekTripathy/SecOpsPipeline/internal/scanner/secrets"
)

// A fake credential of the AWS access key id shape. It is a public example.
const (
	refSecret = "AKIAIOSFODNN7EXAMPLE"
	refRaw    = "refs/heads/release/" + refSecret
	refMasked = "refs/heads/release/AKIA************MPLE"
)

func TestDisplayHelpersMaskCredentials(t *testing.T) {
	if got := DisplayRef(refRaw); got != refMasked {
		t.Errorf("DisplayRef = %q, want %q", got, refMasked)
	}
	if got := DisplayRef("refs/heads/main"); got != "refs/heads/main" {
		t.Errorf("DisplayRef changed an ordinary ref: %q", got)
	}
	if got := DisplayAuthor("dev " + refSecret); strings.Contains(got, refSecret) {
		t.Errorf("DisplayAuthor kept the secret: %q", got)
	}
	err := errors.New("forward " + refRaw + " to upstream: exit status 1")
	if got := DisplayError(err); strings.Contains(got, refSecret) || !strings.Contains(got, "AKIA************MPLE") {
		t.Errorf("DisplayError = %q", got)
	}
	if DisplayError(nil) != "" {
		t.Error("DisplayError(nil) should be empty")
	}
}

func TestFindingLocationForMetadataFindings(t *testing.T) {
	sha := "0123456789abcdef0123456789abcdef01234567"
	tests := []struct {
		name string
		f    finding.Finding
		want string
	}{
		{"ref", finding.Finding{File: "ref:" + refMasked}, "ref name"},
		{"author", finding.Finding{File: "author:" + sha, Commit: sha}, "author of commit 01234567"},
		{"committer", finding.Finding{File: "committer:" + sha, Commit: sha}, "committer of commit 01234567"},
		{"tagger", finding.Finding{File: "tagger:" + sha, Commit: sha}, "tagger of tag 01234567"},
		{"tag message", finding.Finding{File: "tag:" + sha, Commit: sha}, "message of tag 01234567"},
	}
	for _, tc := range tests {
		if got := FindingLocation(tc.f); got != tc.want {
			t.Errorf("%s: FindingLocation = %q, want %q", tc.name, got, tc.want)
		}
	}
	if got := FindingLocation(finding.Finding{File: "reference.go", Line: 3}); got != "reference.go:3" {
		t.Errorf("a file whose name starts with ref = %q", got)
	}
}

func TestRenderOfMetadataFindingsIsMaskedAndClear(t *testing.T) {
	sha := strings.Repeat("ab", 20)
	fs := []finding.Finding{
		{RuleID: "aws-access-key-id", Severity: finding.SeverityHigh, Message: "AWS access key id in ref name",
			File: "ref:" + refMasked, Redacted: secrets.Redact(refSecret)},
		{RuleID: "aws-access-key-id", Severity: finding.SeverityHigh, Message: "AWS access key id in commit author",
			File: "author:" + sha, Commit: sha, Redacted: secrets.Redact(refSecret)},
	}
	out := Render("acme/api", "p1", fs, policy.Decision{Verdict: policy.Hold})
	for _, want := range []string{"ref name", "author of commit abababab", "AKIA************MPLE"} {
		if !strings.Contains(out, want) {
			t.Errorf("render missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, refSecret) {
		t.Errorf("render shows the raw secret:\n%s", out)
	}
}

// decideRepo is a bare repo with a real commit pushed to main, plus a second
// commit to push as a new ref.
func decideRepo(t *testing.T) (repo, head string) {
	t.Helper()
	dir := t.TempDir()
	repo = filepath.Join(dir, "repo.git")
	gitRun(t, dir, "init", "--bare", "--quiet", repo)
	work := filepath.Join(dir, "work")
	gitRun(t, dir, "init", "--quiet", work)
	gitRun(t, work, "config", "user.email", "dev@example.com")
	gitRun(t, work, "config", "user.name", "Dev")
	if err := os.WriteFile(filepath.Join(work, "a.txt"), []byte("hi\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	gitRun(t, work, "add", ".")
	gitRun(t, work, "commit", "--quiet", "-m", "c")
	gitRun(t, work, "push", "--quiet", repo, "HEAD:refs/heads/main")
	if err := os.WriteFile(filepath.Join(work, "a.txt"), []byte("hi again\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	gitRun(t, work, "commit", "--quiet", "-am", "c2")
	gitRun(t, work, "push", "--quiet", repo, "HEAD:refs/heads/staging") // objects present, as in the hook
	head = gitRun(t, work, "rev-parse", "HEAD")
	gitRun(t, repo, "update-ref", "-d", "refs/heads/staging")
	return repo, head
}

// decide runs the real gateway Decide with the real secrets scanner for a
// push of head to ref, under pol, and returns the response and the audit.
func decide(t *testing.T, pol *policy.Policy, ref string) (hook.Response, []audit.Entry, string) {
	t.Helper()
	repo, head := decideRepo(t)
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.jsonl")
	log, err := audit.Open(logPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { log.Close() })

	var logs bytes.Buffer
	g := New(&Gateway{
		Config:   &config.Config{DataDir: dir},
		Policies: policy.NewSet(pol),
		Scanners: scanner.NewRegistry(NewSecretsScanner(nil)),
		Audit:    log,
		Log:      slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
	})
	g.register(&quarantine.Push{ID: "p1", Repo: "acme/api", Path: repo}, auth.Identity{})
	resp := g.Decide(context.Background(), hook.Request{
		PushID:  "p1",
		Updates: []hook.RefUpdate{{Ref: ref, OldRev: strings.Repeat("0", 40), NewRev: head}},
	})
	if strings.Contains(logs.String(), refSecret) {
		t.Errorf("logs contain the raw ref secret:\n%s", logs.String())
	}
	return resp, readAudit(t, logPath), logPath
}

func TestDecideTreatsASecretInTheRefNameAsAFinding(t *testing.T) {
	hold := &policy.Policy{Version: 1, Default: policy.Release, FailClosed: true,
		Rules: []policy.Rule{{Name: "hold-secrets", Scanner: "secrets", Action: policy.Hold}}}
	release := &policy.Policy{Version: 1, Default: policy.Release, FailClosed: true}

	cases := []struct {
		name    string
		pol     *policy.Policy
		verdict policy.Verdict
	}{
		{"held", hold, policy.Hold},
		{"blocked by the default policy", policy.Default(), policy.Block},
		{"released by a policy that ignores secrets", release, policy.Release},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp, entries, logPath := decide(t, tc.pol, refRaw)
			if resp.Verdict != tc.verdict {
				t.Fatalf("verdict = %q (err %q), want %q", resp.Verdict, resp.Err, tc.verdict)
			}
			if len(entries) != 1 {
				t.Fatalf("got %d audit entries: %+v", len(entries), entries)
			}
			if entries[0].Ref != refMasked {
				t.Errorf("audit ref = %q, want the masked %q", entries[0].Ref, refMasked)
			}
			if entries[0].FindingCount == 0 {
				t.Error("the ref name produced no finding")
			}
			raw, _ := os.ReadFile(logPath)
			if strings.Contains(string(raw), refSecret) {
				t.Errorf("audit file contains the raw secret: %s", raw)
			}
			// The terminal text is masked and points at the ref.
			if strings.Contains(resp.Message, refSecret) {
				t.Errorf("terminal output contains the raw secret:\n%s", resp.Message)
			}
			for _, want := range []string{"ref name", "AKIA************MPLE"} {
				if !strings.Contains(resp.Message, want) {
					t.Errorf("terminal output missing %q:\n%s", want, resp.Message)
				}
			}
		})
	}
}

func TestDecideAuditRefOfACleanPushIsUnchanged(t *testing.T) {
	_, entries, _ := decide(t, policy.Default(), "refs/heads/feature/login")
	if len(entries) != 1 || entries[0].Ref != "refs/heads/feature/login" {
		t.Errorf("entries = %+v", entries)
	}
}

// Forwarding needs the raw ref; only what is recorded is masked.
func TestForwardedAuditRefIsMaskedButUpstreamGetsTheRealRef(t *testing.T) {
	p := &fakePusher{}
	p.fail(refRaw+"-bad", errors.New("rejected: "+refRaw+"-bad is protected"))
	g, db, logPath := newForwardGateway(t, p)
	var logs bytes.Buffer
	g.Log = slog.New(slog.NewTextHandler(&logs, nil))

	push := &quarantine.Push{ID: "p1", Repo: "acme/api", Path: t.TempDir()}
	g.release(context.Background(), push, "acme/api", forwardState(refRaw, refRaw+"-bad"))

	if got := p.pushedRefs(); len(got) != 1 || got[0] != refRaw {
		t.Fatalf("upstream was pushed %v, want the raw ref %q", got, refRaw)
	}
	entries := readAudit(t, logPath)
	if len(entries) != 2 {
		t.Fatalf("got %d audit entries: %+v", len(entries), entries)
	}
	if e := entries[0]; e.Verdict != "forwarded" || e.Ref != refMasked {
		t.Errorf("forwarded entry = %+v, want ref %q", e, refMasked)
	}
	if e := entries[1]; e.Verdict != "forward_failed" || e.Ref != refMasked+"-bad" {
		t.Errorf("failed entry = %+v, want ref %q", e, refMasked+"-bad")
	}
	raw, _ := os.ReadFile(logPath)
	if strings.Contains(string(raw), refSecret) {
		t.Errorf("audit file contains the raw secret: %s", raw)
	}
	if strings.Contains(logs.String(), refSecret) {
		t.Errorf("logs contain the raw secret:\n%s", logs.String())
	}
	row, err := db.ForwardByID(context.Background(), "p1")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(row.LastError, refSecret) {
		t.Errorf("stored last error contains the raw secret: %q", row.LastError)
	}
	// The stored ref is raw: a retry must push the real name.
	if len(row.Refs) != 2 || row.Refs[0].Ref != refRaw {
		t.Errorf("stored refs = %+v, want the raw ref kept", row.Refs)
	}
}

func TestApprovedSecretNamedRefIsForwardedRawAndAuditedMasked(t *testing.T) {
	e := newReviewEnv(t)
	h := e.hold
	h.ID, h.Ref = "p2", refRaw
	if err := e.db.CreateHeldPush(context.Background(), h); err != nil {
		t.Fatal(err)
	}
	e.hold = h
	res, err := e.r.Approve(context.Background(), "p2", e.who, "cli", "reviewed")
	if err != nil {
		t.Fatal(err)
	}
	if !res.Forwarded() {
		t.Fatalf("result = %+v, want forwarded", res)
	}
	if !e.pushedUpstream() {
		t.Error("the approved push did not reach upstream under its real ref name")
	}
	entries := e.entries(t)
	if len(entries) < 2 {
		t.Fatalf("entries = %+v", entries)
	}
	for _, en := range entries {
		if en.Ref != refMasked {
			t.Errorf("%s entry ref = %q, want %q", en.Verdict, en.Ref, refMasked)
		}
	}
	raw, _ := os.ReadFile(e.auditPath)
	if strings.Contains(string(raw), refSecret) {
		t.Errorf("audit file contains the raw secret: %s", raw)
	}
}

func TestRejectedAndExpiredAuditRefIsMasked(t *testing.T) {
	for _, how := range []string{"reject", "expire"} {
		t.Run(how, func(t *testing.T) {
			e := newReviewEnv(t)
			h := e.hold
			h.ID, h.Ref = "p3", refRaw
			if err := e.db.CreateHeldPush(context.Background(), h); err != nil {
				t.Fatal(err)
			}
			var err error
			if how == "reject" {
				err = e.r.Reject(context.Background(), "p3", e.who, "cli", "no")
			} else {
				_, err = e.r.Expire(context.Background(), time.Hour)
			}
			if err != nil {
				t.Fatal(err)
			}
			var saw bool
			for _, en := range e.entries(t) {
				if en.PushID == "p3" {
					saw = true
					if en.Ref != refMasked {
						t.Errorf("%s entry ref = %q, want %q", en.Verdict, en.Ref, refMasked)
					}
				}
			}
			if !saw {
				t.Error("no audit entry for the decision")
			}
		})
	}
}

// A deletion push is still rejected by Decide as before (describe cannot list
// commits for an all-zero revision; deletion support is a separate gap). The
// rejection path must not leak the raw ref in the error, the logs or audit.
func TestDeletionPushIsRejectedWithoutLeakingTheRef(t *testing.T) {
	repo, head := decideRepo(t)
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.jsonl")
	log, err := audit.Open(logPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { log.Close() })
	var logs bytes.Buffer
	g := New(&Gateway{
		Config:   &config.Config{DataDir: dir},
		Policies: policy.NewSet(policy.Default()),
		Scanners: scanner.NewRegistry(NewSecretsScanner(nil)),
		Audit:    log,
		Log:      slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
	})
	g.register(&quarantine.Push{ID: "p1", Repo: "acme/api", Path: repo}, auth.Identity{})
	resp := g.Decide(context.Background(), hook.Request{PushID: "p1", Updates: []hook.RefUpdate{
		{Ref: refRaw, OldRev: head, NewRev: strings.Repeat("0", 40)}}})

	if resp.Err == "" || resp.Accept() {
		t.Fatalf("a deletion push must still be rejected: %+v", resp)
	}
	raw, _ := os.ReadFile(logPath)
	for name, text := range map[string]string{"error": resp.Err, "message": resp.Message, "logs": logs.String(), "audit": string(raw)} {
		if strings.Contains(text, refSecret) {
			t.Errorf("rejection path leaks the raw ref in %s: %s", name, text)
		}
	}
}
