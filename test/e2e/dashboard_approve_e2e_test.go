package e2e

// End-to-end: a real push is held, a reviewer decides it over HTTP only
// (cookie + CSRF, as the SPA does), and the outcome is checked in three
// independent places: the real upstream repository, the audit log, and the
// real `gateway audit -verify` CLI.

import (
	"context"
	"fmt"
	"net/http"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/audit"
)

const daWait = 15 * time.Second

type daStatus struct {
	Status string `json:"status"`
}

type daAuditEntry struct {
	PushID  string   `json:"push_id"`
	Actor   string   `json:"actor"`
	Verdict string   `json:"verdict"`
	Reasons []string `json:"reasons"`
}

type daAuditPage struct {
	Verification struct {
		OK      bool    `json:"ok"`
		Entries int     `json:"entries"`
		Error   *string `json:"error"`
	} `json:"verification"`
	Total   int            `json:"total"`
	Entries []daAuditEntry `json:"entries"` // newest first
}

// daHold is a held push produced through the gateway.
type daHold struct {
	Ref string
	Sha string
	ID  string
}

// daSeed pushes a clean commit to main through the gateway and waits for it.
func daSeed(t *testing.T, f *ServeFixture, wt *WorkTree) string {
	t.Helper()
	seed := wt.Commit(t, "initial scaffold", map[string]string{"README.md": "# api\n"})
	if out, err := wt.Push("main"); err != nil {
		t.Fatalf("clean push of main was refused: %v\n%s", err, out)
	}
	f.WaitUpstreamRev(t, "refs/heads/main", seed, daWait)
	return seed
}

// daPendingIDs returns pending hold ids by ref, as /api/holds shows them.
func daPendingIDs(t *testing.T, s *Session) map[string]holdRow {
	t.Helper()
	r := s.Send(t, Request{Method: "GET", Path: "/api/holds"})
	if r.Status != http.StatusOK {
		t.Fatalf("GET /api/holds: %d %s", r.Status, r.Body)
	}
	out := map[string]holdRow{}
	for _, h := range decode[holdsList](t, r).Holds {
		out[strings.TrimPrefix(h.Ref, "refs/heads/")] = h
	}
	return out
}

func daAudit(t *testing.T, s *Session) daAuditPage {
	t.Helper()
	r := s.Send(t, Request{Method: "GET", Path: "/api/audit?per_page=200"})
	if r.Status != http.StatusOK {
		t.Fatalf("GET /api/audit: %d %s", r.Status, r.Body)
	}
	return decode[daAuditPage](t, r)
}

// daEntries returns the entries of one push, oldest first.
func daEntries(p daAuditPage, pushID string) []daAuditEntry {
	var out []daAuditEntry
	for i := len(p.Entries) - 1; i >= 0; i-- {
		if p.Entries[i].PushID == pushID {
			out = append(out, p.Entries[i])
		}
	}
	return out
}

func daVerdicts(es []daAuditEntry) []string {
	var v []string
	for _, e := range es {
		v = append(v, e.Verdict)
	}
	return v
}

// daCLIVerify runs the real `gateway audit -verify` against the fixture's
// config and returns its stdout. It fails the test on a non-zero exit.
func daCLIVerify(t *testing.T, f *ServeFixture) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, f.Binary, "audit", "-verify", "-config", f.ConfigPath).CombinedOutput()
	if err != nil {
		t.Fatalf("gateway audit -verify failed: %v\n%s", err, out)
	}
	return string(out)
}

var daVerifiedCount = regexp.MustCompile(`(\d+) entries verified`)

// daVerifyChain checks the chain three ways and that they agree on the count.
func daVerifyChain(t *testing.T, f *ServeFixture, s *Session) int {
	t.Helper()
	out := daCLIVerify(t, f)
	m := daVerifiedCount.FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("unexpected `audit -verify` output: %q", out)
	}
	n, err := audit.Verify(f.AuditPath())
	if err != nil {
		t.Fatalf("audit.Verify: %v after %d entries", err, n)
	}
	if m[1] != fmt.Sprint(n) {
		t.Fatalf("CLI verified %s entries, audit.Verify %d", m[1], n)
	}
	page := daAudit(t, s)
	if !page.Verification.OK || page.Verification.Error != nil {
		t.Fatalf("/api/audit verification not ok: %+v", page.Verification)
	}
	if page.Verification.Entries != n || page.Total != n {
		t.Fatalf("/api/audit entries=%d total=%d, want %d", page.Verification.Entries, page.Total, n)
	}
	return n
}

func daDecide(t *testing.T, s *Session, id, action, note string) *Response {
	t.Helper()
	return s.Send(t, Request{Method: "POST", Path: "/api/holds/" + id + "/" + action, JSON: map[string]string{"note": note}})
}

// daPoll polls (bounded) until the condition holds, failing at the deadline.
func daPoll(t *testing.T, what string, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out after %v waiting for %s", timeout, what)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestDashboardApprovalReachesUpstream(t *testing.T) {
	start := time.Now()
	f := newServeFixture(t)
	wt := f.NewWorkTree(t)
	cMain := corpusCase(t, "aws-key-in-dotenv")
	cBranch := corpusCase(t, "github-token-ghp")
	f.Plant(cMain.Secret, cBranch.Secret)

	// 1. Seed, then two held pushes: an update of main and a new branch.
	seed := daSeed(t, f, wt)

	mainSha := wt.Commit(t, "add environment config", map[string]string{cMain.Path: cMain.Content})
	if out, err := wt.Push("main"); err == nil {
		t.Fatalf("update of main was not held:\n%s", out)
	} else if !strings.Contains(strings.ToLower(out), "held") && !strings.Contains(strings.ToLower(out), "hold") {
		t.Fatalf("push failed but the output does not mention a hold:\n%s", out)
	}
	wt.Git(t, "checkout", "--quiet", "-b", "feature/ship", seed)
	branchSha := wt.Commit(t, "add release script", map[string]string{cBranch.Path: cBranch.Content})
	if out, err := wt.Push("feature/ship"); err == nil {
		t.Fatalf("push of feature/ship was not held:\n%s", out)
	}

	if got := f.UpstreamRev("refs/heads/main"); got != seed {
		t.Fatalf("held update moved upstream main: %s, want %s", got, seed)
	}
	if got := f.UpstreamRev("refs/heads/feature/ship"); got != "" {
		t.Fatalf("held branch exists upstream: %s", got)
	}

	s := f.Login(t)
	holds := daPendingIDs(t, s)
	if len(holds) != 2 {
		t.Fatalf("want 2 pending holds, got %+v", holds)
	}
	hMain, hBranch := holds["main"], holds["feature/ship"]
	if hMain.ID == "" || hBranch.ID == "" {
		t.Fatalf("holds for main and feature/ship not both listed: %+v", holds)
	}
	if hMain.FindingCount < 1 || hBranch.FindingCount < 1 {
		t.Fatalf("holds without findings: %+v", holds)
	}
	ov := s.Send(t, Request{Method: "GET", Path: "/api/overview"})
	if ov.Status != http.StatusOK {
		t.Fatalf("overview: %d %s", ov.Status, ov.Body)
	}
	if v := decode[struct {
		Held        int `json:"held"`
		HeldPending int `json:"held_pending"`
	}](t, ov); v.Held < 2 || v.HeldPending != 2 {
		t.Fatalf("overview before decisions: held=%d held_pending=%d, want >=2 and 2", v.Held, v.HeldPending)
	}

	// 2. Approve main over HTTP.
	const note = "reviewed: test fixture, not a real key"
	r := daDecide(t, s, hMain.ID, "approve", note)
	if r.Status != http.StatusAccepted || decode[daStatus](t, r).Status != "queued" {
		t.Fatalf("approve main: %d %s, want 202 queued", r.Status, r.Body)
	}
	f.WaitUpstreamRev(t, "refs/heads/main", mainSha, daWait)
	if got := f.UpstreamRev("refs/heads/feature/ship"); got != "" {
		t.Fatalf("approving main released the other hold: feature/ship = %s", got)
	}
	// The branch is not released by the first approval, even after the forward landed.
	daPoll(t, "main's forwarded audit entry", daWait, func() bool {
		return len(daEntries(daAudit(t, s), hMain.ID)) == 3
	})
	if got := f.UpstreamRev("refs/heads/feature/ship"); got != "" {
		t.Fatalf("feature/ship reached upstream before its approval: %s", got)
	}

	r = daDecide(t, s, hBranch.ID, "approve", note)
	if r.Status != http.StatusAccepted || decode[daStatus](t, r).Status != "queued" {
		t.Fatalf("approve branch: %d %s, want 202 queued", r.Status, r.Body)
	}
	f.WaitUpstreamRev(t, "refs/heads/feature/ship", branchSha, daWait)
	daPoll(t, "branch forwarded audit entry", daWait, func() bool {
		return len(daEntries(daAudit(t, s), hBranch.ID)) == 3
	})

	// Second approve: no-op.
	before := daAudit(t, s).Total
	r = daDecide(t, s, hMain.ID, "approve", note)
	if r.Status != http.StatusOK || decode[daStatus](t, r).Status != "already_approved" {
		t.Fatalf("second approve: %d %s, want 200 already_approved", r.Status, r.Body)
	}
	if after := daAudit(t, s).Total; after != before {
		t.Fatalf("second approve changed the audit log: %d -> %d entries", before, after)
	}
	if got := f.UpstreamRev("refs/heads/main"); got != mainSha {
		t.Fatalf("upstream main changed after second approve: %s", got)
	}

	// 3. Audit: per push hold, approved, forwarded, in order, with attribution.
	page := daAudit(t, s)
	for _, h := range []struct {
		name string
		id   string
	}{{"main", hMain.ID}, {"feature/ship", hBranch.ID}} {
		es := daEntries(page, h.id)
		if got := strings.Join(daVerdicts(es), ","); got != "hold,approved,forwarded" {
			t.Fatalf("%s audit verdicts = %s, want hold,approved,forwarded", h.name, got)
		}
		ap := es[1]
		if ap.Actor != "bob" {
			t.Fatalf("%s approved actor = %q, want bob (the reviewer)", h.name, ap.Actor)
		}
		joined := strings.Join(ap.Reasons, "\n")
		if !strings.Contains(joined, "note: "+note) || !regexp.MustCompile(`via: dashboard token \S+`).MatchString(joined) {
			t.Fatalf("%s approved reasons = %q, want note and 'via: dashboard token <id>'", h.name, ap.Reasons)
		}
	}
	// seed (release, forwarded) + 2 x (hold, approved, forwarded)
	n := daVerifyChain(t, f, s)
	if n != 8 {
		t.Fatalf("audit has %d entries, want 8", n)
	}

	// 4. A later fetch sees both commits; the holds are no longer pending.
	clone := filepath.Join(f.Dir, "verify-clone")
	run(t, f.Dir, "git", "clone", "--quiet", f.UpstreamPath, clone)
	if got := strings.TrimSpace(run(t, clone, "git", "rev-parse", "origin/main")); got != mainSha {
		t.Fatalf("clone origin/main = %s, want %s", got, mainSha)
	}
	if got := strings.TrimSpace(run(t, clone, "git", "rev-parse", "origin/feature/ship")); got != branchSha {
		t.Fatalf("clone origin/feature/ship = %s, want %s", got, branchSha)
	}
	if left := daPendingIDs(t, s); len(left) != 0 {
		t.Fatalf("approved holds are still listed as pending: %+v", left)
	}
	ov = s.Send(t, Request{Method: "GET", Path: "/api/overview"})
	if v := decode[struct {
		Held        int `json:"held"`
		HeldPending int `json:"held_pending"`
	}](t, ov); v.Held < 2 || v.HeldPending != 0 {
		t.Fatalf("overview after decisions: held=%d held_pending=%d, want >=2 and 0", v.Held, v.HeldPending)
	}
	t.Logf("audit chain verified: %d entries; test took %v", n, time.Since(start).Round(time.Millisecond))
}

func TestDashboardRejectNeverReachesUpstream(t *testing.T) {
	f := newServeFixture(t)
	wt := f.NewWorkTree(t)
	c := corpusCase(t, "aws-key-in-dotenv")
	f.Plant(c.Secret)

	seed := daSeed(t, f, wt)
	heldSha := wt.Commit(t, "add environment config", map[string]string{c.Path: c.Content})
	if out, err := wt.Push("main"); err == nil {
		t.Fatalf("update of main was not held:\n%s", out)
	}

	s := f.Login(t)
	h := daPendingIDs(t, s)["main"]
	if h.ID == "" {
		t.Fatal("hold for main not listed")
	}
	const note = "rejected: real credential, rotate it"
	r := daDecide(t, s, h.ID, "reject", note)
	if r.Status != http.StatusOK || decode[daStatus](t, r).Status != "rejected" {
		t.Fatalf("reject: %d %s, want 200 rejected", r.Status, r.Body)
	}

	// Bounded negative wait: the audit log must settle on [hold, rejected] and
	// upstream must stay on the seed for the whole window.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if got := f.UpstreamRev("refs/heads/main"); got != seed {
			t.Fatalf("rejected push moved upstream main to %s (pushed %s, seed %s)", got, heldSha, seed)
		}
		time.Sleep(100 * time.Millisecond)
	}

	es := daEntries(daAudit(t, s), h.ID)
	if got := strings.Join(daVerdicts(es), ","); got != "hold,rejected" {
		t.Fatalf("audit verdicts = %s, want hold,rejected", got)
	}
	if !strings.Contains(strings.Join(es[1].Reasons, "\n"), "note: "+note) || es[1].Actor != "bob" {
		t.Fatalf("rejected entry = %+v, want actor bob and the note", es[1])
	}
	if left := daPendingIDs(t, s); len(left) != 0 {
		t.Fatalf("rejected hold still pending: %+v", left)
	}
	daVerifyChain(t, f, s)
}
