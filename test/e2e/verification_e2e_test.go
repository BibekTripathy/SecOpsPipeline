package e2e

// TestCredentialVerificationE2E drives the real `gateway serve` binary with
// credential verification pointed at stub providers.
//
// ONE httptest server in this process plays GitHub (/gh/user), Slack
// (/slack/auth.test) and AWS STS (/sts/). It decides by the credential the
// request carries (Bearer token, or the access key id in the SigV4
// Credential= field): "live" succeeds, "revoked" is rejected the way the real
// provider rejects, "broken" answers 500. It counts requests per credential.
//
// Every scenario is pushed twice: through a gateway with verification ON
// (stubs configured) and through one with NO verify block. The second run is
// the baseline: it proves the default sends nothing and gives the severity
// and verdict each finding has without verification, which a revoked or
// broken credential must equal exactly (verification never relaxes anything).
//
// Policy for both: hold every secret, block verified ones.
//
// What must never appear anywhere except at the stub: any raw credential or
// any 8-character window of its hidden part (forbidden, from the dashboard
// redaction test). Checked in the git push output, the gateway process logs,
// the audit file, the SARIF reports under data_dir/reports and every
// dashboard API response fetched.
//
// Fake credentials are generated at run time from pieces: no
// credential-shaped literal exists in this file (GitHub push protection would
// reject the push). The generator mirrors internal/verify/testcred_test.go;
// _test helpers cannot be imported across packages.

import (
	"encoding/json"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/BibekTripathy/SecOpsPipeline/internal/scanner/secrets"
	"github.com/BibekTripathy/SecOpsPipeline/test/redteam"
)

const verificationPolicy = `version: 1
default: release
fail_closed: true
rules:
  - name: hold-secrets
    scanner: secrets
    action: hold
  - name: block-live-credentials
    scanner: secrets
    verification: [verified]
    action: block
`

// ---- run-time credential generator ----------------------------------------

const (
	vcDigits = "0123456789"
	vcUpNum  = vcDigits + "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	vcAlnum  = vcUpNum + "abcdefghijklmnopqrstuvwxyz"
)

func vcCred(seed uint64, prefix, alphabet string, n int) string {
	r := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))
	var b strings.Builder
	b.WriteString(prefix)
	for i := 0; i < n; i++ {
		b.WriteByte(alphabet[r.IntN(len(alphabet))])
	}
	return b.String()
}

func vcGitHub(seed uint64) string { return vcCred(seed, "gh"+"p_", vcAlnum, 36) }
func vcSlack(seed uint64) string {
	return vcCred(seed, "xo"+"xb-", vcDigits, 10) + "-" + vcCred(seed+1, "", vcDigits, 10) + "-" + vcCred(seed+2, "", vcAlnum, 24)
}
func vcAWSKeyID(seed uint64) string  { return vcCred(seed, "AK"+"IA", vcUpNum, 16) }
func vcAWSSecret(seed uint64) string { return vcCred(seed, "", vcAlnum, 40) }

// ---- stub providers ---------------------------------------------------------

type providerStub struct {
	srv *httptest.Server

	mu         sync.Mutex
	modes      map[string]string // credential -> live | revoked | broken
	counts     map[string]int    // credential -> requests seen
	total      int
	unexpected int // requests carrying a credential nobody registered
}

var sigV4Credential = regexp.MustCompile(`Credential=([^/,\s]+)/`)

func newProviderStub(t *testing.T) *providerStub {
	t.Helper()
	s := &providerStub{modes: map[string]string{}, counts: map[string]int{}}
	mux := http.NewServeMux()
	bearer := func(r *http.Request) string { return strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ") }

	mux.HandleFunc("/gh/user", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method", http.StatusMethodNotAllowed)
			return
		}
		switch s.hit(bearer(r)) {
		case "live":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"login":"octocat"}`))
		case "revoked":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"message":"Bad credentials"}`))
		default:
			http.Error(w, "boom", http.StatusInternalServerError)
		}
	})
	mux.HandleFunc("/slack/auth.test", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch s.hit(bearer(r)) {
		case "live":
			_, _ = w.Write([]byte(`{"ok":true,"team":"acme"}`))
		case "revoked":
			_, _ = w.Write([]byte(`{"ok":false,"error":"invalid_auth"}`))
		default:
			http.Error(w, "boom", http.StatusInternalServerError)
		}
	})
	mux.HandleFunc("/sts/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method", http.StatusMethodNotAllowed)
			return
		}
		cred := ""
		if m := sigV4Credential.FindStringSubmatch(r.Header.Get("Authorization")); m != nil {
			cred = m[1]
		}
		w.Header().Set("Content-Type", "text/xml")
		switch s.hit(cred) {
		case "live":
			_, _ = w.Write([]byte(`<GetCallerIdentityResponse><GetCallerIdentityResult><Arn>arn:aws:iam::123456789012:user/x</Arn></GetCallerIdentityResult></GetCallerIdentityResponse>`))
		case "revoked":
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`<ErrorResponse><Error><Type>Sender</Type><Code>InvalidClientTokenId</Code><Message>rejected</Message></Error></ErrorResponse>`))
		default:
			http.Error(w, "boom", http.StatusInternalServerError)
		}
	})
	s.srv = httptest.NewServer(mux) // listens on 127.0.0.1
	t.Cleanup(s.srv.Close)
	return s
}

// hit records a request for cred and returns its mode ("broken" if unknown).
func (s *providerStub) hit(cred string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.total++
	mode, ok := s.modes[cred]
	if !ok {
		s.unexpected++
		return "broken"
	}
	s.counts[cred]++
	return mode
}

func (s *providerStub) set(cred, mode string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.modes[cred] = mode
}

func (s *providerStub) count(cred string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.counts[cred]
}

func (s *providerStub) totals() (total, unexpected int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.total, s.unexpected
}

// verifyBlock is the `scan.verify` YAML pointing every provider at the stub.
func (s *providerStub) verifyBlock() string {
	u := s.srv.URL
	return "  verify:\n" +
		"    rate: 50\n" +
		"    burst: 50\n" +
		"    github: {enabled: true, api_url: \"" + u + "/gh\"}\n" +
		"    slack: {enabled: true, api_url: \"" + u + "/slack\"}\n" +
		"    aws: {enabled: true, sts_url: \"" + u + "/sts\", region: us-east-1}\n"
}

// ---- scenarios -----------------------------------------------------------------

// vcFinding is one finding a scenario must produce.
type vcFinding struct {
	Rule   string
	Secret string // the raw credential this finding is about (for the masked text)
}

type vcScenario struct {
	Name    string
	Branch  string
	Files   map[string]string
	Mode    string // stub behaviour for Counted
	Counted string // the credential the stub is asked about
	Finds   []vcFinding

	// Expected with verification ON.
	Verdict string // "BLOCKED" or "HELD"
	Status  string // verified | unverified | unknown
	Reason  string
	Suffix  string
}

const (
	suffixLive     = " (verified live)"
	suffixRejected = " (provider rejected it)"
	suffixUnsure   = " (verification inconclusive)"
)

func vcScenarios() []vcScenario {
	ghLive, ghRevoked, ghBroken := vcGitHub(101), vcGitHub(102), vcGitHub(103)
	slLive, slRevoked := vcSlack(201), vcSlack(301)
	awsID, awsSec := vcAWSKeyID(401), vcAWSSecret(402)
	awsRevID, awsRevSec := vcAWSKeyID(403), vcAWSSecret(404)

	return []vcScenario{
		{Name: "github live", Branch: "s-gh-live", Mode: "live", Counted: ghLive,
			Files:   map[string]string{"deploy/release.txt": "release token: " + ghLive + "\n"},
			Finds:   []vcFinding{{"github-token", ghLive}},
			Verdict: "BLOCKED", Status: "verified", Reason: "provider", Suffix: suffixLive},
		{Name: "github revoked", Branch: "s-gh-revoked", Mode: "revoked", Counted: ghRevoked,
			Files:   map[string]string{"deploy/release.txt": "release token: " + ghRevoked + "\n"},
			Finds:   []vcFinding{{"github-token", ghRevoked}},
			Verdict: "HELD", Status: "unverified", Reason: "provider", Suffix: suffixRejected},
		{Name: "github provider error", Branch: "s-gh-broken", Mode: "broken", Counted: ghBroken,
			Files:   map[string]string{"deploy/release.txt": "release token: " + ghBroken + "\n"},
			Finds:   []vcFinding{{"github-token", ghBroken}},
			Verdict: "HELD", Status: "unknown", Reason: "error", Suffix: suffixUnsure},
		{Name: "aws live pair", Branch: "s-aws-live", Mode: "live", Counted: awsID,
			Files:   map[string]string{"infra/aws.env": "AWS_ACCESS_KEY_ID=" + awsID + "\nAWS_SECRET_ACCESS_KEY=" + awsSec + "\n"},
			Finds:   []vcFinding{{"aws-access-key-id", awsID}, {"aws-secret-access-key", awsSec}},
			Verdict: "BLOCKED", Status: "verified", Reason: "provider", Suffix: suffixLive},
		{Name: "aws revoked pair", Branch: "s-aws-revoked", Mode: "revoked", Counted: awsRevID,
			Files:   map[string]string{"infra/aws.env": "AWS_ACCESS_KEY_ID=" + awsRevID + "\nAWS_SECRET_ACCESS_KEY=" + awsRevSec + "\n"},
			Finds:   []vcFinding{{"aws-access-key-id", awsRevID}, {"aws-secret-access-key", awsRevSec}},
			Verdict: "HELD", Status: "unverified", Reason: "provider", Suffix: suffixRejected},
		{Name: "slack live", Branch: "s-slack-live", Mode: "live", Counted: slLive,
			Files:   map[string]string{"bot/config.yaml": "slack:\n  bot_token: " + slLive + "\n"},
			Finds:   []vcFinding{{"slack-token", slLive}},
			Verdict: "BLOCKED", Status: "verified", Reason: "provider", Suffix: suffixLive},
		{Name: "slack revoked", Branch: "s-slack-revoked", Mode: "revoked", Counted: slRevoked,
			Files:   map[string]string{"bot/config.yaml": "slack:\n  bot_token: " + slRevoked + "\n"},
			Finds:   []vcFinding{{"slack-token", slRevoked}},
			Verdict: "HELD", Status: "unverified", Reason: "provider", Suffix: suffixRejected},
	}
}

// ---- reading what a push printed ---------------------------------------------------

type vcOutcome struct {
	Out      string
	Verdict  string // "BLOCKED", "HELD" or ""
	PushID   string
	Severity map[string]string // rule -> severity as printed
	Summary  map[string]string // rule -> summary line as printed
}

var pushIDLine = regexp.MustCompile(`(?m)^(?:remote:\s*)?\s+push\s+(\S+)\s*$`)

func parsePush(out string) vcOutcome {
	o := vcOutcome{Out: out, Severity: map[string]string{}, Summary: map[string]string{}}
	switch {
	case strings.Contains(out, "BLOCKED -> nothing was pushed"):
		o.Verdict = "BLOCKED"
	case strings.Contains(out, "HELD -> awaiting reviewer approval"):
		o.Verdict = "HELD"
	}
	if m := pushIDLine.FindStringSubmatch(out); m != nil {
		o.PushID = m[1]
	}
	lines := strings.Split(out, "\n")
	for i, ln := range lines {
		ln = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(ln), "remote:"))
		fs := strings.Fields(ln)
		if len(fs) < 3 || i+1 >= len(lines) {
			continue
		}
		switch fs[0] {
		case "critical", "high", "medium", "low", "info":
		default:
			continue
		}
		if _, dup := o.Severity[fs[1]]; dup {
			continue
		}
		o.Severity[fs[1]] = fs[0]
		o.Summary[fs[1]] = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(lines[i+1]), "remote:"))
	}
	return o
}

// ---- helpers ----------------------------------------------------------------------

func vcWorkTree(t *testing.T, f *ServeFixture) *WorkTree {
	t.Helper()
	wt := f.NewWorkTree(t)
	wt.Commit(t, "initial scaffold", map[string]string{"README.md": "# api\n"})
	if out, err := wt.Push("main"); err != nil {
		t.Fatalf("clean push of main was refused: %v\n%s", err, out)
	}
	return wt
}

// vcPush commits the scenario's files on a branch cut from main and pushes it.
func vcPush(t *testing.T, wt *WorkTree, sc vcScenario) vcOutcome {
	t.Helper()
	wt.Git(t, "checkout", "--quiet", "-B", sc.Branch, "main")
	wt.Commit(t, "add "+sc.Branch, sc.Files)
	out, err := wt.Push(sc.Branch)
	if err == nil {
		t.Fatalf("%s: push was not refused:\n%s", sc.Name, out)
	}
	return parsePush(out)
}

func vcForbidden(t *testing.T, f *ServeFixture, scs []vcScenario) forbidden {
	t.Helper()
	var specs []secretSpec
	for _, sc := range scs {
		for _, fd := range sc.Finds {
			specs = append(specs, newSecretSpec(t, redteam.Case{Name: sc.Name + "/" + fd.Rule, Secret: fd.Secret, WantRule: fd.Rule}))
			f.Plant(fd.Secret)
		}
	}
	return forbidden{specs: specs, tokens: map[string]string{"review-token": f.ReviewToken, "push-token": f.PushToken}}
}

type vcReport struct {
	Runs []struct {
		Results []struct {
			RuleID     string            `json:"ruleId"`
			Properties map[string]string `json:"properties"`
		} `json:"results"`
	} `json:"runs"`
}

func vcReadReport(t *testing.T, f *ServeFixture, pushID string) vcReport {
	t.Helper()
	path := filepath.Join(f.DataDir, "reports", pushID+".sarif.json")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("SARIF report for push %s: %v", pushID, err)
	}
	var r vcReport
	if err := json.Unmarshal(b, &r); err != nil {
		t.Fatalf("decode SARIF report: %v", err)
	}
	return r
}

func (r vcReport) props(rule string) map[string]string {
	for _, run := range r.Runs {
		for _, res := range run.Results {
			if res.RuleID == rule {
				return res.Properties
			}
		}
	}
	return nil
}

// vcCheckReports scans every SARIF report under data_dir/reports for leaks.
func vcCheckReports(t *testing.T, f *ServeFixture, fb forbidden) int {
	t.Helper()
	files, _ := filepath.Glob(filepath.Join(f.DataDir, "reports", "*.sarif.json"))
	for _, p := range files {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("read report: %v", err)
		}
		for _, l := range fb.find("SARIF report "+filepath.Base(p), string(b)) {
			t.Errorf("LEAK: %s", l)
		}
	}
	return len(files)
}

type vcHoldFinding struct {
	RuleID             string `json:"rule_id"`
	Severity           string `json:"severity"`
	Summary            string `json:"summary"`
	Verification       string `json:"verification"`
	VerificationReason string `json:"verification_reason"`
}

// vcHoldFindings returns the findings of the pending hold for ref, fetched
// through the dashboard API with the leak-checking collector.
func vcHoldFindings(t *testing.T, c *collector, ref string) []vcHoldFinding {
	t.Helper()
	list := decode[holdsList](t, c.do("GET /api/holds", Request{Method: "GET", Path: "/api/holds"}, 200))
	for _, h := range list.Holds {
		if h.Ref != ref {
			continue
		}
		r := c.do("GET /api/holds/"+h.ID, Request{Method: "GET", Path: "/api/holds/" + h.ID}, 200)
		return decode[struct {
			Findings []vcHoldFinding `json:"findings"`
		}](t, r).Findings
	}
	t.Fatalf("no pending hold for %s in %+v", ref, list.Holds)
	return nil
}

func assertNoSuffix(t *testing.T, label, summary string) {
	t.Helper()
	for _, sfx := range []string{suffixLive, suffixRejected, suffixUnsure} {
		if strings.Contains(summary, sfx) {
			t.Errorf("%s: summary %q carries %q", label, summary, sfx)
		}
	}
}

// ---- the test ------------------------------------------------------------------------

func TestCredentialVerificationE2E(t *testing.T) {
	scs := vcScenarios()
	stub := newProviderStub(t)
	for _, sc := range scs {
		stub.set(sc.Counted, sc.Mode)
	}

	// --- baseline: NO verify block --------------------------------------------------
	off := newServeFixtureWithOptions(t, serveOptions{Policy: verificationPolicy})
	offFB := vcForbidden(t, off, scs)
	offWT := vcWorkTree(t, off)
	baseline := map[string]vcOutcome{}
	for _, sc := range scs {
		o := vcPush(t, offWT, sc)
		baseline[sc.Name] = o
		if o.Verdict != "HELD" {
			t.Errorf("baseline %s: verdict %q, want HELD (verification off holds every secret)\n%s", sc.Name, o.Verdict, o.Out)
		}
		for _, fd := range sc.Finds {
			sev, ok := o.Severity[fd.Rule]
			if !ok {
				t.Errorf("baseline %s: no %s finding in output:\n%s", sc.Name, fd.Rule, o.Out)
				continue
			}
			if sev == "critical" {
				t.Errorf("baseline %s: %s is critical without verification", sc.Name, fd.Rule)
			}
			assertNoSuffix(t, "baseline "+sc.Name+" "+fd.Rule, o.Summary[fd.Rule])
		}
		for _, l := range offFB.find("baseline git push output "+sc.Name, o.Out) {
			t.Errorf("LEAK: %s", l)
		}
	}
	if total, _ := stub.totals(); total != 0 {
		t.Errorf("verification is off by default yet the stub saw %d request(s)", total)
	}
	t.Run("baseline hold detail", func(t *testing.T) {
		c := &collector{t: t, s: off.Login(t), fb: offFB}
		for _, sc := range scs {
			for _, f := range vcHoldFindings(t, c, "refs/heads/"+sc.Branch) {
				if f.Verification != "unknown" || f.VerificationReason != "disabled" {
					t.Errorf("%s %s: verification %q reason %q, want unknown/disabled", sc.Name, f.RuleID, f.Verification, f.VerificationReason)
				}
				assertNoSuffix(t, "baseline dashboard "+sc.Name, f.Summary)
			}
		}
	})
	t.Run("baseline sarif", func(t *testing.T) {
		for _, sc := range scs {
			r := vcReadReport(t, off, baseline[sc.Name].PushID)
			for _, fd := range sc.Finds {
				p := r.props(fd.Rule)
				if p["verification"] != "unknown" || p["verification_reason"] != "disabled" {
					t.Errorf("%s %s: sarif verification=%q reason=%q, want unknown/disabled", sc.Name, fd.Rule, p["verification"], p["verification_reason"])
				}
			}
		}
	})
	checkOutputs(t, off, offFB, false)
	vcCheckReports(t, off, offFB)

	// --- verification ON -------------------------------------------------------------
	on := newServeFixtureWithOptions(t, serveOptions{Policy: verificationPolicy, ScanExtra: stub.verifyBlock()})
	fb := vcForbidden(t, on, scs)
	wt := vcWorkTree(t, on)

	for _, sc := range scs {
		sc := sc
		t.Run(sc.Name, func(t *testing.T) {
			o := vcPush(t, wt, sc)
			base := baseline[sc.Name]

			if o.Verdict != sc.Verdict {
				t.Fatalf("verdict %q, want %q\n%s", o.Verdict, sc.Verdict, o.Out)
			}
			// Verification never relaxes: a revoked/broken credential gets exactly
			// the verdict and severities it gets with verification off.
			if sc.Status != "verified" && o.Verdict != base.Verdict {
				t.Errorf("verdict %s differs from verification-off %s", o.Verdict, base.Verdict)
			}
			for _, fd := range sc.Finds {
				sev, ok := o.Severity[fd.Rule]
				if !ok {
					t.Errorf("no %s finding in output:\n%s", fd.Rule, o.Out)
					continue
				}
				if sc.Status == "verified" {
					if sev != "critical" || base.Severity[fd.Rule] == "critical" {
						t.Errorf("%s: severity %s (verification off: %s), want critical raised from a lower base", fd.Rule, sev, base.Severity[fd.Rule])
					}
				} else if sev != base.Severity[fd.Rule] {
					t.Errorf("%s: severity %s, but %s with verification off", fd.Rule, sev, base.Severity[fd.Rule])
				}
				sum := o.Summary[fd.Rule]
				if !strings.HasSuffix(sum, sc.Suffix) {
					t.Errorf("%s: summary %q does not end with %q", fd.Rule, sum, sc.Suffix)
				}
				if m := secrets.Redact(fd.Secret); !strings.Contains(sum, "["+m+"]") {
					t.Errorf("%s: summary %q does not show the masked credential %q", fd.Rule, sum, m)
				}
				for _, other := range []string{suffixLive, suffixRejected, suffixUnsure} {
					if other != sc.Suffix && strings.Contains(sum, other) {
						t.Errorf("%s: summary %q carries the wrong suffix %q", fd.Rule, sum, other)
					}
				}
			}
			if n := stub.count(sc.Counted); n != 1 {
				t.Errorf("stub saw %d request(s) for the credential, want exactly 1", n)
			}
			for _, l := range fb.find("git push output", o.Out) {
				t.Errorf("LEAK: %s", l)
			}

			// SARIF report written for the push.
			r := vcReadReport(t, on, o.PushID)
			for _, fd := range sc.Finds {
				p := r.props(fd.Rule)
				if p["verification"] != sc.Status || p["verification_reason"] != sc.Reason {
					t.Errorf("%s: sarif verification=%q reason=%q, want %s/%s", fd.Rule, p["verification"], p["verification_reason"], sc.Status, sc.Reason)
				}
			}

			// Blocked pushes are not held; held ones show up in the dashboard.
			c := &collector{t: t, s: on.Login(t), fb: fb}
			if sc.Verdict == "BLOCKED" {
				list := decode[holdsList](t, c.do("GET /api/holds", Request{Method: "GET", Path: "/api/holds"}, 200))
				for _, h := range list.Holds {
					if h.Ref == "refs/heads/"+sc.Branch {
						t.Errorf("a blocked push has a hold: %+v", h)
					}
				}
			} else {
				got := map[string]vcHoldFinding{}
				for _, f := range vcHoldFindings(t, c, "refs/heads/"+sc.Branch) {
					got[f.RuleID] = f
				}
				for _, fd := range sc.Finds {
					f, ok := got[fd.Rule]
					if !ok {
						t.Errorf("dashboard hold has no %s finding", fd.Rule)
						continue
					}
					if f.Verification != sc.Status || f.VerificationReason != sc.Reason {
						t.Errorf("dashboard %s: verification %q reason %q, want %s/%s", fd.Rule, f.Verification, f.VerificationReason, sc.Status, sc.Reason)
					}
					if f.Severity != o.Severity[fd.Rule] || !strings.HasSuffix(f.Summary, sc.Suffix) {
						t.Errorf("dashboard %s: severity %q summary %q differ from the terminal (%q, %q)", fd.Rule, f.Severity, f.Summary, o.Severity[fd.Rule], o.Summary[fd.Rule])
					}
				}
			}
			if sc.Verdict == "BLOCKED" && on.UpstreamRev("refs/heads/"+sc.Branch) != "" {
				t.Errorf("blocked branch reached upstream")
			}
		})
	}

	// --- cross-cutting checks after every push -----------------------------------------
	if _, unexpected := stub.totals(); unexpected != 0 {
		t.Errorf("stub saw %d request(s) with a credential no scenario registered", unexpected)
	}
	logs := on.Logs()
	if n := strings.Count(logs, "credential verification\""); n != len(scs) {
		t.Errorf("gateway log has %d \"credential verification\" summary lines, want one per push (%d):\n%s",
			n, len(scs), grepLines(logs, "credential verification"))
	}
	if !strings.Contains(logs, "verified=1") || !strings.Contains(logs, "calls=1") {
		t.Errorf("summary lines lack the counts:\n%s", grepLines(logs, "credential verification"))
	}
	checkOutputs(t, on, fb, false)
	if n := vcCheckReports(t, on, fb); n < len(scs) {
		t.Errorf("only %d SARIF report(s) under data_dir/reports, want at least %d", n, len(scs))
	}
}
