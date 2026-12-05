package e2e

// TestDashboardDOMRedaction is the browser half of "an unredacted secret must
// never appear in HTML": it drives the real dashboard in headless Chromium
// (web/scripts/dom-redaction.mjs, Playwright) against the real `gateway serve`
// binary and checks the rendered DOM, every network response and the console
// for any forbidden string, plus the CSP and browser-storage requirements.
//
// This file prepares the world and judges the result; the browser work is in
// the script (see its header for what it asserts). The planted secrets and the
// forbidden strings are the same kind as in TestDashboardNeverServesRawSecrets
// (files, a commit subject, a commit body), computed by the same helpers.
//
// Prerequisites: node, and `npm ci` in web/ (playwright is a devDependency).
// CI also runs `npx playwright install --with-deps chromium`. Without them the
// test skips, unless DASHBOARD_DOM_TEST=1, in which case it fails: CI sets it
// so the check can never silently vanish. PW_CHROMIUM_PATH points the script at
// a Chromium binary when the one Playwright expects is not installed.

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

const domScriptTimeout = 120 * time.Second

// domPrereq returns why the browser test cannot run here ("" if it can).
func domPrereq(root string) string {
	if _, err := exec.LookPath("node"); err != nil {
		return "node is not installed"
	}
	if _, err := os.Stat(filepath.Join(root, "web", "node_modules", "playwright", "package.json")); err != nil {
		return "web/node_modules/playwright is missing (run `npm ci` in web/)"
	}
	return ""
}

var forbiddenIndex = regexp.MustCompile(`string #(\d+)`)

func TestDashboardDOMRedaction(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if why := domPrereq(root); why != "" {
		if os.Getenv("DASHBOARD_DOM_TEST") == "1" {
			t.Fatalf("DASHBOARD_DOM_TEST=1 but the browser test cannot run: %s", why)
		}
		t.Skipf("browser DOM test skipped: %s (set DASHBOARD_DOM_TEST=1 to make this a failure)", why)
	}

	f := newServeFixture(t)
	wt := f.NewWorkTree(t)

	// --- secrets: files, a commit subject and a commit body ------------------
	cAWS := corpusCase(t, "aws-key-in-dotenv")
	cGH := corpusCase(t, "github-token-ghp")
	cSlack := corpusCase(t, "slack-bot-token")
	cPW := corpusCase(t, "password-assignment")
	cJWT := corpusCase(t, "jwt-in-source")
	cAWSSecret := corpusCase(t, "aws-secret-in-dotenv")
	subj := corpusSpec(t, "stripe-live-key")        // in a commit SUBJECT
	body := corpusSpec(t, "google-api-key-in-html") // in a commit BODY
	specs := []secretSpec{
		newSecretSpec(t, cAWS), newSecretSpec(t, cGH), newSecretSpec(t, cSlack), newSecretSpec(t, cPW),
		newSecretSpec(t, cJWT), newSecretSpec(t, cAWSSecret), subj, body,
	}
	fb := forbidden{specs: specs, tokens: map[string]string{
		"review-token": f.ReviewToken, "push-token": f.PushToken,
	}}
	for _, s := range specs {
		f.Plant(s.Raw)
	}

	// --- hold A: a NEW branch whose history holds file, subject and body secrets
	wt.Commit(t, "initial scaffold", map[string]string{"README.md": "# api\n"})
	if out, err := wt.Push("main"); err != nil {
		t.Fatalf("clean push of main was refused: %v\n%s", err, out)
	}
	f.WaitUpstreamRev(t, "refs/heads/main", wt.Git(t, "rev-parse", "HEAD")[:40], 10*time.Second)

	// Enough clean pushes that the audit log (50 rows per page in the UI) has
	// a second page, so the pager is walked for real.
	wt.Git(t, "checkout", "--quiet", "-b", "bulk")
	for i := 0; i < 50; i++ {
		wt.Commit(t, "bulk change "+strconv.Itoa(i), map[string]string{"bulk.txt": strconv.Itoa(i) + "\n"})
		if out, err := wt.Push("bulk"); err != nil {
			t.Fatalf("clean bulk push %d was refused: %v\n%s", i, err, out)
		}
	}
	wt.Git(t, "checkout", "--quiet", "main")

	wt.Git(t, "checkout", "--quiet", "-b", "feature/billing")
	wt.Commit(t, "add environment config", map[string]string{cAWS.Path: cAWS.Content})
	wt.Commit(t, "add release script", map[string]string{cGH.Path: cGH.Content})
	wt.Commit(t, "wire up slack bot", map[string]string{cSlack.Path: cSlack.Content})
	wt.Commit(t, "tune database settings", map[string]string{cPW.Path: cPW.Content})
	wt.Commit(t, "rotate billing key "+subj.Raw, map[string]string{"docs/billing.txt": "billing key rotated\n"})
	wt.Commit(t, "document deploy steps\n\nTemporary key for testing: "+body.Raw, map[string]string{"docs/deploy.txt": "deploy notes\n"})
	wt.Commit(t, "polish readme", map[string]string{"README.md": "# api\n\nmore text\n"})
	if out, err := wt.Push("feature/billing"); err == nil {
		t.Fatalf("push of feature/billing was not held:\n%s", out)
	}

	// --- hold B: an UPDATE to main with file secrets ---------------------------
	wt.Git(t, "checkout", "--quiet", "main")
	wt.Commit(t, "add session helper", map[string]string{cJWT.Path: cJWT.Content})
	wt.Commit(t, "add production env", map[string]string{cAWSSecret.Path: cAWSSecret.Content})
	wt.Commit(t, "update changelog", map[string]string{"CHANGELOG.md": "- things\n"})
	mainHead := strings.TrimSpace(wt.Git(t, "rev-parse", "HEAD"))
	if out, err := wt.Push("main"); err == nil {
		t.Fatalf("update of main was not held:\n%s", out)
	}

	// The hold ids, learned over HTTP the way the browser learns them.
	list := decode[holdsList](t, f.Login(t).Send(t, Request{Method: "GET", Path: "/api/holds"}))
	idByRef := map[string]string{}
	for _, h := range list.Holds {
		idByRef[h.Ref] = h.ID
	}
	feat, mainID := idByRef["refs/heads/feature/billing"], idByRef["refs/heads/main"]
	if len(list.Holds) != 2 || feat == "" || mainID == "" {
		t.Fatalf("want holds for feature/billing and main, got %+v", list.Holds)
	}

	// --- input files for the script --------------------------------------------
	// Forbidden: every full secret and every hidden-part window, then both
	// tokens. The script reports a failure by INDEX; labels maps it back.
	var strs, labels []string
	for _, s := range specs {
		strs = append(strs, s.Raw)
		labels = append(labels, s.Name+" (full secret)")
		for i, w := range s.Windows {
			strs = append(strs, w)
			labels = append(labels, s.Name+" (hidden-part window "+strconv.Itoa(i)+")")
		}
	}
	for name, tok := range fb.tokens {
		strs = append(strs, tok)
		labels = append(labels, name)
	}
	tmp := t.TempDir()
	secretsFile := filepath.Join(tmp, "secrets.json")
	writeJSON(t, secretsFile, strs)

	var visible []string
	for _, s := range specs {
		visible = append(visible, s.Masked)
	}
	note := specs[0] // aws-key-in-dotenv: typed into an approve note
	expectFile := filepath.Join(tmp, "expect.json")
	writeJSON(t, expectFile, map[string]any{
		"noteSecret": note.Raw, "noteMasked": note.Masked, "noteRule": note.Rule, "visible": visible,
	})

	// --- run the browser script -------------------------------------------------
	ctx, cancel := context.WithTimeout(context.Background(), domScriptTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", filepath.Join("web", "scripts", "dom-redaction.mjs"))
	cmd.Dir = root
	cmd.Env = append(os.Environ(),
		"DASHBOARD_URL="+f.BaseURL,
		"DASHBOARD_TOKEN="+f.ReviewToken,
		"SECRETS_FILE="+secretsFile,
		"EXPECT_FILE="+expectFile,
		"HOLD_IDS="+mainID+","+feat, // first is approved, last rejected
	)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	start := time.Now()
	runErr := cmd.Run()
	elapsed := time.Since(start)

	// The script never prints a secret; scrub anyway before logging.
	out := scrubForbidden(stdout.String(), strs, f.ReviewToken, f.PushToken)
	errOut := scrubForbidden(stderr.String(), strs, f.ReviewToken, f.PushToken)
	if ctx.Err() != nil {
		t.Fatalf("browser script timed out after %v\nstderr:\n%s", domScriptTimeout, errOut)
	}
	if runErr != nil {
		seen := map[int]bool{}
		for _, m := range forbiddenIndex.FindAllStringSubmatch(errOut, -1) {
			if i, _ := strconv.Atoi(m[1]); i < len(labels) && !seen[i] {
				seen[i] = true
				t.Errorf("forbidden string #%d is %s", i, labels[i])
			}
		}
		t.Fatalf("browser script failed: %v\nstderr:\n%s", runErr, errOut)
	}
	var summary struct {
		OK                    bool `json:"ok"`
		PagesChecked          int  `json:"pagesChecked"`
		Responses             int  `json:"responses"`
		ResponseBodiesChecked int  `json:"responseBodiesChecked"`
		CSPViolations         int  `json:"cspViolations"`
	}
	if err := json.Unmarshal([]byte(out), &summary); err != nil || !summary.OK {
		t.Fatalf("browser script summary: ok=%v err=%v\n%s", summary.OK, err, out)
	}
	t.Logf("browser script ok in %v: %d pages, %d responses (%d bodies), %d CSP violations, %d forbidden strings",
		elapsed.Round(time.Millisecond), summary.PagesChecked, summary.Responses, summary.ResponseBodiesChecked,
		summary.CSPViolations, len(strs))
	if testing.Verbose() {
		t.Logf("script summary:\n%s", out)
	}

	// --- the server side of the same session --------------------------------------
	checkOutputs(t, f, fb, false) // logs and audit file: no forbidden string, no guard line
	if lines := grepLines(f.Logs(), "response withheld"); lines != "" {
		t.Errorf("serve logs contain a \"response withheld\" line:\n%s", lines)
	}
	f.WaitUpstreamRev(t, "refs/heads/main", mainHead, 15*time.Second) // the approval reached upstream
	if got := f.UpstreamRev("refs/heads/feature/billing"); got != "" {
		t.Errorf("rejected branch reached upstream: %s", got)
	}
}

func writeJSON(t *testing.T, path string, v any) {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, path, string(b))
}

// scrubForbidden replaces every forbidden string (longest first) so a leak is
// never echoed into test output.
func scrubForbidden(s string, strs []string, tokens ...string) string {
	all := append(append([]string{}, strs...), tokens...)
	sort.Slice(all, func(i, j int) bool { return len(all[i]) > len(all[j]) })
	for _, x := range all {
		if x != "" {
			s = strings.ReplaceAll(s, x, "[redacted]")
		}
	}
	return s
}
