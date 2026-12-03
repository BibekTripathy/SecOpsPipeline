package e2e

import (
	"strings"
	"testing"

	"github.com/BibekTripathy/SecOpsPipeline/internal/policy"
)

// skipPolicy is blockSecretsPolicy with a chosen on_skip.
func skipPolicy(onSkip policy.OnSkip) *policy.Policy {
	p := blockSecretsPolicy()
	p.Secrets.OnSkip = onSkip
	return p
}

const nulPrefixedKey = "\x00package main\n\nconst key = \"AKIAIOSFODNN7EXAMPLE\"\n"

// A NUL-prefixed file is not scanned, but the default policy still releases
// it -- and the report says what was skipped.
func TestBinaryFileIsReleasedByDefaultAndReported(t *testing.T) {
	h := newHarness(t, blockSecretsPolicy())

	h.commit("config.png", nulPrefixedKey, "add image")
	if out, err := h.push("main"); err != nil {
		t.Fatalf("default on_skip must not block a push over a binary file: %v\n%s", err, out)
	}

	reports := findReports(t, h.cfg.ReportsDir())
	if len(reports) == 0 {
		t.Fatal("no SARIF report was written")
	}
	body := readFile(t, reports[0])
	if !strings.Contains(body, "secrets.skipped") || !strings.Contains(body, "config.png") {
		t.Errorf("report does not name the skipped file:\n%s", body)
	}
}

func TestOnSkipBlockRejectsBinaryFile(t *testing.T) {
	h := newHarness(t, skipPolicy(policy.OnSkipBlock))

	h.commit("settings.py", nulPrefixedKey, "add settings")
	out, err := h.push("main")
	if err == nil {
		t.Fatalf("on_skip: block must reject a push containing a skipped file\n%s", out)
	}
	if !strings.Contains(out, "secrets.skipped") {
		t.Errorf("terminal output does not mention the skip:\n%s", out)
	}
	if got := h.upstreamRev("refs/heads/main"); got != "" {
		t.Errorf("upstream main = %q, nothing should be forwarded", got)
	}
}

func TestOnSkipHoldParksBinaryFile(t *testing.T) {
	h := newHarness(t, skipPolicy(policy.OnSkipHold))

	h.commit("settings.py", nulPrefixedKey, "add settings")
	if _, err := h.push("main"); err == nil {
		t.Fatal("a held push is rejected at the git level")
	}
	if v := h.auditVerdicts(); len(v) != 1 || v[0] != "hold" {
		t.Errorf("audit verdicts = %v, want [hold]", v)
	}
}

func TestSecretInCommitMessageIsBlocked(t *testing.T) {
	h := newHarness(t, blockSecretsPolicy())

	h.commit("main.go", "package main\n", "temp creds AKIAIOSFODNN7EXAMPLE, remove later")
	out, err := h.push("main")
	if err == nil {
		t.Fatalf("a credential in a commit message must be blocked\n%s", out)
	}
	if !strings.Contains(out, "commit:") {
		t.Errorf("output does not attribute the finding to the commit:\n%s", out)
	}
	if strings.Contains(out, "AKIAIOSFODNN7EXAMPLE") {
		t.Error("output echoes the raw secret")
	}
}

func TestTextFileNamedLikeAnImageIsScanned(t *testing.T) {
	h := newHarness(t, blockSecretsPolicy())

	h.commit("x.png", "package main\n\nconst key = \"AKIAIOSFODNN7EXAMPLE\"\n", "add file")
	if out, err := h.push("main"); err == nil {
		t.Fatalf("a secret in a text file named x.png must be blocked\n%s", out)
	}
}
