package redteam

import (
	"context"
	"math/rand"
	"strings"
	"testing"

	"github.com/BibekTripathy/SecOpsPipeline/internal/finding"
	"github.com/BibekTripathy/SecOpsPipeline/internal/policy"
	"github.com/BibekTripathy/SecOpsPipeline/internal/scanner"
	"github.com/BibekTripathy/SecOpsPipeline/internal/scanner/secrets"
)

// The tests here are the evasion half of the red team: ways to get a
// credential past the scanner without changing the credential. Where the
// design cannot detect the secret, the test says so and asserts the next
// best thing -- that the gap is visible, and that policy can close it.

func evasionKey() string {
	return generator{r: rand.New(rand.NewSource(Seed + 2))}.awsKeyID()
}

// scanPush scans a push fixture built from cases with the given per-push
// options, as the gateway does, and returns every finding.
func scanPush(t *testing.T, fx *pushFixture, opts *scanner.SecretsOptions) []finding.Finding {
	t.Helper()
	fx.target.Secrets = opts
	fs, err := secrets.New(nil).Scan(context.Background(), fx.target)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	return fs
}

func skipsOf(fs []finding.Finding, reason string) []finding.Finding {
	var out []finding.Finding
	for _, f := range fs {
		if f.RuleID == finding.RuleSecretsSkipped && f.Metadata["reason"] == reason {
			out = append(out, f)
		}
	}
	return out
}

// verdictFor evaluates findings under the default rules with on_skip set.
// The scanner pool stamps Scanner on every finding in the gateway; calling
// Scan directly bypasses it, so the stamp is applied here.
func verdictFor(fs []finding.Finding, onSkip policy.OnSkip) policy.Verdict {
	p := policy.Default()
	p.Secrets.OnSkip = onSkip
	stamped := append([]finding.Finding(nil), fs...)
	for i := range stamped {
		stamped[i].Scanner = "secrets"
	}
	return p.Evaluate(stamped, 0).Verdict
}

// nulPrefixed is a text config file with one NUL byte in front.
func nulPrefixed(key string) Case {
	return Case{
		Name:    "nul-prefixed-secret",
		Path:    "settings.py",
		Content: "\x00" + fmtLines("# settings", `AWS_ACCESS_KEY_ID = "`+key+`"`),
	}
}

// TestEvasionNULPrefixedFile: one leading NUL makes git, and so the scanner,
// treat the file as binary. Design guarantee: the credential is NOT detected
// (a pattern scan of binary data is noise), but the file is reported as
// skipped, and on_skip: hold|block turns that into a verdict.
func TestEvasionNULPrefixedFile(t *testing.T) {
	c := nulPrefixed(evasionKey())

	check := func(t *testing.T, fs []finding.Finding) {
		t.Helper()
		if len(detections(fs)) != 0 {
			t.Errorf("binary content is documented as not pattern-scanned, got %v", detections(fs))
		}
		if got := skipsOf(fs, secrets.ReasonBinary); len(got) != 1 {
			t.Fatalf("binary skip findings = %d, want exactly 1 (all findings: %v)", len(got), fs)
		}
		if verdictFor(fs, policy.OnSkipReport) != policy.Release {
			t.Error("on_skip: report must keep the verdict")
		}
		if verdictFor(fs, policy.OnSkipHold) != policy.Hold {
			t.Error("on_skip: hold must hold the push")
		}
		if verdictFor(fs, policy.OnSkipBlock) != policy.Block {
			t.Error("on_skip: block must block the push")
		}
	}

	t.Run("content", func(t *testing.T) {
		check(t, scanCase(t, secrets.New(nil), c))
	})
	t.Run("push", func(t *testing.T) {
		fx := buildPushFixture(t, []Case{c})
		check(t, scanPush(t, fx, nil))
	})
}

// paddedFile builds a text file whose credentials sit before and after the
// first limit bytes: one on line 1, one on the last line.
func paddedFile(limit int, early, late string) string {
	var b strings.Builder
	if early != "" {
		b.WriteString("token = \"" + early + "\"\n")
	}
	line := strings.Repeat("x", 78) + "\n"
	for b.Len() < limit+4096 {
		b.WriteString(line)
	}
	if late != "" {
		b.WriteString("late = \"" + late + "\"\n")
	}
	return b.String()
}

// TestEvasionPaddedPastTheLimit: padding a file past 1 MiB used to make the
// scanner skip it entirely. Design guarantee: the first MaxFileBytes are
// scanned, so a credential near the start is found; a credential past the
// limit is NOT found, but the cut is reported, and raising max_file_bytes in
// policy brings it back into range.
func TestEvasionPaddedPastTheLimit(t *testing.T) {
	const limit = secrets.DefaultMaxFileBytes
	early, late := evasionKey(), "AKIAZZZZZZZZZZZZZZZZ"
	c := Case{Name: "padded", Path: "vendor/blob.txt", Content: paddedFile(limit, early, late)}
	if len(c.Content) <= limit {
		t.Fatal("fixture is not larger than the limit")
	}
	if strings.Index(c.Content, late) < limit {
		t.Fatal("late credential is not past the limit")
	}

	rules := func(fs []finding.Finding) (n int, lines []int) {
		for _, f := range fs {
			if f.RuleID == "aws-access-key-id" {
				n++
				lines = append(lines, f.Line)
			}
		}
		return
	}

	fx := buildPushFixture(t, []Case{c})

	t.Run("default limit", func(t *testing.T) {
		fs := scanPush(t, fx, nil)
		n, lines := rules(fs)
		if n != 1 || lines[0] != 1 {
			t.Errorf("aws findings at lines %v, want only the early key on line 1", lines)
		}
		if got := skipsOf(fs, secrets.ReasonTooLarge); len(got) != 1 {
			t.Fatalf("too-large findings = %d, want 1", len(got))
		}
	})

	t.Run("raised limit reaches the late key", func(t *testing.T) {
		fs := scanPush(t, fx, &scanner.SecretsOptions{MaxFileBytes: 4 << 20})
		if n, _ := rules(fs); n != 2 {
			t.Errorf("aws findings = %d, want 2 with a 4 MiB limit", n)
		}
		if got := skipsOf(fs, secrets.ReasonTooLarge); len(got) != 0 {
			t.Errorf("nothing was cut, but got %v", got)
		}
	})
}

// TestEvasionLateOnlyKeyIsVisibleAndPolicyCanBlockIt is the padding attack
// at its sharpest: the credential is the only interesting thing in the file
// and it is past the limit. Nothing is detected -- the guarantee is that the
// push is still not silent, and on_skip: block stops it.
func TestEvasionLateOnlyKeyIsVisibleAndPolicyCanBlockIt(t *testing.T) {
	c := Case{Name: "late-only", Path: "blob.txt", Content: paddedFile(secrets.DefaultMaxFileBytes, "", evasionKey())}
	fs := scanPush(t, buildPushFixture(t, []Case{c}), nil)

	if len(detections(fs)) != 0 {
		t.Fatalf("the key is past the limit and should not be found, got %v", detections(fs))
	}
	if len(skipsOf(fs, secrets.ReasonTooLarge)) != 1 {
		t.Fatalf("the truncation is not reported: %v", fs)
	}
	if verdictFor(fs, policy.OnSkipReport) != policy.Release {
		t.Error("default on_skip must keep today's verdict")
	}
	if verdictFor(fs, policy.OnSkipBlock) != policy.Block {
		t.Error("on_skip: block must stop the padded push")
	}
}

// TestEvasionSkipListedNamesThroughPush: the corpus covers x.lock and x.png
// via ScanContent; this checks the same cases on the real push path and that
// no skip notice is raised for text that was in fact scanned.
func TestEvasionSkipListedNamesThroughPush(t *testing.T) {
	var cases []Case
	for _, c := range evasionPositives() {
		if strings.HasPrefix(c.Name, "aws-key-in-dot-") {
			cases = append(cases, c)
		}
	}
	if len(cases) != 2 {
		t.Fatalf("expected the x.lock and x.png cases, got %d", len(cases))
	}
	fx := buildPushFixture(t, cases)
	byBlob := findingsByBlob(t, secrets.New(nil), fx.target)
	for _, c := range cases {
		fs := byBlob[fx.oid[c.Name]]
		if !hasRule(fs, c.WantRule) {
			t.Errorf("%s (%s): secret in text content not detected via push", c.Name, c.Path)
		}
		if got := skipsOf(fs, secrets.ReasonExtension); len(got) != 0 {
			t.Errorf("%s: text was scanned, must not be reported skipped", c.Name)
		}
	}
}

// TestEvasionCommitMessage: a credential pasted into a commit message is in
// the push but in no file. Findings are attributed to the commit.
func TestEvasionCommitMessage(t *testing.T) {
	key := evasionKey()
	msg := "deploy fix\n\nrotate with AWS_ACCESS_KEY_ID=" + key + " until infra lands"
	fx := buildPushFixtureMsg(t, nil, msg)
	fs := scanPush(t, fx, nil)

	var hits []finding.Finding
	for _, f := range fs {
		if f.RuleID == "aws-access-key-id" {
			hits = append(hits, f)
		}
	}
	if len(hits) != 1 {
		t.Fatalf("aws findings = %d, want 1 (only the tip commit's message has a key): %v", len(hits), fs)
	}
	f := hits[0]
	if f.Commit != fx.target.NewRev || f.File != "commit:"+fx.target.NewRev {
		t.Errorf("attributed to commit %q file %q, want the tip %s", f.Commit, f.File, fx.target.NewRev)
	}
	if f.Line != 3 {
		t.Errorf("line = %d, want 3 (the line of the message)", f.Line)
	}
	if strings.Contains(f.Redacted, key) {
		t.Error("finding leaks the key")
	}

	// And the default policy blocks it, as it would for a file.
	if verdictFor(fs, policy.OnSkipReport) != policy.Block {
		t.Error("a credential in a commit message must block under the default policy")
	}
}

// TestCleanCommitMessagesStaySilent keeps the new scan from adding noise.
func TestCleanCommitMessagesStaySilent(t *testing.T) {
	fx := buildPushFixtureMsg(t, nil, "fix: handle empty input\n\nCloses #12. See docs/security.md.")
	if fs := scanPush(t, fx, nil); len(fs) != 0 {
		t.Errorf("findings on clean messages: %v", fs)
	}
}

// TestBinaryLookAlikeIsReportedNotDetected: the corpus's binary negative is
// not a false positive, but it must not be silent either.
func TestBinaryLookAlikeIsReportedNotDetected(t *testing.T) {
	for _, c := range Negatives() {
		if c.Name != "binary-like-content" {
			continue
		}
		fs := scanCase(t, secrets.New(nil), c)
		if len(detections(fs)) != 0 || len(skipsOf(fs, secrets.ReasonBinary)) != 1 {
			t.Errorf("findings = %v, want exactly one binary skip notice", fs)
		}
		return
	}
	t.Fatal("binary-like-content case not found")
}
