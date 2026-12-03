package policy

import (
	"strings"
	"testing"

	"github.com/BibekTripathy/SecOpsPipeline/internal/finding"
)

func skipFinding() finding.Finding {
	return finding.Finding{
		Scanner: "secrets", RuleID: finding.RuleSecretsSkipped,
		Severity: finding.SeverityLow, File: "logo.png",
		Metadata: map[string]string{"reason": "binary"},
	}
}

func TestSecretsSectionDefaultsKeepTodaysBehaviour(t *testing.T) {
	path := writePolicy(t, `
version: 1
rules:
  - name: any-secret
    scanner: secrets
    action: block
`)
	p, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if p.Secrets.OnSkip != OnSkipReport {
		t.Errorf("on_skip = %q, want %q", p.Secrets.OnSkip, OnSkipReport)
	}
	if p.Secrets.MaxFileBytes != 0 || p.Secrets.SkipGlobs != nil {
		t.Errorf("unset fields must stay zero so the scanner default applies, got %+v", p.Secrets)
	}
}

func TestSecretsSectionParses(t *testing.T) {
	path := writePolicy(t, `
version: 1
secrets:
  max_file_bytes: 4194304
  skip_globs: ["*.png", "*.woff2"]
  on_skip: hold
rules:
  - name: any-secret
    scanner: secrets
    action: block
`)
	p, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if p.Secrets.MaxFileBytes != 4<<20 || len(p.Secrets.SkipGlobs) != 2 || p.Secrets.OnSkip != OnSkipHold {
		t.Errorf("secrets = %+v", p.Secrets)
	}
}

func TestEmptySkipGlobsIsDistinctFromAbsent(t *testing.T) {
	path := writePolicy(t, `
version: 1
secrets:
  skip_globs: []
rules:
  - name: r
    scanner: secrets
    action: block
`)
	p, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	// Non-nil and empty: "skip nothing", not "use the built-in list".
	if p.Secrets.SkipGlobs == nil || len(p.Secrets.SkipGlobs) != 0 {
		t.Errorf("skip_globs = %#v, want an empty non-nil slice", p.Secrets.SkipGlobs)
	}
}

func TestValidateRejectsBadSecretsSection(t *testing.T) {
	rules := []Rule{{Name: "a", Action: Block}}
	cases := map[string]SecretsPolicy{
		"unknown on_skip": {OnSkip: "ignore"},
		"negative size":   {MaxFileBytes: -1},
		"absurd size":     {MaxFileBytes: 1 << 40},
		"bad glob":        {SkipGlobs: []string{"[unclosed"}},
		"empty glob":      {SkipGlobs: []string{""}},
	}
	for name, s := range cases {
		p := &Policy{Version: 1, Rules: rules, Secrets: s}
		err := p.Validate()
		if err == nil {
			t.Errorf("%s: Validate returned nil, want error", name)
			continue
		}
		if !strings.Contains(err.Error(), "secrets.") {
			t.Errorf("%s: error %q does not name the field", name, err)
		}
	}
}

func TestLoadRejectsUnknownSecretsField(t *testing.T) {
	path := writePolicy(t, `
version: 1
secrets:
  max_file_size: 10
rules:
  - name: r
    action: block
`)
	if _, err := Load(path); err == nil {
		t.Error("a misspelt secrets field must fail at load, not be ignored")
	}
}

// A broad "any secrets finding blocks" rule is how every existing policy is
// written. It must keep meaning "a secret was found".
func TestBroadSecretsRuleDoesNotMatchSkipFindings(t *testing.T) {
	p := Default()
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	d := p.Evaluate([]finding.Finding{skipFinding()}, 0)
	if d.Verdict != Release {
		t.Errorf("verdict = %q, want release for a push whose only finding is a skip", d.Verdict)
	}
}

func TestOnSkipEscalatesVerdict(t *testing.T) {
	for _, tc := range []struct {
		onSkip OnSkip
		want   Verdict
	}{
		{"", Release},
		{OnSkipReport, Release},
		{OnSkipHold, Hold},
		{OnSkipBlock, Block},
	} {
		p := Default()
		p.Secrets.OnSkip = tc.onSkip
		d := p.Evaluate([]finding.Finding{skipFinding()}, 0)
		if d.Verdict != tc.want {
			t.Errorf("on_skip %q: verdict = %q, want %q", tc.onSkip, d.Verdict, tc.want)
		}
		if tc.want != Release && (len(d.Reasons) != 1 || !strings.Contains(d.Reasons[0], "secrets-on-skip")) {
			t.Errorf("on_skip %q: reasons = %v, want the on_skip rule named", tc.onSkip, d.Reasons)
		}
	}
}

// on_skip must not mutate the policy's own rule list, which Evaluate shares
// across concurrent pushes.
func TestOnSkipDoesNotMutateRules(t *testing.T) {
	p := Default()
	p.Secrets.OnSkip = OnSkipBlock
	before := len(p.Rules)
	p.Evaluate([]finding.Finding{skipFinding()}, 0)
	if len(p.Rules) != before {
		t.Errorf("rules grew from %d to %d", before, len(p.Rules))
	}
}

func TestExplicitRuleCanTargetSkipFindings(t *testing.T) {
	p := &Policy{
		Version: 1, Default: Release,
		Rules: []Rule{{Name: "hold-skips", Scanner: "secrets", RuleID: finding.RuleSecretsSkipped, Action: Hold}},
	}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	if d := p.Evaluate([]finding.Finding{skipFinding()}, 0); d.Verdict != Hold {
		t.Errorf("verdict = %q, want hold", d.Verdict)
	}
}
