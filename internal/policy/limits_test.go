package policy

import (
	"strings"
	"testing"

	"github.com/BibekTripathy/SecOpsPipeline/internal/finding"
)

func notice(scanner, ruleID string) finding.Finding {
	return finding.Finding{
		Scanner: scanner, RuleID: ruleID, Severity: finding.SeverityLow,
		File: "package-lock.json", Metadata: map[string]string{"reason": "too-large"},
	}
}

func TestIaCAndDependenciesSectionsDefaultToReport(t *testing.T) {
	p, err := Load(writePolicy(t, `
version: 1
rules:
  - name: any-iac
    scanner: iac
    action: block
`))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	for name, l := range map[string]ScannerLimits{"iac": p.IaC, "dependencies": p.Dependencies} {
		if l.OnSkip != OnSkipReport {
			t.Errorf("%s.on_skip = %q, want report", name, l.OnSkip)
		}
		if l.MaxFileBytes != 0 {
			t.Errorf("%s.max_file_bytes = %d, want 0 so the scanner default applies", name, l.MaxFileBytes)
		}
	}
}

func TestIaCAndDependenciesSectionsParse(t *testing.T) {
	p, err := Load(writePolicy(t, `
version: 1
iac:
  max_file_bytes: 8388608
  on_skip: hold
dependencies:
  max_file_bytes: 134217728
  on_skip: block
rules:
  - name: r
    action: block
`))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if p.IaC.MaxFileBytes != 8<<20 || p.IaC.OnSkip != OnSkipHold {
		t.Errorf("iac = %+v", p.IaC)
	}
	if p.Dependencies.MaxFileBytes != 128<<20 || p.Dependencies.OnSkip != OnSkipBlock {
		t.Errorf("dependencies = %+v", p.Dependencies)
	}
}

func TestValidateRejectsBadIaCAndDependenciesSections(t *testing.T) {
	rules := []Rule{{Name: "a", Action: Block}}
	cases := map[string]struct {
		limits  ScannerLimits
		section string
	}{
		"unknown on_skip": {ScannerLimits{OnSkip: "ignore"}, ".on_skip"},
		"negative size":   {ScannerLimits{MaxFileBytes: -1}, ".max_file_bytes"},
		"over the cap":    {ScannerLimits{MaxFileBytes: 256<<20 + 1}, ".max_file_bytes"},
	}
	for name, tc := range cases {
		for section, set := range map[string]func(*Policy){
			"iac":          func(p *Policy) { p.IaC = tc.limits },
			"dependencies": func(p *Policy) { p.Dependencies = tc.limits },
		} {
			p := &Policy{Version: 1, Rules: rules}
			set(p)
			err := p.Validate()
			if err == nil {
				t.Errorf("%s/%s: Validate returned nil, want error", section, name)
				continue
			}
			if !strings.Contains(err.Error(), section+tc.section) {
				t.Errorf("%s/%s: error %q does not name the field", section, name, err)
			}
		}
	}

	// The cap itself is allowed.
	p := &Policy{Version: 1, Rules: rules, IaC: ScannerLimits{MaxFileBytes: 256 << 20}}
	if err := p.Validate(); err != nil {
		t.Errorf("256 MiB must be accepted: %v", err)
	}
}

func TestLoadRejectsUnknownIaCAndDependenciesFields(t *testing.T) {
	for _, section := range []string{"iac", "dependencies"} {
		_, err := Load(writePolicy(t, "version: 1\n"+section+":\n  max_file_size: 10\nrules:\n  - name: r\n    action: block\n"))
		if err == nil {
			t.Errorf("%s: a misspelt field must fail at load, not be ignored", section)
		}
	}
}

// Each scanner's on_skip governs only its own notices.
func TestOnSkipPerScanner(t *testing.T) {
	type setter func(*Policy, OnSkip)
	setters := map[string]setter{
		"secrets": func(p *Policy, o OnSkip) { p.Secrets.OnSkip = o },
		"iac":     func(p *Policy, o OnSkip) { p.IaC.OnSkip = o },
		"deps":    func(p *Policy, o OnSkip) { p.Dependencies.OnSkip = o },
	}
	notices := map[string]finding.Finding{
		"secrets": notice("secrets", finding.RuleSecretsSkipped),
		"iac":     notice("iac", finding.RuleIaCSkipped),
		"deps":    notice("deps", finding.RuleDepsSkipped),
	}

	for scanner, set := range setters {
		for _, tc := range []struct {
			onSkip OnSkip
			want   Verdict
		}{{"", Release}, {OnSkipReport, Release}, {OnSkipHold, Hold}, {OnSkipBlock, Block}} {
			p := Default()
			set(p, tc.onSkip)
			for noticeOf, f := range notices {
				want := Release
				if noticeOf == scanner {
					want = tc.want
				}
				d := p.Evaluate([]finding.Finding{f}, 0)
				if d.Verdict != want {
					t.Errorf("%s.on_skip=%q on a %s notice: verdict = %q, want %q",
						scanner, tc.onSkip, noticeOf, d.Verdict, want)
				}
				if want != Release && (len(d.Reasons) != 1 || !strings.Contains(d.Reasons[0], scanner+"-on-skip")) {
					t.Errorf("%s.on_skip=%q: reasons = %v, want the on_skip rule named", scanner, tc.onSkip, d.Reasons)
				}
			}
		}
	}
}

// "Any iac finding blocks" and "any deps finding blocks" must keep meaning a
// real finding, as the secrets rule does.
func TestBroadRulesDoNotMatchAnyScannersSkipNotices(t *testing.T) {
	for _, scanner := range []string{"secrets", "iac", "deps"} {
		for _, ruleID := range []string{"", "*"} {
			p := &Policy{Version: 1, Default: Release,
				Rules: []Rule{{Name: "broad", Scanner: scanner, RuleID: ruleID, Action: Block}}}
			if err := p.Validate(); err != nil {
				t.Fatal(err)
			}
			f := notice(scanner, scanner+".skipped")
			if d := p.Evaluate([]finding.Finding{f}, 0); d.Verdict != Release {
				t.Errorf("scanner %q rule_id %q matched its skip notice: verdict %q", scanner, ruleID, d.Verdict)
			}
		}
	}

	// A wildcard-scanner rule with a severity floor is broad too.
	low := finding.SeverityLow
	p := &Policy{Version: 1, Default: Release,
		Rules: []Rule{{Name: "any-low", MinSeverity: &low, Action: Block}}}
	if d := p.Evaluate([]finding.Finding{notice("deps", finding.RuleDepsSkipped)}, 0); d.Verdict != Release {
		t.Errorf("a severity-only rule matched a skip notice: verdict %q", d.Verdict)
	}
}

func TestExplicitRulesCanTargetIaCAndDepsNotices(t *testing.T) {
	for _, tc := range []struct {
		name   string
		rule   Rule
		notice finding.Finding
		want   Verdict
	}{
		{"exact iac", Rule{Scanner: "iac", RuleID: finding.RuleIaCSkipped}, notice("iac", finding.RuleIaCSkipped), Hold},
		{"exact deps", Rule{Scanner: "deps", RuleID: finding.RuleDepsSkipped}, notice("deps", finding.RuleDepsSkipped), Hold},
		{"all skips by glob", Rule{RuleID: "*.skipped"}, notice("deps", finding.RuleDepsSkipped), Hold},
		{"iac rule, deps notice", Rule{Scanner: "iac", RuleID: finding.RuleIaCSkipped}, notice("deps", finding.RuleDepsSkipped), Release},
	} {
		tc.rule.Name, tc.rule.Action = "r", Hold
		p := &Policy{Version: 1, Default: Release, Rules: []Rule{tc.rule}}
		if err := p.Validate(); err != nil {
			t.Fatal(err)
		}
		if d := p.Evaluate([]finding.Finding{tc.notice}, 0); d.Verdict != tc.want {
			t.Errorf("%s: verdict = %q, want %q", tc.name, d.Verdict, tc.want)
		}
	}
}

func TestSkipScanner(t *testing.T) {
	for id, want := range map[string]string{"secrets.skipped": "secrets", "iac.skipped": "iac", "deps.skipped": "deps"} {
		if got, ok := finding.SkipScanner(id); !ok || got != want {
			t.Errorf("SkipScanner(%q) = (%q, %v), want %q", id, got, ok, want)
		}
	}
	for _, id := range []string{"", ".skipped", "GHSA-xxxx", "docker-user-root", "skipped"} {
		if _, ok := finding.SkipScanner(id); ok {
			t.Errorf("SkipScanner(%q) = true, want false", id)
		}
	}
}
