package policy

import (
	"math/rand"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/BibekTripathy/SecOpsPipeline/internal/finding"
)

const (
	vVerified   = finding.VerificationVerified
	vUnverified = finding.VerificationUnverified
	vUnknown    = finding.VerificationUnknown
	vNone       = finding.VerificationNone
)

func secretFinding(v finding.Verification) finding.Finding {
	return finding.Finding{Scanner: "secrets", RuleID: "github-token", Severity: finding.SeverityMedium, File: "a.txt", Verification: v}
}

func TestVerificationYAMLParses(t *testing.T) {
	p, err := Load(writePolicy(t, `
version: 1
rules:
  - name: live
    scanner: secrets
    verification: [verified, unknown]
    action: block
  - name: any
    scanner: secrets
    verification: []
    action: hold
  - name: unset
    scanner: iac
    action: hold
`))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !slices.Equal(p.Rules[0].Verification, []finding.Verification{vVerified, vUnknown}) {
		t.Errorf("rule 0 verification = %v", p.Rules[0].Verification)
	}
	if len(p.Rules[1].Verification) != 0 || len(p.Rules[2].Verification) != 0 {
		t.Errorf("empty/unset must be empty, got %v / %v", p.Rules[1].Verification, p.Rules[2].Verification)
	}
}

func TestVerificationValidationRejectsBadValue(t *testing.T) {
	for _, bad := range []string{"valid", "Verified", ""} {
		p := &Policy{Version: 1, Rules: []Rule{{Name: "r1", Action: Block, Verification: []finding.Verification{vVerified, finding.Verification(bad)}}}}
		err := p.Validate()
		if err == nil {
			t.Fatalf("value %q: Validate returned nil", bad)
		}
		if !strings.Contains(err.Error(), `"r1"`) || !strings.Contains(err.Error(), `"`+bad+`"`) {
			t.Errorf("value %q: error %q must name the rule and the value", bad, err)
		}
	}
	// Duplicates are accepted: they are harmless.
	p := &Policy{Version: 1, Rules: []Rule{{Name: "r", Action: Block, Verification: []finding.Verification{vVerified, vVerified}}}}
	if err := p.Validate(); err != nil {
		t.Errorf("duplicates: %v", err)
	}
	if _, err := Load(writePolicy(t, "version: 1\nrules:\n  - name: r\n    verification: [bogus]\n    action: block\n")); err == nil {
		t.Error("Load accepted verification: [bogus]")
	}
}

func TestVerificationMatching(t *testing.T) {
	all := []finding.Verification{vVerified, vUnverified, vUnknown, vNone}
	cases := []struct {
		cond []finding.Verification
		want map[finding.Verification]bool
	}{
		{nil, map[finding.Verification]bool{vVerified: true, vUnverified: true, vUnknown: true, vNone: true}},
		{[]finding.Verification{vVerified}, map[finding.Verification]bool{vVerified: true}},
		{[]finding.Verification{vUnverified}, map[finding.Verification]bool{vUnverified: true}},
		{[]finding.Verification{vUnknown}, map[finding.Verification]bool{vUnknown: true}},
		{[]finding.Verification{vVerified, vUnknown}, map[finding.Verification]bool{vVerified: true, vUnknown: true}},
	}
	for _, c := range cases {
		r := Rule{Name: "r", Verification: c.cond, Action: Block}
		for _, v := range all {
			if got := r.matches(secretFinding(v)); got != c.want[v] {
				t.Errorf("cond %v, status %q: matches = %v, want %v", c.cond, v, got, c.want[v])
			}
		}
	}
}

func TestVerificationNoneNeverMatchesCondition(t *testing.T) {
	r := Rule{Name: "r", Verification: []finding.Verification{vVerified, vUnverified, vUnknown}, Action: Block}
	for _, f := range []finding.Finding{
		{Scanner: "iac", RuleID: "x", Severity: finding.SeverityHigh},
		skipFinding(),
	} {
		if r.matches(f) {
			t.Errorf("%s/%s matched a verification condition", f.Scanner, f.RuleID)
		}
	}
}

func TestVerificationCannotLowerVerdict(t *testing.T) {
	p := &Policy{Version: 1, Default: Release, Rules: []Rule{
		{Name: "unknown-blocks", Scanner: "secrets", Verification: []finding.Verification{vUnknown}, Action: Block},
		{Name: "unverified-releases", Scanner: "secrets", Verification: []finding.Verification{vUnverified}, Action: Release},
	}}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	d := p.Evaluate([]finding.Finding{secretFinding(vUnverified)}, 0)
	if d.Verdict != Block {
		t.Fatalf("verdict = %q, want block (verification off would block)", d.Verdict)
	}
	if len(d.Reasons) == 0 || !strings.Contains(d.Reasons[len(d.Reasons)-1], "verification may not relax") {
		t.Errorf("reasons must explain the kept verdict: %v", d.Reasons)
	}
	if len(d.Triggered) != 1 || d.Triggered[0].Rule != "unknown-blocks" || d.Triggered[0].Finding.Verification != vUnverified {
		t.Errorf("triggered must name the rule and carry the original finding: %+v", d.Triggered)
	}
	// With the status off (unknown) the result is the same, with no extra line.
	d2 := p.Evaluate([]finding.Finding{secretFinding(vUnknown)}, 0)
	if d2.Verdict != Block || strings.Contains(strings.Join(d2.Reasons, "\n"), "may not relax") {
		t.Errorf("unknown: %+v", d2)
	}
}

func TestVerificationStillEscalates(t *testing.T) {
	p := &Policy{Version: 1, Default: Hold, Rules: []Rule{
		{Name: "live", Scanner: "secrets", Verification: []finding.Verification{vVerified}, Action: Block},
	}}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	d := p.Evaluate([]finding.Finding{secretFinding(vVerified)}, 0)
	if d.Verdict != Block || strings.Contains(strings.Join(d.Reasons, "\n"), "may not relax") {
		t.Errorf("verified: %+v, want plain block", d)
	}
	if d := p.Evaluate([]finding.Finding{secretFinding(vUnknown)}, 0); d.Verdict != Hold {
		t.Errorf("unknown: verdict = %q, want hold", d.Verdict)
	}
}

func TestVerificationKeepsFailClosed(t *testing.T) {
	p := &Policy{Version: 1, Default: Release, FailClosed: true, Rules: []Rule{
		{Name: "r", Scanner: "secrets", Verification: []finding.Verification{vUnverified}, Action: Release},
	}}
	d := p.Evaluate([]finding.Finding{secretFinding(vUnverified)}, 1)
	if d.Verdict != Block || len(d.Reasons) == 0 || !strings.Contains(d.Reasons[0], "fail_closed") {
		t.Errorf("fail_closed lost: %+v", d)
	}
}

func rank(v Verdict) int { return v.rank() }

func randFindings(r *rand.Rand) []finding.Finding {
	scanners := []string{"secrets", "iac", "deps"}
	ids := []string{"github-token", "slack-token", "aws-access-key-id", "generic", finding.RuleSecretsSkipped}
	vs := []finding.Verification{vNone, vVerified, vUnverified, vUnknown}
	sevs := []finding.Severity{finding.SeverityLow, finding.SeverityMedium, finding.SeverityHigh, finding.SeverityCritical}
	n := r.Intn(6)
	out := make([]finding.Finding, n)
	for i := range out {
		out[i] = finding.Finding{
			Scanner: scanners[r.Intn(len(scanners))], RuleID: ids[r.Intn(len(ids))],
			Severity: sevs[r.Intn(len(sevs))], File: "f" + string(rune('a'+r.Intn(3))),
			Verification: vs[r.Intn(len(vs))],
		}
	}
	return out
}

func randPolicy(r *rand.Rand) *Policy {
	scanners := []string{"", "*", "secrets", "iac", "deps"}
	ids := []string{"", "*", "github-token", "slack-token", "generic", "*.skipped"}
	vs := []finding.Verification{vVerified, vUnverified, vUnknown}
	acts := []Verdict{Release, Hold, Block}
	p := &Policy{Version: 1, Default: acts[r.Intn(3)], FailClosed: r.Intn(2) == 0}
	for i, n := 0, 1+r.Intn(5); i < n; i++ {
		rule := Rule{Name: "r" + string(rune('a'+i)), Scanner: scanners[r.Intn(len(scanners))],
			RuleID: ids[r.Intn(len(ids))], Action: acts[r.Intn(3)]}
		if r.Intn(3) == 0 {
			sev := finding.Severity(r.Intn(4))
			rule.MinSeverity = &sev
		}
		for j, m := 0, r.Intn(4); j < m; j++ {
			rule.Verification = append(rule.Verification, vs[r.Intn(3)])
		}
		p.Rules = append(p.Rules, rule)
	}
	return p
}

func sortedReasons(d Decision) []string {
	s := slices.Clone(d.Reasons)
	slices.Sort(s)
	return s
}

func TestEvaluateProperties(t *testing.T) {
	r := rand.New(rand.NewSource(20260101))
	for i := 0; i < 4000; i++ {
		p := randPolicy(r)
		if err := p.Validate(); err != nil {
			t.Fatalf("iter %d: generated invalid policy: %v", i, err)
		}
		fs := randFindings(r)
		errs := r.Intn(2)
		before := slices.Clone(fs)

		d := p.Evaluate(fs, errs)
		if !reflect.DeepEqual(before, fs) {
			t.Fatalf("iter %d: Evaluate mutated its input", i)
		}

		blind := slices.Clone(fs)
		for j := range blind {
			if blind[j].Verification != vNone {
				blind[j].Verification = vUnknown
			}
		}
		if bd := p.Evaluate(blind, errs); rank(d.Verdict) < rank(bd.Verdict) {
			t.Fatalf("iter %d: verification lowered verdict: %s < %s\npolicy=%+v\nfindings=%+v", i, d.Verdict, bd.Verdict, p, fs)
		}
		for _, m := range d.Triggered {
			if !slices.ContainsFunc(fs, func(f finding.Finding) bool { return reflect.DeepEqual(f, m.Finding) }) {
				t.Fatalf("iter %d: Triggered finding is not one of the input findings: %+v", i, m.Finding)
			}
		}

		// Order independence: findings and rules.
		fs2 := slices.Clone(fs)
		r.Shuffle(len(fs2), func(a, b int) { fs2[a], fs2[b] = fs2[b], fs2[a] })
		p2 := *p
		p2.Rules = slices.Clone(p.Rules)
		r.Shuffle(len(p2.Rules), func(a, b int) { p2.Rules[a], p2.Rules[b] = p2.Rules[b], p2.Rules[a] })
		d2 := p2.Evaluate(fs2, errs)
		if d2.Verdict != d.Verdict || !slices.Equal(sortedReasons(d), sortedReasons(d2)) || len(d.Triggered) != len(d2.Triggered) {
			t.Fatalf("iter %d: not order independent:\n%+v\n%+v", i, d, d2)
		}
	}
}
