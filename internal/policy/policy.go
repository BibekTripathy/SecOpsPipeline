// Package policy turns a set of findings into one of three verdicts.
//
// The engine is deliberately a plain data structure evaluated in order rather
// than an embedded language: a reviewer must be able to read a policy file and
// predict what a push will do. An OPA/Rego backend can be added later behind
// the Engine interface without changing callers.
package policy

import (
	"fmt"
	"os"
	"path"
	"slices"
	"strings"

	"github.com/BibekTripathy/SecOpsPipeline/internal/finding"
	"github.com/BibekTripathy/SecOpsPipeline/internal/globmatch"
	"gopkg.in/yaml.v3"
)

// Verdict is what the gateway does with a quarantined push.
type Verdict string

const (
	// Release forwards the push upstream.
	Release Verdict = "release"
	// Block rejects the push; the developer sees the findings in their terminal.
	Block Verdict = "block"
	// Hold parks the push until a reviewer approves it.
	Hold Verdict = "hold"
)

// rank orders verdicts by strictness so the engine can keep the strictest
// match rather than letting a late permissive rule undo an earlier block.
func (v Verdict) rank() int {
	switch v {
	case Block:
		return 2
	case Hold:
		return 1
	default:
		return 0
	}
}

func (v Verdict) valid() bool { return v == Release || v == Block || v == Hold }

// Policy is a parsed policy file.
type Policy struct {
	Version int `yaml:"version"`

	// Default is the verdict when no rule matches.
	Default Verdict `yaml:"default"`

	// FailClosed decides what happens when a scanner errors. True (the safe
	// setting) turns a scanner failure into a block, so a crashing secrets
	// scanner cannot become a silent bypass.
	FailClosed bool `yaml:"fail_closed"`

	// Secrets tunes how the secrets scanner treats files it cannot fully
	// scan. Omitting it keeps the built-in behaviour.
	Secrets SecretsPolicy `yaml:"secrets"`

	// IaC and Dependencies tune the size limit and skip handling of the IaC
	// and dependency scanners, mirroring Secrets. Omitting them keeps the
	// built-in limits (4 MiB and 32 MiB) and on_skip: report.
	IaC          ScannerLimits `yaml:"iac"`
	Dependencies ScannerLimits `yaml:"dependencies"`

	Rules []Rule `yaml:"rules"`
}

// OnSkip is what a skip notice (secrets.skipped, iac.skipped, deps.skipped)
// does to the verdict.
type OnSkip string

const (
	// OnSkipReport only reports the skip; the verdict is unchanged. This is
	// the default, so a clean push that merely contains an image still
	// releases.
	OnSkipReport OnSkip = "report"
	// OnSkipHold parks the push for review when any file was skipped.
	OnSkipHold OnSkip = "hold"
	// OnSkipBlock rejects the push when any file was skipped.
	OnSkipBlock OnSkip = "block"
)

// maxFileBytesLimit caps secrets.max_file_bytes. The scanner holds up to
// that much of each file in memory, so an unbounded value would let one
// push exhaust the gateway.
const maxFileBytesLimit = 64 << 20

// SecretsPolicy is the policy file's `secrets:` section.
//
// Zero values mean "the scanner's default" (see secrets.DefaultMaxFileBytes
// and secrets.DefaultSkipGlobs), which is why none of the fields is required.
type SecretsPolicy struct {
	// MaxFileBytes is how much of each file is scanned. A larger file is
	// scanned up to this size and the rest is reported as skipped.
	MaxFileBytes int64 `yaml:"max_file_bytes"`
	// SkipGlobs are basename globs of files expected to be binary or
	// generated. Matching one never exempts text content from scanning;
	// it only labels a binary file's skip. Absent keeps the built-in list;
	// an explicit empty list clears it.
	SkipGlobs []string `yaml:"skip_globs"`
	// OnSkip is report (default), hold or block.
	OnSkip OnSkip `yaml:"on_skip"`
}

// skipRule is the implicit rule behind on_skip, evaluated with the file's
// own rules so its reason shows up in the verdict explanation.
func (s SecretsPolicy) skipRule() (Rule, bool) {
	return onSkipRule("secrets", finding.RuleSecretsSkipped, s.OnSkip)
}

// onSkipRule builds the implicit rule for one scanner's on_skip setting. The
// rule is scoped to that scanner, so each scanner's setting governs only its
// own notices.
func onSkipRule(scanner, ruleID string, onSkip OnSkip) (Rule, bool) {
	switch onSkip {
	case OnSkipHold:
		return Rule{Name: scanner + "-on-skip", Scanner: scanner, RuleID: ruleID, Action: Hold}, true
	case OnSkipBlock:
		return Rule{Name: scanner + "-on-skip", Scanner: scanner, RuleID: ruleID, Action: Block}, true
	}
	return Rule{}, false
}

// maxScannerFileBytesLimit caps iac.max_file_bytes and
// dependencies.max_file_bytes. Dependency manifests are parsed whole, so the
// scanner holds a file in memory (several times over while parsing); the cap
// keeps one push from exhausting the gateway while still allowing the
// largest real lockfiles.
const maxScannerFileBytesLimit = 256 << 20

// ScannerLimits is the `iac:` and `dependencies:` section of the policy
// file. Zero values mean the scanner's default (iac.DefaultMaxFileBytes,
// deps.DefaultMaxManifestBytes).
type ScannerLimits struct {
	// MaxFileBytes is the largest file the scanner will check. What happens
	// to a larger one depends on its format (see docs/scanners.md): a
	// structured manifest is not parsed at all, a line-based file has its
	// first MaxFileBytes checked. Either way a skip notice is reported.
	MaxFileBytes int64 `yaml:"max_file_bytes"`
	// OnSkip is report (default), hold or block.
	OnSkip OnSkip `yaml:"on_skip"`
}

func (l *ScannerLimits) validate(section string) error {
	if l.OnSkip == "" {
		l.OnSkip = OnSkipReport
	}
	switch l.OnSkip {
	case OnSkipReport, OnSkipHold, OnSkipBlock:
	default:
		return fmt.Errorf("%s.on_skip: unknown value %q (want report, hold or block)", section, l.OnSkip)
	}
	if l.MaxFileBytes < 0 || l.MaxFileBytes > maxScannerFileBytesLimit {
		return fmt.Errorf("%s.max_file_bytes: %d is outside 0..%d (0 means the default)",
			section, l.MaxFileBytes, maxScannerFileBytesLimit)
	}
	return nil
}

// implicitRules returns the rules behind the on_skip settings.
func (p *Policy) implicitRules() []Rule {
	var out []Rule
	if r, ok := p.Secrets.skipRule(); ok {
		out = append(out, r)
	}
	if r, ok := onSkipRule("iac", finding.RuleIaCSkipped, p.IaC.OnSkip); ok {
		out = append(out, r)
	}
	if r, ok := onSkipRule("deps", finding.RuleDepsSkipped, p.Dependencies.OnSkip); ok {
		out = append(out, r)
	}
	return out
}

func (s *SecretsPolicy) validate() error {
	if s.OnSkip == "" {
		s.OnSkip = OnSkipReport
	}
	switch s.OnSkip {
	case OnSkipReport, OnSkipHold, OnSkipBlock:
	default:
		return fmt.Errorf("secrets.on_skip: unknown value %q (want report, hold or block)", s.OnSkip)
	}
	if s.MaxFileBytes < 0 || s.MaxFileBytes > maxFileBytesLimit {
		return fmt.Errorf("secrets.max_file_bytes: %d is outside 0..%d (0 means the default)",
			s.MaxFileBytes, maxFileBytesLimit)
	}
	for _, g := range s.SkipGlobs {
		if g == "" {
			return fmt.Errorf("secrets.skip_globs: empty glob")
		}
		if _, err := path.Match(g, ""); err != nil {
			return fmt.Errorf("secrets.skip_globs: bad glob %q: %w", g, err)
		}
	}
	return nil
}

// Rule matches findings and assigns a verdict. All set fields must match.
type Rule struct {
	Name string `yaml:"name"`

	// Scanner matches finding.Scanner. Empty or "*" matches any.
	Scanner string `yaml:"scanner"`
	// RuleID matches finding.RuleID, with optional "*" globbing.
	RuleID string `yaml:"rule_id"`
	// MinSeverity matches findings at or above this severity.
	MinSeverity *finding.Severity `yaml:"min_severity"`
	// PathGlob matches finding.File against a filepath.Match pattern.
	PathGlob string `yaml:"path_glob"`
	// Verification restricts the rule to secrets findings whose credential
	// verification status is one of the listed values (verified,
	// unverified, unknown). An empty list means "any", including findings
	// with no status at all. When the list is non-empty, a finding with no
	// status (other scanners, skip notices) never matches. Listing a value
	// twice is harmless and accepted.
	//
	// Verification can never lower a verdict: see Evaluate.
	Verification []finding.Verification `yaml:"verification"`

	Action Verdict `yaml:"action"`
}

// Decision is the engine's answer for one push.
type Decision struct {
	Verdict Verdict
	// Reasons explains the verdict in terms a developer sees in their
	// terminal, one line per triggering rule.
	Reasons []string
	// Triggered pairs each matched finding with the rule that matched it.
	Triggered []Match
}

// Match is one finding caught by one rule.
type Match struct {
	Rule    string
	Finding finding.Finding
}

// Default returns a conservative starter policy, used when no policy file is
// configured.
func Default() *Policy {
	critical := finding.SeverityHigh
	return &Policy{
		Version:    1,
		Default:    Release,
		FailClosed: true,
		Rules: []Rule{
			{Name: "any-secret", Scanner: "secrets", Action: Block},
			{Name: "high-severity", Scanner: "*", MinSeverity: &critical, Action: Block},
		},
	}
}

// Load reads and validates a policy file.
func Load(filename string) (*Policy, error) {
	b, err := os.ReadFile(filename)
	if err != nil {
		return nil, fmt.Errorf("read policy: %w", err)
	}
	var p Policy
	dec := yaml.NewDecoder(strings.NewReader(string(b)))
	dec.KnownFields(true)
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("parse policy %s: %w", filename, err)
	}
	if err := p.Validate(); err != nil {
		return nil, fmt.Errorf("invalid policy %s: %w", filename, err)
	}
	return &p, nil
}

// Validate rejects a policy the engine cannot evaluate unambiguously. A
// malformed policy must fail at startup, never at push time.
func (p *Policy) Validate() error {
	if p.Version != 1 {
		return fmt.Errorf("unsupported version %d (want 1)", p.Version)
	}
	if p.Default == "" {
		p.Default = Release
	}
	if !p.Default.valid() {
		return fmt.Errorf("default: unknown verdict %q", p.Default)
	}
	if err := p.Secrets.validate(); err != nil {
		return err
	}
	if err := p.IaC.validate("iac"); err != nil {
		return err
	}
	if err := p.Dependencies.validate("dependencies"); err != nil {
		return err
	}
	if len(p.Rules) == 0 {
		return fmt.Errorf("policy has no rules")
	}
	seen := map[string]bool{}
	for i, r := range p.Rules {
		if r.Name == "" {
			return fmt.Errorf("rules[%d]: name is required", i)
		}
		if seen[r.Name] {
			return fmt.Errorf("rules[%d]: duplicate rule name %q", i, r.Name)
		}
		seen[r.Name] = true
		if !r.Action.valid() {
			return fmt.Errorf("rule %q: unknown action %q", r.Name, r.Action)
		}
		if r.PathGlob != "" && !globmatch.Valid(r.PathGlob) {
			return fmt.Errorf("rule %q: bad path_glob %q", r.Name, r.PathGlob)
		}
		for _, v := range r.Verification {
			if !v.Valid() {
				return fmt.Errorf("rule %q: verification: unknown value %q (want verified, unverified or unknown)", r.Name, string(v))
			}
		}
	}
	return nil
}

// Evaluate applies the policy to a push's findings. scannerErrors is the
// number of scanners that failed to run.
//
// Every rule is evaluated against every finding and the strictest matching
// verdict wins, so rule order in the file does not change the outcome.
//
// Credential verification can never lower a verdict. The decision is computed
// twice: on the findings as given, and on a copy where every verification
// status is replaced by "unknown", which is what the push would look like with
// verification off. The stricter of the two is returned. Every caller goes
// through here, so none can bypass the guarantee.
func (p *Policy) Evaluate(findings []finding.Finding, scannerErrors int) Decision {
	given, _ := p.evaluate(findings, scannerErrors)

	hasStatus := false
	blind := make([]finding.Finding, len(findings))
	copy(blind, findings)
	for i := range blind {
		if blind[i].Verification != finding.VerificationNone {
			blind[i].Verification = finding.VerificationUnknown
			hasStatus = true
		}
	}
	if !hasStatus {
		return given
	}

	floor, floorIdx := p.evaluate(blind, scannerErrors)
	if given.Verdict.rank() >= floor.Verdict.rank() {
		return given
	}
	// Report the caller's own findings, not the status-stripped copies.
	for i := range floor.Triggered {
		floor.Triggered[i].Finding = findings[floorIdx[i]]
	}
	floor.Reasons = append(floor.Reasons,
		fmt.Sprintf("verdict kept at %s: credential verification may not relax it", floor.Verdict))
	return floor
}

// evaluate is one pass of the rules. The returned indices give, for each
// Triggered entry, the position of its finding in the input.
func (p *Policy) evaluate(findings []finding.Finding, scannerErrors int) (Decision, []int) {
	d := Decision{Verdict: p.Default}

	if scannerErrors > 0 && p.FailClosed {
		d.Verdict = Block
		d.Reasons = append(d.Reasons,
			fmt.Sprintf("%d scanner(s) failed and policy is fail_closed", scannerErrors))
	}

	rules := p.Rules
	if implicit := p.implicitRules(); len(implicit) > 0 {
		rules = append(append([]Rule(nil), rules...), implicit...)
	}

	var idx []int
	counted := map[string]int{}
	for i, f := range findings {
		for _, r := range rules {
			if !r.matches(f) {
				continue
			}
			d.Triggered = append(d.Triggered, Match{Rule: r.Name, Finding: f})
			idx = append(idx, i)
			counted[r.Name]++
			if r.Action.rank() > d.Verdict.rank() {
				d.Verdict = r.Action
			}
		}
	}

	for _, r := range rules {
		if n := counted[r.Name]; n > 0 {
			d.Reasons = append(d.Reasons,
				fmt.Sprintf("rule %q -> %s (%d finding(s))", r.Name, r.Action, n))
		}
	}
	return d, idx
}

func (r Rule) matches(f finding.Finding) bool {
	// A skipped-content notice is not a finding about the content. A broad
	// rule such as "any finding from the secrets scanner -> block" must keep
	// meaning "a secret was found", and "any iac finding" "a misconfiguration
	// was found", so only a rule that names the notice (secrets.skipped,
	// iac.skipped, deps.skipped, or a glob such as *.skipped) or the
	// scanner's on_skip setting acts on one.
	if _, skip := finding.SkipScanner(f.RuleID); skip && (r.RuleID == "" || r.RuleID == "*") {
		return false
	}
	if r.Scanner != "" && r.Scanner != "*" && r.Scanner != f.Scanner {
		return false
	}
	if r.RuleID != "" && r.RuleID != "*" && !globmatch.Match(r.RuleID, f.RuleID) {
		return false
	}
	if r.MinSeverity != nil && f.Severity < *r.MinSeverity {
		return false
	}
	if r.PathGlob != "" && !globmatch.Match(r.PathGlob, f.File) {
		return false
	}
	if len(r.Verification) > 0 && !slices.Contains(r.Verification, f.Verification) {
		return false
	}
	return true
}
