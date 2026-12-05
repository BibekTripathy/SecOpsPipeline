// Package finding defines the single result type every scanner plugin emits.
package finding

import (
	"fmt"
	"strconv"
	"strings"
)

// Severity orders findings so policy rules can threshold on them.
type Severity int

const (
	SeverityInfo Severity = iota
	SeverityLow
	SeverityMedium
	SeverityHigh
	SeverityCritical
)

var severityNames = map[Severity]string{
	SeverityInfo:     "info",
	SeverityLow:      "low",
	SeverityMedium:   "medium",
	SeverityHigh:     "high",
	SeverityCritical: "critical",
}

func (s Severity) String() string {
	if n, ok := severityNames[s]; ok {
		return n
	}
	return "unknown"
}

// ParseSeverity reads a severity written in a policy or config file.
func ParseSeverity(s string) (Severity, error) {
	for sev, name := range severityNames {
		if name == s {
			return sev, nil
		}
	}
	return SeverityInfo, fmt.Errorf("unknown severity %q", s)
}

func (s Severity) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

func (s *Severity) UnmarshalText(b []byte) error {
	sev, err := ParseSeverity(string(b))
	if err != nil {
		return err
	}
	*s = sev
	return nil
}

// Verification is what a credential's provider said about a secrets finding.
// Every secrets finding carries one; findings from other scanners leave it
// empty.
type Verification string

const (
	// VerificationNone: not a credential finding (other scanners).
	VerificationNone Verification = ""
	// VerificationVerified: the provider accepted the credential: it is live.
	VerificationVerified Verification = "verified"
	// VerificationUnverified: the provider definitively rejected it
	// (revoked, expired or invalid).
	VerificationUnverified Verification = "unverified"
	// VerificationUnknown: not checked, or the check was inconclusive
	// (verification off, no provider for the rule, error, timeout, rate
	// limited, or a required companion secret was missing).
	VerificationUnknown Verification = "unknown"
)

// Valid reports whether v is one of the three statuses (not None).
func (v Verification) Valid() bool {
	switch v {
	case VerificationVerified, VerificationUnverified, VerificationUnknown:
		return true
	}
	return false
}

// Finding is one problem found in one quarantined push.
type Finding struct {
	// RuleID identifies the detection, e.g. "aws-access-key-id".
	RuleID string `json:"rule_id"`
	// Scanner is the plugin that produced it, e.g. "secrets".
	Scanner  string   `json:"scanner"`
	Severity Severity `json:"severity"`
	Message  string   `json:"message"`

	// Location within the push. Commit is the commit the file version
	// belongs to; a finding with no file (e.g. an unsigned commit) leaves
	// File empty.
	Commit string `json:"commit,omitempty"`
	File   string `json:"file,omitempty"`
	Line   int    `json:"line,omitempty"`

	// Redacted holds a masked excerpt. Scanners must never put raw secret
	// material here: it reaches terminals, SARIF files and the audit log.
	Redacted string `json:"redacted,omitempty"`

	// Verification is the provider's answer for a secrets finding. The
	// reason code behind it lives in Metadata["verification_reason"]. It
	// describes the credential's state, not the finding's identity, so it
	// is never part of a baseline match or any other fingerprint.
	Verification Verification `json:"verification,omitempty"`

	Metadata map[string]string `json:"metadata,omitempty"`
}

func (f Finding) String() string {
	loc := f.File
	if loc == "" {
		loc = f.Commit
	} else if f.Line > 0 {
		loc = fmt.Sprintf("%s:%d", f.File, f.Line)
	}
	return fmt.Sprintf("[%s] %s %s: %s", f.Severity, f.Scanner, loc, f.Message)
}

// Max returns the highest severity in the set, and false if the set is empty.
func Max(fs []Finding) (Severity, bool) {
	if len(fs) == 0 {
		return SeverityInfo, false
	}
	max := fs[0].Severity
	for _, f := range fs[1:] {
		if f.Severity > max {
			max = f.Severity
		}
	}
	return max, true
}

// RuleSecretsSkipped is the rule id of the finding the secrets scanner emits
// for content it did not (fully) scan. A scanner that silently skips a file
// hands an attacker a hiding place, so every skip is reported instead.
//
// The policy engine and the metrics layer key on this id, which is why it
// lives here rather than in the secrets package: neither should have to
// import a scanner to name it.
const RuleSecretsSkipped = "secrets.skipped"

// RuleIaCSkipped and RuleDepsSkipped are the secrets.skipped equivalents for
// the IaC and dependency scanners: a file they did not (fully) check.
const (
	RuleIaCSkipped  = "iac.skipped"
	RuleDepsSkipped = "deps.skipped"
)

// skippedSuffix ends the rule id of every skip notice. The scanner name in
// front of it is the scanner that skipped the content.
const skippedSuffix = ".skipped"

// SkipScanner reports whether ruleID is a skip notice ("<scanner>.skipped")
// and, if so, which scanner emitted it.
//
// Policy and metrics both need to treat every scanner's notices alike
// without listing them, so a new scanner that follows the naming convention
// gets the same handling for free.
func SkipScanner(ruleID string) (string, bool) {
	name, ok := strings.CutSuffix(ruleID, skippedSuffix)
	return name, ok && name != ""
}

// NewSkip builds the notice for a file a scanner did not fully check.
// Severity is low so ordinary skips do not block by default; a policy's
// on_skip setting escalates them. scanned is how many bytes were checked
// (0 when the file was not looked at).
func NewSkip(scanner, file, reason, message string, size, scanned int64) Finding {
	return Finding{
		RuleID:   scanner + skippedSuffix,
		Severity: SeverityLow,
		Message:  message,
		File:     file,
		Metadata: map[string]string{
			"reason":  reason,
			"size":    strconv.FormatInt(size, 10),
			"scanned": strconv.FormatInt(scanned, 10),
		},
	}
}
