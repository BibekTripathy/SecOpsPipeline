package gateway

import (
	"testing"

	"github.com/BibekTripathy/SecOpsPipeline/internal/finding"
	"github.com/BibekTripathy/SecOpsPipeline/internal/policy"
)

// goldenFindings covers every location shape and both redaction states.
func goldenFindings() []finding.Finding {
	return []finding.Finding{
		{RuleID: "low-none", Severity: finding.SeverityLow, Message: "no location", Redacted: "x****y"},
		{RuleID: "medium-commit", Severity: finding.SeverityMedium, Message: "commit only", Commit: "0123456789abcdef"},
		{RuleID: "high-file", Severity: finding.SeverityHigh, Message: "file only", File: "cfg/app.yaml"},
		{RuleID: "aws-access-key-id", Severity: finding.SeverityCritical, Message: "AWS access key id committed", File: "app.go", Line: 12, Redacted: "AKIA****MPLE"},
		{RuleID: "info-short", Severity: finding.SeverityInfo, Message: "short commit", Commit: "abc"},
	}
}

// TestRenderGolden pins the exact bytes of the push terminal output.
func TestRenderGolden(t *testing.T) {
	const findingsBlock = "" +
		"\n  5 finding(s):\n\n" +
		"    critical aws-access-key-id            app.go:12\n" +
		"             AWS access key id committed [AKIA****MPLE]\n" +
		"    high     high-file                    cfg/app.yaml\n" +
		"             file only\n" +
		"    medium   medium-commit                01234567\n" +
		"             commit only\n" +
		"    low      low-none                     -\n" +
		"             no location [x****y]\n" +
		"    info     info-short                   abc\n" +
		"             short commit\n"

	const header = "\n  commit quarantine gateway\n" +
		"  --------------------------------------------------------\n" +
		"  repo     acme/api\n" +
		"  push     p1\n"

	tests := []struct {
		name string
		d    policy.Decision
		want string
	}{
		{
			name: "hold",
			d:    policy.Decision{Verdict: policy.Hold, Reasons: []string{"r1"}},
			want: header + "  verdict  HELD -> awaiting reviewer approval\n" + findingsBlock +
				"\n  why:\n    - r1\n" +
				"\n  Your commits are held in quarantine, not rejected. A reviewer has been\n" +
				"  notified; the push completes once they approve it.\n",
		},
		{
			name: "block",
			d:    policy.Decision{Verdict: policy.Block, Reasons: []string{"r1", "r2"}},
			want: header + "  verdict  BLOCKED -> nothing was pushed\n" + findingsBlock +
				"\n  why:\n    - r1\n    - r2\n" +
				"\n  Your commits were never forwarded. Remove the findings above and push\n" +
				"  again. If a credential was real, rotate it: it exists in your local\n" +
				"  history even though it did not reach the remote.\n",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := Render("acme/api", "p1", goldenFindings(), tc.d); got != tc.want {
				t.Errorf("Render output changed.\n got: %q\nwant: %q", got, tc.want)
			}
		})
	}
}
