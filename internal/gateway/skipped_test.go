package gateway

import (
	"strings"
	"testing"

	"github.com/BibekTripathy/SecOpsPipeline/internal/finding"
	"github.com/BibekTripathy/SecOpsPipeline/internal/metrics"
)

func TestObserveSkippedCountsOnlySkipFindingsByReason(t *testing.T) {
	g := &Gateway{Metrics: metrics.New()}
	g.observeSkipped([]finding.Finding{
		{RuleID: finding.RuleSecretsSkipped, Metadata: map[string]string{"reason": "binary"}},
		{RuleID: finding.RuleSecretsSkipped, Metadata: map[string]string{"reason": "too-large"}},
		{RuleID: finding.RuleSecretsSkipped, Metadata: map[string]string{"reason": "binary"}},
		{RuleID: finding.RuleIaCSkipped, Metadata: map[string]string{"reason": "too-large"}},
		{RuleID: finding.RuleDepsSkipped, Metadata: map[string]string{"reason": "unparseable"}},
		{RuleID: "aws-access-key-id"},
	})

	out := g.Metrics.Render()
	for _, want := range []string{
		`gateway_scan_skipped_total{scanner="secrets",reason="binary"} 2`,
		`gateway_scan_skipped_total{scanner="secrets",reason="too-large"} 1`,
		`gateway_scan_skipped_total{scanner="iac",reason="too-large"} 1`,
		`gateway_scan_skipped_total{scanner="deps",reason="unparseable"} 1`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestObserveSkippedWithoutMetricsIsANoop(t *testing.T) {
	(&Gateway{}).observeSkipped([]finding.Finding{{RuleID: finding.RuleSecretsSkipped}})
}
