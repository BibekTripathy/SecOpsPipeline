package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BibekTripathy/SecOpsPipeline/internal/finding"
	"github.com/BibekTripathy/SecOpsPipeline/internal/policy"
)

// The local scan used to ignore an IaC file over 1 MiB without a word; it
// must follow the same limits and notices as the gateway.
func TestScanPathsChecksLargeIaCFilesAndReportsCuts(t *testing.T) {
	dir := t.TempDir()
	pad := strings.Repeat("# padding padding padding padding padding\n", 30_000) // ~1.2 MiB
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	write("Dockerfile", pad+"USER root\n")

	ids := func(fs []finding.Finding) (rules []string, skips int) {
		for _, f := range fs {
			rules = append(rules, f.RuleID)
			if f.RuleID == finding.RuleIaCSkipped {
				skips++
			}
		}
		return
	}

	// Default limit: the 1.2 MiB file is read in full.
	got, _, err := scanPaths([]string{dir}, policy.SecretsPolicy{}, policy.ScannerLimits{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	rules, skips := ids(got)
	if skips != 0 || !contains(rules, "docker-user-root") {
		t.Errorf("default limit: rules = %v, want docker-user-root and no skip", rules)
	}

	// A lowered limit cuts it, and the cut is reported.
	got, _, err = scanPaths([]string{dir}, policy.SecretsPolicy{}, policy.ScannerLimits{MaxFileBytes: 64 << 10}, nil)
	if err != nil {
		t.Fatal(err)
	}
	rules, skips = ids(got)
	if skips != 1 || contains(rules, "docker-user-root") {
		t.Errorf("64 KiB limit: rules = %v, want one iac.skipped and no finding past the cut", rules)
	}
}

func contains(ss []string, want string) bool {
	for _, s := range ss {
		if s == want {
			return true
		}
	}
	return false
}
