package main

import (
	"context"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/BibekTripathy/SecOpsPipeline/internal/baseline"
	"github.com/BibekTripathy/SecOpsPipeline/internal/finding"
	"github.com/BibekTripathy/SecOpsPipeline/internal/gateway"
	"github.com/BibekTripathy/SecOpsPipeline/internal/policy"
	"github.com/BibekTripathy/SecOpsPipeline/internal/sarif"
	"github.com/BibekTripathy/SecOpsPipeline/internal/scanner/iac"
	"github.com/BibekTripathy/SecOpsPipeline/internal/scanner/secrets"
	"time"
)

// runScan checks files on disk with the same rules the gateway applies
// to a push.
//
// It exists so the answer to "would this be blocked?" does not require
// pushing and finding out. That makes it useful in a pre-commit hook,
// in CI, and for working out why a policy behaves the way it does --
// and it is how the rules get exercised against this repository itself.
//
// It reads the filesystem rather than a git repository, so it does not
// cover the commit-signature or dependency scanners, which need commits
// and a network respectively.
func runScan(args []string) error {
	fs := flagSet("scan")
	policyFile := fs.String("policy", "", "policy file to evaluate findings against")
	baselineFile := fs.String("baseline", "", "baseline of accepted findings")
	sarifOut := fs.String("sarif", "", "also write a SARIF report to this path")
	quiet := fs.Bool("quiet", false, "print only the verdict line")
	if err := fs.Parse(args); err != nil {
		return err
	}

	paths := fs.Args()
	if len(paths) == 0 {
		paths = []string{"."}
	}

	var bl *baseline.Baseline
	if *baselineFile != "" {
		var err error
		if bl, err = baseline.Load(*baselineFile); err != nil {
			return err
		}
	}

	pol := policy.Default()
	if *policyFile != "" {
		var err error
		if pol, err = policy.Load(*policyFile); err != nil {
			return err
		}
	}

	findings, scanned, err := scanPaths(paths, pol.Secrets, pol.IaC)
	if err != nil {
		return err
	}

	var suppressedCount int
	if bl != nil {
		res := bl.Apply(findings, time.Now())
		suppressedCount = len(res.Suppressed)
		findings = res.Reported
	}

	decision := pol.Evaluate(findings, 0)

	if !*quiet {
		fmt.Print(gateway.Render("(local scan)", fmt.Sprintf("%d file(s)", scanned), findings, decision))
		if suppressedCount > 0 {
			fmt.Printf("  %d finding(s) waived by the baseline\n\n", suppressedCount)
		}
	}

	if *sarifOut != "" {
		f, err := os.Create(*sarifOut)
		if err != nil {
			return fmt.Errorf("create sarif report: %w", err)
		}
		defer f.Close()
		if err := sarif.Write(f, sarif.Build(findings, gateway.Version, map[string]string{
			"verdict": string(decision.Verdict),
			"source":  "local scan",
		})); err != nil {
			return err
		}
		fmt.Printf("wrote %s\n", *sarifOut)
	}

	// A non-zero exit makes this usable as a pre-commit hook or a CI
	// step without any extra glue.
	if decision.Verdict == policy.Block {
		return fmt.Errorf("%d finding(s) would block this push", len(findings))
	}
	return nil
}

// scanPaths walks the given paths and runs the filesystem-capable
// scanners over each file.
func scanPaths(paths []string, sp policy.SecretsPolicy, ip policy.ScannerLimits) ([]finding.Finding, int, error) {
	secretsScanner := secrets.New(nil)
	// The same knobs the gateway reads from the repository's policy.
	if sp.MaxFileBytes > 0 {
		secretsScanner.MaxFileBytes = sp.MaxFileBytes
	}
	if sp.SkipGlobs != nil {
		secretsScanner.SkipPaths = sp.SkipGlobs
	}
	iacScanner := iac.New()
	if ip.MaxFileBytes > 0 {
		iacScanner.MaxFileBytes = ip.MaxFileBytes
	}
	ctx := context.Background()

	var out []finding.Finding
	scanned := 0

	for _, root := range paths {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				// Walking .git would scan every object git has ever
				// stored, and node_modules is someone else's code.
				switch d.Name() {
				case ".git", "node_modules", "vendor", "bin":
					return filepath.SkipDir
				}
				return nil
			}

			info, err := d.Info()
			if err != nil {
				return nil
			}

			rel := path
			if r, err := filepath.Rel(".", path); err == nil && !strings.HasPrefix(r, "..") {
				rel = r
			}

			// Read no more than the scanners will look at; each reports the
			// rest as skipped instead of ignoring the file.
			secretsMax := secretsScanner.MaxFileBytes
			kind, isIaC := iac.KindOf(rel)
			readMax := secretsMax
			if isIaC && iacScanner.MaxFileBytes > readMax {
				readMax = iacScanner.MaxFileBytes
			}
			content, err := readPrefix(path, readMax)
			if err != nil {
				return nil
			}
			scanned++

			out = append(out, stamp(secretsScanner.ScanFile(ctx, rel, content[:min(int64(len(content)), secretsMax)], info.Size()), "secrets")...)
			if isIaC {
				iacMax := iacScanner.MaxFileBytes
				out = append(out, stamp(iacScanner.ScanFile(rel, kind, content[:min(int64(len(content)), iacMax)], info.Size(), iacMax), "iac")...)
			}
			return nil
		})
		if err != nil {
			return nil, scanned, fmt.Errorf("walk %s: %w", root, err)
		}
	}
	return out, scanned, nil
}

// readPrefix reads at most max bytes of a file.
func readPrefix(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, max))
}

// stamp sets the scanner name, which the worker pool would normally do.
func stamp(fs []finding.Finding, name string) []finding.Finding {
	for i := range fs {
		fs[i].Scanner = name
	}
	return fs
}
