package iac

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/BibekTripathy/SecOpsPipeline/internal/finding"
	"github.com/BibekTripathy/SecOpsPipeline/internal/gitutil"
	"github.com/BibekTripathy/SecOpsPipeline/internal/scanner"
)

// scanTarget writes files into a scratch repo and scans them through Scan,
// so the read path (ReadFilePrefix) is under test too.
func scanTarget(t *testing.T, s *Scanner, limits map[string]int64, files map[string]string) []finding.Finding {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not on PATH")
	}
	dir := t.TempDir()
	git := func(args ...string) string {
		out, err := exec.Command("git", append([]string{"-C", dir}, args...)...).CombinedOutput()
		if err != nil {
			t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
		}
		return strings.TrimSpace(string(out))
	}
	git("init", "--quiet")

	var changed []gitutil.ChangedFile
	for name, content := range files {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	git("add", "-A")
	for name := range files {
		changed = append(changed, gitutil.ChangedFile{Path: name, Status: "A", Blob: git("rev-parse", ":"+name)})
	}

	target := &scanner.Target{Repo: "acme/api", Git: gitutil.At(dir), Files: changed, MaxFileBytes: limits}
	out, err := s.Scan(context.Background(), target)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	return out
}

func ruleIDs(fs []finding.Finding) []string {
	var ids []string
	for _, f := range fs {
		ids = append(ids, f.RuleID)
	}
	return ids
}

func skipOf(t *testing.T, fs []finding.Finding) finding.Finding {
	t.Helper()
	var got []finding.Finding
	for _, f := range fs {
		if f.RuleID == finding.RuleIaCSkipped {
			got = append(got, f)
		}
	}
	if len(got) != 1 {
		t.Fatalf("want exactly one iac.skipped, got %d in %v", len(got), ruleIDs(fs))
	}
	if got[0].Severity != finding.SeverityLow {
		t.Errorf("skip severity = %s, want low", got[0].Severity)
	}
	return got[0]
}

func noSkip(t *testing.T, fs []finding.Finding) {
	t.Helper()
	for _, f := range fs {
		if f.RuleID == finding.RuleIaCSkipped {
			t.Errorf("unexpected skip notice: %+v", f)
		}
	}
}

// A Kubernetes manifest of just over 1 MiB used to get no checks at all.
func TestLargeManifestIsCheckedUnderTheDefaultLimit(t *testing.T) {
	filler := strings.Repeat("# padding padding padding padding padding padding\n", 25_000) // ~1.2 MiB
	manifest := "kind: Pod\nspec:\n  hostNetwork: true\n" + filler + "  privileged: true\n"
	if len(manifest) <= 1<<20 {
		t.Fatalf("fixture is %d bytes, want over 1 MiB", len(manifest))
	}

	got := scanTarget(t, New(), nil, map[string]string{"k8s/big.yaml": manifest})
	if !has(ruleIDs(got), "k8s-host-network") || !has(ruleIDs(got), "k8s-privileged-container") {
		t.Errorf("got %v, want both findings from a >1 MiB manifest", ruleIDs(got))
	}
	noSkip(t, got)
}

func TestOversizeLineBasedFileIsCheckedInPartAndReported(t *testing.T) {
	// 100 bytes of padding per line keeps the arithmetic obvious.
	pad := strings.Repeat("# "+strings.Repeat("x", 97)+"\n", 20)
	file := "USER root\n" + pad + "FROM golang:latest\n"

	got := scanTarget(t, New(), map[string]int64{"iac": 1000}, map[string]string{"Dockerfile": file})

	skip := skipOf(t, got)
	if skip.File != "Dockerfile" || skip.Metadata["reason"] != ReasonTooLarge {
		t.Errorf("skip = %+v", skip)
	}
	if skip.Metadata["size"] != strconv.Itoa(len(file)) {
		t.Errorf("size = %q, want %d", skip.Metadata["size"], len(file))
	}
	// The prefix was checked: the rule inside it fired. The rule past the
	// cut did not, and the notice is what says so.
	ids := ruleIDs(got)
	if !has(ids, "docker-user-root") {
		t.Errorf("rule inside the prefix missed: %v", ids)
	}
	if has(ids, "docker-latest-tag") {
		t.Errorf("rule past the limit fired: %v", ids)
	}
}

// A half line can match a rule the whole line would not.
func TestPrefixIsCutAtALineBoundary(t *testing.T) {
	s := New()
	file := "FROM node:18\nUSER app\n"
	// Cut right after "FROM node": it would read as an untagged image.
	got := s.ScanFile("Dockerfile", KindDockerfile, []byte(file[:9]), int64(len(file)), 9)
	if has(ruleIDs(got), "docker-untagged-image") {
		t.Errorf("a half line produced a finding: %v", ruleIDs(got))
	}
	if skipOf(t, got).Metadata["scanned"] != "0" {
		t.Errorf("scanned = %q, want 0 when no whole line fits", skipOf(t, got).Metadata["scanned"])
	}
}

func TestOversizeJSONIsNotCheckedInPart(t *testing.T) {
	s := New()
	file := "{\"resource\":{}}\n" // would match nothing today; the point is the path
	got := s.ScanFile("infra/main.tf.json", KindTerraform, []byte(file[:5]), int64(len(file)), 5)
	if len(got) != 1 {
		t.Fatalf("got %v, want only the skip notice", ruleIDs(got))
	}
	skip := skipOf(t, got)
	if skip.Metadata["reason"] != ReasonTooLarge || skip.Metadata["scanned"] != "0" {
		t.Errorf("skip = %+v", skip.Metadata)
	}
}

func TestSizeBoundary(t *testing.T) {
	line := "USER root\n"
	for _, tc := range []struct {
		name     string
		size     int
		wantSkip bool
	}{
		{"exactly at the limit", 1000, false},
		{"one byte over", 1001, true},
		{"just under", 999, false},
	} {
		file := line + strings.Repeat("#", tc.size-len(line))
		got := scanTarget(t, New(), map[string]int64{"iac": 1000}, map[string]string{"Dockerfile": file})
		if !has(ruleIDs(got), "docker-user-root") {
			t.Errorf("%s: finding missing: %v", tc.name, ruleIDs(got))
		}
		if hasSkip := has(ruleIDs(got), finding.RuleIaCSkipped); hasSkip != tc.wantSkip {
			t.Errorf("%s: skip notice = %v, want %v", tc.name, hasSkip, tc.wantSkip)
		}
	}
}

func TestPolicyLimitOverridesDefaultBothWays(t *testing.T) {
	file := "kind: Pod\n" + strings.Repeat("# pad\n", 50_000) + "  privileged: true\n" // ~300 KiB

	// Smaller than the file: cut, and the late finding is not seen.
	got := scanTarget(t, New(), map[string]int64{"iac": 100 << 10}, map[string]string{"pod.yaml": file})
	skipOf(t, got)
	if has(ruleIDs(got), "k8s-privileged-container") {
		t.Error("finding past a lowered limit was reported")
	}

	// Larger than the default scanner limit: the whole file is read.
	s := New()
	s.MaxFileBytes = 100 << 10
	got = scanTarget(t, s, map[string]int64{"iac": 1 << 20}, map[string]string{"pod.yaml": file})
	noSkip(t, got)
	if !has(ruleIDs(got), "k8s-privileged-container") {
		t.Errorf("raised limit did not apply: %v", ruleIDs(got))
	}
}

func TestBinaryContentIsReportedNotSilentlyDropped(t *testing.T) {
	// UTF-16 text is what a text pattern cannot see.
	utf16 := "U\x00S\x00E\x00R\x00 \x00r\x00o\x00o\x00t\x00\n\x00"
	got := scanTarget(t, New(), nil, map[string]string{"Dockerfile": utf16})
	skip := skipOf(t, got)
	if skip.Metadata["reason"] != ReasonBinary {
		t.Errorf("reason = %q, want binary", skip.Metadata["reason"])
	}
	if len(got) != 1 {
		t.Errorf("got %v", ruleIDs(got))
	}
}

// bufio.Scanner used to stop at a line over 1 MiB and drop everything after
// it without a word.
func TestVeryLongLineDoesNotHideLaterLines(t *testing.T) {
	file := "# " + strings.Repeat("x", 2<<20) + "\nUSER root\n"
	got := scanTarget(t, New(), nil, map[string]string{"Dockerfile": file})
	if !has(ruleIDs(got), "docker-user-root") {
		t.Errorf("a line after a 2 MiB line was not checked: %v", ruleIDs(got))
	}
	noSkip(t, got)
}

func TestScanContentIsUnlimited(t *testing.T) {
	s := New()
	s.MaxFileBytes = 1
	if ids := ruleIDs(s.ScanContent("Dockerfile", KindDockerfile, []byte("USER root\n"))); !has(ids, "docker-user-root") {
		t.Errorf("ScanContent must apply the rules to exactly what it is given: %v", ids)
	}
}

func TestCRLFLinesStillMatch(t *testing.T) {
	if ids := scan(t, "Dockerfile", "FROM golang:1.22\r\nUSER root\r\n"); !has(ids, "docker-user-root") {
		t.Errorf("CRLF file: %v", ids)
	}
}
