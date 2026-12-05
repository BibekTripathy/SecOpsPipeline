package secrets

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/BibekTripathy/SecOpsPipeline/internal/finding"
	"github.com/BibekTripathy/SecOpsPipeline/internal/gitutil"
	"github.com/BibekTripathy/SecOpsPipeline/internal/scanner"
)

// stubVerifier records every VerifyAll call and answers from fn.
type stubVerifier struct {
	mu    sync.Mutex
	calls [][]Candidate
	fn    func(Candidate) Result
}

func (s *stubVerifier) VerifyAll(_ context.Context, cs []Candidate) []Result {
	s.mu.Lock()
	s.calls = append(s.calls, append([]Candidate(nil), cs...))
	s.mu.Unlock()
	out := make([]Result, len(cs))
	for i, c := range cs {
		out[i] = s.fn(c)
	}
	return out
}

func always(st finding.Verification, reason string) func(Candidate) Result {
	return func(Candidate) Result { return Result{Status: st, Reason: reason} }
}

const (
	// A lowercase run has entropy below the threshold, so this token gets the
	// base (medium) severity; the random one gets the entropy layer's high.
	lowEntGH  = "ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	highEntGH = "ghp_a8Zk2Qx9Lm4Pw7Rt1Vb6Nc3Yd5Fg0HjKsXeQ"
	// 40-character secret access keys.
	awsSecA = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
	awsSecB = "abcdefghij/KLMNOPQRST+uvwxyz0123456789AB"
	awsIDB  = "AKIAJ5ZQ7X2M4N8P3RTV"
)

// pushWith builds a hand-made push target with the given files.
func pushWith(t *testing.T, files map[string]string) *scanner.Target {
	t.Helper()
	tg, _ := target(t, "refs/heads/main", "Dev", "Dev")
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	tmp := t.TempDir()
	for i, n := range names {
		p := filepath.Join(tmp, fmt.Sprint(i))
		if err := os.WriteFile(p, []byte(files[n]), 0o644); err != nil {
			t.Fatal(err)
		}
		blob := gitIn(t, tg.Git.Path, nil, "hash-object", "-w", p)
		tg.Files = append(tg.Files, gitutil.ChangedFile{Path: n, Status: "A", Blob: blob})
	}
	return tg
}

func scanWith(t *testing.T, tg *scanner.Target, v Verifier) []finding.Finding {
	t.Helper()
	s := New(v)
	fs, err := s.Scan(context.Background(), tg)
	if err != nil {
		t.Fatal(err)
	}
	return fs
}

func secretsFindings(fs []finding.Finding) []finding.Finding {
	var out []finding.Finding
	for _, f := range fs {
		if _, skip := finding.SkipScanner(f.RuleID); !skip {
			out = append(out, f)
		}
	}
	return out
}

func TestVerificationNeverLowersSeverity(t *testing.T) {
	files := map[string]string{
		"low.txt":  "t := " + `"` + lowEntGH + `"` + "\n",
		"high.txt": "t := " + `"` + highEntGH + `"` + "\n",
		"gen.txt":  `password = "correct-horse-battery"` + "\n",
		"aws.txt":  `key := "` + awsKey + `"` + "\n",
	}
	base := secretsFindings(scanWith(t, pushWith(t, files), nil))
	if len(base) < 4 {
		t.Fatalf("baseline findings = %+v", base)
	}
	sawEntropy, sawPlain := false, false
	for _, f := range base {
		if f.Severity == finding.SeverityHigh {
			sawEntropy = true
		}
		if f.Severity == finding.SeverityMedium {
			sawPlain = true
		}
	}
	if !sawEntropy || !sawPlain {
		t.Fatalf("test needs both an entropy and a non-entropy match: %+v", base)
	}

	cases := []struct {
		st     finding.Verification
		reason string
	}{
		{finding.VerificationVerified, VerifyProvider},
		{finding.VerificationVerified, VerifyCached},
		{finding.VerificationUnverified, VerifyProvider},
		{finding.VerificationUnknown, VerifyError},
		{finding.VerificationUnknown, VerifyTimeout},
		{finding.VerificationUnknown, VerifyNoProvider},
	}
	for _, tc := range cases {
		t.Run(string(tc.st)+"/"+tc.reason, func(t *testing.T) {
			got := secretsFindings(scanWith(t, pushWith(t, files), &stubVerifier{fn: always(tc.st, tc.reason)}))
			if len(got) != len(base) {
				t.Fatalf("finding count %d != %d", len(got), len(base))
			}
			for i, f := range got {
				want := base[i].Severity
				if tc.st == finding.VerificationVerified {
					want = finding.SeverityCritical
				}
				if f.Severity != want {
					t.Errorf("%s %s: severity %v, want %v (base %v)", f.File, f.RuleID, f.Severity, want, base[i].Severity)
				}
				if f.Severity < base[i].Severity {
					t.Errorf("verification lowered %s from %v to %v", f.File, base[i].Severity, f.Severity)
				}
				if f.Verification != tc.st || f.Metadata[MetaVerificationReason] != tc.reason {
					t.Errorf("%s: verification %q/%q, want %q/%q", f.File, f.Verification, f.Metadata[MetaVerificationReason], tc.st, tc.reason)
				}
			}
		})
	}
}

func TestEverySecretsFindingGetsAStatusAndNoticesDoNot(t *testing.T) {
	files := map[string]string{
		"a.txt":   `key := "` + awsKey + `"` + "\n" + `aws_secret_access_key = "` + awsSecA + `"` + "\n",
		"gen.txt": `password = "correct-horse-battery"` + "\n",
		"pk.txt":  "-----BEGIN RSA PRIVATE KEY-----\n",
		"bin.dat": "\x00\x01 binary AKIAIOSFODNN7EXAMPLE",
		"big.txt": strings.Repeat("x", 2000) + "\n",
	}
	check := func(t *testing.T, fs []finding.Finding, wantStatus finding.Verification, wantReason string) {
		t.Helper()
		var notices, hits int
		for _, f := range fs {
			if _, skip := finding.SkipScanner(f.RuleID); skip {
				notices++
				if f.Verification != finding.VerificationNone {
					t.Errorf("skip notice has status %q", f.Verification)
				}
				if _, ok := f.Metadata[MetaVerificationReason]; ok {
					t.Errorf("skip notice has a verification reason")
				}
				continue
			}
			hits++
			if f.Verification != wantStatus || f.Metadata[MetaVerificationReason] != wantReason {
				t.Errorf("%s %s: %q/%q, want %q/%q", f.File, f.RuleID, f.Verification, f.Metadata[MetaVerificationReason], wantStatus, wantReason)
			}
		}
		if notices == 0 || hits < 4 {
			t.Errorf("notices=%d hits=%d: test input too weak", notices, hits)
		}
	}
	mk := func() *scanner.Target {
		tg := pushWith(t, files)
		return tg
	}

	t.Run("disabled", func(t *testing.T) {
		check(t, scanWith(t, mk(), nil), finding.VerificationUnknown, VerifyDisabled)
	})
	t.Run("enabled", func(t *testing.T) {
		v := &stubVerifier{fn: always(finding.VerificationUnknown, VerifyNoProvider)}
		check(t, scanWith(t, mk(), v), finding.VerificationUnknown, VerifyNoProvider)
	})
}

func TestDisabledVerifierMakesNoCalls(t *testing.T) {
	// A nil Verifier interface: nothing to call, every finding disabled.
	fs := secretsFindings(scanWith(t, pushWith(t, map[string]string{"a.txt": `k = "` + awsKey + `"`}), nil))
	if len(fs) != 1 || fs[0].Verification != finding.VerificationUnknown || fs[0].Metadata[MetaVerificationReason] != VerifyDisabled {
		t.Fatalf("findings = %+v", fs)
	}
}

func TestOneVerifyAllCallPerPushWithDedupedCandidates(t *testing.T) {
	files := map[string]string{}
	for i := 0; i < 5; i++ {
		files[fmt.Sprintf("f%d.txt", i)] = `token := "` + highEntGH + `"` + "\n"
	}
	files["other.txt"] = `k := "` + awsKey + `"` + "\n"
	v := &stubVerifier{fn: always(finding.VerificationUnverified, VerifyProvider)}
	fs := secretsFindings(scanWith(t, pushWith(t, files), v))

	if len(v.calls) != 1 {
		t.Fatalf("VerifyAll called %d times, want once per push", len(v.calls))
	}
	if n := len(v.calls[0]); n != 2 {
		t.Errorf("%d candidates for 5 copies of one token and one key, want 2: %+v", n, v.calls[0])
	}
	if len(fs) != 6 {
		t.Errorf("findings = %d, want 6 (every location still reported)", len(fs))
	}
	for _, f := range fs {
		if f.Verification != finding.VerificationUnverified {
			t.Errorf("%s: %q", f.File, f.Verification)
		}
	}
}

func TestCompanionsAreSameBlobAndNearestFirst(t *testing.T) {
	content := strings.Join([]string{
		`aws_secret_access_key = "` + awsSecB + `"`, // line 1: far
		`x`,
		`x`,
		`x`,
		`id = "` + awsKey + `"`, // line 5
		`aws_secret_access_key = "` + awsSecA + `"`, // line 6: nearest
		`x`,
	}, "\n")
	files := map[string]string{
		"a.txt": content,
		// The same key id elsewhere, with no secret key in its own blob.
		"b.txt": `id = "` + awsKey + `"`,
		"c.txt": `aws_secret_access_key = "` + awsSecB + `"`,
	}
	v := &stubVerifier{fn: always(finding.VerificationUnknown, VerifyNoProvider)}
	scanWith(t, pushWith(t, files), v)

	var withPair, withoutPair int
	for _, c := range v.calls[0] {
		if c.RuleID != "aws-access-key-id" {
			continue
		}
		got := c.Companions["aws-secret-access-key"]
		switch {
		case len(got) == 0:
			withoutPair++
		case len(got) == 2 && got[0] == awsSecA && got[1] == awsSecB:
			withPair++
		default:
			t.Errorf("companions = %v, want [nearest far]", got)
		}
	}
	if withPair != 1 || withoutPair != 1 {
		t.Errorf("candidates with pair=%d without=%d, want 1 and 1 (blobs must not mix)", withPair, withoutPair)
	}
}

func TestSecretKeyInheritsItsPairsResult(t *testing.T) {
	files := map[string]string{
		"paired.txt": `id = "` + awsKey + `"` + "\n" + `aws_secret_access_key = "` + awsSecA + `"` + "\n",
		"orphan.txt": `aws_secret_access_key = "` + awsSecB + `"` + "\n",
	}
	// Only the key id is verifiable; the engine answers no_provider for the rest.
	v := &stubVerifier{fn: func(c Candidate) Result {
		if c.RuleID == "aws-access-key-id" {
			return Result{Status: finding.VerificationVerified, Reason: VerifyProvider}
		}
		return Result{Status: finding.VerificationUnknown, Reason: VerifyNoProvider}
	}}
	fs := scanWith(t, pushWith(t, files), v)

	for _, f := range secretsFindings(fs) {
		if f.RuleID == "generic-assigned-secret" {
			continue // the assignment also matches the generic rule
		}
		switch {
		case f.File == "paired.txt":
			if f.Verification != finding.VerificationVerified || f.Severity != finding.SeverityCritical ||
				f.Metadata[MetaVerificationReason] != VerifyProvider {
				t.Errorf("%s %s: %q/%v/%q, want verified/critical/provider", f.File, f.RuleID, f.Verification, f.Severity, f.Metadata[MetaVerificationReason])
			}
		case f.File == "orphan.txt":
			if f.Verification != finding.VerificationUnknown || f.Metadata[MetaVerificationReason] != VerifyNoProvider {
				t.Errorf("orphan secret key: %q/%q", f.Verification, f.Metadata[MetaVerificationReason])
			}
		}
	}
}

func TestScanContentAndScanFileNeverVerify(t *testing.T) {
	v := &stubVerifier{fn: always(finding.VerificationVerified, VerifyProvider)}
	s := New(v)
	in := []byte(`k := "` + awsKey + `"`)
	for name, fs := range map[string][]finding.Finding{
		"ScanContent": s.ScanContent(context.Background(), "a.go", in),
		"ScanFile":    s.ScanFile(context.Background(), "a.go", in, int64(len(in))),
	} {
		if len(fs) != 1 {
			t.Fatalf("%s findings = %+v", name, fs)
		}
		if fs[0].Verification != finding.VerificationUnknown || fs[0].Metadata[MetaVerificationReason] != VerifyDisabled {
			t.Errorf("%s: %q/%q, want unknown/disabled", name, fs[0].Verification, fs[0].Metadata[MetaVerificationReason])
		}
		if fs[0].Severity == finding.SeverityCritical {
			t.Errorf("%s raised severity without verifying", name)
		}
	}
	if len(v.calls) != 0 {
		t.Errorf("verifier called %d times", len(v.calls))
	}
}

func TestBrokenVerifierResultsBecomeUnknownError(t *testing.T) {
	short := verifierFunc(func(context.Context, []Candidate) []Result { return nil })
	bad := verifierFunc(func(_ context.Context, cs []Candidate) []Result {
		return make([]Result, len(cs)) // Status None is not a valid result
	})
	for name, v := range map[string]Verifier{"short": short, "none-status": bad} {
		fs := secretsFindings(scanWith(t, pushWith(t, map[string]string{"a.txt": `k = "` + awsKey + `"`}), v))
		if len(fs) != 1 || fs[0].Verification != finding.VerificationUnknown || fs[0].Metadata[MetaVerificationReason] != VerifyError {
			t.Errorf("%s: %+v", name, fs)
		}
	}
}

type verifierFunc func(context.Context, []Candidate) []Result

func (f verifierFunc) VerifyAll(ctx context.Context, cs []Candidate) []Result { return f(ctx, cs) }

func TestRawSecretsNeverReachFindings(t *testing.T) {
	files := map[string]string{
		"a.txt": `k = "` + awsKey + `"` + "\n" + `aws_secret_access_key = "` + awsSecA + `"` + "\n" +
			`t = "` + highEntGH + `"` + "\n",
	}
	v := &stubVerifier{fn: always(finding.VerificationVerified, VerifyProvider)}
	fs := scanWith(t, pushWith(t, files), v)
	for _, s := range []string{awsKey, awsSecA, highEntGH} {
		noRaw(t, fs, s)
		for _, f := range fs {
			if strings.Contains(fmt.Sprintf("%+v", f), s) {
				t.Errorf("finding carries a raw secret: %+v", f)
			}
		}
	}
}
