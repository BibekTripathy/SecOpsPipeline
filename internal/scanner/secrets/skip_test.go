package secrets

import (
	"context"
	"strconv"
	"strings"
	"testing"

	"github.com/BibekTripathy/SecOpsPipeline/internal/finding"
)

const awsKey = "AKIAIOSFODNN7EXAMPLE"

func skipReasons(fs []finding.Finding) []string {
	var out []string
	for _, f := range fs {
		if f.RuleID == finding.RuleSecretsSkipped {
			out = append(out, f.Metadata["reason"])
		}
	}
	return out
}

func scanAs(path string, content []byte) []finding.Finding {
	return New(nil).ScanContent(context.Background(), path, content)
}

func TestBinaryFileIsReportedNotSilentlySkipped(t *testing.T) {
	// The evasion this guards: a NUL byte first makes the file "binary".
	content := append([]byte{0}, []byte("key = \""+awsKey+"\"\n")...)
	fs := scanAs("config.go", content)

	if hasRule(fs, "aws-access-key-id") {
		t.Error("binary content is not pattern-scanned; the skip is what must be visible")
	}
	if got := skipReasons(fs); len(got) != 1 || got[0] != ReasonBinary {
		t.Fatalf("skip reasons = %v, want [binary]", got)
	}
	f := fs[0]
	if f.Severity != finding.SeverityLow || f.File != "config.go" {
		t.Errorf("finding = %+v, want low severity with the path", f)
	}
}

func TestBinaryFileOnSkipListGetsExtensionReason(t *testing.T) {
	fs := scanAs("img/logo.png", []byte("\x89PNG\r\n\x1a\n\x00\x00"))
	if got := skipReasons(fs); len(got) != 1 || got[0] != ReasonExtension {
		t.Errorf("skip reasons = %v, want [skipped-extension]", got)
	}
}

// Extension alone must not exempt text: a file renamed x.png, x.lock or
// go.sum is scanned like any other.
func TestTextFileWithSkipListedNameIsStillScanned(t *testing.T) {
	for _, name := range []string{"x.png", "x.lock", "dir/go.sum", "bundle.min.js", "doc.pdf"} {
		fs := scanAs(name, []byte("token = \""+awsKey+"\"\n"))
		if !hasRule(fs, "aws-access-key-id") {
			t.Errorf("%s: secret in text content was not detected", name)
		}
		if got := skipReasons(fs); len(got) != 0 {
			t.Errorf("%s: scanned text must not be reported as skipped, got %v", name, got)
		}
	}
}

func TestOversizedFileIsScannedUpToTheLimitAndReported(t *testing.T) {
	s := New(nil)
	s.MaxFileBytes = 1024

	head := "key = \"" + awsKey + "\"\n"
	pad := strings.Repeat("x\n", 600) // pushes the tail past the limit
	tail := "late = \"AKIAIOSFODNN7EXAMPL2\"\n"
	content := []byte(head + pad + tail)

	fs := s.ScanContent(context.Background(), "big.txt", content)

	var keyLines []int
	for _, f := range fs {
		if f.RuleID == "aws-access-key-id" {
			keyLines = append(keyLines, f.Line)
		}
	}
	if len(keyLines) != 1 || keyLines[0] != 1 {
		t.Errorf("aws key lines = %v, want only line 1: the first MaxFileBytes are scanned, the rest is not", keyLines)
	}
	if got := skipReasons(fs); len(got) != 1 || got[0] != ReasonTooLarge {
		t.Fatalf("skip reasons = %v, want [too-large]", got)
	}
	for _, f := range fs {
		if f.RuleID == finding.RuleSecretsSkipped && f.Metadata["size"] != strconv.Itoa(len(content)) {
			t.Errorf("size metadata = %q, want %d", f.Metadata["size"], len(content))
		}
	}
}

func TestFileAtTheLimitIsNotReported(t *testing.T) {
	s := New(nil)
	s.MaxFileBytes = 64
	fs := s.ScanContent(context.Background(), "a.txt", []byte(strings.Repeat("a", 64)))
	if len(fs) != 0 {
		t.Errorf("findings = %v, want none for a file exactly at the limit", fs)
	}
}

// bufio.Scanner's default line cap would end the scan at the first line over
// 1MiB without an error -- another silent skip.
func TestVeryLongLineDoesNotStopTheScan(t *testing.T) {
	s := New(nil)
	s.MaxFileBytes = 8 << 20
	content := strings.Repeat("a", 2<<20) + "\nkey = \"" + awsKey + "\"\n"
	fs := s.ScanContent(context.Background(), "min.txt", []byte(content))
	if !hasRule(fs, "aws-access-key-id") {
		t.Error("secret after a 2MiB line was not detected")
	}
}

func TestBase64EncodedSecretIsDetected(t *testing.T) {
	enc := map[string]string{
		"std":       "QUtJQUlPU0ZPRE5ON0VYQU1QTEU=",
		"unpadded":  "QUtJQUlPU0ZPRE5ON0VYQU1QTEU",
		"in-yaml":   "data:\n  key: QUtJQUlPU0ZPRE5ON0VYQU1QTEU=",
		"in-config": `{"auth": "QUtJQUlPU0ZPRE5ON0VYQU1QTEU="}`,
	}
	for name, line := range enc {
		fs := scanAs("secret.yaml", []byte(line+"\n"))
		var hit *finding.Finding
		for i := range fs {
			if fs[i].RuleID == "aws-access-key-id" {
				hit = &fs[i]
			}
		}
		if hit == nil {
			t.Errorf("%s: base64 AWS key not detected", name)
			continue
		}
		if hit.Metadata["encoding"] != "base64" {
			t.Errorf("%s: encoding metadata = %q, want base64", name, hit.Metadata["encoding"])
		}
		if strings.Contains(hit.Redacted, awsKey) {
			t.Errorf("%s: redacted value leaks the key", name)
		}
	}
}

func TestBase64LineNumberIsTheOuterLine(t *testing.T) {
	fs := scanAs("s.txt", []byte("one\ntwo\nk: QUtJQUlPU0ZPRE5ON0VYQU1QTEU=\n"))
	for _, f := range fs {
		if f.RuleID == "aws-access-key-id" {
			if f.Line != 3 {
				t.Errorf("line = %d, want 3", f.Line)
			}
			return
		}
	}
	t.Error("not detected")
}

func TestBase64MultilineDecodedBlobIsScannedPerLine(t *testing.T) {
	// "# creds\nkey = AKIA...\n"
	fs := scanAs("s.txt", []byte("blob: IyBjcmVkcwprZXkgPSBBS0lBSU9TRk9ETk43RVhBTVBMRQo=\n"))
	if !hasRule(fs, "aws-access-key-id") {
		t.Error("secret inside a multi-line decoded blob not detected")
	}
}

func TestOrdinaryLongTokensDoNotFireOrReport(t *testing.T) {
	clean := []string{
		`func TestSomethingVeryLongIdentifierName() {}`,
		`path := "internal/scanner/secrets/secrets_test.go"`,
		`sha256 := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"`,
		`id := "f47ac10b-58cc-4372-a567-0e02b2c3d479"`,
		`ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl a@b`,
	}
	for _, line := range clean {
		if fs := scanAs("a.txt", []byte(line+"\n")); len(fs) != 0 {
			t.Errorf("%q produced findings: %v", line, fs)
		}
	}
}

func TestLooksLikeText(t *testing.T) {
	// 32 bytes of 0x80..0x9f: what an encoded image or archive decodes to.
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = byte(0x80 + i)
	}
	if looksLikeText(raw) {
		t.Fatal("looksLikeText accepted binary")
	}
	if !looksLikeText([]byte("hello, world\n")) {
		t.Error("looksLikeText rejected plain text")
	}
	if looksLikeText(nil) {
		t.Error("empty input is not text")
	}
}

func TestExtensionOverridesComeFromPolicyOptions(t *testing.T) {
	s := New(nil)
	if !s.SkipPath("a/b/logo.png") || s.SkipPath("a/b/logo.svg") {
		t.Error("default skip list not applied")
	}
	// An explicit empty list means no names are on the list.
	s.SkipPaths = []string{}
	fs := s.ScanContent(context.Background(), "logo.png", []byte{0})
	if got := skipReasons(fs); len(got) != 1 || got[0] != ReasonBinary {
		t.Errorf("reasons = %v, want [binary] with an empty skip list", got)
	}
}
