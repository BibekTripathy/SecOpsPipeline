package iac

import (
	"bytes"
	"context"
	"fmt"
	"path"
	"regexp"
	"strings"

	"github.com/BibekTripathy/SecOpsPipeline/internal/finding"
	"github.com/BibekTripathy/SecOpsPipeline/internal/scanner"
)

// Skip reasons, used as the `reason` metadata of an iac.skipped finding and
// as the label of gateway_scan_skipped_total.
const (
	// ReasonTooLarge: the file exceeds the size limit. A line-based file has
	// its first MaxFileBytes checked; a .tf.json file is not checked at all.
	ReasonTooLarge = "too-large"
	// ReasonBinary: a NUL byte in the first 8000 bytes, git's own test. The
	// rules are text patterns, so a UTF-16 file, for one, matches nothing.
	ReasonBinary = "binary"
)

// Reasons lists every skip reason this scanner reports.
var Reasons = []string{ReasonTooLarge, ReasonBinary}

// DefaultMaxFileBytes is the default per-file limit. Infrastructure files are
// hand-written and small; a multi-megabyte one is generated (a rendered
// manifest, a state export) and rarely worth reading in full.
const DefaultMaxFileBytes = 4 << 20

// Scanner implements scanner.Scanner for infrastructure definitions.
//
// Like the secrets scanner it never skips a file silently: a file it cannot
// fully check yields an iac.skipped finding, so padding a manifest past the
// limit does not hide a misconfiguration.
type Scanner struct {
	Rules []Rule
	// MaxFileBytes is the largest file checked in full. Overridden per push
	// by the policy's iac.max_file_bytes (Target.MaxFileBytes["iac"]).
	MaxFileBytes int64
}

// New returns a scanner with the built-in rule set.
func New() *Scanner {
	return &Scanner{Rules: DefaultRules, MaxFileBytes: DefaultMaxFileBytes}
}

func (s *Scanner) Name() string { return "iac" }

// Scan checks each changed file against the rules for its kind.
func (s *Scanner) Scan(ctx context.Context, t *scanner.Target) ([]finding.Finding, error) {
	var out []finding.Finding
	max := t.Limit("iac", s.MaxFileBytes)

	for _, f := range t.Files {
		if f.Blob == "" {
			continue
		}
		kind, ok := KindOf(f.Path)
		if !ok {
			continue
		}
		if err := ctx.Err(); err != nil {
			return out, err
		}

		// Only the first max bytes are ever held in memory.
		content, size, err := t.ReadFilePrefix(ctx, f, max)
		if err != nil {
			return out, err
		}
		out = append(out, s.ScanFile(f.Path, kind, content, size, max)...)
	}
	return out, nil
}

// ScanContent checks one file's contents against the rules for a kind.
// Exported for tests and for tooling that wants to check a file directly;
// it applies the rules to exactly the content given, with no limits.
func (s *Scanner) ScanContent(filePath string, kind Kind, content []byte) []finding.Finding {
	return s.scanContent(filePath, kind, content)
}

// ScanFile checks a file of which content is the first len(content) bytes
// and size the true length, reporting anything it did not check. max is the
// limit that cut it, for the message.
//
// Every IaC rule is a single-line pattern, so a prefix is checked soundly:
// the lines in it mean the same whether or not the file goes on. The
// prefix is cut back to its last complete line, because a half line can
// match what the whole line would not (`FROM node` out of `FROM node:18`).
// A .tf.json file is the exception. It is JSON, whose structure is not
// line-shaped, so a cut one is not read at all.
func (s *Scanner) ScanFile(filePath string, kind Kind, content []byte, size, max int64) []finding.Finding {
	if hasNUL(content) {
		return []finding.Finding{finding.NewSkip("iac", filePath, ReasonBinary,
			"binary content (NUL byte in the first 8000 bytes) was not checked for misconfiguration", size, 0)}
	}
	if size <= int64(len(content)) {
		return s.scanContent(filePath, kind, content)
	}

	if strings.HasSuffix(strings.ToLower(filePath), ".json") {
		return []finding.Finding{finding.NewSkip("iac", filePath, ReasonTooLarge,
			fmt.Sprintf("%d bytes exceeds the %d byte limit; a JSON file is not checked in part", size, max), size, 0)}
	}
	if i := bytes.LastIndexByte(content, '\n'); i >= 0 {
		content = content[:i+1]
	} else {
		content = nil
	}
	out := []finding.Finding{finding.NewSkip("iac", filePath, ReasonTooLarge,
		fmt.Sprintf("%d bytes exceeds the %d byte limit; only the first %d bytes were checked", size, max, len(content)),
		size, int64(len(content)))}
	return append(out, s.scanContent(filePath, kind, content)...)
}

// hasNUL is git's own binary test: a NUL byte in the first 8000 bytes.
func hasNUL(b []byte) bool {
	if len(b) > 8000 {
		b = b[:8000]
	}
	return bytes.IndexByte(b, 0) >= 0
}

// forEachLine calls fn with each line of content, without its line ending.
//
// It replaces bufio.Scanner, which stops silently at a line longer than its
// buffer: a single long line would have hidden every line after it.
func forEachLine(content []byte, fn func(lineNo int, line string)) {
	for lineNo := 1; len(content) > 0; lineNo++ {
		var line []byte
		if i := bytes.IndexByte(content, '\n'); i >= 0 {
			line, content = content[:i], content[i+1:]
		} else {
			line, content = content, nil
		}
		fn(lineNo, string(bytes.TrimSuffix(line, []byte("\r"))))
	}
}

func (s *Scanner) scanContent(filePath string, kind Kind, content []byte) []finding.Finding {
	var out []finding.Finding

	// Which lines are shell commands, for the rules that only apply there.
	inRun := map[int]bool{}
	if kind == KindActions {
		inRun = runBlockLines(content)
	}

	forEachLine(content, func(lineNo int, line string) {
		// A commented-out directive is not active configuration. This is
		// the opposite of the secrets scanner, where a commented
		// credential is still committed and still leaked.
		if isComment(line, kind) {
			return
		}

		for _, rule := range s.Rules {
			if rule.Kind != kind {
				continue
			}
			if !rule.Pattern.MatchString(line) {
				continue
			}
			if rule.Except != nil && rule.Except.MatchString(line) {
				continue
			}
			if rule.InRunBlock && !inRun[lineNo] {
				continue
			}

			out = append(out, finding.Finding{
				RuleID:   rule.ID,
				Severity: rule.Severity,
				Message:  rule.Message + "; " + rule.Remediation,
				File:     filePath,
				Line:     lineNo,
				Metadata: map[string]string{
					"kind":        string(rule.Kind),
					"remediation": rule.Remediation,
				},
			})
		}
	})
	return out
}

// isComment reports whether a line is commented out in its format.
func isComment(line string, kind Kind) bool {
	trimmed := strings.TrimSpace(line)
	switch kind {
	case KindTerraform:
		return strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "//")
	default:
		return strings.HasPrefix(trimmed, "#")
	}
}

// KindOf classifies a path, and reports false when no rules apply.
//
// Classification is by path rather than content because it must be cheap:
// it runs for every file in every push, and the great majority are not
// infrastructure at all.
func KindOf(filePath string) (Kind, bool) {
	base := path.Base(filePath)
	lower := strings.ToLower(base)
	dir := path.Dir(filePath)

	switch {
	case lower == "dockerfile" || strings.HasPrefix(lower, "dockerfile."),
		strings.HasSuffix(lower, ".dockerfile"):
		return KindDockerfile, true

	case strings.Contains(dir, ".github/workflows") &&
		(strings.HasSuffix(lower, ".yml") || strings.HasSuffix(lower, ".yaml")):
		return KindActions, true

	case strings.HasSuffix(lower, ".tf"), strings.HasSuffix(lower, ".tf.json"):
		return KindTerraform, true

	case strings.HasSuffix(lower, ".yml"), strings.HasSuffix(lower, ".yaml"):
		// Any other YAML is checked against the Kubernetes rules. They
		// are all keyed on distinctive Kubernetes field names, so a
		// YAML file that is not a manifest simply matches nothing.
		return KindKubernetes, true
	}
	return "", false
}

// runBlockLines returns the line numbers that fall inside a workflow
// step's `run:` value.
//
// Interpolating untrusted event data is dangerous there, because the
// text becomes part of a shell command, and harmless under `env:`,
// which is the recommended fix. Telling the two apart needs block
// structure, so this tracks indentation: a `run:` opens a block that
// continues while lines are indented further than the key.
//
// It is a heuristic over indentation rather than a YAML parse, which is
// the same trade the rest of this package makes. It errs toward ending
// the block early, so a miss is a false negative rather than a false
// positive on the safe pattern.
func runBlockLines(content []byte) map[int]bool {
	lines := map[int]bool{}

	runIndent := -1
	forEachLine(content, func(lineNo int, line string) {
		trimmed := strings.TrimSpace(line)
		indent := len(line) - len(strings.TrimLeft(line, " \t"))

		if m := runKeyRe.FindStringSubmatch(line); m != nil {
			runIndent = indent
			lines[lineNo] = true // an inline `run: cmd` counts
			return
		}

		if runIndent < 0 {
			return
		}
		if trimmed == "" {
			lines[lineNo] = true // blank lines inside a block script
			return
		}
		if indent > runIndent {
			lines[lineNo] = true
			return
		}
		runIndent = -1
	})
	return lines
}

// runKeyRe matches a `run:` step key, with or without a list dash.
var runKeyRe = regexp.MustCompile(`^\s*-?\s*run\s*:`)
