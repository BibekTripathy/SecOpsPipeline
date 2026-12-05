// Package deps reports known vulnerabilities in the dependencies a push
// changes.
//
// Only manifests touched by the push are parsed, so the scan cost tracks
// the size of the change rather than the size of the project. Queries go to
// the OSV API, which covers Go, npm, PyPI, crates.io, Maven and more behind
// one schema.
package deps

import (
	"context"
	"fmt"
	"path"
	"strconv"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/finding"
	"github.com/BibekTripathy/SecOpsPipeline/internal/scanner"
)

// Package is one dependency parsed out of a manifest.
type Package struct {
	// Ecosystem is an OSV ecosystem name, e.g. "Go", "npm", "PyPI".
	Ecosystem string
	Name      string
	Version   string
	// Manifest is the file it was declared in, for the finding's location.
	Manifest string
	Line     int
	// Indirect marks a transitive dependency. Policy may reasonably treat
	// those differently: you cannot upgrade one directly.
	Indirect bool
}

// Vulnerability is one OSV record affecting a package.
type Vulnerability struct {
	ID       string
	Summary  string
	Severity finding.Severity
	// FixedIn is the version that resolves it, for the package this
	// record was attached to. Empty when the advisory names no fix.
	FixedIn string
	Aliases []string

	// fixed maps package name to fixed version, so one cached record can
	// serve several packages it affects.
	fixed map[string]string
}

// Client queries a vulnerability database.
type Client interface {
	Query(ctx context.Context, pkgs []Package) (map[Package][]Vulnerability, error)
}

// Parser reads dependencies out of one kind of manifest.
type Parser interface {
	// Manifests lists the base filenames this parser handles.
	Manifests() []string
	Parse(manifest string, content []byte) ([]Package, error)
}

// Skip reasons, used as the `reason` metadata of a deps.skipped finding and
// as the label of gateway_scan_skipped_total.
const (
	// ReasonTooLarge: the manifest exceeds the size limit and was not parsed.
	ReasonTooLarge = "too-large"
	// ReasonUnparseable: the manifest's parser rejected it.
	ReasonUnparseable = "unparseable"
)

// Reasons lists every skip reason this scanner reports.
var Reasons = []string{ReasonTooLarge, ReasonUnparseable}

// DefaultMaxManifestBytes is the default per-manifest limit. Lockfiles are
// large (a monorepo's package-lock.json is routinely several MiB) and are
// parsed rather than pattern-scanned, so the limit is generous: it only has
// to stop a pathological file from exhausting memory.
const DefaultMaxManifestBytes = 32 << 20

// Scanner implements scanner.Scanner for dependency vulnerabilities.
//
// A manifest it cannot check is reported as a deps.skipped finding rather
// than ignored, so a lockfile padded past the limit, or broken so it does
// not parse, cannot hide a vulnerable dependency without trace.
type Scanner struct {
	Client  Client
	Parsers []Parser
	// Timeout bounds the database query so an unreachable OSV does not hold
	// a push open until the hook's own timeout.
	Timeout time.Duration
	// MaxManifestBytes is the largest manifest parsed. A larger one is not
	// parsed at all, never parsed in part: a truncated lockfile is invalid
	// JSON, and a truncated go.mod or requirements.txt would parse into a
	// plausible but wrong dependency list. Overridden per push by the
	// policy's dependencies.max_file_bytes (Target.MaxFileBytes["deps"]).
	MaxManifestBytes int64
}

// New returns a dependency scanner.
func New(c Client, parsers ...Parser) *Scanner {
	return &Scanner{
		Client:           c,
		Parsers:          parsers,
		Timeout:          30 * time.Second,
		MaxManifestBytes: DefaultMaxManifestBytes,
	}
}

// NewDefault returns the scanner a default deployment runs: OSV with a
// process-lifetime cache, and every parser that exists.
func NewDefault() *Scanner {
	return New(NewOSVClient(NewMemoryCache()),
		GoModParser{}, RequirementsParser{}, NpmLockParser{})
}

func (s *Scanner) Name() string { return "deps" }

// Manifest is a manifest that has already been read, for callers that
// have files rather than a push (the local `gateway scan`).
type Manifest struct {
	Path string
	// Content is nil when the file was larger than the limit and so was
	// not read; Size is always its true size.
	Content []byte
	Size    int64
}

// Handles reports whether a parser exists for a manifest's base filename.
func (s *Scanner) Handles(base string) bool { return s.parserFor(base) != nil }

// Scan parses every changed manifest and reports vulnerabilities in the
// packages it finds.
func (s *Scanner) Scan(ctx context.Context, t *scanner.Target) ([]finding.Finding, error) {
	if s.Client == nil {
		return nil, nil
	}

	// Only changed manifests are read, so the cost of a scan tracks the
	// size of the change rather than the size of the project: a push that
	// does not touch dependencies costs one map lookup per file and no
	// network call.
	max := t.Limit("deps", s.MaxManifestBytes)
	var manifests []Manifest
	for _, f := range t.Files {
		if f.Blob == "" || !s.Handles(path.Base(f.Path)) {
			continue
		}
		content, size, err := t.ReadFileSized(ctx, f, max)
		if err != nil {
			return nil, err
		}
		manifests = append(manifests, Manifest{Path: f.Path, Content: content, Size: size})
	}
	return s.ScanManifests(ctx, manifests, max)
}

// ScanManifests checks manifests that were read by the caller. max is the
// size limit in force (zero or less means none); a manifest over it is
// reported as skipped, never parsed in part.
func (s *Scanner) ScanManifests(ctx context.Context, manifests []Manifest, max int64) ([]finding.Finding, error) {
	if s.Client == nil {
		return nil, nil
	}

	pkgs, skips := s.collect(manifests, max)
	if len(pkgs) == 0 {
		return skips, nil
	}

	if s.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, s.Timeout)
		defer cancel()
	}

	hits, err := s.Client.Query(ctx, pkgs)
	if err != nil {
		return skips, fmt.Errorf("query vulnerability database: %w", err)
	}

	out := skips
	for pkg, vulns := range hits {
		for _, v := range vulns {
			msg := fmt.Sprintf("%s %s is affected by %s", pkg.Name, pkg.Version, v.ID)
			if v.FixedIn != "" {
				msg += fmt.Sprintf(" (fixed in %s)", v.FixedIn)
			}
			out = append(out, finding.Finding{
				RuleID:   v.ID,
				Severity: v.Severity,
				Message:  msg,
				File:     pkg.Manifest,
				Line:     pkg.Line,
				Metadata: map[string]string{
					"ecosystem": pkg.Ecosystem,
					"package":   pkg.Name,
					"version":   pkg.Version,
					"summary":   v.Summary,
					"fixed_in":  v.FixedIn,
					"indirect":  strconv.FormatBool(pkg.Indirect),
				},
			})
		}
	}
	return out, nil
}

// collect parses the manifests, and returns a notice for each one it could
// not.
func (s *Scanner) collect(manifests []Manifest, max int64) ([]Package, []finding.Finding) {
	var (
		pkgs  []Package
		skips []finding.Finding
	)
	seen := map[string]bool{}

	for _, m := range manifests {
		parser := s.parserFor(path.Base(m.Path))
		if parser == nil {
			continue
		}
		size := m.Size
		if max > 0 && size > max {
			skips = append(skips, finding.NewSkip("deps", m.Path, ReasonTooLarge,
				fmt.Sprintf("%d bytes exceeds the %d byte limit; the manifest was not parsed, so its dependencies were not checked", size, max),
				size, 0))
			continue
		}

		parsed, err := parser.Parse(m.Path, m.Content)
		if err != nil {
			// A manifest the push is in the middle of editing may not
			// parse. That is the developer's problem, not a reason to
			// fail the whole scan and block on an unrelated rule -- but
			// it is reported, because a manifest broken on purpose would
			// otherwise hide its dependencies.
			skips = append(skips, finding.NewSkip("deps", m.Path, ReasonUnparseable,
				// The parser's error is left out: it can quote file content.
				"the manifest could not be parsed, so its dependencies were not checked",
				size, 0))
			continue
		}

		for _, p := range parsed {
			// The same dependency can appear in several manifests of a
			// monorepo; query the database for it once.
			key := p.Ecosystem + "\x00" + p.Name + "\x00" + p.Version
			if seen[key] {
				continue
			}
			seen[key] = true
			pkgs = append(pkgs, p)
		}
	}
	return pkgs, skips
}

func (s *Scanner) parserFor(base string) Parser {
	for _, p := range s.Parsers {
		for _, m := range p.Manifests() {
			if m == base {
				return p
			}
		}
	}
	return nil
}
