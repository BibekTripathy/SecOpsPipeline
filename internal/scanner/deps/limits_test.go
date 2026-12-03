package deps

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/BibekTripathy/SecOpsPipeline/internal/finding"
)

// lockfile builds a package-lock.json holding lodash 4.17.15 and enough
// other entries to reach about minBytes.
func lockfile(minBytes int) string {
	var b strings.Builder
	b.WriteString(`{"name":"app","lockfileVersion":3,"packages":{"":{"name":"app"},`)
	b.WriteString(`"node_modules/lodash":{"version":"4.17.15"}`)
	for i := 0; b.Len() < minBytes; i++ {
		fmt.Fprintf(&b, `,"node_modules/filler-%d":{"version":"1.0.%d","resolved":"https://registry.example/filler-%d.tgz","integrity":"sha512-%s"}`,
			i, i, i, strings.Repeat("A", 86))
	}
	b.WriteString("}}")
	return b.String()
}

func skips(fs []finding.Finding) []finding.Finding {
	var out []finding.Finding
	for _, f := range fs {
		if f.RuleID == finding.RuleDepsSkipped {
			out = append(out, f)
		}
	}
	return out
}

func lodashClient() *fakeClient {
	return &fakeClient{vulns: map[string][]Vulnerability{
		"lodash": {{ID: "GHSA-lodash", Severity: finding.SeverityHigh, FixedIn: "4.17.21"}},
	}}
}

func scanWith(t *testing.T, s *Scanner, limits map[string]int64, files map[string]string) []finding.Finding {
	t.Helper()
	target := targetWith(t, files)
	target.MaxFileBytes = limits
	found, err := s.Scan(context.Background(), target)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	return found
}

// The reason this change exists: a lockfile over 1 MiB used to be dropped.
func TestLargeLockfileIsParsedUnderTheDefaultLimit(t *testing.T) {
	lock := lockfile(1<<20 + 1)
	if len(lock) <= 1<<20 {
		t.Fatalf("fixture is %d bytes", len(lock))
	}
	client := lodashClient()
	found := scanWith(t, New(client, NpmLockParser{}), nil, map[string]string{"package-lock.json": lock})

	if len(found) != 1 || found[0].RuleID != "GHSA-lodash" || found[0].Metadata["package"] != "lodash" {
		t.Fatalf("got %+v, want the lodash advisory", found)
	}
	if len(skips(found)) != 0 {
		t.Errorf("unexpected skip notice: %+v", skips(found))
	}
}

// The same, through the OSV client and its stub server rather than the
// fake Client: the HTTP path must work with a lockfile this size.
func TestLargeLockfileThroughOSVStub(t *testing.T) {
	stub := newStub()
	stub.vulnsFor["npm/lodash@4.17.15"] = []string{"GHSA-lodash"}
	stub.details["GHSA-lodash"] = advisory("GHSA-lodash", "HIGH", "4.17.21", "lodash")
	srv := stub.server(t)

	s := New(&OSVClient{Endpoint: srv.URL, Cache: NewMemoryCache()}, NpmLockParser{})
	found := scanWith(t, s, nil, map[string]string{"package-lock.json": lockfile(1<<20 + 1)})

	if len(found) != 1 || found[0].RuleID != "GHSA-lodash" {
		t.Fatalf("got %+v, want the lodash advisory", found)
	}
	if stub.batchCalls.Load() != 1 {
		t.Errorf("batch calls = %d, want 1", stub.batchCalls.Load())
	}
}

func TestOversizeManifestIsNotParsedAndIsReported(t *testing.T) {
	lock := lockfile(64 << 10)
	client := lodashClient()
	s := New(client, NpmLockParser{})

	found := scanWith(t, s, map[string]int64{"deps": int64(len(lock) - 1)}, map[string]string{"package-lock.json": lock})

	got := skips(found)
	if len(found) != 1 || len(got) != 1 {
		t.Fatalf("got %+v, want only a skip notice", found)
	}
	f := got[0]
	if f.File != "package-lock.json" || f.Severity != finding.SeverityLow ||
		f.Metadata["reason"] != ReasonTooLarge || f.Metadata["size"] != strconv.Itoa(len(lock)) {
		t.Errorf("skip = %+v", f)
	}
	// Not parsed means the vulnerability database was never asked: a partial
	// parse would have produced a partial, wrong, answer.
	if client.called != 0 {
		t.Errorf("queried the database %d times for an over-limit manifest", client.called)
	}
}

func TestManifestAtAndJustUnderTheLimitAreParsed(t *testing.T) {
	lock := lockfile(8 << 10)
	for name, limit := range map[string]int64{
		"exactly at the limit": int64(len(lock)),
		"just under":           int64(len(lock) + 1),
	} {
		found := scanWith(t, New(lodashClient(), NpmLockParser{}), map[string]int64{"deps": limit},
			map[string]string{"package-lock.json": lock})
		if len(found) != 1 || found[0].RuleID != "GHSA-lodash" || len(skips(found)) != 0 {
			t.Errorf("%s: got %+v, want the advisory and no notice", name, found)
		}
	}
}

func TestPolicyLimitRaisesTheScannerDefault(t *testing.T) {
	lock := lockfile(1<<20 + 1)
	files := map[string]string{"package-lock.json": lock}

	// A scanner whose own limit is 1 MiB, as the old IaC scanner had it, skips...
	s := New(lodashClient(), NpmLockParser{})
	s.MaxManifestBytes = 1 << 20
	if found := scanWith(t, s, nil, files); len(skips(found)) != 1 || len(found) != 1 {
		t.Fatalf("with a 1 MiB limit got %+v, want only a notice", found)
	}

	// ...until the policy configures a larger one.
	found := scanWith(t, s, map[string]int64{"deps": 2 << 20}, files)
	if len(found) != 1 || found[0].RuleID != "GHSA-lodash" {
		t.Errorf("with the policy limit raised got %+v, want the advisory", found)
	}
}

func TestDefaultLimitIs32MiB(t *testing.T) {
	if got := New(nil).MaxManifestBytes; got != 32<<20 {
		t.Errorf("default limit = %d, want 32 MiB", got)
	}
}

// One manifest over the limit must not stop the others being checked.
func TestSkipNoticeDoesNotHideOtherManifests(t *testing.T) {
	big := lockfile(32 << 10)
	found := scanWith(t, New(lodashClient(), NpmLockParser{}, GoModParser{}),
		map[string]int64{"deps": 16 << 10},
		map[string]string{
			"web/package-lock.json": big,
			"go.mod":                "module acme/api\n\ngo 1.23\n\nrequire lodash v1.0.0\n",
		})

	if len(skips(found)) != 1 || skips(found)[0].File != "web/package-lock.json" {
		t.Errorf("skips = %+v", skips(found))
	}
	var sawVuln bool
	for _, f := range found {
		sawVuln = sawVuln || f.RuleID == "GHSA-lodash"
	}
	if !sawVuln {
		t.Errorf("the small go.mod was not checked: %+v", found)
	}
}

func TestUnparseableManifestNoticeDoesNotQuoteContent(t *testing.T) {
	found := scanWith(t, New(lodashClient(), NpmLockParser{}), nil,
		map[string]string{"package-lock.json": `{"packages": AKIAIOSFODNN7EXAMPLE`})
	got := skips(found)
	if len(got) != 1 || got[0].Metadata["reason"] != ReasonUnparseable {
		t.Fatalf("got %+v", found)
	}
	if strings.Contains(got[0].Message, "AKIA") {
		t.Errorf("notice quotes file content: %q", got[0].Message)
	}
}

// requirements.txt is read line by line; a line past the reader's buffer is a
// parse failure, and must say so rather than yield a quietly short list.
func TestRequirementsWithAHugeLineIsReportedUnparseable(t *testing.T) {
	file := "lodash==4.17.15\n# " + strings.Repeat("x", 2<<20) + "\n"
	found := scanWith(t, New(lodashClient(), RequirementsParser{}), nil, map[string]string{"requirements.txt": file})
	if len(skips(found)) != 1 || skips(found)[0].Metadata["reason"] != ReasonUnparseable {
		t.Errorf("got %+v, want an unparseable notice", found)
	}
}

type failingClient struct{}

func (failingClient) Query(context.Context, []Package) (map[Package][]Vulnerability, error) {
	return nil, errors.New("osv unreachable")
}

// A database outage is an error, but the files that were skipped are still
// facts worth reporting.
func TestSkipNoticesSurviveAQueryFailure(t *testing.T) {
	target := targetWith(t, map[string]string{
		"package-lock.json": lockfile(8 << 10),
		"go.mod":            "not a go.mod",
	})
	found, err := New(failingClient{}, NpmLockParser{}, GoModParser{}).Scan(context.Background(), target)
	if err == nil {
		t.Fatal("want the query error")
	}
	if len(skips(found)) != 1 {
		t.Errorf("got %+v, want the go.mod notice alongside the error", found)
	}
}
