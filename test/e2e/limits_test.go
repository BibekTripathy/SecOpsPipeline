package e2e

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/BibekTripathy/SecOpsPipeline/internal/finding"
	"github.com/BibekTripathy/SecOpsPipeline/internal/policy"
	"github.com/BibekTripathy/SecOpsPipeline/internal/scanner/deps"
	"github.com/BibekTripathy/SecOpsPipeline/internal/scanner/iac"
)

// fakeOSV answers the two OSV endpoints the dependency scanner uses: lodash
// 4.17.15 is affected by GHSA-lodash, everything else is clean. It stands in
// for the real API, so these tests never touch the network.
func fakeOSV(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/querybatch", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Queries []struct {
				Package struct{ Name string } `json:"package"`
				Version string                `json:"version"`
			} `json:"queries"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		type result struct {
			Vulns []map[string]string `json:"vulns,omitempty"`
		}
		var resp struct {
			Results []result `json:"results"`
		}
		for _, q := range req.Queries {
			var res result
			if q.Package.Name == "lodash" && q.Version == "4.17.15" {
				res.Vulns = []map[string]string{{"id": "GHSA-lodash"}}
			}
			resp.Results = append(resp.Results, res)
		}
		json.NewEncoder(w).Encode(resp)
	})
	mux.HandleFunc("/v1/vulns/GHSA-lodash", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{"id":"GHSA-lodash","summary":"prototype pollution","database_specific":{"severity":"HIGH"}}`)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func depsScanner(t *testing.T) *deps.Scanner {
	client := deps.NewOSVClient(deps.NewMemoryCache())
	client.Endpoint = fakeOSV(t).URL
	return deps.New(client, deps.NpmLockParser{})
}

// lockfile is a package-lock.json of at least minBytes whose lodash entry is
// version lodashVersion.
func lockfile(minBytes int, lodashVersion string) string {
	var b strings.Builder
	fmt.Fprintf(&b, `{"name":"app","lockfileVersion":3,"packages":{"":{"name":"app"},"node_modules/lodash":{"version":%q}`, lodashVersion)
	for i := 0; b.Len() < minBytes; i++ {
		fmt.Fprintf(&b, `,"node_modules/filler-%d":{"version":"1.0.%d","resolved":"https://registry.example/filler-%d.tgz","integrity":"sha512-%s"}`,
			i, i, i, strings.Repeat("A", 86))
	}
	b.WriteString("}}")
	return b.String()
}

// scannerPolicy blocks on a high dependency vulnerability or any IaC finding,
// and releases everything else, so a skip notice only matters when on_skip
// says so.
func scannerPolicy() *policy.Policy {
	high := finding.SeverityHigh
	return &policy.Policy{
		Version: 1, Default: policy.Release, FailClosed: true,
		Rules: []policy.Rule{
			{Name: "high-dependency", Scanner: "deps", MinSeverity: &high, Action: policy.Block},
			{Name: "any-iac", Scanner: "iac", Action: policy.Block},
		},
	}
}

func scannerHarness(t *testing.T, pol *policy.Policy) *harness {
	return newHarnessScanners(t, policySet(pol), nil, depsScanner(t), iac.New())
}

func policySet(p *policy.Policy) *policy.Set { return policy.NewSet(p) }

// The headline case: a vulnerable dependency in a lockfile over 1 MiB used
// to go unchecked. Under the default 32 MiB limit it is found and blocked.
func TestVulnerableDependencyInLockfileOver1MiBIsBlocked(t *testing.T) {
	h := scannerHarness(t, scannerPolicy())

	lock := lockfile(1<<20+1, "4.17.15")
	if len(lock) <= 1<<20 {
		t.Fatalf("fixture is %d bytes", len(lock))
	}
	h.commit("package-lock.json", lock, "add lockfile")

	out, err := h.push("main")
	if err == nil {
		t.Fatalf("a vulnerable dependency in a >1 MiB lockfile must be blocked\n%s", out)
	}
	if !strings.Contains(out, "GHSA-lodash") {
		t.Errorf("output does not name the advisory:\n%s", out)
	}
	if got := h.upstreamRev("refs/heads/main"); got != "" {
		t.Errorf("upstream main = %q, nothing should be forwarded", got)
	}
}

// The control: the same size with a patched dependency is released, so the
// block above is the vulnerability and not the size.
func TestCleanLockfileOver1MiBIsReleased(t *testing.T) {
	h := scannerHarness(t, scannerPolicy())

	h.commit("package-lock.json", lockfile(1<<20+1, "4.17.21"), "add lockfile")
	if out, err := h.push("main"); err != nil {
		t.Fatalf("clean large lockfile was rejected: %v\n%s", err, out)
	}
}

func TestOnSkipBlockRejectsOverLimitLockfile(t *testing.T) {
	pol := scannerPolicy()
	pol.Dependencies = policy.ScannerLimits{MaxFileBytes: 64 << 10, OnSkip: policy.OnSkipBlock}
	h := scannerHarness(t, pol)

	// Vulnerable, but over the configured limit: not parsed, so the only
	// thing that can stop the push is the skip notice.
	h.commit("package-lock.json", lockfile(128<<10, "4.17.15"), "add lockfile")
	out, err := h.push("main")
	if err == nil {
		t.Fatalf("dependencies.on_skip: block must reject an over-limit lockfile\n%s", out)
	}
	if !strings.Contains(out, "deps.skipped") {
		t.Errorf("output does not mention the skip:\n%s", out)
	}
	if strings.Contains(out, "GHSA-lodash") {
		t.Errorf("an over-limit lockfile must not be parsed in part:\n%s", out)
	}
	if got := h.upstreamRev("refs/heads/main"); got != "" {
		t.Errorf("upstream main = %q, nothing should be forwarded", got)
	}
}

// By default a skip is reported and the push still releases.
func TestOverLimitLockfileIsReleasedAndReportedByDefault(t *testing.T) {
	pol := scannerPolicy()
	pol.Dependencies.MaxFileBytes = 64 << 10
	h := scannerHarness(t, pol)

	h.commit("package-lock.json", lockfile(128<<10, "4.17.15"), "add lockfile")
	if out, err := h.push("main"); err != nil {
		t.Fatalf("default on_skip must not block: %v\n%s", err, out)
	}
	reports := findReports(t, h.cfg.ReportsDir())
	if len(reports) == 0 {
		t.Fatal("no SARIF report was written")
	}
	if body := readFile(t, reports[0]); !strings.Contains(body, "deps.skipped") || !strings.Contains(body, "package-lock.json") {
		t.Errorf("report does not name the skipped lockfile:\n%s", body)
	}
}

func TestOnSkipHoldParksOverLimitLockfile(t *testing.T) {
	pol := scannerPolicy()
	pol.Dependencies = policy.ScannerLimits{MaxFileBytes: 64 << 10, OnSkip: policy.OnSkipHold}
	h := scannerHarness(t, pol)

	h.commit("package-lock.json", lockfile(128<<10, "4.17.21"), "add lockfile")
	if _, err := h.push("main"); err == nil {
		t.Fatal("a held push is rejected at the git level")
	}
	if v := h.auditVerdicts(); len(v) != 1 || v[0] != "hold" {
		t.Errorf("audit verdicts = %v, want [hold]", v)
	}
}

// The IaC half of the same bug: a Kubernetes manifest over 1 MiB got no
// checks. Now it is checked, and the over-limit case is a notice.
func TestPrivilegedPodInManifestOver1MiBIsBlocked(t *testing.T) {
	h := scannerHarness(t, scannerPolicy())

	manifest := "kind: Pod\n" + strings.Repeat("# padding padding padding padding padding\n", 30_000) +
		"spec:\n  privileged: true\n"
	if len(manifest) <= 1<<20 {
		t.Fatalf("fixture is %d bytes", len(manifest))
	}
	h.commit("k8s/pod.yaml", manifest, "add pod")
	out, err := h.push("main")
	if err == nil {
		t.Fatalf("a privileged container in a >1 MiB manifest must be blocked\n%s", out)
	}
	if !strings.Contains(out, "k8s-privileged-container") {
		t.Errorf("output does not name the rule:\n%s", out)
	}
}

func TestOnSkipBlockRejectsOverLimitManifest(t *testing.T) {
	pol := scannerPolicy()
	pol.IaC = policy.ScannerLimits{MaxFileBytes: 64 << 10, OnSkip: policy.OnSkipBlock}
	h := scannerHarness(t, pol)

	// The padding fills the prefix, and the only finding sits past the
	// limit: the notice is all that can stop the push.
	manifest := "kind: Pod\n" + strings.Repeat("# padding padding padding padding padding\n", 4_000) +
		"spec:\n  privileged: true\n"
	h.commit("k8s/pod.yaml", manifest, "add pod")
	out, err := h.push("main")
	if err == nil {
		t.Fatalf("iac.on_skip: block must reject an over-limit manifest\n%s", out)
	}
	if !strings.Contains(out, "iac.skipped") {
		t.Errorf("output does not mention the skip:\n%s", out)
	}
}
