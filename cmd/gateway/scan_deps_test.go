package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

// osvStub is a minimal OSV API: lodash 4.17.20 has one high-severity
// advisory, everything else is clean. It counts the batch queries it gets.
type osvStub struct {
	srv   *httptest.Server
	calls atomic.Int32
	fail  bool
	seen  atomic.Value // []string of queried package names
}

func newOSVStub(t *testing.T, fail bool) *osvStub {
	t.Helper()
	s := &osvStub{fail: fail}
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/querybatch", func(w http.ResponseWriter, r *http.Request) {
		s.calls.Add(1)
		if s.fail {
			http.Error(w, "boom", http.StatusInternalServerError)
			return
		}
		var req struct {
			Queries []struct {
				Package struct {
					Name string `json:"name"`
				} `json:"package"`
				Version string `json:"version"`
			} `json:"queries"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		type vuln struct {
			ID string `json:"id"`
		}
		results := make([]map[string][]vuln, len(req.Queries))
		var names []string
		for i, q := range req.Queries {
			names = append(names, q.Package.Name+"@"+q.Version)
			results[i] = map[string][]vuln{}
			if q.Package.Name == "lodash" && q.Version == "4.17.20" {
				results[i]["vulns"] = []vuln{{ID: "GHSA-test-lodash"}}
			}
		}
		s.seen.Store(names)
		json.NewEncoder(w).Encode(map[string]any{"results": results})
	})
	mux.HandleFunc("/v1/vulns/", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{
			"id":                strings.TrimPrefix(r.URL.Path, "/v1/vulns/"),
			"summary":           "prototype pollution",
			"database_specific": map[string]string{"severity": "HIGH"},
		})
	})
	s.srv = httptest.NewServer(mux)
	t.Cleanup(s.srv.Close)
	return s
}

func (s *osvStub) queried() []string {
	v, _ := s.seen.Load().([]string)
	return v
}

func lockfile(pkgs map[string]string) string {
	entries := map[string]any{"": map[string]string{"name": "web"}}
	for name, ver := range pkgs {
		entries["node_modules/"+name] = map[string]string{"version": ver}
	}
	b, _ := json.Marshal(map[string]any{"name": "web", "lockfileVersion": 3, "packages": entries})
	return string(b)
}

func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func writePolicy(t *testing.T, action string, failClosed bool) string {
	t.Helper()
	fc := "false"
	if failClosed {
		fc = "true"
	}
	p := filepath.Join(t.TempDir(), "policy.yaml")
	body := "version: 1\ndefault: release\nfail_closed: " + fc + "\nrules:\n" +
		"  - name: vulnerable-dependency\n    scanner: deps\n    min_severity: high\n    action: " + action + "\n"
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// capture runs fn and returns what it wrote to stdout.
func capture(t *testing.T, fn func()) string {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	done := make(chan string)
	go func() { b, _ := io.ReadAll(r); done <- string(b) }()
	defer func() { os.Stdout = old }()
	fn()
	w.Close()
	return <-done
}

func scanDeps(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var err error
	out := capture(t, func() { err = runScan(args) })
	return out, err
}

func TestScanDepsFindsVulnerableLockfileInSubdirectory(t *testing.T) {
	stub := newOSVStub(t, false)
	dir := writeTree(t, map[string]string{
		"web/package-lock.json": lockfile(map[string]string{"lodash": "4.17.20", "react": "18.3.1"}),
	})

	// Policy blocks high-severity dependency findings.
	out, err := scanDeps(t, "-deps", "-osv-endpoint", stub.srv.URL, "-policy", writePolicy(t, "block", true), dir)
	if err == nil {
		t.Fatalf("want a block error, got nil\n%s", out)
	}
	for _, want := range []string{"GHSA-test-lodash", "web/package-lock.json", "BLOCKED"} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
	if q := strings.Join(stub.queried(), ","); !strings.Contains(q, "lodash@4.17.20") || !strings.Contains(q, "react@18.3.1") {
		t.Errorf("OSV was asked about %q; the lockfile was not parsed", q)
	}

	// Policy holds instead: no error, but the verdict says HELD.
	out, err = scanDeps(t, "-deps", "-osv-endpoint", stub.srv.URL, "-policy", writePolicy(t, "hold", true), dir)
	if err != nil {
		t.Fatalf("hold must not fail the command: %v", err)
	}
	if !strings.Contains(out, "HELD") || !strings.Contains(out, "GHSA-test-lodash") {
		t.Errorf("want a HELD verdict with the advisory:\n%s", out)
	}
}

func TestScanDepsCleanLockfileReleases(t *testing.T) {
	stub := newOSVStub(t, false)
	dir := writeTree(t, map[string]string{
		"web/package-lock.json": lockfile(map[string]string{"react": "18.3.1"}),
	})
	out, err := scanDeps(t, "-deps", "-osv-endpoint", stub.srv.URL, "-policy", writePolicy(t, "block", true), dir)
	if err != nil {
		t.Fatalf("clean lockfile: %v\n%s", err, out)
	}
	if !strings.Contains(strings.ToLower(out), "released") {
		t.Errorf("want a released verdict:\n%s", out)
	}
	if stub.calls.Load() == 0 {
		t.Error("the lockfile was never sent to OSV")
	}
}

func TestScanDepsSkipsNodeModulesLockfiles(t *testing.T) {
	stub := newOSVStub(t, false)
	dir := writeTree(t, map[string]string{
		"web/package-lock.json":                      lockfile(map[string]string{"react": "18.3.1"}),
		"web/node_modules/dep/package-lock.json":     lockfile(map[string]string{"lodash": "4.17.20"}),
		"vendor/example.com/m/requirements.txt":      "requests==2.0.0\n",
		"web/node_modules/dep/node_modules/x/go.mod": "module x\n\ngo 1.22\n\nrequire example.com/y v1.0.0\n",
	})
	out, err := scanDeps(t, "-deps", "-osv-endpoint", stub.srv.URL, "-policy", writePolicy(t, "block", true), dir)
	if err != nil {
		t.Fatalf("node_modules lockfile must not be scanned: %v\n%s", err, out)
	}
	if q := strings.Join(stub.queried(), ","); strings.Contains(q, "lodash") || strings.Contains(q, "requests") || strings.Contains(q, "example.com/y") {
		t.Errorf("OSV was asked about skipped directories: %q", q)
	}
}

func TestScanDepsOSVFailureIsNotASilentPass(t *testing.T) {
	stub := newOSVStub(t, true)
	dir := writeTree(t, map[string]string{
		"web/package-lock.json": lockfile(map[string]string{"react": "18.3.1"}),
	})

	// fail_closed: the failed query blocks.
	out, err := scanDeps(t, "-deps", "-osv-endpoint", stub.srv.URL, "-osv-timeout", "5s",
		"-policy", writePolicy(t, "block", true), dir)
	if err == nil || !strings.Contains(out, "fail_closed") {
		t.Errorf("OSV failure with fail_closed must block; err=%v\n%s", err, out)
	}

	// fail_closed off: tolerated, as on the push path, but never quiet.
	_, err = scanDeps(t, "-deps", "-osv-endpoint", stub.srv.URL, "-osv-timeout", "5s",
		"-policy", writePolicy(t, "block", false), dir)
	if err != nil {
		t.Errorf("fail_closed: false should tolerate the failure: %v", err)
	}
}

func TestScanWithoutDepsDoesNotCallOSV(t *testing.T) {
	stub := newOSVStub(t, false)
	dir := writeTree(t, map[string]string{
		"web/package-lock.json": lockfile(map[string]string{"lodash": "4.17.20"}),
	})
	// Even with the endpoint set, no -deps means no dependency check.
	out, err := scanDeps(t, "-osv-endpoint", stub.srv.URL, "-policy", writePolicy(t, "block", true), dir)
	if err != nil {
		t.Fatalf("without -deps a vulnerable lockfile is not examined: %v\n%s", err, out)
	}
	if n := stub.calls.Load(); n != 0 {
		t.Errorf("OSV was called %d time(s) without -deps", n)
	}
}
