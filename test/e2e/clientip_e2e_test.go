package e2e

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

// TestServeLogsForwardedClientIP proves both real listeners of `gateway serve`
// are wrapped by the client-IP resolver: a failed git credential and a failed
// dashboard login, each arriving from a trusted proxy (127.0.0.1) with a
// CF-Connecting-IP header, are logged under that forwarded address.
func TestServeLogsForwardedClientIP(t *testing.T) {
	f := newServeFixtureWithOptions(t, serveOptions{
		Policy: serveHoldPolicy,
		TopExtra: "server:\n" +
			"  trusted_proxies: [\"127.0.0.1/32\"]\n" +
			"  client_ip_header: CF-Connecting-IP\n",
	})
	const (
		badGitToken   = "sqg_BadGitTokenNeverLogged0000000000000000000000"
		badLoginToken = "sqg_BadLoginTokenNeverLogged00000000000000000000"
	)

	// (a) git listener: bad Basic-auth token.
	req, err := http.NewRequest("GET", "http://"+f.GitAddr+"/"+ServeRepoName+".git/info/refs?service=git-receive-pack", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.SetBasicAuth("token", badGitToken)
	req.Header.Set("CF-Connecting-IP", "198.51.100.7")
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("git request status = %d, want 401", resp.StatusCode)
	}

	// (b) admin listener: dashboard login with a bad token.
	s := f.NewSession(t)
	r := s.Send(t, Request{
		Method: "POST", Path: "/api/session",
		JSON:   map[string]string{"token": badLoginToken},
		Header: map[string]string{"CF-Connecting-IP": "198.51.100.8"},
	})
	if r.Status != http.StatusUnauthorized {
		t.Fatalf("dashboard login status = %d, want 401: %s", r.Status, r.Body)
	}

	logs := f.Logs()
	for _, want := range []string{
		"rejected push credential", "client_ip=198.51.100.7",
		"dashboard login refused", "client_ip=198.51.100.8",
		"peer=127.0.0.1",
	} {
		if !strings.Contains(logs, want) {
			t.Errorf("serve logs lack %q:\n%s", want, logs)
		}
	}
	for _, tok := range []string{badGitToken, badLoginToken} {
		if strings.Contains(logs, tok) {
			t.Errorf("serve logs contain a presented token")
		}
	}
	if strings.Contains(logs, " remote=") {
		t.Errorf("serve logs still use the old remote key:\n%s", logs)
	}
}
