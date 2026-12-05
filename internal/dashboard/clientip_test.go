package dashboard

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/BibekTripathy/SecOpsPipeline/internal/auth"
	"github.com/BibekTripathy/SecOpsPipeline/internal/clientip"
	"github.com/BibekTripathy/SecOpsPipeline/internal/config"
)

// loginAs posts a login for token from the given peer through h and returns
// the status.
func loginAs(t *testing.T, h http.Handler, token, remote string, hdrs map[string]string) int {
	t.Helper()
	req := httptest.NewRequest("POST", "http://"+testHost+"/api/session", strings.NewReader(loginBody(token)))
	req.RemoteAddr = remote
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "http://"+testHost)
	for k, v := range hdrs {
		req.Header.Set(k, v)
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	return rr.Code
}

func TestLoginLogsResolvedClient(t *testing.T) {
	res, err := clientip.New([]string{"10.0.0.0/8"}, "CF-Connecting-IP")
	if err != nil {
		t.Fatal(err)
	}
	const bad = "sqg_notarealtoken"

	type attempt struct {
		name    string
		wrapped bool
		remote  string
		hdrs    map[string]string
		want    []string
		never   []string
	}
	spoofed := map[string]string{"CF-Connecting-IP": "198.51.100.99", "X-Forwarded-For": "198.51.100.98"}
	cases := []attempt{
		{"trusted peer", true, "10.1.2.3:4000", map[string]string{"CF-Connecting-IP": "198.51.100.7"},
			[]string{"client_ip=198.51.100.7", "peer=10.1.2.3"}, []string{"remote="}},
		{"untrusted peer spoofing", true, "203.0.113.50:4000", spoofed,
			[]string{"client_ip=203.0.113.50"}, []string{"198.51.100.99", "198.51.100.98", "peer="}},
		{"no middleware", false, "203.0.113.50:4000", spoofed,
			[]string{"client_ip=203.0.113.50"}, []string{"198.51.100.99", "198.51.100.98"}},
	}

	for _, tc := range cases {
		t.Run("failed login, "+tc.name, func(t *testing.T) {
			f := newFixture(t, config.DashboardConfig{})
			var h http.Handler = f.srv.Handler()
			if tc.wrapped {
				h = res.Wrap(h)
			}
			if code := loginAs(t, h, bad, tc.remote, tc.hdrs); code != http.StatusUnauthorized {
				t.Fatalf("login = %d, want 401", code)
			}
			out := f.logs.String()
			if !strings.Contains(out, "dashboard login refused") {
				t.Fatalf("no refusal logged: %q", out)
			}
			for _, w := range tc.want {
				if !strings.Contains(out, w) {
					t.Errorf("log %q lacks %s", out, w)
				}
			}
			for _, n := range append(tc.never, bad) {
				if strings.Contains(out, n) {
					t.Errorf("log %q must not contain %q", out, n)
				}
			}
		})

		t.Run("successful login, "+tc.name, func(t *testing.T) {
			f := newFixture(t, config.DashboardConfig{})
			secret, _ := f.token("bob", nil, auth.ScopeReview)
			var h http.Handler = f.srv.Handler()
			if tc.wrapped {
				h = res.Wrap(h)
			}
			if code := loginAs(t, h, secret, tc.remote, tc.hdrs); code != http.StatusOK {
				t.Fatalf("login = %d, want 200", code)
			}
			out := f.logs.String()
			if !strings.Contains(out, `msg="dashboard login"`) {
				t.Fatalf("no login line logged: %q", out)
			}
			for _, w := range tc.want {
				if !strings.Contains(out, w) {
					t.Errorf("log %q lacks %s", out, w)
				}
			}
			for _, n := range append(tc.never, secret) {
				if strings.Contains(out, n) {
					t.Errorf("log %q must not contain %q", out, n)
				}
			}
		})
	}
}
