package githttp

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/BibekTripathy/SecOpsPipeline/internal/clientip"
)

// badAuthLog sends a Basic-auth request with a bad token through h from the
// given peer and returns what the server logged.
func badAuthLog(t *testing.T, wrap func(*Server) http.Handler, remote string, hdrs map[string]string) string {
	t.Helper()
	s, _ := testServer(t)
	var buf bytes.Buffer
	s.Log = slog.New(slog.NewTextHandler(&buf, nil))

	req := httptest.NewRequest(http.MethodGet, "/acme/api.git/info/refs?service=git-receive-pack", nil)
	req.RemoteAddr = remote
	req.SetBasicAuth("token", "sqg_wrongtoken")
	for k, v := range hdrs {
		req.Header.Set(k, v)
	}
	rr := httptest.NewRecorder()
	wrap(s).ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("code = %d, want 401", rr.Code)
	}
	return buf.String()
}

func TestRejectedCredentialLogsResolvedClient(t *testing.T) {
	res, err := clientip.New([]string{"10.0.0.0/8"}, "CF-Connecting-IP")
	if err != nil {
		t.Fatal(err)
	}
	wrapped := func(s *Server) http.Handler { return res.Wrap(s) }
	bare := func(s *Server) http.Handler { return s }

	t.Run("trusted peer logs forwarded client and peer", func(t *testing.T) {
		out := badAuthLog(t, wrapped, "10.1.2.3:4000", map[string]string{"CF-Connecting-IP": "198.51.100.7"})
		for _, want := range []string{"client_ip=198.51.100.7", "peer=10.1.2.3"} {
			if !strings.Contains(out, want) {
				t.Errorf("log %q lacks %s", out, want)
			}
		}
		if strings.Contains(out, "remote=") {
			t.Errorf("log still has the old remote key: %q", out)
		}
	})

	t.Run("untrusted peer with spoofed headers logs the peer", func(t *testing.T) {
		out := badAuthLog(t, wrapped, "203.0.113.50:4000", map[string]string{
			"CF-Connecting-IP": "198.51.100.99",
			"X-Forwarded-For":  "198.51.100.98",
		})
		if !strings.Contains(out, "client_ip=203.0.113.50") {
			t.Errorf("log %q lacks client_ip=203.0.113.50", out)
		}
		for _, spoof := range []string{"198.51.100.99", "198.51.100.98", "peer="} {
			if strings.Contains(out, spoof) {
				t.Errorf("log %q must not contain %q", out, spoof)
			}
		}
	})

	t.Run("no middleware logs the peer", func(t *testing.T) {
		out := badAuthLog(t, bare, "203.0.113.50:4000", map[string]string{"CF-Connecting-IP": "198.51.100.99"})
		if !strings.Contains(out, "client_ip=203.0.113.50") || strings.Contains(out, "198.51.100.99") {
			t.Errorf("log %q: want the peer only", out)
		}
	})

	t.Run("token is never logged", func(t *testing.T) {
		out := badAuthLog(t, wrapped, "10.1.2.3:4000", nil)
		if strings.Contains(out, "sqg_wrongtoken") {
			t.Errorf("log %q contains the presented token", out)
		}
	})
}
