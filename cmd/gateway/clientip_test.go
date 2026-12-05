package main

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/BibekTripathy/SecOpsPipeline/internal/clientip"
	"github.com/BibekTripathy/SecOpsPipeline/internal/config"
)

// seen records what clientip.From reports behind a wrapped listener.
func seen(dst *clientip.Info) http.Handler {
	return http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		*dst = clientip.From(r)
	})
}

func serveAs(h http.Handler, remote string, hdrs map[string]string) {
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = remote
	for k, v := range hdrs {
		r.Header.Set(k, v)
	}
	h.ServeHTTP(httptest.NewRecorder(), r)
}

func TestClientIPHandlersWrapBothListeners(t *testing.T) {
	cfg := config.Default()
	cfg.Server.TrustedProxies = []string{"127.0.0.1/32"}
	cfg.Server.ClientIPHeader = "CF-Connecting-IP"

	var gitInfo, adminInfo clientip.Info
	git, admin, err := clientIPHandlers(cfg, seen(&gitInfo), seen(&adminInfo))
	if err != nil {
		t.Fatal(err)
	}

	for _, l := range []struct {
		name string
		h    http.Handler
		info *clientip.Info
	}{{"git", git, &gitInfo}, {"admin", admin, &adminInfo}} {
		t.Run(l.name, func(t *testing.T) {
			*l.info = clientip.Info{}
			serveAs(l.h, "127.0.0.1:5000", map[string]string{"CF-Connecting-IP": "198.51.100.7"})
			if got := l.info.ClientString(); got != "198.51.100.7" || !l.info.ViaProxy {
				t.Errorf("trusted peer: client = %s via_proxy=%v, want 198.51.100.7 true", got, l.info.ViaProxy)
			}

			*l.info = clientip.Info{}
			serveAs(l.h, "203.0.113.50:5000", map[string]string{
				"CF-Connecting-IP": "198.51.100.7",
				"X-Forwarded-For":  "198.51.100.7",
			})
			if got := l.info.ClientString(); got != "203.0.113.50" || l.info.ViaProxy {
				t.Errorf("untrusted peer: client = %s via_proxy=%v, want the peer 203.0.113.50 false", got, l.info.ViaProxy)
			}
		})
	}
}

func TestClientIPHandlersNoAdminListener(t *testing.T) {
	var gitInfo clientip.Info
	git, admin, err := clientIPHandlers(config.Default(), seen(&gitInfo), nil)
	if err != nil {
		t.Fatal(err)
	}
	if admin != nil {
		t.Error("admin handler should be nil when there is no admin listener")
	}
	serveAs(git, "192.0.2.1:1", map[string]string{"X-Forwarded-For": "198.51.100.7"})
	if got := gitInfo.ClientString(); got != "192.0.2.1" {
		t.Errorf("default config client = %s, want the peer", got)
	}
}

func TestClientIPHandlersRejectsBadConfig(t *testing.T) {
	cfg := config.Default()
	cfg.Server.TrustedProxies = []string{"0.0.0.0/0"}
	if _, _, err := clientIPHandlers(cfg, http.NotFoundHandler(), nil); err == nil {
		t.Error("expected an error for a trust-everyone CIDR")
	}
}
