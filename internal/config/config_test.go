package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestForwardTimeoutDefaultsAndOverrides(t *testing.T) {
	load := func(upstream string) (*Config, error) {
		path := filepath.Join(t.TempDir(), "gateway.yaml")
		if err := os.WriteFile(path, []byte(upstream), 0o600); err != nil {
			t.Fatal(err)
		}
		return Load(path)
	}

	cfg, err := load("listen: 127.0.0.1:8080\n")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Upstream.ForwardTimeout != 2*time.Minute {
		t.Errorf("default forward_timeout = %v, want 2m", cfg.Upstream.ForwardTimeout)
	}

	cfg, err = load("upstream:\n  forward_timeout: 45s\n")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Upstream.ForwardTimeout != 45*time.Second {
		t.Errorf("forward_timeout = %v, want 45s", cfg.Upstream.ForwardTimeout)
	}

	if _, err := load("upstream:\n  forward_timeout: 0s\n"); err == nil ||
		!strings.Contains(err.Error(), "forward_timeout") {
		t.Errorf("zero forward_timeout error = %v, want it rejected", err)
	}
}

func TestWarnings(t *testing.T) {
	const want = "upstream.known_hosts_path is empty"

	tests := []struct {
		name       string
		sshKey     string
		knownHosts string
		wantWarn   bool
	}{
		{name: "key set, known_hosts empty", sshKey: "/etc/gateway/deploy_key", wantWarn: true},
		{name: "both set", sshKey: "/etc/gateway/deploy_key", knownHosts: "/etc/gateway/known_hosts"},
		{name: "neither set", wantWarn: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := Default()
			cfg.Upstream.SSHKeyPath = tt.sshKey
			cfg.Upstream.KnownHostsPath = tt.knownHosts

			got := cfg.Warnings()
			if !tt.wantWarn {
				if len(got) != 0 {
					t.Errorf("Warnings() = %q, want none", got)
				}
				return
			}
			if len(got) != 1 {
				t.Fatalf("Warnings() = %q, want exactly one", got)
			}
			if !strings.Contains(got[0], want) {
				t.Errorf("warning = %q, want it to mention %q", got[0], want)
			}
		})
	}
}

func TestForwardRetrySettings(t *testing.T) {
	cfg := Default()
	if cfg.Upstream.ForwardMaxAttempts != 20 || cfg.Upstream.ForwardRetryInterval != 30*time.Second {
		t.Errorf("defaults = %d attempts, %v interval; want 20, 30s",
			cfg.Upstream.ForwardMaxAttempts, cfg.Upstream.ForwardRetryInterval)
	}

	cfg.Upstream.ForwardMaxAttempts = 0
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "forward_max_attempts") {
		t.Errorf("zero forward_max_attempts error = %v, want it rejected", err)
	}
	cfg = Default()
	cfg.Upstream.ForwardRetryInterval = 0
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "forward_retry_interval") {
		t.Errorf("zero forward_retry_interval error = %v, want it rejected", err)
	}
}

func TestAuditAnchorInterval(t *testing.T) {
	load := func(yaml string) (*Config, error) {
		path := filepath.Join(t.TempDir(), "gateway.yaml")
		if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
			t.Fatal(err)
		}
		return Load(path)
	}
	cfg, err := load("listen: 127.0.0.1:8080\n")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Audit.AnchorInterval != 5*time.Minute {
		t.Fatalf("default: err=%v; want 5m", err)
	}
	cfg, err = load("audit:\n  anchor_interval: 0s\n")
	if err != nil || cfg.Audit.AnchorInterval != 0 {
		t.Fatalf("0 should disable anchoring: err=%v", err)
	}
	if _, err := load("audit:\n  anchor_interval: -1m\n"); err == nil ||
		!strings.Contains(err.Error(), "audit.anchor_interval") {
		t.Fatalf("negative interval: err = %v", err)
	}
}

func TestValidateRejectsCollidingRepoNames(t *testing.T) {
	cfg := Default()
	cfg.Repos = map[string]Repo{
		"acme/api": {URL: "git@example.com:acme/api.git"},
		"acme_api": {URL: "git@example.com:acme_api.git"},
	}
	err := cfg.Validate()
	if err == nil {
		t.Fatal("Validate accepted colliding repo names")
	}
	want := `repos "acme/api" and "acme_api" would share the mirror directory "acme_api"; rename one`
	if !strings.Contains(err.Error(), want) {
		t.Errorf("error = %q, want it to contain %q", err, want)
	}
}

func TestValidateRejectsGitSuffixRepoKey(t *testing.T) {
	cfg := Default()
	cfg.Repos = map[string]Repo{"acme/api.git": {URL: "git@example.com:acme/api.git"}}
	err := cfg.Validate()
	if err == nil || !strings.Contains(err.Error(), ".git suffix") {
		t.Errorf("error = %v, want .git suffix rejection", err)
	}
}

func TestDashboardDefaultsAndValidation(t *testing.T) {
	cfg := Default()
	if !cfg.Dashboard.Enabled || cfg.Dashboard.AllowRemote ||
		cfg.Dashboard.SessionTTL != 8*time.Hour || cfg.Dashboard.Origin != "" {
		t.Errorf("unexpected dashboard defaults: %+v", cfg.Dashboard)
	}

	tests := []struct {
		name    string
		mutate  func(*Config)
		wantErr string
	}{
		{"defaults ok", func(*Config) {}, ""},
		{"https origin ok", func(c *Config) { c.Dashboard.Origin = "https://gw.example.com:8443" }, ""},
		{"http origin ok", func(c *Config) { c.Dashboard.Origin = "http://localhost:9090" }, ""},
		{"zero ttl", func(c *Config) { c.Dashboard.SessionTTL = 0 }, "session_ttl"},
		{"negative ttl", func(c *Config) { c.Dashboard.SessionTTL = -time.Hour }, "session_ttl"},
		{"origin without scheme", func(c *Config) { c.Dashboard.Origin = "gw.example.com" }, "dashboard.origin"},
		{"origin ftp", func(c *Config) { c.Dashboard.Origin = "ftp://gw.example.com" }, "dashboard.origin"},
		{"origin with path", func(c *Config) { c.Dashboard.Origin = "https://gw.example.com/dashboard" }, "dashboard.origin"},
		{"origin with trailing slash", func(c *Config) { c.Dashboard.Origin = "https://gw.example.com/" }, "dashboard.origin"},
		{"origin with userinfo", func(c *Config) { c.Dashboard.Origin = "https://u:p@gw.example.com" }, "dashboard.origin"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := Default()
			tt.mutate(c)
			err := c.Validate()
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("Validate: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("Validate = %v, want error containing %q", err, tt.wantErr)
			}
		})
	}
}
