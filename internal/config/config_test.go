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
