package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func loadYAML(t *testing.T, y string) (*Config, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "gateway.yaml")
	if err := os.WriteFile(path, []byte(y), 0o600); err != nil {
		t.Fatal(err)
	}
	return Load(path)
}

func TestVerifyDefaults(t *testing.T) {
	cfg, err := loadYAML(t, "listen: 127.0.0.1:8080\n")
	if err != nil {
		t.Fatal(err)
	}
	v := cfg.Scan.Verify
	if v.GitHub.Enabled || v.Slack.Enabled || v.AWS.Enabled {
		t.Error("a provider is enabled by default")
	}
	if v.GitHub.APIURL != "https://api.github.com" || v.Slack.APIURL != "https://slack.com/api" ||
		v.AWS.STSURL != "https://sts.amazonaws.com" || v.AWS.Region != "us-east-1" {
		t.Errorf("endpoint defaults: %+v", v)
	}
	if v.Timeout != 5*time.Second || v.Rate != 2 || v.Burst != 5 || v.MaxCallsPerPush != 20 ||
		v.PushBudget != 10*time.Second || v.CacheTTL != time.Hour || v.CacheEntries != 10000 {
		t.Errorf("defaults: %+v", v)
	}
}

func TestVerifyOverridesKeepOtherDefaults(t *testing.T) {
	cfg, err := loadYAML(t, `
scan:
  verify:
    github: {enabled: true}
    aws: {enabled: true, region: eu-west-1}
    rate: 0.5
    timeout: 2s
`)
	if err != nil {
		t.Fatal(err)
	}
	v := cfg.Scan.Verify
	if !v.GitHub.Enabled || v.GitHub.APIURL != "https://api.github.com" {
		t.Errorf("github = %+v", v.GitHub)
	}
	if !v.AWS.Enabled || v.AWS.Region != "eu-west-1" || v.AWS.STSURL != "https://sts.amazonaws.com" {
		t.Errorf("aws = %+v", v.AWS)
	}
	if v.Slack.Enabled || v.Rate != 0.5 || v.Timeout != 2*time.Second || v.Burst != 5 {
		t.Errorf("verify = %+v", v)
	}
}

func TestLegacyVerifySecrets(t *testing.T) {
	_, err := loadYAML(t, "scan:\n  verify_secrets: true\n")
	if err == nil {
		t.Fatal("verify_secrets: true must be rejected")
	}
	if !strings.Contains(err.Error(), "scan.verify.<provider>.enabled") {
		t.Errorf("error does not point at the replacement: %v", err)
	}
	cfg, err := loadYAML(t, "scan:\n  verify_secrets: false\n")
	if err != nil {
		t.Fatalf("verify_secrets: false must be accepted: %v", err)
	}
	if cfg.Scan.Verify.GitHub.Enabled || cfg.Scan.Verify.Slack.Enabled || cfg.Scan.Verify.AWS.Enabled {
		t.Error("verify_secrets: false enabled something")
	}
}

func TestVerifyValidation(t *testing.T) {
	bad := map[string]string{
		"timeout":      "timeout: 0s",
		"negative":     "timeout: -1s",
		"rate":         "rate: 0",
		"burst":        "burst: 0",
		"calls":        "max_calls_per_push: 0",
		"budget":       "push_budget: 0s",
		"ttl":          "cache_ttl: 0s",
		"entries":      "cache_entries: 0",
		"github http":  "github: {api_url: \"http://api.github.example\"}",
		"slack empty":  "slack: {api_url: \"\"}",
		"aws ftp":      "aws: {sts_url: \"ftp://sts.example\"}",
		"aws region":   "aws: {region: \"\"}",
		"creds in url": "github: {api_url: \"https://u:p@api.github.com\"}",
	}
	for name, body := range bad {
		t.Run(name, func(t *testing.T) {
			_, err := loadYAML(t, "scan:\n  verify:\n    "+body+"\n")
			if err == nil {
				t.Fatalf("%q accepted", body)
			}
			if !strings.Contains(err.Error(), "scan.verify") {
				t.Errorf("error does not name the key: %v", err)
			}
			if strings.Contains(err.Error(), "u:p@") {
				t.Errorf("error echoes URL credentials: %v", err)
			}
		})
	}
	for _, ok := range []string{
		"github: {api_url: \"http://127.0.0.1:8123\"}",
		"slack: {api_url: \"http://localhost:8123/api\"}",
		"aws: {sts_url: \"http://[::1]:8123\", region: us-west-2}",
	} {
		if _, err := loadYAML(t, "scan:\n  verify:\n    "+ok+"\n"); err != nil {
			t.Errorf("%q rejected: %v", ok, err)
		}
	}
}

func TestExampleConfigsLoad(t *testing.T) {
	for _, f := range []string{"gateway.example.yaml", "gateway.docker.yaml"} {
		b, err := os.ReadFile(filepath.Join("..", "..", "configs", f))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Load(filepath.Join("..", "..", "configs", f)); err != nil {
			t.Errorf("%s does not load: %v", f, err)
		}
		if strings.Contains(string(b), "verify_secrets") {
			t.Errorf("%s still mentions verify_secrets", f)
		}
		if !strings.Contains(string(b), "SENDS THE CREDENTIAL TO THAT PROVIDER") {
			t.Errorf("%s does not warn that verification sends the credential", f)
		}
	}
}
