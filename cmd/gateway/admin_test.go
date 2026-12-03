package main

import (
	"strings"
	"testing"

	"github.com/BibekTripathy/SecOpsPipeline/internal/config"
)

func TestValidateRepoPatterns(t *testing.T) {
	cfg := &config.Config{Repos: map[string]config.Repo{
		"acme/api":    {URL: "x"},
		"acme/web-ui": {URL: "x"},
	}}

	for _, ok := range [][]string{nil, {"acme/api"}, {"acme/*"}, {"acme/web-*", "acme/api"}} {
		if err := validateRepoPatterns(cfg, ok); err != nil {
			t.Errorf("validateRepoPatterns(%v) = %v, want nil", ok, err)
		}
	}
	for _, bad := range [][]string{{"acme/apii"}, {"other/*"}, {"acme/api", "typo/x"}, {"api"}} {
		err := validateRepoPatterns(cfg, bad)
		if err == nil || !strings.Contains(err.Error(), "matches no repository") {
			t.Errorf("validateRepoPatterns(%v) = %v, want a no-match error", bad, err)
		}
	}
}
