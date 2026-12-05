package main

import (
	"strings"
	"testing"

	"github.com/BibekTripathy/SecOpsPipeline/internal/auth"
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

func TestParseScopes(t *testing.T) {
	got, err := parseScopes("push,review")
	if err != nil {
		t.Fatalf("parseScopes(push,review) error = %v", err)
	}
	if len(got) != 2 || got[0] != auth.ScopePush || got[1] != auth.ScopeReview {
		t.Errorf("parseScopes(push,review) = %v", got)
	}

	if got, err := parseScopes(""); err != nil || len(got) != 0 {
		t.Errorf("parseScopes(\"\") = %v, %v; want no scopes and no error", got, err)
	}

	_, err = parseScopes("reveiw")
	if err == nil || !strings.Contains(err.Error(), "push, approve, review, admin") {
		t.Errorf("parseScopes(reveiw) = %v, want an unknown-scope error listing valid scopes", err)
	}
}

func TestRepoWarningCoversReview(t *testing.T) {
	tests := []struct {
		name   string
		scopes []auth.Scope
		repos  []string
		want   bool
	}{
		{"review without repos warns", []auth.Scope{auth.ScopeReview}, nil, true},
		{"review with repos does not warn", []auth.Scope{auth.ScopeReview}, []string{"acme/*"}, false},
		{"push without repos warns", []auth.Scope{auth.ScopePush}, nil, true},
		{"admin alone without repos warns", []auth.Scope{auth.ScopeAdmin}, nil, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tok := auth.Token{Scopes: tt.scopes, Repos: tt.repos}
			if got := needsRepoWarning(tok); got != tt.want {
				t.Errorf("needsRepoWarning(%v, repos=%v) = %v, want %v", tt.scopes, tt.repos, got, tt.want)
			}
		})
	}
}
