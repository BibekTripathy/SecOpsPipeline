package auth

import "testing"

func TestCanAccess(t *testing.T) {
	tests := []struct {
		name  string
		repos []string
		repo  string
		want  bool
	}{
		{"empty allows all", nil, "acme/api", true},
		{"exact match", []string{"acme/api"}, "acme/api", true},
		{"exact miss", []string{"acme/api"}, "acme/web", false},
		{"glob match", []string{"acme/*"}, "acme/web", true},
		{"glob prefix match", []string{"acme/web-*"}, "acme/web-ui", true},
		{"glob prefix miss", []string{"acme/web-*"}, "acme/api", false},
		{"glob other owner", []string{"acme/*"}, "evil/web", false},
		{"star does not cross slash", []string{"acme/*"}, "acme/a/b", false},
		{"any entry suffices", []string{"x/y", "acme/*"}, "acme/api", true},
		{"slash-free pattern does not match by base name", []string{"api"}, "acme/api", false},
		{"slash-free pattern matches slash-free repo", []string{"api"}, "api", true},
		{"empty pattern matches nothing", []string{""}, "acme/api", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := Identity{Repos: tc.repos}.CanAccess(tc.repo)
			if got != tc.want {
				t.Errorf("CanAccess(%q) with %v = %v, want %v", tc.repo, tc.repos, got, tc.want)
			}
		})
	}
}
