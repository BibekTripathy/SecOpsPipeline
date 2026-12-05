package auth

import "testing"

func TestHasScopeReview(t *testing.T) {
	tests := []struct {
		name   string
		scopes []Scope
		want   bool
	}{
		{"review token has review", []Scope{ScopeReview}, true},
		{"push-only token lacks review", []Scope{ScopePush}, false},
		{"approve-only token lacks review", []Scope{ScopeApprove}, false},
		{"admin implies review", []Scope{ScopeAdmin}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tok := Token{Scopes: tt.scopes}
			if got := tok.HasScope(ScopeReview); got != tt.want {
				t.Errorf("HasScope(review) with %v = %v, want %v", tt.scopes, got, tt.want)
			}
		})
	}
}
