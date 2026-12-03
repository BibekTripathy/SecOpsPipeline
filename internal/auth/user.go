package auth

import (
	"strings"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/globmatch"
)

// User is a person who can push through the gateway.
//
// PasswordHash is empty until the web login exists; a user can be created
// with tokens only. When an OIDC provider is wired in, Subject holds the
// external identity and PasswordHash stays empty.
type User struct {
	ID           string
	Username     string
	Email        string
	PasswordHash string
	Subject      string // OIDC subject, when federated
	Disabled     bool
	CreatedAt    time.Time
}

// Identity is the authenticated caller attached to a request. It is what the
// audit log records as the actor and what per-user policy keys on.
type Identity struct {
	User    User
	TokenID string
	Scopes  []Scope
	Repos   []string // allowlist from the token; empty means every repo
}

func (i Identity) HasScope(s Scope) bool {
	for _, got := range i.Scopes {
		if got == s || got == ScopeAdmin {
			return true
		}
	}
	return false
}

// CanAccess reports whether the identity may reach a repository. An empty
// allowlist means all repositories, which keeps pre-existing tokens working.
//
// Patterns go through globmatch, where `*` does not cross `/`, so `acme/*`
// does not cover `acme/team/x`. globmatch also matches a slash-free pattern
// against the base name; that is right for file paths but would let a bare
// `api` grant `acme/api`, so a slash-free pattern only matches a slash-free
// repo name here.
func (i Identity) CanAccess(repo string) bool {
	if len(i.Repos) == 0 {
		return true
	}
	for _, p := range i.Repos {
		if strings.Contains(repo, "/") && !strings.Contains(p, "/") {
			continue
		}
		if globmatch.Match(p, repo) {
			return true
		}
	}
	return false
}
