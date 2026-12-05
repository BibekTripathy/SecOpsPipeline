// Package dashboard is the backend of the reviewer web dashboard: login,
// server-side sessions, CSRF protection, security headers and the embedded
// single-page app. It serves the reviewer UI that lets people with the
// "review" scope look at held pushes and the audit log.
//
// The package is mounted on the gateway's admin listener only (never the git
// listener); see cmd/gateway for the mounting rules. This file holds the
// Server type and its router; the JSON data endpoints (holds, audit,
// overview) attach to that router through protect and registerDataRoutes.
package dashboard

import (
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/auth"
	"github.com/BibekTripathy/SecOpsPipeline/internal/config"
	"github.com/BibekTripathy/SecOpsPipeline/web"
)

// Authenticator is the slice of the store the dashboard needs. Login uses
// Authenticate once with the presented PAT; every later request re-checks the
// token by id with TokenIdentity, so the secret is never kept after login.
type Authenticator interface {
	Authenticate(ctx contextT, secret string) (auth.Identity, error)
	TokenIdentity(ctx contextT, tokenID string) (auth.Identity, error)
}

// Options configures a Server. Auth is required; the rest have defaults.
//
// The later data endpoints will add their dependencies (hold store, audit
// log, metrics registry) here as further fields, so the constructor keeps a
// single, stable shape.
type Options struct {
	Auth   Authenticator
	Log    *slog.Logger
	Config config.DashboardConfig
	// Now is the clock; tests replace it to expire sessions.
	Now func() time.Time
}

// Server is the dashboard backend. Create it with New and mount Handler.
type Server struct {
	auth     Authenticator
	log      *slog.Logger
	cfg      config.DashboardConfig
	now      func() time.Time
	sessions *sessionStore
	router   *router
	handler  http.Handler
	index    []byte
	assets   fs.FS
}

// New builds a Server. It fails only if the embedded SPA is missing, which
// means the binary was built without web/dist.
func New(opts Options) (*Server, error) {
	if opts.Auth == nil {
		return nil, errors.New("dashboard: Options.Auth is required")
	}
	if opts.Config.SessionTTL <= 0 {
		return nil, errors.New("dashboard: session TTL must be positive")
	}
	dist, err := fs.Sub(web.Dist, "dist")
	if err != nil {
		return nil, fmt.Errorf("dashboard: embedded assets: %w", err)
	}
	index, err := fs.ReadFile(dist, "index.html")
	if err != nil {
		return nil, fmt.Errorf("dashboard: embedded index.html: %w (was web/dist built?)", err)
	}

	s := &Server{
		auth:     opts.Auth,
		log:      opts.Log,
		cfg:      opts.Config,
		now:      opts.Now,
		sessions: newSessionStore(),
		index:    index,
		assets:   dist,
	}
	if s.log == nil {
		s.log = slog.New(slog.DiscardHandler)
	}
	if s.now == nil {
		s.now = time.Now
	}

	s.router = newRouter(s.apiNotFound)
	s.router.handle(http.MethodPost, "/api/session", http.HandlerFunc(s.login))
	s.router.handle(http.MethodGet, "/api/session", s.protect(http.HandlerFunc(s.currentSession)))
	s.router.handle(http.MethodDelete, "/api/session", s.protect(http.HandlerFunc(s.logout)))
	s.registerDataRoutes()

	root := http.NewServeMux()
	root.Handle("/dashboard/", http.HandlerFunc(s.serveSPA))
	root.Handle("/api/", s.router)
	s.handler = securityHeaders(root)
	return s, nil
}

// Handler returns the http.Handler to mount. It answers /dashboard/... and
// /api/...; everything it writes carries the security headers.
func (s *Server) Handler() http.Handler { return s.handler }

// registerDataRoutes is where the holds, audit and overview endpoints attach,
// each through s.protect(...) so they get session and CSRF enforcement for
// free. It is empty until the data subtask lands.
func (s *Server) registerDataRoutes() {}

// protect wraps a data handler with the session check and, for state-changing
// methods, CSRF validation. The handler can read who is calling with
// PrincipalFrom.
func (s *Server) protect(next http.Handler) http.Handler {
	return s.requireSession(s.csrf(next))
}
