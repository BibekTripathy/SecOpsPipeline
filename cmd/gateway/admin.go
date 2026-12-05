package main

import (
	"context"
	"fmt"
	"os"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/audit"
	"github.com/BibekTripathy/SecOpsPipeline/internal/auth"
	"github.com/BibekTripathy/SecOpsPipeline/internal/config"
	"github.com/BibekTripathy/SecOpsPipeline/internal/globmatch"
	"github.com/BibekTripathy/SecOpsPipeline/internal/policy"
	"github.com/BibekTripathy/SecOpsPipeline/internal/store"
)

// defaultConfigPath is where every subcommand looks unless told otherwise.
const defaultConfigPath = "configs/gateway.example.yaml"

// openDB loads the config and opens the database, which every admin
// subcommand needs.
func openDB(ctx context.Context, configPath string) (*config.Config, *store.DB, error) {
	cfg, err := config.Load(configPath)
	if err != nil {
		return nil, nil, err
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, nil, fmt.Errorf("create data dir: %w", err)
	}
	db, err := store.Open(ctx, cfg.DatabasePath())
	if err != nil {
		return nil, nil, err
	}
	return cfg, db, nil
}

func runUser(args []string) error {
	fs := flagSet("user")
	configPath := fs.String("config", defaultConfigPath, "configuration file")
	create := fs.String("create", "", "create a user with this username")
	email := fs.String("email", "", "email address for the new user")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *create == "" {
		return fmt.Errorf("nothing to do: pass -create <username>")
	}

	ctx := context.Background()
	_, db, err := openDB(ctx, *configPath)
	if err != nil {
		return err
	}
	defer db.Close()

	u, err := db.CreateUser(ctx, auth.User{Username: *create, Email: *email})
	if err != nil {
		return err
	}
	fmt.Printf("created user %s (%s)\n", u.Username, u.ID)
	return nil
}

func runToken(args []string) error {
	fs := flagSet("token")
	configPath := fs.String("config", defaultConfigPath, "configuration file")
	username := fs.String("user", "", "username to act on")
	issue := fs.String("issue", "", "issue a token with this name")
	scopes := fs.String("scopes", "push", "comma-separated scopes: push, approve, review, admin")
	repos := fs.String("repos", "", "comma-separated repos (names or globs like acme/*) the token may push to; empty means all configured repos")
	ttl := fs.Duration("ttl", 0, "token lifetime; 0 never expires")
	list := fs.Bool("list", false, "list the user's tokens")
	revoke := fs.String("revoke", "", "revoke the token with this id")
	if err := fs.Parse(args); err != nil {
		return err
	}

	ctx := context.Background()
	cfg, db, err := openDB(ctx, *configPath)
	if err != nil {
		return err
	}
	defer db.Close()

	if *revoke != "" {
		if err := db.RevokeToken(ctx, *revoke); err != nil {
			return err
		}
		fmt.Printf("revoked token %s\n", *revoke)
		return nil
	}

	if *username == "" {
		return fmt.Errorf("-user is required")
	}
	u, err := db.UserByUsername(ctx, *username)
	if err != nil {
		return fmt.Errorf("user %q: %w", *username, err)
	}

	switch {
	case *issue != "":
		patterns := splitComma(*repos)
		// Validate before anything is stored, so a typo cannot leave behind
		// a token that silently matches no repository.
		if err := validateRepoPatterns(cfg, patterns); err != nil {
			return err
		}
		tokScopes, err := parseScopes(*scopes)
		if err != nil {
			return err
		}
		secret, tok, err := auth.NewToken(u.ID, *issue, tokScopes, *ttl)
		if err != nil {
			return err
		}
		tok.Repos = patterns
		if needsRepoWarning(tok) {
			fmt.Fprintln(os.Stderr, "warning: this token can reach every configured repository; pass -repos to restrict it.")
		}
		if err := db.CreateToken(ctx, tok); err != nil {
			return err
		}
		// Printed once; only the digest is stored, so it cannot be shown again.
		fmt.Printf("token %s issued for %s\n\n    %s\n\n", tok.ID, u.Username, secret)
		fmt.Println("This is the only time the token is shown. Store it now.")
		fmt.Printf("\nPush with it:\n    git remote add gateway http://%s@localhost:8080/<repo>.git\n", secret)
		return nil

	case *list:
		toks, err := db.ListTokens(ctx, u.ID)
		if err != nil {
			return err
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "ID\tNAME\tSCOPES\tREPOS\tCREATED\tSTATE")
		for _, t := range toks {
			fmt.Fprintf(w, "%s\t%s\t%v\t%s\t%s\t%s\n",
				t.ID, t.Name, t.Scopes, reposLabel(t.Repos), t.CreatedAt.Format(time.DateOnly), tokenState(t))
		}
		return w.Flush()
	}

	return fmt.Errorf("nothing to do: pass -issue, -list or -revoke")
}

// validateRepoPatterns refuses a -repos entry that matches no repository in
// the config. Such a token could never push anywhere, which is nearly always
// a typo, and failing at issue time is far cheaper than debugging a 404 later.
func validateRepoPatterns(cfg *config.Config, patterns []string) error {
	for _, p := range patterns {
		if !globmatch.Valid(p) {
			return fmt.Errorf("-repos: %q is not a valid pattern", p)
		}
		// Reuse the identity check so issue-time and push-time matching
		// can never disagree.
		probe := auth.Identity{Repos: []string{p}}
		matched := false
		for name := range cfg.Repos {
			if probe.CanAccess(name) {
				matched = true
				break
			}
		}
		if !matched {
			return fmt.Errorf("-repos: %q matches no repository in the configuration's repos:", p)
		}
	}
	return nil
}

func reposLabel(repos []string) string {
	if len(repos) == 0 {
		return "all"
	}
	return strings.Join(repos, ",")
}

func tokenState(t auth.Token) string {
	if err := t.Valid(time.Now().UTC()); err != nil {
		return err.Error()
	}
	return "active"
}

// knownScopes lists every scope a token may be issued with, in help order.
var knownScopes = []auth.Scope{auth.ScopePush, auth.ScopeApprove, auth.ScopeReview, auth.ScopeAdmin}

// parseScopes splits a -scopes value and refuses any name that is not a known
// scope, so a typo such as "reveiw" cannot silently issue a useless token. An
// empty value yields no scopes, as it always has.
func parseScopes(s string) ([]auth.Scope, error) {
	var out []auth.Scope
	for _, part := range splitComma(s) {
		sc := auth.Scope(part)
		if !slices.Contains(knownScopes, sc) {
			return nil, fmt.Errorf("-scopes: unknown scope %q; valid scopes are push, approve, review, admin", part)
		}
		out = append(out, sc)
	}
	return out, nil
}

// needsRepoWarning reports whether a token with no -repos allowlist can reach
// every configured repository while holding a scope that moves code or
// decisions: push, approve or review.
func needsRepoWarning(t auth.Token) bool {
	if len(t.Repos) != 0 {
		return false
	}
	return t.HasScope(auth.ScopePush) || t.HasScope(auth.ScopeApprove) || t.HasScope(auth.ScopeReview)
}

func splitComma(s string) []string {
	var out []string
	cur := ""
	for _, r := range s {
		if r == ',' {
			if cur != "" {
				out = append(out, cur)
			}
			cur = ""
			continue
		}
		if r != ' ' {
			cur += string(r)
		}
	}
	if cur != "" {
		out = append(out, cur)
	}
	return out
}

func runAudit(args []string) error {
	fs := flagSet("audit")
	configPath := fs.String("config", defaultConfigPath, "configuration file")
	verify := fs.Bool("verify", false, "verify the hash chain")
	anchors := fs.String("anchors", "", "with -verify: file of audit anchors (raw anchor JSON lines or an exported gateway log)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *anchors != "" && !*verify {
		return fmt.Errorf("-anchors only applies with -verify")
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		return err
	}
	if !*verify {
		return fmt.Errorf("nothing to do: pass -verify")
	}
	if *anchors != "" {
		return verifyWithAnchors(os.Stdout, cfg.AuditLogPath(), *anchors)
	}

	n, err := audit.Verify(cfg.AuditLogPath())
	if err != nil {
		return fmt.Errorf("audit log is not intact after %d entries: %w", n, err)
	}
	fmt.Printf("audit log intact: %d entries verified\n", n)
	return nil
}

func runPolicyCheck(args []string) error {
	fs := flagSet("policy")
	path := fs.String("check", "", "policy file to validate")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *path == "" {
		return fmt.Errorf("nothing to do: pass -check <file>")
	}

	p, err := policy.Load(*path)
	if err != nil {
		return err
	}
	fmt.Printf("policy %s is valid: %d rule(s), default %s, fail_closed %v\n",
		*path, len(p.Rules), p.Default, p.FailClosed)
	return nil
}
