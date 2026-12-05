package store

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/auth"
)

func testDB(t *testing.T) (*DB, context.Context) {
	t.Helper()
	ctx := context.Background()
	db, err := Open(ctx, filepath.Join(t.TempDir(), "gateway.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	return db, ctx
}

func userWithToken(t *testing.T, db *DB, ctx context.Context, scopes ...auth.Scope) (auth.User, string) {
	t.Helper()
	u, err := db.CreateUser(ctx, auth.User{Username: "dev"})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	secret, tok, err := auth.NewToken(u.ID, "laptop", scopes, 0)
	if err != nil {
		t.Fatalf("NewToken: %v", err)
	}
	if err := db.CreateToken(ctx, tok); err != nil {
		t.Fatalf("CreateToken: %v", err)
	}
	return u, secret
}

func TestAuthenticateValidToken(t *testing.T) {
	db, ctx := testDB(t)
	u, secret := userWithToken(t, db, ctx, auth.ScopePush)

	id, err := db.Authenticate(ctx, secret)
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	if id.User.ID != u.ID {
		t.Errorf("user = %q, want %q", id.User.ID, u.ID)
	}
	if !id.HasScope(auth.ScopePush) {
		t.Error("identity lacks push scope")
	}
	if id.HasScope(auth.ScopeApprove) {
		t.Error("identity should not have approve scope")
	}
}

func TestAuthenticateRejectsUnknownAndMalformed(t *testing.T) {
	db, ctx := testDB(t)
	userWithToken(t, db, ctx, auth.ScopePush)

	for _, secret := range []string{"", "not-a-token", auth.TokenPrefix + "short"} {
		if _, err := db.Authenticate(ctx, secret); !errors.Is(err, ErrNotFound) {
			t.Errorf("Authenticate(%q) = %v, want ErrNotFound", secret, err)
		}
	}
}

func TestAuthenticateRejectsRevokedToken(t *testing.T) {
	db, ctx := testDB(t)
	u, secret := userWithToken(t, db, ctx, auth.ScopePush)

	toks, err := db.ListTokens(ctx, u.ID)
	if err != nil || len(toks) != 1 {
		t.Fatalf("ListTokens = (%v, %v)", toks, err)
	}
	if err := db.RevokeToken(ctx, toks[0].ID); err != nil {
		t.Fatalf("RevokeToken: %v", err)
	}
	if _, err := db.Authenticate(ctx, secret); !errors.Is(err, auth.ErrTokenRevoked) {
		t.Errorf("Authenticate after revoke = %v, want ErrTokenRevoked", err)
	}
}

func TestAuthenticateRejectsExpiredToken(t *testing.T) {
	db, ctx := testDB(t)
	u, _ := db.CreateUser(ctx, auth.User{Username: "dev"})
	secret, tok, _ := auth.NewToken(u.ID, "stale", []auth.Scope{auth.ScopePush}, time.Hour)
	past := time.Now().UTC().Add(-time.Hour)
	tok.ExpiresAt = &past
	if err := db.CreateToken(ctx, tok); err != nil {
		t.Fatalf("CreateToken: %v", err)
	}
	if _, err := db.Authenticate(ctx, secret); !errors.Is(err, auth.ErrTokenExpired) {
		t.Errorf("Authenticate = %v, want ErrTokenExpired", err)
	}
}

func TestAuthenticateRejectsDisabledUser(t *testing.T) {
	db, ctx := testDB(t)
	u, _ := db.CreateUser(ctx, auth.User{Username: "gone", Disabled: true})
	secret, tok, _ := auth.NewToken(u.ID, "laptop", []auth.Scope{auth.ScopePush}, 0)
	db.CreateToken(ctx, tok)

	if _, err := db.Authenticate(ctx, secret); err == nil {
		t.Error("Authenticate returned nil for a disabled user, want error")
	}
}

func TestAdminScopeImpliesOthers(t *testing.T) {
	db, ctx := testDB(t)
	_, secret := userWithToken(t, db, ctx, auth.ScopeAdmin)

	id, err := db.Authenticate(ctx, secret)
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	if !id.HasScope(auth.ScopePush) || !id.HasScope(auth.ScopeApprove) {
		t.Error("admin scope should imply push and approve")
	}
}

func TestTokenSecretIsNotStored(t *testing.T) {
	db, ctx := testDB(t)
	u, secret := userWithToken(t, db, ctx, auth.ScopePush)

	toks, _ := db.ListTokens(ctx, u.ID)
	if toks[0].Digest == secret {
		t.Error("stored digest equals the secret")
	}
	if toks[0].Digest != auth.Digest(secret) {
		t.Error("stored digest is not the secret's digest")
	}
}

func TestTokenReposRoundTrip(t *testing.T) {
	db, ctx := testDB(t)
	u, err := db.CreateUser(ctx, auth.User{Username: "dev"})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	secret, tok, err := auth.NewToken(u.ID, "ci", []auth.Scope{auth.ScopePush}, 0)
	if err != nil {
		t.Fatalf("NewToken: %v", err)
	}
	tok.Repos = []string{"acme/api", "acme/web-*"}
	if err := db.CreateToken(ctx, tok); err != nil {
		t.Fatalf("CreateToken: %v", err)
	}

	id, err := db.Authenticate(ctx, secret)
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	if got := id.Repos; len(got) != 2 || got[0] != "acme/api" || got[1] != "acme/web-*" {
		t.Errorf("identity repos = %v", got)
	}
	if !id.CanAccess("acme/web-ui") || id.CanAccess("acme/other") {
		t.Error("identity allowlist not enforced after round trip")
	}

	toks, err := db.ListTokens(ctx, u.ID)
	if err != nil || len(toks) != 1 {
		t.Fatalf("ListTokens: %v %v", toks, err)
	}
	if len(toks[0].Repos) != 2 {
		t.Errorf("listed repos = %v", toks[0].Repos)
	}
}

func TestTokenWithoutReposCanAccessEverything(t *testing.T) {
	db, ctx := testDB(t)
	_, secret := userWithToken(t, db, ctx, auth.ScopePush)
	id, err := db.Authenticate(ctx, secret)
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	if len(id.Repos) != 0 || !id.CanAccess("any/repo") {
		t.Errorf("empty allowlist must mean all repos, got %v", id.Repos)
	}
}

// TestMigrationAddsReposToExistingTokens opens a database whose tokens table
// predates the repos column and checks that the existing token still
// authenticates, with an empty (all repositories) allowlist.
func TestMigrationAddsReposToExistingTokens(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "old.db")

	old, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	secret, tok, err := auth.NewToken("u1", "legacy", []auth.Scope{auth.ScopePush}, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{
		`CREATE TABLE users (id TEXT PRIMARY KEY, username TEXT NOT NULL UNIQUE,
			email TEXT NOT NULL DEFAULT '', password_hash TEXT NOT NULL DEFAULT '',
			subject TEXT NOT NULL DEFAULT '', disabled INTEGER NOT NULL DEFAULT 0,
			created_at TEXT NOT NULL)`,
		`CREATE TABLE tokens (id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			name TEXT NOT NULL, digest TEXT NOT NULL UNIQUE, scopes TEXT NOT NULL,
			created_at TEXT NOT NULL, expires_at TEXT, revoked_at TEXT, last_used TEXT)`,
	} {
		if _, err := old.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := old.Exec(`INSERT INTO users (id, username, created_at) VALUES ('u1', 'legacy', ?)`, now); err != nil {
		t.Fatal(err)
	}
	if _, err := old.Exec(`INSERT INTO tokens (id, user_id, name, digest, scopes, created_at)
		VALUES (?, 'u1', 'legacy', ?, 'push', ?)`, tok.ID, tok.Digest, now); err != nil {
		t.Fatal(err)
	}
	old.Close()

	// Open twice: the migration must be idempotent.
	for i := 0; i < 2; i++ {
		db, err := Open(ctx, path)
		if err != nil {
			t.Fatalf("Open #%d: %v", i, err)
		}
		id, err := db.Authenticate(ctx, secret)
		if err != nil {
			t.Fatalf("Authenticate after migration #%d: %v", i, err)
		}
		if len(id.Repos) != 0 || !id.CanAccess("acme/api") {
			t.Errorf("migrated token repos = %v, want empty (all)", id.Repos)
		}
		db.Close()
	}
}

func TestTokenIdentityTracksRevocationWithoutTouching(t *testing.T) {
	db, ctx := testDB(t)
	_, secret := userWithToken(t, db, ctx, auth.ScopeReview)
	id, err := db.Authenticate(ctx, secret)
	if err != nil {
		t.Fatal(err)
	}

	got, err := db.TokenIdentity(ctx, id.TokenID)
	if err != nil || got.TokenID != id.TokenID || !got.HasScope(auth.ScopeReview) {
		t.Fatalf("TokenIdentity = %+v, %v", got, err)
	}
	if _, err := db.TokenIdentity(ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown id error = %v, want ErrNotFound", err)
	}
	if err := db.RevokeToken(ctx, id.TokenID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.TokenIdentity(ctx, id.TokenID); !errors.Is(err, auth.ErrTokenRevoked) {
		t.Errorf("revoked error = %v, want ErrTokenRevoked", err)
	}
}

func TestUsernameByID(t *testing.T) {
	db, ctx := testDB(t)
	u, _ := userWithToken(t, db, ctx, auth.ScopeReview)
	if got, err := db.UsernameByID(ctx, u.ID); err != nil || got != "dev" {
		t.Errorf("UsernameByID = %q, %v", got, err)
	}
	if _, err := db.UsernameByID(ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown id = %v, want ErrNotFound", err)
	}
}
