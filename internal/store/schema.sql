-- Commit Quarantine Gateway schema.
--
-- Holds identity (users, tokens) and the held-push queue. Scan findings and
-- verdicts live in the audit log and SARIF reports, not here: those must
-- remain append-only files that an auditor can verify independently of the
-- database.

PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS users (
    id            TEXT PRIMARY KEY,
    username      TEXT NOT NULL UNIQUE,
    email         TEXT NOT NULL DEFAULT '',
    password_hash TEXT NOT NULL DEFAULT '',
    subject       TEXT NOT NULL DEFAULT '',  -- OIDC subject, when federated
    disabled      INTEGER NOT NULL DEFAULT 0,
    created_at    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tokens (
    id         TEXT PRIMARY KEY,
    user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name       TEXT NOT NULL,
    -- SHA-256 of the token secret; the secret itself is never stored.
    digest     TEXT NOT NULL UNIQUE,
    scopes     TEXT NOT NULL,              -- comma-separated
    -- comma-separated repo names/globs the token may push to; '' = all.
    -- Databases created before this column existed get it from migrate().
    repos      TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    expires_at TEXT,
    revoked_at TEXT,
    last_used  TEXT
);

CREATE INDEX IF NOT EXISTS idx_tokens_user ON tokens(user_id);

-- Pushes parked by a `hold` verdict, awaiting a reviewer with the approve
-- scope. The quarantine repo is kept on disk until the push is resolved.
CREATE TABLE IF NOT EXISTS held_pushes (
    id              TEXT PRIMARY KEY,       -- the quarantine push id
    repo            TEXT NOT NULL,
    ref             TEXT NOT NULL,
    old_rev         TEXT NOT NULL,
    new_rev         TEXT NOT NULL,
    actor_user_id   TEXT NOT NULL REFERENCES users(id),
    quarantine_path TEXT NOT NULL,
    findings_json   TEXT NOT NULL DEFAULT '[]',
    reasons_json    TEXT NOT NULL DEFAULT '[]',
    created_at      TEXT NOT NULL,
    -- pending | approved | rejected | expired
    state           TEXT NOT NULL DEFAULT 'pending',
    resolved_at     TEXT,
    resolved_by     TEXT REFERENCES users(id),
    resolution_note TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_held_state ON held_pushes(state, created_at);

-- Released pushes not yet accepted by the upstream (the forward outbox).
-- A row is written before the first forward attempt and deleted once every
-- ref has landed, so a push the developer was told succeeded is never lost.
-- `dead` rows are kept for an operator: they are never deleted
-- automatically. The quarantine repo behind quarantine_path is kept while
-- the row exists.
CREATE TABLE IF NOT EXISTS pending_forwards (
    push_id          TEXT PRIMARY KEY,       -- the quarantine push id
    repo             TEXT NOT NULL,
    quarantine_path  TEXT NOT NULL,
    actor            TEXT NOT NULL DEFAULT '',
    refs_json        TEXT NOT NULL,          -- ref updates, each with a done flag
    attempts         INTEGER NOT NULL DEFAULT 0,
    last_error       TEXT NOT NULL DEFAULT '',
    next_attempt_at  TEXT NOT NULL,
    created_at       TEXT NOT NULL,
    -- pending | dead
    state            TEXT NOT NULL DEFAULT 'pending',
    -- Lease: a worker claims a row by setting this to a future time, so two
    -- workers (or a worker and the CLI) never push the same row at once.
    claimed_until    TEXT
);

CREATE INDEX IF NOT EXISTS idx_forwards_state ON pending_forwards(state, created_at);
