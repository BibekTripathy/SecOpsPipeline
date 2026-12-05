package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// ForwardState is where a queued forward has got to.
type ForwardState string

const (
	// ForwardPending will be (re)tried when next_attempt_at falls due.
	ForwardPending ForwardState = "pending"
	// ForwardDead will not be retried until an operator re-queues it.
	ForwardDead ForwardState = "dead"
)

// ForwardRef is one ref update of a queued push.
type ForwardRef struct {
	Ref    string `json:"ref"`
	OldRev string `json:"old_rev"`
	NewRev string `json:"new_rev"`
	// Done is set once the upstream accepted this ref, so a retry only
	// sends what has not landed.
	Done bool `json:"done,omitempty"`
}

// PendingForward is a released push waiting to be accepted upstream.
type PendingForward struct {
	PushID         string
	Repo           string
	QuarantinePath string
	Actor          string
	Refs           []ForwardRef
	Attempts       int
	LastError      string
	NextAttemptAt  time.Time
	CreatedAt      time.Time
	State          ForwardState
	ClaimedUntil   *time.Time
}

// forwardTime is fixed width so timestamps order correctly as text, which
// RFC3339Nano (it trims trailing zeros) does not.
const forwardTime = "2006-01-02T15:04:05.000000000Z"

func fwdTime(t time.Time) string { return t.UTC().Format(forwardTime) }

// execer is the part of *sql.DB and *sql.Tx that inserting a row needs, so
// a forward can be queued on its own or inside another transaction.
type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// CreateForward queues a push. Zero NextAttemptAt and CreatedAt mean now.
// It fails if the push id is already queued; EnqueueForward is the
// idempotent form.
func (db *DB) CreateForward(ctx context.Context, f PendingForward) error {
	created, err := insertForward(ctx, db.sql, f)
	if err != nil {
		return err
	}
	if !created {
		return fmt.Errorf("queue forward %s: already queued", f.PushID)
	}
	return nil
}

// EnqueueForward queues a push unless its id is already queued, and reports
// whether it wrote a row. Enqueueing twice is therefore a no-op, which is
// what lets an approval be repeated without a second delivery.
func (db *DB) EnqueueForward(ctx context.Context, f PendingForward) (bool, error) {
	return insertForward(ctx, db.sql, f)
}

// insertForward writes the row with INSERT OR IGNORE: push_id is the
// primary key, so a duplicate id changes nothing and reports false.
func insertForward(ctx context.Context, ex execer, f PendingForward) (bool, error) {
	refs, err := json.Marshal(f.Refs)
	if err != nil {
		return false, fmt.Errorf("encode refs: %w", err)
	}
	now := time.Now()
	if f.CreatedAt.IsZero() {
		f.CreatedAt = now
	}
	if f.NextAttemptAt.IsZero() {
		f.NextAttemptAt = now
	}
	if f.State == "" {
		f.State = ForwardPending
	}
	res, err := ex.ExecContext(ctx,
		`INSERT OR IGNORE INTO pending_forwards
		   (push_id, repo, quarantine_path, actor, refs_json, attempts,
		    last_error, next_attempt_at, created_at, state)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		f.PushID, f.Repo, f.QuarantinePath, f.Actor, string(refs), f.Attempts,
		f.LastError, fwdTime(f.NextAttemptAt), fwdTime(f.CreatedAt), string(f.State))
	if err != nil {
		return false, fmt.Errorf("queue forward %s: %w", f.PushID, err)
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// QuarantineInUse reports whether a pending hold or a queued forward still
// needs the quarantine repository at path.
//
// Several refs of one held push are separate holds (and, once approved,
// separate forwards) that share one directory, so whoever finishes with it
// first must not delete it from under the others.
func (db *DB) QuarantineInUse(ctx context.Context, path string) (bool, error) {
	var used bool
	err := db.sql.QueryRowContext(ctx,
		`SELECT EXISTS(SELECT 1 FROM held_pushes WHERE quarantine_path = ? AND state = ?)
		     OR EXISTS(SELECT 1 FROM pending_forwards WHERE quarantine_path = ?)`,
		path, string(HeldPending), path).Scan(&used)
	if err != nil {
		return false, fmt.Errorf("check quarantine use: %w", err)
	}
	return used, nil
}

// ForwardByID returns one queued push.
func (db *DB) ForwardByID(ctx context.Context, pushID string) (PendingForward, error) {
	f, err := scanForward(db.sql.QueryRowContext(ctx, forwardSelect+` WHERE push_id = ?`, pushID))
	if errors.Is(err, sql.ErrNoRows) {
		return PendingForward{}, ErrNotFound
	}
	return f, err
}

// ListForwards returns queued pushes oldest first. An empty state returns
// every state.
func (db *DB) ListForwards(ctx context.Context, state ForwardState) ([]PendingForward, error) {
	query, args := forwardSelect, []any{}
	if state != "" {
		query += ` WHERE state = ?`
		args = append(args, string(state))
	}
	rows, err := db.sql.QueryContext(ctx, query+` ORDER BY created_at, push_id`, args...)
	if err != nil {
		return nil, fmt.Errorf("list forwards: %w", err)
	}
	defer rows.Close()

	var out []PendingForward
	for rows.Next() {
		f, err := scanForward(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// CountForwards returns how many queued pushes are in a state.
func (db *DB) CountForwards(ctx context.Context, state ForwardState) (int, error) {
	var n int
	err := db.sql.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM pending_forwards WHERE state = ?`, string(state)).Scan(&n)
	return n, err
}

// ClaimForward leases a pending row until the given time. It reports false
// if the row is gone, dead, or leased by someone else.
func (db *DB) ClaimForward(ctx context.Context, pushID string, now, until time.Time) (bool, error) {
	res, err := db.sql.ExecContext(ctx,
		`UPDATE pending_forwards SET claimed_until = ?
		  WHERE push_id = ? AND state = ?
		    AND (claimed_until IS NULL OR claimed_until <= ?)`,
		fwdTime(until), pushID, string(ForwardPending), fwdTime(now))
	if err != nil {
		return false, fmt.Errorf("claim forward %s: %w", pushID, err)
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// UpdateForward saves the outcome of an attempt (refs, attempts, error,
// next attempt time, state) and releases the lease.
func (db *DB) UpdateForward(ctx context.Context, f PendingForward) error {
	refs, err := json.Marshal(f.Refs)
	if err != nil {
		return fmt.Errorf("encode refs: %w", err)
	}
	_, err = db.sql.ExecContext(ctx,
		`UPDATE pending_forwards
		    SET refs_json = ?, attempts = ?, last_error = ?, next_attempt_at = ?,
		        state = ?, claimed_until = NULL
		  WHERE push_id = ?`,
		string(refs), f.Attempts, f.LastError, fwdTime(f.NextAttemptAt), string(f.State), f.PushID)
	if err != nil {
		return fmt.Errorf("update forward %s: %w", f.PushID, err)
	}
	return nil
}

// RequeueForward makes a dead row pending again with a fresh attempt
// budget, due now. It is a no-op on a row that is already pending.
func (db *DB) RequeueForward(ctx context.Context, pushID string, now time.Time) error {
	_, err := db.sql.ExecContext(ctx,
		`UPDATE pending_forwards
		    SET state = ?, attempts = 0, next_attempt_at = ?, claimed_until = NULL
		  WHERE push_id = ? AND state = ?`,
		string(ForwardPending), fwdTime(now), pushID, string(ForwardDead))
	if err != nil {
		return fmt.Errorf("requeue forward %s: %w", pushID, err)
	}
	return nil
}

// DeleteForward removes a row once its push has fully landed.
func (db *DB) DeleteForward(ctx context.Context, pushID string) error {
	if _, err := db.sql.ExecContext(ctx, `DELETE FROM pending_forwards WHERE push_id = ?`, pushID); err != nil {
		return fmt.Errorf("delete forward %s: %w", pushID, err)
	}
	return nil
}

const forwardSelect = `
SELECT push_id, repo, quarantine_path, actor, refs_json, attempts, last_error,
       next_attempt_at, created_at, state, claimed_until
  FROM pending_forwards`

func scanForward(s scanner) (PendingForward, error) {
	var (
		f                   PendingForward
		refs, next, created string
		state               string
		claimed             sql.NullString
	)
	if err := s.Scan(&f.PushID, &f.Repo, &f.QuarantinePath, &f.Actor, &refs, &f.Attempts,
		&f.LastError, &next, &created, &state, &claimed); err != nil {
		return f, err
	}
	if err := json.Unmarshal([]byte(refs), &f.Refs); err != nil {
		return f, fmt.Errorf("decode refs for %s: %w", f.PushID, err)
	}
	var err error
	if f.NextAttemptAt, err = time.Parse(time.RFC3339Nano, next); err != nil {
		return f, fmt.Errorf("parse next_attempt_at for %s: %w", f.PushID, err)
	}
	if f.CreatedAt, err = time.Parse(time.RFC3339Nano, created); err != nil {
		return f, fmt.Errorf("parse created_at for %s: %w", f.PushID, err)
	}
	f.State = ForwardState(state)
	if f.ClaimedUntil, err = parseTime(claimed); err != nil {
		return f, err
	}
	return f, nil
}
