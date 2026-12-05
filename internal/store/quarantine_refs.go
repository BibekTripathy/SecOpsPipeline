package store

import (
	"context"
	"fmt"
)

// QuarantineRef is one database row that still needs a quarantine repo on
// disk.
type QuarantineRef struct {
	// Source is the table the reference came from: "held" or "forward".
	Source string
	// ID is the row's id (a held push id, which may carry a ref suffix, or
	// a forward push id).
	ID string
	// Path is the quarantine path exactly as recorded.
	Path string
}

// QuarantineRefs lists every row that may still need its quarantine repo,
// so the startup sweep can tell orphans from live data. It covers:
//
//   - held pushes that are pending (awaiting review) or approved. An
//     approved hold has a pending_forwards row too, so that row is what
//     really protects the repo; listing approved holds as well is a
//     fail-safe for holds approved before approvals used the outbox, whose
//     failed forward left the repo as the only copy of the objects;
//   - every pending_forwards row, pending or dead. Dead rows are kept for
//     `gateway retry`, and rows with a state this code does not know about
//     are kept too, since over-keeping only costs disk.
//
// Rejected and expired holds and delivered forwards (whose row is deleted)
// are not listed: their repos are reclaimed when they resolve.
func (db *DB) QuarantineRefs(ctx context.Context) ([]QuarantineRef, error) {
	rows, err := db.sql.QueryContext(ctx,
		`SELECT 'held', id, quarantine_path FROM held_pushes WHERE state IN (?, ?)
		 UNION ALL
		 SELECT 'forward', push_id, quarantine_path FROM pending_forwards`,
		string(HeldPending), string(HeldApproved))
	if err != nil {
		return nil, fmt.Errorf("list quarantine references: %w", err)
	}
	defer rows.Close()

	var out []QuarantineRef
	for rows.Next() {
		var r QuarantineRef
		if err := rows.Scan(&r.Source, &r.ID, &r.Path); err != nil {
			return nil, fmt.Errorf("scan quarantine reference: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
