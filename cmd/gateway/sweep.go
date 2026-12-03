package main

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/quarantine"
	"github.com/BibekTripathy/SecOpsPipeline/internal/store"
)

// sweepGrace skips directories touched this recently. At startup the server
// itself is idle, but `gateway review` or `gateway retry` may be running
// against a directory right now; recent activity is a simple proxy for that.
const sweepGrace = 10 * time.Minute

// sweepQuarantine removes push quarantine directories left behind by a crash.
//
// It must run before the listener and the outbox retrier start: only then can
// no push of this process be between Begin and its first database row.
//
// If the database cannot say what is referenced, nothing is swept. Leaving
// disk in use is cheap; deleting a held or undelivered push is not.
func sweepQuarantine(ctx context.Context, db *store.DB, qm *quarantine.Manager, grace time.Duration, log *slog.Logger) error {
	refs, err := db.QuarantineRefs(ctx)
	if err != nil {
		return fmt.Errorf("quarantine sweep skipped, cannot list references: %w", err)
	}
	keep := make(map[string]bool, 2*len(refs))
	for _, r := range refs {
		// Key by the directory id from the stored path, and by the row id
		// too for forwards, whose push id is the directory id. Both only
		// ever add to keep.
		if id, ok := quarantine.PushID(r.Path); ok {
			keep[id] = true
		}
		if r.Source == "forward" {
			keep[r.ID] = true
		}
	}

	res, err := qm.Sweep(keep, grace)
	for _, id := range res.Removed {
		log.Info("removed orphaned push quarantine", "push", id)
	}
	log.Info("quarantine sweep finished",
		"removed", len(res.Removed), "kept_referenced", res.Referenced,
		"skipped_recent", res.Recent, "ignored", res.Ignored)
	return err
}
