package main

import (
	"fmt"
	"io"
	"os"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/audit"
)

// verifyWithAnchors checks the chain at logPath and then every anchor found in
// anchorsPath (raw anchors or an exported gateway log; other lines are
// ignored). It prints a report to out and returns an error on any problem, so
// the command exits non-zero.
func verifyWithAnchors(out io.Writer, logPath, anchorsPath string) error {
	f, err := os.Open(anchorsPath)
	if err != nil {
		return fmt.Errorf("open anchors: %w", err)
	}
	defer f.Close()
	anchors, err := audit.ParseAnchors(f)
	if err != nil {
		return err
	}
	if len(anchors) == 0 {
		// An empty or mistyped file must not look like a pass.
		return fmt.Errorf("no audit anchors found in %s", anchorsPath)
	}

	rep, err := audit.VerifyAnchors(logPath, anchors)
	if err != nil {
		return fmt.Errorf("audit log is not intact after %d entries: %w", rep.Entries, err)
	}
	for _, p := range rep.Problems {
		fmt.Fprintln(out, p)
	}
	if len(rep.Problems) > 0 {
		return fmt.Errorf("%d of %d anchors do not match the audit log", len(rep.Problems), rep.Checked)
	}
	fmt.Fprintf(out, "audit log intact: %d entries verified, %d anchors matched\n", rep.Entries, rep.Checked)
	l := rep.Latest
	fmt.Fprintf(out, "latest anchor: seq %d (time %s); %d later entries are not covered by any anchor\n",
		l.Seq, l.Time.Format(time.RFC3339), rep.Entries-l.Seq)
	return nil
}
