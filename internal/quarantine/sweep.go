package quarantine

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// SweepResult says what one Sweep did.
type SweepResult struct {
	// Removed lists the push ids whose directories were deleted.
	Removed []string
	// Referenced counts directories kept because the caller listed them.
	Referenced int
	// Recent counts unreferenced directories kept because something under
	// them changed within the grace period (or could not be inspected).
	Recent int
	// Ignored counts entries that are not push quarantines: other names,
	// plain files and symlinks. They are never touched.
	Ignored int
}

// PushID extracts the push id from a stored quarantine path, reporting false
// if the final element is not a push directory name.
//
// Only the last element is examined, not the parents. That is deliberate:
// the store records paths as they were spelled when written, and a moved
// data_dir, a bind mount or a symlinked parent must not make a referenced
// directory look unreferenced. Matching on the id can only keep more, never
// delete more, which is the safe direction.
func PushID(path string) (string, bool) {
	m := pushDirRe.FindStringSubmatch(filepath.Base(filepath.Clean(path)))
	if m == nil {
		return "", false
	}
	return m[1], true
}

// Sweep removes push quarantine directories nothing references any more:
// the leftovers of a crash between Begin and Close.
//
// keep holds the ids of directories that must survive (see PushID). Only
// entries directly under pushes/ named like Begin's output are candidates;
// mirrors/ is never looked at. Entries are classified from the directory
// listing without following links, so a symlink (or file) with a push-like
// name is skipped rather than followed out of the root.
//
// A candidate is also kept if anything inside it was modified less than
// olderThan ago. The caller cannot know whether another process (the review
// or retry CLI) is using a directory right now; a recent write is a cheap,
// conservative sign that somebody is. The whole tree is checked because
// writing objects does not change the top directory's own mtime.
//
// Removal failures do not stop the sweep; they are joined into the returned
// error alongside whatever was removed.
func (m *Manager) Sweep(keep map[string]bool, olderThan time.Duration) (SweepResult, error) {
	var res SweepResult
	dir := filepath.Join(m.root, "pushes")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return res, fmt.Errorf("read pushes dir: %w", err)
	}

	var errs []error
	cutoff := m.now().Add(-olderThan)
	for _, e := range entries {
		match := pushDirRe.FindStringSubmatch(e.Name())
		// e.Type() comes from the directory entry itself and is not
		// resolved, so a symlink to a directory reports ModeSymlink.
		if match == nil || !e.Type().IsDir() {
			res.Ignored++
			continue
		}
		id := match[1]
		if keep[id] {
			res.Referenced++
			continue
		}
		path := filepath.Join(dir, e.Name())
		newest, err := newestMod(path)
		if err != nil || newest.After(cutoff) {
			res.Recent++
			continue
		}
		if err := os.RemoveAll(path); err != nil {
			errs = append(errs, fmt.Errorf("remove %s: %w", id, err))
			continue
		}
		res.Removed = append(res.Removed, id)
	}
	return res, errors.Join(errs...)
}

// newestMod returns the latest modification time in the tree rooted at dir.
// WalkDir does not follow symlinks; a link inside counts by its own mtime.
func newestMod(dir string) (time.Time, error) {
	var newest time.Time
	err := filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if t := info.ModTime(); t.After(newest) {
			newest = t
		}
		return nil
	})
	return newest, err
}
