package scanner

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BibekTripathy/SecOpsPipeline/internal/gitutil"
)

func TestTargetLimitFallsBackWhenUnset(t *testing.T) {
	var target Target
	for name, m := range map[string]map[string]int64{"nil": nil, "zero": {"deps": 0}, "other scanner": {"iac": 5}} {
		target.MaxFileBytes = m
		if got := target.Limit("deps", 7); got != 7 {
			t.Errorf("%s: Limit = %d, want the default 7", name, got)
		}
	}
	target.MaxFileBytes = map[string]int64{"deps": 9}
	if got := target.Limit("deps", 7); got != 9 {
		t.Errorf("Limit = %d, want 9", got)
	}
}

// ReadFileSized must give the same answers through the batch reader the
// gateway uses and through the per-read fallback tests use.
func TestReadFileSized(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not on PATH")
	}
	dir := t.TempDir()
	git := func(args ...string) string {
		out, err := exec.Command("git", append([]string{"-C", dir}, args...)...).CombinedOutput()
		if err != nil {
			t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
		}
		return strings.TrimSpace(string(out))
	}
	git("init", "--quiet")
	if err := os.WriteFile(filepath.Join(dir, "f"), []byte("0123456789"), 0o644); err != nil {
		t.Fatal(err)
	}
	git("add", "f")
	file := gitutil.ChangedFile{Path: "f", Status: "A", Blob: git("rev-parse", ":f")}

	repo := gitutil.At(dir)
	blobs, err := gitutil.NewBlobReader(context.Background(), repo)
	if err != nil {
		t.Fatal(err)
	}
	defer blobs.Close()

	for name, target := range map[string]*Target{
		"batch reader": {Git: repo, Blobs: blobs},
		"fallback":     {Git: repo},
	} {
		for _, tc := range []struct {
			max         int64
			wantContent string
			wantSize    int64
		}{
			{0, "0123456789", 10},  // no limit
			{10, "0123456789", 10}, // exactly at the limit
			{9, "", 10},            // over: no content, but the size
		} {
			content, size, err := target.ReadFileSized(context.Background(), file, tc.max)
			if err != nil || string(content) != tc.wantContent || size != tc.wantSize {
				t.Errorf("%s max=%d: got (%q, %d, %v), want (%q, %d)",
					name, tc.max, content, size, err, tc.wantContent, tc.wantSize)
			}
			// The batch stream must stay aligned for the next read.
			if again, _, err := target.ReadFileSized(context.Background(), file, 0); err != nil || string(again) != "0123456789" {
				t.Errorf("%s: read after max=%d: (%q, %v)", name, tc.max, again, err)
			}
		}

		if content, size, err := target.ReadFileSized(context.Background(), gitutil.ChangedFile{Path: "gone", Status: "D"}, 5); content != nil || size != 0 || err != nil {
			t.Errorf("%s: deleted file: (%q, %d, %v)", name, content, size, err)
		}
	}
}
