package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/audit"
	"github.com/BibekTripathy/SecOpsPipeline/internal/auth"
	"github.com/BibekTripathy/SecOpsPipeline/internal/gateway"
	"github.com/BibekTripathy/SecOpsPipeline/internal/store"
	"github.com/BibekTripathy/SecOpsPipeline/test/redteam"
)

const helperEnv = "GATEWAY_REVIEW_HELPER_ARGS"

// TestReviewCLIHelper is not a test: it is the child process of runGateway,
// which runs the real main() so the exit code and stderr are the real ones.
func TestReviewCLIHelper(t *testing.T) {
	raw := os.Getenv(helperEnv)
	if raw == "" {
		t.Skip("helper for the review CLI tests")
	}
	var args []string
	if err := json.Unmarshal([]byte(raw), &args); err != nil {
		t.Fatal(err)
	}
	os.Args = append([]string{"gateway", "review"}, args...)
	main()
	os.Exit(0)
}

type cliEnv struct {
	cfgPath, auditPath, quar, upstream string
	db                                 *store.DB
}

func gitCmd(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=a", "GIT_AUTHOR_EMAIL=a@example.com",
		"GIT_COMMITTER_NAME=a", "GIT_COMMITTER_EMAIL=a@example.com", "LC_ALL=C")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// newCLIEnv writes a config and data dir with one pending hold (p1), a user
// (alice), a bare upstream and an audit log that already has one entry.
func newCLIEnv(t *testing.T) *cliEnv {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	ctx := context.Background()
	dir := t.TempDir()
	data := filepath.Join(dir, "data")
	if err := os.MkdirAll(data, 0o700); err != nil {
		t.Fatal(err)
	}
	e := &cliEnv{
		cfgPath:   filepath.Join(dir, "gateway.yaml"),
		auditPath: filepath.Join(data, "audit.jsonl"),
		quar:      filepath.Join(dir, "quarantine.git"),
		upstream:  filepath.Join(dir, "up.git"),
	}
	gitCmd(t, dir, "init", "--bare", "--quiet", e.upstream)
	gitCmd(t, dir, "init", "--bare", "--quiet", e.quar)
	tree := gitCmd(t, e.quar, "hash-object", "-t", "tree", "-w", "--stdin")
	rev := gitCmd(t, e.quar, "commit-tree", tree, "-m", "held")
	gitCmd(t, e.quar, "update-ref", "refs/held/p1/heads/main", rev)

	cfg := "listen: 127.0.0.1:0\ndata_dir: " + data + "\nrepos:\n  acme/api:\n    url: " + e.upstream + "\n"
	if err := os.WriteFile(e.cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	db, err := store.Open(ctx, filepath.Join(data, "gateway.db"))
	if err != nil {
		t.Fatal(err)
	}
	e.db = db
	t.Cleanup(func() { db.Close() })
	u, err := db.CreateUser(ctx, auth.User{Username: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.CreateHeldPush(ctx, store.HeldPush{
		ID: "p1", Repo: "acme/api", Ref: "refs/heads/main", NewRev: rev,
		ActorUserID: u.ID, QuarantinePath: e.quar, CreatedAt: time.Now().Add(-time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	l, err := audit.Open(e.auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Append(audit.Entry{PushID: "earlier", Repo: "acme/api", Verdict: "released", Actor: "bob"}); err != nil {
		t.Fatal(err)
	}
	l.Close()
	return e
}

// run executes `gateway review ...` in a child process.
func (e *cliEnv) run(t *testing.T, args ...string) (stdout, stderr string, exit int) {
	t.Helper()
	full := append([]string{"-config", e.cfgPath}, args...)
	raw, _ := json.Marshal(full)
	cmd := exec.Command(os.Args[0], "-test.run=^TestReviewCLIHelper$")
	cmd.Env = append(os.Environ(), helperEnv+"="+string(raw))
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	var ee *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &ee):
		exit = ee.ExitCode()
	default:
		t.Fatal(err)
	}
	return out.String(), errb.String(), exit
}

func (e *cliEnv) nothingRecorded(t *testing.T, auditBefore []byte) {
	t.Helper()
	after, err := os.ReadFile(e.auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(auditBefore, after) {
		t.Errorf("audit log changed:\nbefore %q\nafter  %q", auditBefore, after)
	}
	h, err := e.db.HeldPushByID(context.Background(), "p1")
	if err != nil || h.State != store.HeldPending {
		t.Errorf("hold = %+v, %v; want pending", h.State, err)
	}
	if rows, err := e.db.ListForwards(context.Background(), ""); err != nil || len(rows) != 0 {
		t.Errorf("pending_forwards = %d rows (err %v), want none", len(rows), err)
	}
	if exec.Command("git", "-C", e.upstream, "rev-parse", "--verify", "--quiet", "refs/heads/main").Run() == nil {
		t.Error("the push reached upstream")
	}
	if _, err := os.Stat(e.quar); err != nil {
		t.Errorf("quarantine removed: %v", err)
	}
}

func TestReviewCLIRefusesANoteWithACredential(t *testing.T) {
	for _, corpus := range []string{"aws-key-in-dotenv", "github-token-ghp"} {
		var secret, rule string
		for _, c := range redteam.Positives() {
			if c.Name == corpus {
				secret, rule = c.Secret, c.WantRule
			}
		}
		if secret == "" {
			t.Fatalf("no corpus case %q", corpus)
		}
		for _, verb := range []string{"-approve", "-reject"} {
			t.Run(corpus+verb, func(t *testing.T) {
				e := newCLIEnv(t)
				before, _ := os.ReadFile(e.auditPath)

				stdout, stderr, exit := e.run(t, verb, "p1", "-as", "alice", "-note", "oops "+secret)

				if exit == 0 {
					t.Fatalf("exit = 0, want non-zero\nstdout: %s\nstderr: %s", stdout, stderr)
				}
				if !strings.Contains(stderr, "the note looks like it contains a credential ("+rule+": ") ||
					!strings.Contains(stderr, "nothing was recorded") {
					t.Errorf("stderr = %q, want the message naming %s", stderr, rule)
				}
				for _, s := range []string{secret, secret[4:]} {
					if strings.Contains(stdout, s) || strings.Contains(stderr, s) {
						t.Error("the raw secret appears in the CLI output")
					}
				}
				if strings.TrimSpace(stdout) != "" {
					t.Errorf("stdout = %q, want nothing (no success line)", stdout)
				}
				e.nothingRecorded(t, before)
			})
		}
	}
}

func TestReviewCLIOverlongNote(t *testing.T) {
	e := newCLIEnv(t)
	before, _ := os.ReadFile(e.auditPath)
	_, stderr, exit := e.run(t, "-reject", "p1", "-as", "alice", "-note", strings.Repeat("a", gateway.MaxNoteLength+1))
	if exit == 0 || !strings.Contains(stderr, "too long") {
		t.Errorf("exit %d, stderr %q; want non-zero and a too-long message", exit, stderr)
	}
	e.nothingRecorded(t, before)
}

func TestReviewCLIOrdinaryNotesStillWork(t *testing.T) {
	e := newCLIEnv(t)
	stdout, stderr, exit := e.run(t, "-reject", "p1", "-as", "alice", "-note", "password rotated; see SEC-1234, fixed in 3f2a9c1d5b7e0a4c8d6f1b2e9a7c5d3f0b8e6a41")
	if exit != 0 || !strings.Contains(stdout, "rejected p1") {
		t.Fatalf("reject: exit %d\nstdout: %s\nstderr: %s", exit, stdout, stderr)
	}

	e = newCLIEnv(t)
	stdout, stderr, exit = e.run(t, "-approve", "p1", "-as", "alice", "-note", "checked with the team, test fixture only")
	if exit != 0 || !strings.Contains(stdout, "approved p1; queued for forwarding") {
		t.Fatalf("approve: exit %d\nstdout: %s\nstderr: %s", exit, stdout, stderr)
	}
}
