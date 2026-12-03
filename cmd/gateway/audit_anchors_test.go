package main

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BibekTripathy/SecOpsPipeline/internal/audit"
)

func TestVerifyWithAnchors(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.jsonl")
	l, err := audit.Open(logPath)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	for _, id := range []string{"a", "b", "c"} {
		if _, err := l.Append(audit.Entry{PushID: id, Verdict: "block"}); err != nil {
			t.Fatal(err)
		}
	}

	// Anchor through the real sink into a JSON slog file with noise around it.
	var buf bytes.Buffer
	lg := slog.New(slog.NewJSONHandler(&buf, nil))
	lg.Info("gateway listening")
	if err := audit.NewAnchorer(l, audit.LogSink{Logger: lg}, lg).Tick(t.Context()); err != nil {
		t.Fatal(err)
	}
	anchors := filepath.Join(dir, "gateway.log")
	if err := os.WriteFile(anchors, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Append(audit.Entry{PushID: "d", Verdict: "block"}); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	if err := verifyWithAnchors(&out, logPath, anchors); err != nil {
		t.Fatalf("intact log: %v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "1 later entries are not covered") {
		t.Errorf("report should say entries after the latest anchor are uncovered:\n%s", out.String())
	}

	// Truncate the tail: the anchored head is gone.
	b, _ := os.ReadFile(logPath)
	lines := strings.SplitAfter(strings.TrimRight(string(b), "\n"), "\n")
	if err := os.WriteFile(logPath, []byte(strings.Join(lines[:1], "")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	err = verifyWithAnchors(&out, logPath, anchors)
	if err == nil || !strings.Contains(out.String(), "log truncated or rewritten: anchor at seq 3") {
		t.Fatalf("want truncation error, got err=%v out=%s", err, out.String())
	}

	// A file with no anchors must not pass.
	empty := filepath.Join(dir, "empty.log")
	os.WriteFile(empty, []byte("{\"msg\":\"hello\"}\n"), 0o600)
	if err := verifyWithAnchors(&out, logPath, empty); err == nil {
		t.Error("anchors file without anchors should be an error")
	}
}

func TestRunAuditAnchors(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "gateway.yaml")
	cfg := "listen: 127.0.0.1:0\ndata_dir: " + filepath.Join(dir, "data") + "\n"
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "data"), 0o700); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(dir, "data", "audit.jsonl")
	l, err := audit.Open(logPath)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	for _, id := range []string{"a", "b", "c"} {
		if _, err := l.Append(audit.Entry{PushID: id, Verdict: "block"}); err != nil {
			t.Fatal(err)
		}
	}
	var buf bytes.Buffer
	lg := slog.New(slog.NewJSONHandler(&buf, nil))
	if err := audit.NewAnchorer(l, audit.LogSink{Logger: lg}, lg).Tick(t.Context()); err != nil {
		t.Fatal(err)
	}
	anchors := filepath.Join(dir, "gateway.log")
	if err := os.WriteFile(anchors, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := runAudit([]string{"-config", cfgPath, "-verify", "-anchors", anchors}); err != nil {
		t.Fatalf("intact log should pass: %v", err)
	}
	if err := runAudit([]string{"-config", cfgPath, "-anchors", anchors}); err == nil ||
		!strings.Contains(err.Error(), "-verify") {
		t.Errorf("-anchors without -verify: got %v, want an error", err)
	}

	b, _ := os.ReadFile(logPath)
	lines := strings.SplitAfter(strings.TrimRight(string(b), "\n"), "\n")
	if err := os.WriteFile(logPath, []byte(strings.Join(lines[:1], "")), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runAudit([]string{"-config", cfgPath, "-verify", "-anchors", anchors}); err == nil {
		t.Error("truncated log should fail verification against the anchors")
	}
}
