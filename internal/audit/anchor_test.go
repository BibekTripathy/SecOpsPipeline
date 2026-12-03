package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type fakeSink struct {
	got []Anchor
	err error
}

func (s *fakeSink) Publish(_ context.Context, a Anchor) error {
	if s.err != nil {
		return s.err
	}
	s.got = append(s.got, a)
	return nil
}

func openT(t *testing.T) (*Log, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l, path
}

func appendN(t *testing.T, l *Log, ids ...string) {
	t.Helper()
	for _, id := range ids {
		if _, err := l.Append(Entry{PushID: id, Verdict: "block"}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestAnchorerPublishesOnlyWhenHeadChanges(t *testing.T) {
	l, path := openT(t)
	sink := &fakeSink{}
	a := NewAnchorer(l, sink, slog.Default())
	ctx := context.Background()

	if err := a.Tick(ctx); err != nil || len(sink.got) != 0 {
		t.Fatalf("empty log: err=%v anchors=%v, want nothing published", err, sink.got)
	}
	appendN(t, l, "a", "b")
	if err := a.Tick(ctx); err != nil || len(sink.got) != 1 {
		t.Fatalf("start: err=%v anchors=%d, want 1", err, len(sink.got))
	}
	if g := sink.got[0]; g.Seq != 2 || g.Time.IsZero() {
		t.Errorf("anchor = %+v, want seq 2 and a time", g)
	}
	if err := a.Tick(ctx); err != nil || len(sink.got) != 1 {
		t.Fatalf("unchanged head republished: %d anchors", len(sink.got))
	}

	// A second Log on the same file stands in for retry/review appending.
	other, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	appendN(t, other, "c")
	if err := a.Tick(ctx); err != nil || len(sink.got) != 2 || sink.got[1].Seq != 3 {
		t.Fatalf("after other writer: err=%v anchors=%+v, want a seq 3 anchor", err, sink.got)
	}
}

func TestAnchorerRetriesAfterFailedPublish(t *testing.T) {
	l, _ := openT(t)
	appendN(t, l, "a")
	sink := &fakeSink{err: errors.New("sink down")}
	a := NewAnchorer(l, sink, slog.Default())
	if err := a.Tick(context.Background()); err == nil {
		t.Fatal("want publish error")
	}
	sink.err = nil
	if err := a.Tick(context.Background()); err != nil || len(sink.got) != 1 {
		t.Fatalf("retry: err=%v anchors=%d, want 1", err, len(sink.got))
	}
}

func TestHeadMatchesVerify(t *testing.T) {
	l, path := openT(t)
	appendN(t, l, "a", "b", "c")
	seq, hash, err := l.Head()
	if err != nil {
		t.Fatal(err)
	}
	n, err := Verify(path)
	if err != nil || seq != n {
		t.Fatalf("Head seq %d, Verify %d (%v)", seq, n, err)
	}
	rep, err := VerifyAnchors(path, []Anchor{{Seq: seq, Hash: hash}})
	if err != nil || len(rep.Problems) != 0 {
		t.Fatalf("Head anchor does not verify: %v %v", err, rep.Problems)
	}
}

func anchorAt(t *testing.T, l *Log) Anchor {
	t.Helper()
	seq, hash, err := l.Head()
	if err != nil {
		t.Fatal(err)
	}
	return Anchor{Seq: seq, Hash: hash, Time: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}
}

func TestVerifyAnchorsIntact(t *testing.T) {
	l, path := openT(t)
	appendN(t, l, "a", "b")
	a1 := anchorAt(t, l)
	appendN(t, l, "c", "d")
	a2 := anchorAt(t, l)
	appendN(t, l, "e")

	rep, err := VerifyAnchors(path, []Anchor{a1, a2})
	if err != nil || len(rep.Problems) != 0 {
		t.Fatalf("err=%v problems=%v", err, rep.Problems)
	}
	if rep.Entries != 5 || rep.Checked != 2 || rep.Latest == nil || rep.Latest.Seq != 4 {
		t.Errorf("report = %+v, want 5 entries, 2 checked, latest seq 4", rep)
	}
}

func TestVerifyAnchorsDetectsTailTruncation(t *testing.T) {
	l, path := openT(t)
	appendN(t, l, "a", "b", "c")
	anchor := anchorAt(t, l)

	b, _ := os.ReadFile(path)
	lines := strings.SplitAfter(string(b), "\n")
	if err := os.WriteFile(path, []byte(lines[0]+lines[1]), 0o600); err != nil {
		t.Fatal(err)
	}
	if n, err := Verify(path); err != nil || n != 2 {
		t.Fatalf("precondition: truncated log should still verify, n=%d err=%v", n, err)
	}
	rep, err := VerifyAnchors(path, []Anchor{anchor})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Problems) != 1 || !strings.Contains(rep.Problems[0], "log truncated or rewritten: anchor at seq 3") ||
		!strings.Contains(rep.Problems[0], "not found") {
		t.Errorf("problems = %v", rep.Problems)
	}
}

func TestVerifyAnchorsDetectsFullRewrite(t *testing.T) {
	l, path := openT(t)
	appendN(t, l, "a", "b", "c")
	anchor := anchorAt(t, l)

	// An attacker with write access rebuilds a valid chain with other content.
	forged := filepath.Join(t.TempDir(), "forged.jsonl")
	fl, err := Open(forged)
	if err != nil {
		t.Fatal(err)
	}
	appendN(t, fl, "a", "b-edited", "c")
	fl.Close()
	b, _ := os.ReadFile(forged)
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(path); err != nil {
		t.Fatalf("precondition: forged log should verify: %v", err)
	}

	rep, err := VerifyAnchors(path, []Anchor{anchor})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Problems) != 1 || !strings.Contains(rep.Problems[0], "mismatched") {
		t.Errorf("problems = %v, want a mismatch", rep.Problems)
	}
}

func TestVerifyAnchorsStillReportsBrokenChain(t *testing.T) {
	l, path := openT(t)
	appendN(t, l, "a", "b")
	anchor := anchorAt(t, l)
	b, _ := os.ReadFile(path)
	os.WriteFile(path, bytes.Replace(b, []byte(`"a"`), []byte(`"x"`), 1), 0o600)
	if _, err := VerifyAnchors(path, []Anchor{anchor}); err == nil {
		t.Fatal("want chain error")
	}
}

func TestParseAnchorsFormats(t *testing.T) {
	h := strings.Repeat("ab", 32)
	raw, _ := json.Marshal(Anchor{Seq: 7, Hash: h, Time: time.Date(2026, 5, 6, 7, 8, 9, 0, time.UTC)})

	var jb, tb bytes.Buffer
	sink := LogSink{Logger: slog.New(slog.NewJSONHandler(&jb, nil))}
	want := Anchor{Seq: 9, Hash: h, Time: time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)}
	sink.Publish(context.Background(), want)
	LogSink{Logger: slog.New(slog.NewTextHandler(&tb, nil))}.Publish(context.Background(), want)

	input := strings.Join([]string{
		`{"time":"2026-01-01T00:00:00Z","level":"INFO","msg":"gateway listening","seq":99,"hash":"` + h + `"}`,
		"not json at all",
		`{"seq":0,"hash":"short"}`,
		string(raw),
		strings.TrimSpace(jb.String()),
		strings.TrimSpace(tb.String()),
		`time=2026-01-01T00:00:00Z level=INFO msg="other" seq=5 hash=` + h,
		"",
	}, "\n")
	got, err := ParseAnchors(strings.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("parsed %d anchors, want 3: %+v", len(got), got)
	}
	if got[0].Seq != 7 || got[0].Hash != h || got[0].Time.Year() != 2026 {
		t.Errorf("raw anchor = %+v", got[0])
	}
	for i, a := range got[1:] {
		if a.Seq != 9 || a.Hash != h || !a.Time.Equal(want.Time) {
			t.Errorf("slog anchor %d = %+v, want %+v (anchor_time, not record time)", i, a, want)
		}
	}
}

func TestLogSinkLineShape(t *testing.T) {
	var buf bytes.Buffer
	LogSink{Logger: slog.New(slog.NewJSONHandler(&buf, nil))}.Publish(context.Background(),
		Anchor{Seq: 3, Hash: "h", Time: time.Unix(0, 0).UTC()})
	var m map[string]any
	if err := json.Unmarshal(buf.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	if m["msg"] != "audit anchor" || m["seq"] != float64(3) || m["hash"] != "h" {
		t.Errorf("line = %v", m)
	}
}
