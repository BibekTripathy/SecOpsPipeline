package dashboard

import (
	"bytes"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/BibekTripathy/SecOpsPipeline/internal/gateway"
	"github.com/BibekTripathy/SecOpsPipeline/internal/store"
	"github.com/BibekTripathy/SecOpsPipeline/test/redteam"
)

// corpusSecret returns the planted credential of a real red-team corpus case
// and the rule the corpus expects to fire on it.
func corpusSecret(t *testing.T, name string) (secret, rule string) {
	t.Helper()
	for _, c := range redteam.Positives() {
		if c.Name == name && c.Secret != "" {
			return c.Secret, c.WantRule
		}
	}
	t.Fatalf("no corpus case %q with a secret", name)
	return "", ""
}

// nothingRecorded asserts the hold is untouched and the audit log is
// byte-for-byte what it was.
func (d *dataFixture) nothingRecorded(t *testing.T, auditBefore []byte) {
	t.Helper()
	after, err := os.ReadFile(d.auditPath)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if !bytes.Equal(auditBefore, after) {
		t.Errorf("audit log changed:\nbefore %q\nafter  %q", auditBefore, after)
	}
	if d.holdState("p1") != store.HeldPending {
		t.Error("hold is no longer pending")
	}
	rows, err := d.db.ListForwards(t.Context(), "")
	if err != nil || len(rows) != 0 {
		t.Errorf("pending_forwards = %d rows (err %v), want none", len(rows), err)
	}
	if d.pushedUpstream("refs/heads/main") {
		t.Error("the push reached upstream")
	}
}

func TestNoteWithCredentialIs400AndRecordsNothing(t *testing.T) {
	for _, corpus := range []string{"aws-key-in-dotenv", "github-token-ghp"} {
		secret, rule := corpusSecret(t, corpus)
		for _, verb := range []string{"approve", "reject"} {
			t.Run(corpus+"/"+verb, func(t *testing.T) {
				d := newDataFixture(t, 0)
				d.mainHold()
				rita := d.as("rita", nil)
				before, _ := os.ReadFile(d.auditPath)

				// The reviewer's own default logger must stay clean too.
				var extra bytes.Buffer
				old := slog.Default()
				slog.SetDefault(slog.New(slog.NewTextHandler(&extra, &slog.HandlerOptions{Level: slog.LevelDebug})))
				t.Cleanup(func() { slog.SetDefault(old) })

				rr := rita.post("/api/holds/p1/"+verb, note("pasted by mistake: "+secret))

				if rr.Code != http.StatusBadRequest {
					t.Fatalf("%s = %d, want 400: %s", verb, rr.Code, rr.Body)
				}
				msg := errorOf(t, rr)
				if msg == withheldMessage {
					t.Fatal("the response guard withheld the 400")
				}
				if !strings.Contains(msg, rule+": ") || !strings.Contains(msg, "*") ||
					!strings.Contains(msg, "the note looks like it contains a credential") {
					t.Errorf("message = %q, want it to name %s with a masked excerpt", msg, rule)
				}
				for _, s := range []string{secret, secret[4:]} {
					if strings.Contains(rr.Body.String(), s) || strings.Contains(d.logs.String(), s) || strings.Contains(extra.String(), s) {
						t.Errorf("the secret leaked into the response or a log")
					}
				}
				if strings.Contains(d.logs.String(), "withheld") {
					t.Errorf("guard logged a withheld response:\n%s", d.logs)
				}
				d.nothingRecorded(t, before)
			})
		}
	}
}

func TestOverlongNoteIs400AndExactlyTheLimitIsAccepted(t *testing.T) {
	for _, verb := range []string{"approve", "reject"} {
		d := newDataFixture(t, 0)
		d.mainHold()
		rita := d.as("rita", nil)
		before, _ := os.ReadFile(d.auditPath)

		rr := rita.post("/api/holds/p1/"+verb, note(strings.Repeat("a", gateway.MaxNoteLength+1)))
		if rr.Code != http.StatusBadRequest || !strings.Contains(errorOf(t, rr), "too long") {
			t.Errorf("%s with an overlong note = %d %s, want 400", verb, rr.Code, rr.Body)
		}
		d.nothingRecorded(t, before)

		rr = rita.post("/api/holds/p1/"+verb, note(strings.Repeat("a", gateway.MaxNoteLength)))
		if rr.Code != http.StatusAccepted && rr.Code != http.StatusOK {
			t.Errorf("%s with a note of exactly the limit = %d %s", verb, rr.Code, rr.Body)
		}
		if d.holdState("p1") == store.HeldPending {
			t.Errorf("%s with a note of exactly the limit left the hold pending", verb)
		}
	}
}

func TestOrdinaryNotesStillDecide(t *testing.T) {
	d := newDataFixture(t, 0)
	d.mainHold()
	rita := d.as("rita", nil)

	rr := rita.post("/api/holds/p1/approve", note("checked with the team, test fixture only"))
	if rr.Code != http.StatusAccepted {
		t.Fatalf("approve = %d: %s", rr.Code, rr.Body)
	}
	es := d.auditEntries()
	if len(es) != 2 || es[0].Verdict != "approved" || es[1].Verdict != "forwarded" {
		t.Fatalf("audit = %+v, want approved then forwarded", es)
	}

	d2 := newDataFixture(t, 0)
	d2.mainHold()
	rita2 := d2.as("rita", nil)
	rr = rita2.post("/api/holds/p1/reject", note("password rotated; see SEC-1234, fixed in 3f2a9c1d5b7e0a4c8d6f1b2e9a7c5d3f0b8e6a41"))
	if rr.Code != http.StatusOK {
		t.Fatalf("reject = %d: %s", rr.Code, rr.Body)
	}
	if es := d2.auditEntries(); len(es) != 1 || es[0].Verdict != "rejected" {
		t.Errorf("audit = %+v", es)
	}
}
