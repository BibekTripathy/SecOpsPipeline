package dashboard

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/BibekTripathy/SecOpsPipeline/internal/gateway"
)

func codeOf(t *testing.T, body []byte) string {
	t.Helper()
	var e struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal(body, &e); err != nil {
		t.Fatalf("body is not JSON: %q", body)
	}
	return e.Code
}

// Every 400 note error carries a machine-readable code, so the UI does not
// have to match on message text.
func TestNoteErrorsCarryACode(t *testing.T) {
	secret, rule := corpusSecret(t, "aws-key-in-dotenv")
	cases := []struct {
		name, note, code string
	}{
		{"required", "   ", "note_required"},
		{"too long", strings.Repeat("a", gateway.MaxNoteLength+1), "note_too_long"},
		{"secret", "pasted by mistake: " + secret, "note_contains_secret"},
	}
	for _, c := range cases {
		for _, verb := range []string{"approve", "reject"} {
			t.Run(c.name+"/"+verb, func(t *testing.T) {
				d := newDataFixture(t, 0)
				d.mainHold()
				rr := d.as("rita", nil).post("/api/holds/p1/"+verb, note(c.note))
				if rr.Code != http.StatusBadRequest {
					t.Fatalf("status = %d, want 400: %s", rr.Code, rr.Body)
				}
				if got := codeOf(t, rr.Body.Bytes()); got != c.code {
					t.Errorf("code = %q, want %q (body %s)", got, c.code, rr.Body)
				}
				msg := errorOf(t, rr)
				if msg == withheldMessage {
					t.Fatal("the response guard withheld the 400")
				}
				if c.code == "note_contains_secret" {
					if !strings.Contains(msg, rule+": ") || !strings.Contains(msg, "*") {
						t.Errorf("message %q should name %s with a masked excerpt", msg, rule)
					}
					if strings.Contains(rr.Body.String(), secret) {
						t.Error("response contains the raw secret")
					}
				}
			})
		}
	}
}

// Other errors are unchanged: no code.
func TestOtherErrorsHaveNoCode(t *testing.T) {
	d := newDataFixture(t, 0)
	d.mainHold()
	rr := d.as("rita", nil).post("/api/holds/nope/approve", note("ok"))
	if rr.Code != http.StatusNotFound || codeOf(t, rr.Body.Bytes()) != "" {
		t.Errorf("404 = %d body %s, want no code", rr.Code, rr.Body)
	}
}
