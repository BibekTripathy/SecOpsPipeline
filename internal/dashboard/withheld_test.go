package dashboard

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/audit"
)

// Per-item withholding: one item that matches a credential rule becomes a
// marker, and the rest of the list is shown. The whole-response guard stays
// as the backstop (see TestBackstopStillWithholdsWholeResponse).

func asMap(t *testing.T, v any) map[string]any {
	t.Helper()
	m, ok := v.(map[string]any)
	if !ok {
		t.Fatalf("%v is not an object", v)
	}
	return m
}

func keysOf(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func wantKeys(t *testing.T, m map[string]any, want ...string) {
	t.Helper()
	if len(m) != len(want) {
		t.Errorf("keys = %v, want exactly %v", keysOf(m), want)
	}
	for _, k := range want {
		if _, ok := m[k]; !ok {
			t.Errorf("missing key %q in %v", k, keysOf(m))
		}
	}
}

func rulesOf(t *testing.T, m map[string]any) []string {
	t.Helper()
	raw, ok := m["withheld_rules"].([]any)
	if !ok {
		t.Fatalf("withheld_rules missing or not a list: %v", m)
	}
	out := make([]string, 0, len(raw))
	for _, r := range raw {
		out = append(out, r.(string))
	}
	return out
}

func TestLegacyAuditEntryBecomesAMarker(t *testing.T) {
	secret, rule := corpusSecret(t, "aws-key-in-dotenv")
	d := newDataFixture(t, 0)
	appendAudit(t, d.auditLog, 2)
	// Written as an older writer would have: the raw secret in an entry's
	// text. The ref is shown through gateway.DisplayRef, so a raw ref alone is
	// masked on the way out and cannot trip the check; the reasons are
	// recorded text the handler shows as stored, and the raw ref rides along
	// to prove it never appears either.
	legacy, err := d.auditLog.Append(audit.Entry{
		PushID: "0123456789abcdef", Repo: holdRepo, Ref: "refs/heads/release/" + secret,
		Actor: "dev", Verdict: "hold", FindingCount: 2, Attempt: 3,
		Reasons: []string{"default: hold", "note: rotated " + secret},
	})
	if err != nil {
		t.Fatal(err)
	}
	appendAudit(t, d.auditLog, 2)
	rita := d.as("rita", nil)

	rr := rita.get("/api/audit?per_page=50")
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/audit = %d %s, want 200", rr.Code, rr.Body)
	}
	var page struct {
		Verification struct {
			OK      bool `json:"ok"`
			Entries int  `json:"entries"`
		} `json:"verification"`
		Total   int              `json:"total"`
		Entries []map[string]any `json:"entries"`
	}
	decode(t, rr, &page)
	if !page.Verification.OK || page.Verification.Entries != 5 || page.Total != 5 || len(page.Entries) != 5 {
		t.Fatalf("verification/totals changed: %+v, %d entries", page.Verification, len(page.Entries))
	}
	// Newest first: the legacy entry is the third of five.
	for i, e := range page.Entries {
		if i != 2 {
			if _, has := e["withheld"]; has {
				t.Errorf("entry %d should be unchanged but has a withheld key: %v", i, e)
			}
			wantKeys(t, e, "time", "push_id", "repo", "ref", "actor", "verdict", "finding_count", "reasons", "attempt", "hash")
			continue
		}
		wantKeys(t, e, "time", "push_id", "verdict", "attempt", "finding_count", "hash", "withheld", "withheld_rules")
		if e["withheld"] != true || e["push_id"] != "0123456789abcdef" || e["verdict"] != "hold" ||
			e["hash"] != legacy.Hash || e["finding_count"] != float64(2) || e["attempt"] != float64(3) {
			t.Errorf("marker = %v", e)
		}
		if got := rulesOf(t, e); len(got) != 1 || got[0] != rule {
			t.Errorf("withheld_rules = %v, want [%s]", got, rule)
		}
	}
	if strings.Contains(rr.Body.String(), secret) || strings.Contains(rr.Body.String(), secret[4:]) ||
		strings.Contains(d.logs.String(), secret) || strings.Contains(d.logs.String(), secret[4:]) {
		t.Error("the raw secret reached the response or the log")
	}
	if !strings.Contains(d.logs.String(), "dashboard item withheld") || !strings.Contains(d.logs.String(), rule) ||
		!strings.Contains(d.logs.String(), "GET /api/audit") || !strings.Contains(d.logs.String(), "0123456789abcdef") {
		t.Errorf("log should name the route, push id and rule %s:\n%s", rule, d.logs)
	}
	if strings.Contains(d.logs.String(), "response withheld") {
		t.Errorf("the backstop fired:\n%s", d.logs)
	}

	// Pagination math is unchanged: the marker occupies its slot.
	rr = rita.get("/api/audit?per_page=2&page=2")
	decode(t, rr, &page)
	if rr.Code != http.StatusOK || page.Total != 5 || len(page.Entries) != 2 || page.Entries[0]["withheld"] != true {
		t.Errorf("page 2 = %d %s", rr.Code, rr.Body)
	}
}

func TestHoldListReplacesOnlyTheOffendingHold(t *testing.T) {
	secret, rule := corpusSecret(t, "aws-key-in-dotenv")
	d := newDataFixture(t, time.Hour*24)
	d.mainHold()
	// A ref is masked by gateway.DisplayRef before it is shown, so it cannot
	// trip the check; the repo name is shown as stored, which makes it a field
	// the per-item check really has to catch.
	d.addHold("bad1", holdRepo+"/"+secret, "refs/heads/x", gitZero, d.commits[0], time.Hour)
	d.addHold("p3", holdRepo, "refs/heads/other", gitZero, d.commits[0], 30*time.Minute)
	rita := d.as("rita", nil)

	rr := rita.get("/api/holds")
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/holds = %d %s, want 200", rr.Code, rr.Body)
	}
	var list struct {
		Holds []map[string]any `json:"holds"`
	}
	decode(t, rr, &list)
	if len(list.Holds) != 3 {
		t.Fatalf("holds = %v, want 3", list.Holds)
	}
	seen := map[string]map[string]any{}
	for _, h := range list.Holds {
		seen[h["id"].(string)] = h
	}
	bad := seen["bad1"]
	wantKeys(t, bad, "id", "created_at", "withheld", "withheld_rules")
	if bad["withheld"] != true {
		t.Errorf("marker = %v", bad)
	}
	if got := rulesOf(t, bad); len(got) != 1 || got[0] != rule {
		t.Errorf("withheld_rules = %v, want [%s]", got, rule)
	}
	for _, id := range []string{"p1", "p3"} {
		wantKeys(t, seen[id], "id", "repo", "ref", "pusher", "created_at", "age", "worst_severity", "finding_count", "expires_at")
	}
	if seen["p1"]["finding_count"] != float64(2) || seen["p1"]["worst_severity"] != "high" {
		t.Errorf("p1 changed: %v", seen["p1"])
	}
	for _, s := range []string{secret, secret[4:]} {
		if strings.Contains(rr.Body.String(), s) || strings.Contains(d.logs.String(), s) {
			t.Error("the raw secret reached the response or the log")
		}
	}
	if !strings.Contains(d.logs.String(), "dashboard item withheld") || !strings.Contains(d.logs.String(), rule) ||
		!strings.Contains(d.logs.String(), "GET /api/holds") || !strings.Contains(d.logs.String(), "id=bad1") {
		t.Errorf("log should name the route, hold id and rule:\n%s", d.logs)
	}

	// The detail endpoint is unchanged: still the whole-response backstop.
	d.logs.Reset()
	rr = rita.get("/api/holds/bad1")
	if rr.Code != http.StatusInternalServerError || errorOf(t, rr) != withheldMessage || strings.Contains(rr.Body.String(), secret) {
		t.Errorf("GET /api/holds/bad1 = %d %s, want the 500 backstop", rr.Code, rr.Body)
	}
	if !strings.Contains(d.logs.String(), "dashboard response withheld") {
		t.Errorf("backstop should log:\n%s", d.logs)
	}
}

// A value outside the per-item check, even in the same list response, still
// takes the whole response down.
func TestBackstopStillWithholdsWholeResponse(t *testing.T) {
	d := newDataFixture(t, 0)
	d.srv.router.handle("GET", "/api/test/extra", d.srv.protect(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"holds":  []holdSummary{{ID: "fine", Repo: holdRepo, Ref: "refs/heads/main"}},
			"banner": "leaked " + fakeAWSKey, // not a list item
		})
	})))
	rr := d.as("rita", nil).get("/api/test/extra")
	if rr.Code != http.StatusInternalServerError || errorOf(t, rr) != withheldMessage {
		t.Errorf("= %d %s, want the 500 withheld error", rr.Code, rr.Body)
	}
	if strings.Contains(rr.Body.String(), fakeAWSKey) || strings.Contains(d.logs.String(), fakeAWSKey) {
		t.Error("a credential reached the response or the log")
	}
	if !strings.Contains(d.logs.String(), "aws-access-key-id") {
		t.Errorf("log should name the rule:\n%s", d.logs)
	}
}
