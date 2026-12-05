package verify

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/BibekTripathy/SecOpsPipeline/internal/finding"
	"github.com/BibekTripathy/SecOpsPipeline/internal/scanner/secrets"
)

func pvSlackKind() pvKind {
	revoked := map[string]pvResp{}
	for _, code := range []string{"invalid_auth", "not_authed", "token_revoked", "token_expired", "account_inactive"} {
		revoked[code] = pvJSON(200, `{"ok":false,"error":"`+code+`"}`)
	}
	return pvKind{
		name: "slack", rule: "slack-token", token: pvSlackToken, token2: pvSlackTok2,
		method: http.MethodPost, path: "/auth.test",
		mk:      NewSlack,
		live:    pvJSON(200, `{"ok":true,"url":"https://acme.slack.com/","team":"acme","user":"bot"}`),
		revoked: revoked,
		inconclusive: map[string]pvResp{
			"ratelimited":     pvJSON(200, `{"ok":false,"error":"ratelimited"}`),
			"internal_error":  pvJSON(200, `{"ok":false,"error":"internal_error"}`),
			"service_unavail": pvJSON(200, `{"ok":false,"error":"service_unavailable"}`),
			"ok false no err": pvJSON(200, `{"ok":false}`),
			"429":             pvJSON(429, `{"ok":false,"error":"ratelimited"}`),
			"500":             pvStatus(500),
			"503":             pvStatus(503),
			"401 invalid":     pvJSON(401, `{"ok":false,"error":"invalid_auth"}`),
			"non-JSON":        pvJSON(200, `<html>maintenance</html>`),
			"empty body":      pvStatus(200),
			"JSON array":      pvJSON(200, `[true]`),
			"302":             pvStatus(302),
			"oversized": func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(200)
				_, _ = w.Write([]byte(`{"ok":true,"pad":"` + strings.Repeat("a", MaxBodyBytes) + `"}`))
			},
		},
		checkReq: func(t *testing.T, r *http.Request) {
			if got := r.Header.Get("Content-Type"); got != "application/x-www-form-urlencoded" {
				t.Errorf("Content-Type = %q", got)
			}
			if r.ContentLength > 0 {
				t.Errorf("body length = %d, want an empty body", r.ContentLength)
			}
		},
	}
}

// ok:true must win only on an HTTP 200; a 5xx carrying ok:true is not an answer.
func TestSlackOKTrueOnANon200IsNotVerified(t *testing.T) {
	k := pvSlackKind()
	env := newPVEnv(t, k, pvJSON(500, `{"ok":true}`), Options{})
	pvWant(t, env.verify(k.token)[0], finding.VerificationUnknown, secrets.VerifyError)
	env.assertNoLeak(t, k.token)
}

// A body that echoes the token must still never reach an error or the log.
func TestSlackResponseBodyIsNeverSurfaced(t *testing.T) {
	k := pvSlackKind()
	env := newPVEnv(t, k, pvJSON(200, `{"ok":false,"error":"`+k.token+`"}`), Options{})
	pvWant(t, env.verify(k.token)[0], finding.VerificationUnknown, secrets.VerifyError)
	env.assertNoLeak(t, k.token)
	_, err := env.p.Verify(context.Background(), secrets.Candidate{RuleID: k.rule, Secret: k.token})
	if err == nil || strings.Contains(err.Error(), k.token[:8]) {
		t.Errorf("err = %v", err)
	}
}
