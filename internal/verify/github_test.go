package verify

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/finding"
	"github.com/BibekTripathy/SecOpsPipeline/internal/scanner/secrets"
)

// The helpers below drive a real Engine against an httptest server and are
// shared by the github and slack provider tests.

var (
	pvGHToken    = fakeGitHubToken(101)
	pvGHToken2   = fakeGitHubToken(102)
	pvSlackToken = fakeSlackBotToken(201)
	pvSlackTok2  = fakeSlackBotToken(301)
)

type pvResp func(w http.ResponseWriter, r *http.Request)

func pvStatus(code int) pvResp {
	return func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) }
}

func pvJSON(code int, body string) pvResp {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_, _ = w.Write([]byte(body))
	}
}

// pvKind describes one provider under test.
type pvKind struct {
	name, rule, token, token2, method, path string
	mk                                      func(apiURL string, c *http.Client) Provider
	live                                    pvResp
	revoked                                 map[string]pvResp // each must come out Unverified
	inconclusive                            map[string]pvResp // each must come out Unknown/error
	checkReq                                func(t *testing.T, r *http.Request)
}

// pvServer counts and records requests, answering with a swappable handler.
type pvServer struct {
	*httptest.Server
	mu      sync.Mutex
	n       int
	last    *http.Request
	handler pvResp
}

func (s *pvServer) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.n
}

func (s *pvServer) lastReq() *http.Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.last
}

func (s *pvServer) set(h pvResp) {
	s.mu.Lock()
	s.handler = h
	s.mu.Unlock()
}

func newPVServer(t *testing.T, h pvResp) *pvServer {
	t.Helper()
	s := &pvServer{handler: h}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.n++
		s.last = r.Clone(context.Background())
		h := s.handler
		s.mu.Unlock()
		h(w, r)
	}))
	t.Cleanup(s.Close)
	return s
}

// pvEnv is a provider behind a real engine, with the engine's log captured.
type pvEnv struct {
	k   pvKind
	srv *pvServer
	p   Provider
	e   *Engine
	log *bytes.Buffer
}

func newPVEnv(t *testing.T, k pvKind, h pvResp, o Options) *pvEnv {
	t.Helper()
	return newPVEnvAt(t, k, h, o, "")
}

func newPVEnvAt(t *testing.T, k pvKind, h pvResp, o Options, suffix string) *pvEnv {
	t.Helper()
	env := &pvEnv{k: k, srv: newPVServer(t, h), log: &bytes.Buffer{}}
	// The client's own timeout is far above the engine's, so it is the
	// per-call context deadline that ends a slow call.
	env.p = k.mk(env.srv.URL+suffix, NewHTTPClient(10*time.Second))
	o.Log = slog.New(slog.NewTextHandler(env.log, nil))
	env.e = NewEngine([]Provider{env.p}, o)
	return env
}

func (env *pvEnv) verify(tokens ...string) []secrets.Result {
	cs := make([]secrets.Candidate, len(tokens))
	for i, tok := range tokens {
		cs[i] = secrets.Candidate{RuleID: env.k.rule, Secret: tok}
	}
	return env.e.VerifyAll(context.Background(), cs)
}

// assertNoLeak checks that neither the engine's log nor the error from a
// direct provider call holds the token, any 8-character piece of it, the
// server URL or the request path. It makes one more call to the server.
func (env *pvEnv) assertNoLeak(t *testing.T, tokens ...string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	_, err := env.p.Verify(ctx, secrets.Candidate{RuleID: env.k.rule, Secret: tokens[0]})
	texts := map[string]string{"log": env.log.String()}
	if err != nil {
		texts["error"] = err.Error()
	}
	for where, text := range texts {
		for _, tok := range tokens {
			for i := 0; i+8 <= len(tok); i++ {
				if strings.Contains(text, tok[i:i+8]) {
					t.Errorf("%s contains a piece of the token (%q): %s", where, tok[i:i+8], text)
					break
				}
			}
		}
		if strings.Contains(text, env.srv.URL) || strings.Contains(text, env.srv.Listener.Addr().String()) {
			t.Errorf("%s contains the provider URL: %s", where, text)
		}
		if strings.Contains(text, env.k.path) {
			t.Errorf("%s contains the request path: %s", where, text)
		}
	}
}

func pvWant(t *testing.T, got secrets.Result, st finding.Verification, reason string) {
	t.Helper()
	if got.Status != st || got.Reason != reason {
		t.Errorf("result = %s/%s, want %s/%s", got.Status, got.Reason, st, reason)
	}
}

func pvKinds() []pvKind { return []pvKind{pvGitHubKind(), pvSlackKind()} }

func pvGitHubKind() pvKind {
	return pvKind{
		name: "github", rule: "github-token", token: pvGHToken, token2: pvGHToken2,
		method: http.MethodGet, path: "/user",
		mk:   NewGitHub,
		live: pvJSON(200, `{"login":"octocat"}`),
		revoked: map[string]pvResp{
			"401": pvJSON(401, `{"message":"Bad credentials"}`),
		},
		inconclusive: map[string]pvResp{
			"403": pvJSON(403, `{"message":"Resource not accessible by integration"}`),
			"404": pvStatus(404),
			"429": pvStatus(429),
			"500": pvStatus(500),
			"503": pvStatus(503),
			"302": pvStatus(302),
		},
		checkReq: func(t *testing.T, r *http.Request) {
			if got := r.Header.Get("Accept"); got != "application/vnd.github+json" {
				t.Errorf("Accept = %q", got)
			}
			if got := r.Header.Get("X-GitHub-Api-Version"); got != "2022-11-28" {
				t.Errorf("X-GitHub-Api-Version = %q", got)
			}
		},
	}
}

func TestTestTokensMatchTheScannerRules(t *testing.T) {
	gh := regexp.MustCompile(`^(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}$`)
	sl := regexp.MustCompile(`^xox[abprs]-[0-9A-Za-z-]{10,72}$`)
	for _, tok := range []string{pvGHToken, pvGHToken2} {
		if !gh.MatchString(tok) {
			t.Errorf("%q is not a github-token", tok)
		}
	}
	for _, tok := range []string{pvSlackToken, pvSlackTok2} {
		if !sl.MatchString(tok) {
			t.Errorf("%q is not a slack-token", tok)
		}
	}
}

func TestProviderIdentity(t *testing.T) {
	for _, k := range pvKinds() {
		p := k.mk("https://example.invalid", NewHTTPClient(time.Second))
		if p.Name() != k.name || len(p.RuleIDs()) != 1 || p.RuleIDs()[0] != k.rule || len(p.Needs()) != 0 {
			t.Errorf("%s: name=%q rules=%v needs=%v", k.name, p.Name(), p.RuleIDs(), p.Needs())
		}
	}
}

func TestProviderLiveKeyIsVerified(t *testing.T) {
	for _, k := range pvKinds() {
		t.Run(k.name, func(t *testing.T) {
			env := newPVEnv(t, k, k.live, Options{})
			pvWant(t, env.verify(k.token)[0], finding.VerificationVerified, secrets.VerifyProvider)
			if env.srv.count() != 1 {
				t.Fatalf("server saw %d requests, want 1", env.srv.count())
			}
			r := env.srv.lastReq()
			if r.Method != k.method || r.URL.Path != k.path || r.URL.RawQuery != "" {
				t.Errorf("request = %s %s?%s, want %s %s", r.Method, r.URL.Path, r.URL.RawQuery, k.method, k.path)
			}
			if got := r.Header.Get("Authorization"); got != "Bearer "+k.token {
				t.Errorf("Authorization header is not the bearer token")
			}
			if r.Header.Get("User-Agent") == "" || strings.HasPrefix(r.Header.Get("User-Agent"), "Go-http-client") {
				t.Errorf("User-Agent = %q, want a fixed gateway one", r.Header.Get("User-Agent"))
			}
			k.checkReq(t, r)
			env.assertNoLeak(t, k.token)
		})
	}
}

func TestProviderRevokedKeyIsUnverified(t *testing.T) {
	for _, k := range pvKinds() {
		for name, h := range k.revoked {
			t.Run(k.name+"/"+name, func(t *testing.T) {
				env := newPVEnv(t, k, h, Options{})
				pvWant(t, env.verify(k.token)[0], finding.VerificationUnverified, secrets.VerifyProvider)
				if env.srv.count() != 1 {
					t.Fatalf("server saw %d requests, want 1", env.srv.count())
				}
				env.assertNoLeak(t, k.token)
			})
		}
	}
}

func TestProviderInconclusiveAnswersAreUnknownError(t *testing.T) {
	for _, k := range pvKinds() {
		for name, h := range k.inconclusive {
			t.Run(k.name+"/"+name, func(t *testing.T) {
				env := newPVEnv(t, k, h, Options{})
				pvWant(t, env.verify(k.token)[0], finding.VerificationUnknown, secrets.VerifyError)
				env.assertNoLeak(t, k.token)
			})
		}
	}
}

func TestProviderTimeoutIsUnknownTimeout(t *testing.T) {
	for _, k := range pvKinds() {
		t.Run(k.name, func(t *testing.T) {
			release := make(chan struct{})
			var once sync.Once
			closeRelease := func() { once.Do(func() { close(release) }) }
			env := newPVEnv(t, k, func(w http.ResponseWriter, r *http.Request) {
				select {
				case <-r.Context().Done():
				case <-release:
				}
			}, Options{Timeout: 50 * time.Millisecond})
			// Registered after the server's Close, so it runs first and
			// frees any handler still blocked.
			t.Cleanup(closeRelease)

			start := time.Now()
			res := env.verify(k.token)[0]
			if d := time.Since(start); d > 2*time.Second {
				t.Errorf("took %v, want about the 50ms timeout", d)
			}
			pvWant(t, res, finding.VerificationUnknown, secrets.VerifyTimeout)
			env.assertNoLeak(t, k.token)
			closeRelease()
		})
	}
}

func TestProviderTimeoutErrorIsDeadlineExceeded(t *testing.T) {
	for _, k := range pvKinds() {
		t.Run(k.name, func(t *testing.T) {
			release := make(chan struct{})
			t.Cleanup(func() { close(release) })
			env := newPVEnv(t, k, func(w http.ResponseWriter, r *http.Request) {
				select {
				case <-r.Context().Done():
				case <-release:
				}
			}, Options{})
			ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
			defer cancel()
			_, err := env.p.Verify(ctx, secrets.Candidate{RuleID: k.rule, Secret: k.token})
			if err == nil || !strings.Contains(err.Error(), "timed out") || !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("err = %v, want a timeout wrapping context.DeadlineExceeded", err)
			}
		})
	}
}

func TestProviderRateLimitedByTheProviderIsUnknownError(t *testing.T) {
	for _, k := range pvKinds() {
		t.Run(k.name, func(t *testing.T) {
			h := k.inconclusive["429"]
			env := newPVEnv(t, k, h, Options{})
			pvWant(t, env.verify(k.token)[0], finding.VerificationUnknown, secrets.VerifyError)
			env.assertNoLeak(t, k.token)
		})
	}
}

func TestSharedLimiterAllowsOneCallWithBurstOne(t *testing.T) {
	for _, k := range pvKinds() {
		t.Run(k.name, func(t *testing.T) {
			env := newPVEnv(t, k, k.live, Options{Rate: 0.0001, Burst: 1})
			res := env.verify(k.token, k.token2)
			pvWant(t, res[0], finding.VerificationVerified, secrets.VerifyProvider)
			pvWant(t, res[1], finding.VerificationUnknown, secrets.VerifyRateLimited)
			if env.srv.count() != 1 {
				t.Fatalf("server saw %d requests, want exactly 1", env.srv.count())
			}
			env.assertNoLeak(t, k.token, k.token2)
		})
	}
}

func TestSecondVerifyOfTheSameTokenIsCached(t *testing.T) {
	for _, k := range pvKinds() {
		t.Run(k.name, func(t *testing.T) {
			env := newPVEnv(t, k, k.live, Options{})
			pvWant(t, env.verify(k.token)[0], finding.VerificationVerified, secrets.VerifyProvider)
			pvWant(t, env.verify(k.token)[0], finding.VerificationVerified, secrets.VerifyCached)
			if env.srv.count() != 1 {
				t.Fatalf("server saw %d requests, want 1", env.srv.count())
			}
			env.assertNoLeak(t, k.token)
		})
	}
}

func TestUnverifiedAnswerIsCachedToo(t *testing.T) {
	for _, k := range pvKinds() {
		t.Run(k.name, func(t *testing.T) {
			var h pvResp
			for _, r := range k.revoked {
				h = r
				break
			}
			env := newPVEnv(t, k, h, Options{})
			pvWant(t, env.verify(k.token)[0], finding.VerificationUnverified, secrets.VerifyProvider)
			pvWant(t, env.verify(k.token)[0], finding.VerificationUnverified, secrets.VerifyCached)
			if env.srv.count() != 1 {
				t.Fatalf("server saw %d requests, want 1", env.srv.count())
			}
		})
	}
}

func TestProviderUnknownAnswerIsNeverCached(t *testing.T) {
	for _, k := range pvKinds() {
		t.Run(k.name, func(t *testing.T) {
			env := newPVEnv(t, k, pvStatus(500), Options{})
			pvWant(t, env.verify(k.token)[0], finding.VerificationUnknown, secrets.VerifyError)
			env.srv.set(k.live)
			pvWant(t, env.verify(k.token)[0], finding.VerificationVerified, secrets.VerifyProvider)
			if env.srv.count() != 2 {
				t.Fatalf("server saw %d requests, want 2 (the error must not be cached)", env.srv.count())
			}
			env.assertNoLeak(t, k.token)
		})
	}
}

func TestRedirectIsNotFollowed(t *testing.T) {
	for _, k := range pvKinds() {
		t.Run(k.name, func(t *testing.T) {
			var other atomic.Int64
			target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				other.Add(1)
				k.live(w, r)
			}))
			defer target.Close()
			env := newPVEnv(t, k, func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, target.URL+"/stolen", http.StatusFound)
			}, Options{})
			pvWant(t, env.verify(k.token)[0], finding.VerificationUnknown, secrets.VerifyError)
			if other.Load() != 0 {
				t.Errorf("the redirect target saw %d requests, want 0", other.Load())
			}
			if env.srv.count() != 1 {
				t.Errorf("server saw %d requests, want 1", env.srv.count())
			}
			env.assertNoLeak(t, k.token)
		})
	}
}

func TestAPIURLWithAndWithoutTrailingSlash(t *testing.T) {
	for _, k := range pvKinds() {
		for _, tc := range []struct{ name, suffix, path string }{
			{"no slash", "", k.path},
			{"slash", "/", k.path},
			{"prefix", "/api", "/api" + k.path},
			{"prefix slash", "/api/", "/api" + k.path},
		} {
			t.Run(k.name+"/"+tc.name, func(t *testing.T) {
				env := newPVEnvAt(t, k, k.live, Options{}, tc.suffix)
				pvWant(t, env.verify(k.token)[0], finding.VerificationVerified, secrets.VerifyProvider)
				if got := env.srv.lastReq().URL.Path; got != tc.path {
					t.Errorf("path = %q, want %q", got, tc.path)
				}
			})
		}
	}
}

// A pushed ghp_ token, through the real scanner and engine, is Critical.
func TestGitHubProviderThroughTheSecretsScanner(t *testing.T) {
	srv := newPVServer(t, pvJSON(200, `{"login":"octocat"}`))
	logs := &bytes.Buffer{}
	eng := NewEngine([]Provider{NewGitHub(srv.URL, NewHTTPClient(5*time.Second))},
		Options{Log: slog.New(slog.NewTextHandler(logs, nil))})
	s := secrets.New(eng)
	fs, err := s.Scan(context.Background(), push(t, map[string]string{"cfg.go": "t := \"" + itGH + "\"\n"}))
	if err != nil {
		t.Fatal(err)
	}
	f := find(fs, "cfg.go", "github-token")
	if f == nil {
		t.Fatalf("findings = %+v", fs)
	}
	if f.Verification != finding.VerificationVerified || f.Severity != finding.SeverityCritical ||
		f.Metadata[secrets.MetaVerificationReason] != secrets.VerifyProvider {
		t.Errorf("finding = %s/%s %s", f.Verification, f.Metadata[secrets.MetaVerificationReason], f.Severity)
	}
	if got := srv.lastReq().Header.Get("Authorization"); got != "Bearer "+itGH {
		t.Error("the provider was not sent the pushed token")
	}
	if strings.Contains(fmt.Sprintf("%+v", fs), itGH) || strings.Contains(logs.String(), itGH[:12]) {
		t.Error("a raw token leaked into a finding or the log")
	}
}
