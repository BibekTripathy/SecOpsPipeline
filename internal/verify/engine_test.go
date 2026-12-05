package verify

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/finding"
	"github.com/BibekTripathy/SecOpsPipeline/internal/scanner/secrets"
)

// clock is an injectable, advanceable time source.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func newClock() *clock { return &clock{t: time.Unix(1_700_000_000, 0)} }
func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}
func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type testEnv struct {
	e   *Engine
	p   *FakeProvider
	clk *clock
	log *syncBuf
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}
func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func newEnv(p *FakeProvider, o Options) *testEnv {
	clk := newClock()
	buf := &syncBuf{}
	o.Now = clk.Now
	o.Log = slog.New(slog.NewTextHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	if o.Burst == 0 {
		o.Burst = 1000
	}
	if o.Rate == 0 {
		o.Rate = 1000
	}
	if o.MaxCallsPerPush == 0 {
		o.MaxCallsPerPush = 1000
	}
	if p.Rules == nil {
		p.Rules = []string{"github-token"}
	}
	return &testEnv{e: NewEngine([]Provider{p}, o), p: p, clk: clk, log: buf}
}

func cand(secret string) secrets.Candidate {
	return secrets.Candidate{RuleID: "github-token", Secret: secret}
}

func cands(n int) []secrets.Candidate {
	out := make([]secrets.Candidate, n)
	for i := range out {
		out[i] = cand(fmt.Sprintf("ghp_distinct%02d", i))
	}
	return out
}

func reasons(rs []secrets.Result) map[string]int {
	m := map[string]int{}
	for _, r := range rs {
		m[r.Reason]++
	}
	return m
}

func TestDedupeSameSecretOneProviderCall(t *testing.T) {
	env := newEnv(&FakeProvider{}, Options{})
	in := []secrets.Candidate{cand("ghp_same"), cand("ghp_same"), cand("ghp_same"), cand("ghp_same"), cand("ghp_same")}
	out := env.e.VerifyAll(context.Background(), in)
	if env.p.Calls() != 1 {
		t.Errorf("provider calls = %d, want 1", env.p.Calls())
	}
	if len(out) != 5 {
		t.Fatalf("results = %d, want one per candidate", len(out))
	}
	for i, r := range out {
		if r.Status != finding.VerificationVerified || r.Reason != secrets.VerifyProvider {
			t.Errorf("result %d = %+v", i, r)
		}
	}
}

func TestNoProviderAndEmpty(t *testing.T) {
	env := newEnv(&FakeProvider{}, Options{})
	out := env.e.VerifyAll(context.Background(), []secrets.Candidate{{RuleID: "generic-assigned-secret", Secret: "x"}})
	if out[0].Status != finding.VerificationUnknown || out[0].Reason != secrets.VerifyNoProvider {
		t.Errorf("got %+v", out[0])
	}
	if env.p.Calls() != 0 {
		t.Error("a rule with no provider must not call one")
	}
	if got := env.e.VerifyAll(context.Background(), nil); len(got) != 0 {
		t.Errorf("empty input gave %v", got)
	}
}

func TestCacheHitAcrossTwoScans(t *testing.T) {
	env := newEnv(&FakeProvider{Fn: answer(finding.VerificationUnverified)}, Options{})
	first := env.e.VerifyAll(context.Background(), []secrets.Candidate{cand("ghp_a")})
	if first[0].Status != finding.VerificationUnverified || first[0].Reason != secrets.VerifyProvider {
		t.Fatalf("first = %+v", first[0])
	}
	second := env.e.VerifyAll(context.Background(), []secrets.Candidate{cand("ghp_a")})
	if env.p.Calls() != 1 {
		t.Errorf("provider calls = %d, want 1 (second scan must hit the cache)", env.p.Calls())
	}
	if second[0].Status != finding.VerificationUnverified || second[0].Reason != secrets.VerifyCached {
		t.Errorf("second = %+v, want unverified/cached", second[0])
	}
}

func TestUnknownIsNeverCached(t *testing.T) {
	fail := true
	p := &FakeProvider{Fn: func(context.Context, secrets.Candidate) (finding.Verification, error) {
		if fail {
			return finding.VerificationUnknown, errors.New("boom")
		}
		return finding.VerificationVerified, nil
	}}
	env := newEnv(p, Options{})
	if r := env.e.VerifyAll(context.Background(), []secrets.Candidate{cand("ghp_a")}); r[0].Status != finding.VerificationUnknown {
		t.Fatalf("first = %+v", r[0])
	}
	if env.e.cache.len() != 0 {
		t.Error("an Unknown answer was cached")
	}
	fail = false
	r := env.e.VerifyAll(context.Background(), []secrets.Candidate{cand("ghp_a")})
	if p.Calls() != 2 || r[0].Status != finding.VerificationVerified || r[0].Reason != secrets.VerifyProvider {
		t.Errorf("calls=%d result=%+v: the retry must reach the provider", p.Calls(), r[0])
	}
}

func TestCacheExpiresAndIsBounded(t *testing.T) {
	env := newEnv(&FakeProvider{}, Options{CacheTTL: time.Minute, CacheEntries: 3})
	ctx := context.Background()
	env.e.VerifyAll(ctx, []secrets.Candidate{cand("ghp_a")})
	env.clk.Advance(2 * time.Minute)
	env.e.VerifyAll(ctx, []secrets.Candidate{cand("ghp_a")})
	if env.p.Calls() != 2 {
		t.Errorf("calls = %d, want 2: an expired entry must not be served", env.p.Calls())
	}
	env.e.VerifyAll(ctx, cands(10))
	if n := env.e.cache.len(); n > 3 {
		t.Errorf("cache holds %d entries, bound is 3", n)
	}
}

func TestCacheKeyedByHashNotSecret(t *testing.T) {
	env := newEnv(&FakeProvider{}, Options{})
	const secret = "ghp_SUPERSECRETVALUE0123456789abcdefghij"
	env.e.VerifyAll(context.Background(), []secrets.Candidate{cand(secret)})
	env.e.cache.mu.Lock()
	defer env.e.cache.mu.Unlock()
	for k, el := range env.e.cache.byID {
		if strings.Contains(k, secret) || strings.Contains(fmt.Sprintf("%+v", el.Value), secret) {
			t.Fatalf("cache holds the raw secret: %q %+v", k, el.Value)
		}
		if len(k) != 64 {
			t.Errorf("cache key %q is not a SHA-256 hex digest", k)
		}
	}
}

func TestCacheKeyIncludesRuleSecretAndNeededCompanion(t *testing.T) {
	p := &FakeProvider{Rules: []string{"aws-access-key-id"}, NeedRules: []string{"aws-secret-access-key"}}
	mk := func(id, comp string) secrets.Candidate {
		return secrets.Candidate{RuleID: "aws-access-key-id", Secret: id,
			Companions: map[string][]string{"aws-secret-access-key": {comp, "other"}, "unrelated": {"z"}}}
	}
	if cacheKey(p, mk("A", "s1")) == cacheKey(p, mk("A", "s2")) {
		t.Error("different companions must give different keys")
	}
	if cacheKey(p, mk("A", "s1")) != cacheKey(p, mk("A", "s1")) {
		t.Error("key is not deterministic")
	}
	if cacheKey(p, mk("A", "s1")) == cacheKey(p, mk("B", "s1")) {
		t.Error("different secrets must give different keys")
	}
	c := mk("A", "s1")
	c.Companions["unrelated"] = []string{"changed"}
	if cacheKey(p, c) != cacheKey(p, mk("A", "s1")) {
		t.Error("a companion the provider does not need must not change the key")
	}
}

func TestLimiterExhaustionIsRateLimited(t *testing.T) {
	env := newEnv(&FakeProvider{}, Options{Rate: 1, Burst: 2})
	out := env.e.VerifyAll(context.Background(), cands(5))
	got := reasons(out)
	if env.p.Calls() != 2 || got[secrets.VerifyProvider] != 2 || got[secrets.VerifyRateLimited] != 3 {
		t.Errorf("calls=%d reasons=%v, want 2 provider and 3 rate_limited", env.p.Calls(), got)
	}
	for _, r := range out {
		if r.Reason == secrets.VerifyRateLimited && r.Status != finding.VerificationUnknown {
			t.Errorf("rate limited result %+v is not Unknown", r)
		}
	}
	// The limiter is shared across pushes and refills with time.
	if r := env.e.VerifyAll(context.Background(), []secrets.Candidate{cand("ghp_later")}); r[0].Reason != secrets.VerifyRateLimited {
		t.Errorf("same instant, next push: %+v, want rate_limited", r[0])
	}
	env.clk.Advance(2 * time.Second)
	if r := env.e.VerifyAll(context.Background(), []secrets.Candidate{cand("ghp_later")}); r[0].Reason != secrets.VerifyProvider {
		t.Errorf("after refill: %+v, want provider", r[0])
	}
}

func TestLimiterNeverBlocks(t *testing.T) {
	l := newLimiter(1, 1, newClock().Now)
	if !l.take() || l.take() {
		t.Error("burst of 1: first take true, second false")
	}
}

func TestPerCallTimeout(t *testing.T) {
	p := &FakeProvider{Fn: func(ctx context.Context, _ secrets.Candidate) (finding.Verification, error) {
		<-ctx.Done()
		return finding.VerificationUnknown, fmt.Errorf("request failed: %w", ctx.Err())
	}}
	env := newEnv(p, Options{Timeout: 20 * time.Millisecond, PushBudget: 5 * time.Second})
	start := time.Now()
	out := env.e.VerifyAll(context.Background(), []secrets.Candidate{cand("ghp_slow")})
	if out[0].Status != finding.VerificationUnknown || out[0].Reason != secrets.VerifyTimeout {
		t.Errorf("got %+v, want unknown/timeout", out[0])
	}
	if time.Since(start) > 2*time.Second {
		t.Error("VerifyAll did not return at the call timeout")
	}
}

func TestPushCap(t *testing.T) {
	env := newEnv(&FakeProvider{}, Options{MaxCallsPerPush: 2})
	got := reasons(env.e.VerifyAll(context.Background(), cands(5)))
	if env.p.Calls() != 2 || got[secrets.VerifyPushCap] != 3 || got[secrets.VerifyProvider] != 2 {
		t.Errorf("calls=%d reasons=%v, want 2 provider and 3 push_cap", env.p.Calls(), got)
	}
	// A new push gets a fresh cap.
	env.e.VerifyAll(context.Background(), []secrets.Candidate{cand("ghp_next")})
	if env.p.Calls() != 3 {
		t.Errorf("calls = %d, want 3", env.p.Calls())
	}
}

func TestPushDeadline(t *testing.T) {
	p := &FakeProvider{Fn: func(ctx context.Context, _ secrets.Candidate) (finding.Verification, error) {
		<-ctx.Done()
		return finding.VerificationUnknown, ctx.Err()
	}}
	env := newEnv(p, Options{Timeout: 5 * time.Second, PushBudget: 40 * time.Millisecond, Workers: 1})
	start := time.Now()
	out := env.e.VerifyAll(context.Background(), cands(4))
	if time.Since(start) > 2*time.Second {
		t.Fatal("VerifyAll outlived the push budget")
	}
	for i, r := range out {
		if r.Status != finding.VerificationUnknown || r.Reason != secrets.VerifyPushDeadline {
			t.Errorf("result %d = %+v, want unknown/push_deadline", i, r)
		}
	}
	if p.Calls() > 1 {
		t.Errorf("calls = %d: queued work must not start after the budget", p.Calls())
	}
}

func TestParentContextCancelledIsUnknown(t *testing.T) {
	env := newEnv(&FakeProvider{}, Options{})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	out := env.e.VerifyAll(ctx, cands(3))
	for _, r := range out {
		if r.Status != finding.VerificationUnknown {
			t.Errorf("%+v", r)
		}
	}
	if env.p.Calls() != 0 {
		t.Errorf("calls = %d after cancel", env.p.Calls())
	}
}

func TestProviderErrorTextNeverReachesLogsOrResults(t *testing.T) {
	const secret = "ghp_THISSECRETMUSTNEVERAPPEARANYWHERE12345"
	const errText = "Get \"https://api.example.test/user?access_token=" + secret + "\": boom body=" + secret
	p := &FakeProvider{Fn: func(context.Context, secrets.Candidate) (finding.Verification, error) {
		return finding.VerificationUnknown, errors.New(errText)
	}}
	env := newEnv(p, Options{})
	out := env.e.VerifyAll(context.Background(), []secrets.Candidate{cand(secret)})
	if out[0].Status != finding.VerificationUnknown || out[0].Reason != secrets.VerifyError {
		t.Errorf("got %+v, want unknown/error", out[0])
	}
	logs := env.log.String()
	if logs == "" {
		t.Fatal("expected a summary log line")
	}
	for _, bad := range []string{secret, "boom", "access_token", "api.example.test"} {
		if strings.Contains(logs, bad) {
			t.Errorf("log contains %q:\n%s", bad, logs)
		}
		if strings.Contains(fmt.Sprintf("%+v", out), bad) {
			t.Errorf("results contain %q", bad)
		}
	}
}

func TestOneSummaryLinePerPush(t *testing.T) {
	env := newEnv(&FakeProvider{}, Options{MaxCallsPerPush: 1})
	env.e.VerifyAll(context.Background(), cands(3))
	lines := strings.Split(strings.TrimSpace(env.log.String()), "\n")
	if len(lines) != 1 {
		t.Fatalf("%d log lines, want 1:\n%s", len(lines), env.log.String())
	}
	for _, want := range []string{"candidates=3", "calls=1", "verified=1", "unknown=2", "provider=1", "push_cap=2"} {
		if !strings.Contains(lines[0], want) {
			t.Errorf("summary lacks %q: %s", want, lines[0])
		}
	}
	if strings.Contains(lines[0], "ghp_distinct") {
		t.Error("summary carries a secret")
	}
}

func TestMissingPair(t *testing.T) {
	needs := &FakeProvider{Rules: []string{"aws-access-key-id"}, NeedRules: []string{"aws-secret-access-key"}}
	env := newEnv(needs, Options{})
	out := env.e.VerifyAll(context.Background(), []secrets.Candidate{{RuleID: "aws-access-key-id", Secret: "AKIA1"}})
	if out[0].Status != finding.VerificationUnknown || out[0].Reason != secrets.VerifyMissingPair {
		t.Errorf("no companion: %+v", out[0])
	}
	if needs.Calls() != 0 {
		t.Error("a candidate missing its companion must not cost a call")
	}

	// A provider reporting the same thing through the typed error.
	typed := &FakeProvider{Fn: func(context.Context, secrets.Candidate) (finding.Verification, error) {
		return finding.VerificationUnknown, fmt.Errorf("aws: %w", ErrMissingPair)
	}}
	env = newEnv(typed, Options{})
	out = env.e.VerifyAll(context.Background(), []secrets.Candidate{cand("ghp_x")})
	if out[0].Reason != secrets.VerifyMissingPair || out[0].Status != finding.VerificationUnknown {
		t.Errorf("ErrMissingPair: %+v", out[0])
	}
}

func TestProviderMisbehaviourIsUnknownError(t *testing.T) {
	for name, fn := range map[string]func(context.Context, secrets.Candidate) (finding.Verification, error){
		"none status": answer(finding.VerificationNone),
		"unknown nil": answer(finding.VerificationUnknown),
		"panic":       func(context.Context, secrets.Candidate) (finding.Verification, error) { panic("secret ghp_x") },
	} {
		env := newEnv(&FakeProvider{Fn: fn}, Options{})
		out := env.e.VerifyAll(context.Background(), []secrets.Candidate{cand("ghp_x")})
		if out[0].Status != finding.VerificationUnknown || out[0].Reason != secrets.VerifyError {
			t.Errorf("%s: %+v", name, out[0])
		}
		if strings.Contains(env.log.String(), "secret ghp_x") {
			t.Errorf("%s: panic value logged", name)
		}
	}
}

func TestBoundedWorkers(t *testing.T) {
	var mu sync.Mutex
	cur, peak := 0, 0
	p := &FakeProvider{Fn: func(context.Context, secrets.Candidate) (finding.Verification, error) {
		mu.Lock()
		cur++
		if cur > peak {
			peak = cur
		}
		mu.Unlock()
		time.Sleep(5 * time.Millisecond)
		mu.Lock()
		cur--
		mu.Unlock()
		return finding.VerificationVerified, nil
	}}
	env := newEnv(p, Options{Workers: 3})
	env.e.VerifyAll(context.Background(), cands(30))
	if peak > 3 || peak == 0 {
		t.Errorf("peak concurrency = %d, want 1..3", peak)
	}
}

func TestConcurrentPushesShareOneEngine(t *testing.T) {
	env := newEnv(&FakeProvider{}, Options{Workers: 4, Rate: 100000, Burst: 100000, MaxCallsPerPush: 100000})
	var wg sync.WaitGroup
	for g := 0; g < 24; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				in := []secrets.Candidate{
					cand(fmt.Sprintf("ghp_%d", i%7)), // overlaps across goroutines
					cand(fmt.Sprintf("ghp_%d_%d", g, i)),
					{RuleID: "generic-assigned-secret", Secret: "x"},
				}
				out := env.e.VerifyAll(context.Background(), in)
				if len(out) != 3 || out[0].Status != finding.VerificationVerified ||
					out[1].Status != finding.VerificationVerified || out[2].Reason != secrets.VerifyNoProvider {
					t.Errorf("bad results: %+v", out)
					return
				}
			}
		}(g)
	}
	wg.Wait()
	if env.p.Calls() == 0 {
		t.Error("no calls")
	}
}

func TestFirstProviderWinsARule(t *testing.T) {
	a := &FakeProvider{ProviderName: "a", Rules: []string{"github-token"}}
	b := &FakeProvider{ProviderName: "b", Rules: []string{"github-token"}, Fn: answer(finding.VerificationUnverified)}
	e := NewEngine([]Provider{a, b}, Options{})
	if r := e.VerifyAll(context.Background(), []secrets.Candidate{cand("ghp_x")}); r[0].Status != finding.VerificationVerified {
		t.Errorf("got %+v", r[0])
	}
	if b.Calls() != 0 {
		t.Error("second provider was called")
	}
}

// ---- HTTP helpers -----------------------------------------------------------

func TestValidateEndpoint(t *testing.T) {
	ok := []string{
		"https://api.github.com", "https://slack.com/api", "https://sts.amazonaws.com",
		"http://127.0.0.1:8080", "http://localhost:9999/x", "http://[::1]:80", "https://127.0.0.1",
	}
	bad := []string{
		"", "api.github.com", "http://api.github.com", "http://example.com:80", "ftp://example.com",
		"https://", "https://user:pw@example.com", "https://example.com/?token=abc", "https://example.com/#f",
		"http://127.0.0.1.example.com", "http://10.0.0.1",
	}
	for _, u := range ok {
		if err := ValidateEndpoint(u); err != nil {
			t.Errorf("ValidateEndpoint(%q) = %v, want ok", u, err)
		}
	}
	for _, u := range bad {
		err := ValidateEndpoint(u)
		if err == nil {
			t.Errorf("ValidateEndpoint(%q) accepted", u)
			continue
		}
		if strings.Contains(err.Error(), "pw") || strings.Contains(err.Error(), "token=abc") {
			t.Errorf("error echoes the URL: %v", err)
		}
	}
}

func TestHTTPClientDoesNotFollowRedirects(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if r.URL.Path == "/start" {
			http.Redirect(w, r, "/next", http.StatusFound)
			return
		}
		w.WriteHeader(200)
	}))
	defer srv.Close()
	c := NewHTTPClient(2 * time.Second)
	resp, err := c.Get(srv.URL + "/start")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound || hits != 1 {
		t.Errorf("status=%d hits=%d: the redirect was followed", resp.StatusCode, hits)
	}
	if c.Timeout != 2*time.Second {
		t.Errorf("timeout = %v", c.Timeout)
	}
}

func TestHTTPClientUsesProxyFromEnvironment(t *testing.T) {
	c := NewHTTPClient(time.Second)
	tr, ok := c.Transport.(*http.Transport)
	if !ok || tr.Proxy == nil {
		t.Fatal("transport has no proxy func")
	}
}

func TestReadBodyCap(t *testing.T) {
	if b, err := ReadBody(strings.NewReader("hello")); err != nil || string(b) != "hello" {
		t.Errorf("small body: %q %v", b, err)
	}
	if _, err := ReadBody(strings.NewReader(strings.Repeat("x", MaxBodyBytes+1))); !errors.Is(err, ErrBodyTooLarge) {
		t.Errorf("oversize body: %v, want ErrBodyTooLarge", err)
	}
	if b, err := ReadBody(strings.NewReader(strings.Repeat("x", MaxBodyBytes))); err != nil || len(b) != MaxBodyBytes {
		t.Errorf("exact-size body: %d %v", len(b), err)
	}
}
