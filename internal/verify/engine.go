package verify

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/finding"
	"github.com/BibekTripathy/SecOpsPipeline/internal/scanner/secrets"
)

// Options tunes an Engine. A zero value takes the default shown.
type Options struct {
	Timeout         time.Duration // per call; 5s
	Rate            float64       // calls per second, shared by all providers and pushes; 2
	Burst           int           // 5
	MaxCallsPerPush int           // 20
	PushBudget      time.Duration // all verification for one push; 10s
	CacheTTL        time.Duration // 1h
	CacheEntries    int           // 10000
	// Workers bounds concurrent provider calls across all pushes; 4.
	Workers int
	Log     *slog.Logger
	// Now is the clock for the limiter and the cache; time.Now.
	Now func() time.Time
}

func (o Options) withDefaults() Options {
	if o.Timeout <= 0 {
		o.Timeout = 5 * time.Second
	}
	if o.Rate <= 0 {
		o.Rate = 2
	}
	if o.Burst <= 0 {
		o.Burst = 5
	}
	if o.MaxCallsPerPush <= 0 {
		o.MaxCallsPerPush = 20
	}
	if o.PushBudget <= 0 {
		o.PushBudget = 10 * time.Second
	}
	if o.CacheTTL <= 0 {
		o.CacheTTL = time.Hour
	}
	if o.CacheEntries <= 0 {
		o.CacheEntries = 10000
	}
	if o.Workers <= 0 {
		o.Workers = 4
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	return o
}

// Engine implements secrets.Verifier over a set of providers. One Engine is
// shared by every push: its limiter, cache and worker pool are global, and
// it is safe for concurrent use.
type Engine struct {
	byRule  map[string]Provider
	opt     Options
	limiter *limiter
	cache   *cache
	sem     chan struct{} // bounded worker pool
}

var _ secrets.Verifier = (*Engine)(nil)

// NewEngine builds an engine. When two providers claim a rule, the first wins.
func NewEngine(providers []Provider, o Options) *Engine {
	o = o.withDefaults()
	e := &Engine{
		byRule:  map[string]Provider{},
		opt:     o,
		limiter: newLimiter(o.Rate, o.Burst, o.Now),
		cache:   newCache(o.CacheEntries, o.CacheTTL, o.Now),
		sem:     make(chan struct{}, o.Workers),
	}
	for _, p := range providers {
		for _, id := range p.RuleIDs() {
			if _, ok := e.byRule[id]; !ok {
				e.byRule[id] = p
			}
		}
	}
	return e
}

// job is one distinct credential to check, shared by every candidate with
// the same cache key.
type job struct {
	p    Provider
	c    secrets.Candidate
	key  string
	idxs []int
	res  secrets.Result
}

// VerifyAll implements secrets.Verifier. It never fails and never blocks
// past ctx or the push budget.
func (e *Engine) VerifyAll(ctx context.Context, cs []secrets.Candidate) []secrets.Result {
	out := make([]secrets.Result, len(cs))
	unknown := func(reason string) secrets.Result {
		return secrets.Result{Status: finding.VerificationUnknown, Reason: reason}
	}

	var jobs []*job
	byKey := map[string]*job{}
	for i, c := range cs {
		p := e.byRule[c.RuleID]
		if p == nil {
			out[i] = unknown(secrets.VerifyNoProvider)
			continue
		}
		if !hasNeeds(p, c) {
			out[i] = unknown(secrets.VerifyMissingPair)
			continue
		}
		key := cacheKey(p, c)
		j := byKey[key]
		if j == nil {
			j = &job{p: p, c: c, key: key}
			byKey[key] = j
			jobs = append(jobs, j)
		}
		j.idxs = append(j.idxs, i)
	}

	// Cache first, so a repeat push costs nothing.
	var todo []*job
	for _, j := range jobs {
		if st, ok := e.cache.get(j.key); ok {
			j.res = secrets.Result{Status: st, Reason: secrets.VerifyCached}
			continue
		}
		todo = append(todo, j)
	}

	calls := e.run(ctx, todo)

	for _, j := range jobs {
		for _, i := range j.idxs {
			out[i] = j.res
		}
	}
	e.logSummary(len(cs), len(jobs), calls, out)
	return out
}

// run checks the jobs that missed the cache, within the push budget, call
// cap and shared rate limit, and returns how many provider calls it made.
func (e *Engine) run(ctx context.Context, todo []*job) int {
	if len(todo) == 0 {
		return 0
	}
	pctx, cancel := context.WithTimeout(ctx, e.opt.PushBudget)
	defer cancel()

	var wg sync.WaitGroup
	calls := 0
	unknown := func(j *job, reason string) {
		j.res = secrets.Result{Status: finding.VerificationUnknown, Reason: reason}
	}
	for _, j := range todo {
		if pctx.Err() != nil {
			unknown(j, secrets.VerifyPushDeadline)
			continue
		}
		if calls >= e.opt.MaxCallsPerPush {
			unknown(j, secrets.VerifyPushCap)
			continue
		}
		// Wait for a worker, but not past the push budget.
		select {
		case e.sem <- struct{}{}:
		case <-pctx.Done():
			unknown(j, secrets.VerifyPushDeadline)
			continue
		}
		if !e.limiter.take() {
			<-e.sem
			unknown(j, secrets.VerifyRateLimited)
			continue
		}
		calls++
		wg.Add(1)
		go func(j *job) {
			defer wg.Done()
			defer func() { <-e.sem }()
			e.call(pctx, j)
		}(j)
	}
	wg.Wait()
	return calls
}

// call makes one provider call and records its result on the job.
func (e *Engine) call(pctx context.Context, j *job) {
	cctx, cancel := context.WithTimeout(pctx, e.opt.Timeout)
	defer cancel()

	st, err := safeVerify(cctx, j.p, j.c)
	if err == nil && (st == finding.VerificationVerified || st == finding.VerificationUnverified) {
		j.res = secrets.Result{Status: st, Reason: secrets.VerifyProvider}
		e.cache.put(j.key, st, secrets.VerifyProvider)
		return
	}
	// Only the class of the failure is kept: a provider error is never
	// recorded, logged or returned, as it could carry the secret.
	reason := secrets.VerifyError
	switch {
	case errors.Is(err, ErrMissingPair):
		reason = secrets.VerifyMissingPair
	case pctx.Err() != nil:
		reason = secrets.VerifyPushDeadline
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, os.ErrDeadlineExceeded),
		cctx.Err() == context.DeadlineExceeded:
		reason = secrets.VerifyTimeout
	}
	j.res = secrets.Result{Status: finding.VerificationUnknown, Reason: reason}
}

// safeVerify turns a provider panic into an error.
func safeVerify(ctx context.Context, p Provider, c secrets.Candidate) (st finding.Verification, err error) {
	defer func() {
		if recover() != nil {
			st, err = finding.VerificationUnknown, errors.New("provider panicked")
		}
	}()
	return p.Verify(ctx, c)
}

// hasNeeds reports whether every companion the provider needs is present.
func hasNeeds(p Provider, c secrets.Candidate) bool {
	for _, r := range p.Needs() {
		if len(c.Companions[r]) == 0 {
			return false
		}
	}
	return true
}

// cacheKey is the hex SHA-256 over the rule ID, the secret and the nearest
// companion for each rule the provider needs. Fields are length-prefixed so
// no two inputs share a key. The secret itself is never stored.
func cacheKey(p Provider, c secrets.Candidate) string {
	h := sha256.New()
	w := func(s string) {
		var n [8]byte
		for i, l := 0, len(s); i < 8; i++ {
			n[i] = byte(l >> (8 * i))
		}
		h.Write(n[:])
		h.Write([]byte(s))
	}
	w(c.RuleID)
	w(c.Secret)
	for _, r := range p.Needs() {
		w(r)
		if cs := c.Companions[r]; len(cs) > 0 {
			w(cs[0])
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

// logSummary writes one line per push: counts only, never a secret, a
// provider error or a URL.
func (e *Engine) logSummary(candidates, distinct, calls int, out []secrets.Result) {
	status := map[finding.Verification]int{}
	reason := map[string]int{}
	for _, r := range out {
		status[r.Status]++
		reason[r.Reason]++
	}
	names := make([]string, 0, len(reason))
	for r := range reason {
		names = append(names, r)
	}
	sort.Strings(names)
	parts := make([]string, len(names))
	for i, r := range names {
		parts[i] = fmt.Sprintf("%s=%d", r, reason[r])
	}
	e.opt.Log.Info("credential verification",
		"candidates", candidates,
		"distinct", distinct,
		"calls", calls,
		"verified", status[finding.VerificationVerified],
		"unverified", status[finding.VerificationUnverified],
		"unknown", status[finding.VerificationUnknown],
		"reasons", strings.Join(parts, " "),
	)
}
