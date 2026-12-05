// Package authlimit limits FAILED credential checks (dashboard login, git
// Basic auth) per client key with exponential backoff, plus a global cap on
// failures per minute, while keeping memory bounded even when an attacker
// rotates source addresses.
//
// The package imports only the standard library so any other package,
// including config, can use Config.Validate without an import cycle.
//
// Pre-charge model: Attempt counts the attempt as a failure BEFORE the caller
// looks at the credential, under the mutex, so N concurrent requests cannot
// all pass before any failure is recorded. The caller calls Succeeded only
// when the credential turned out to be valid, which refunds that one charge.
//
// Memory: tracked keys live in an LRU ordered by last charge. Entries expire
// ForgetAfter after their last charge (never while locked out, because
// ForgetAfter >= MaxDelay) and at most MaxTracked are kept. When the table is
// full the least recently charged key is evicted and, if seen again, starts
// fresh. That is deliberate: the global cap bounds what an attacker gains by
// rotating keys to get evicted. No background goroutine is used; cleanup
// happens inside Attempt and is amortised O(1).
package authlimit

import (
	"container/list"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"sync"
	"time"
)

// Config holds the limiter settings. The YAML names appear in Validate errors.
type Config struct {
	FreeAttempts    int           // failures per key before backoff starts; >= 1
	BaseDelay       time.Duration // first lockout; > 0
	MaxDelay        time.Duration // cap on one lockout; >= BaseDelay
	ForgetAfter     time.Duration // idle time after which a key starts fresh; >= MaxDelay
	MaxTracked      int           // hard cap on tracked keys; >= 1
	GlobalPerMinute int           // failures per minute across all keys; 0 disables; >= 0
}

// Validate reports the first invalid field, named in snake_case as in YAML.
func (c Config) Validate() error {
	switch {
	case c.FreeAttempts < 1:
		return fmt.Errorf("free_attempts must be >= 1, got %d", c.FreeAttempts)
	case c.BaseDelay <= 0:
		return fmt.Errorf("base_delay must be > 0, got %s", c.BaseDelay)
	case c.MaxDelay < c.BaseDelay:
		return fmt.Errorf("max_delay (%s) must be >= base_delay (%s)", c.MaxDelay, c.BaseDelay)
	case c.ForgetAfter < c.MaxDelay:
		return fmt.Errorf("forget_after (%s) must be >= max_delay (%s)", c.ForgetAfter, c.MaxDelay)
	case c.MaxTracked < 1:
		return fmt.Errorf("max_tracked_ips must be >= 1, got %d", c.MaxTracked)
	case c.GlobalPerMinute < 0:
		return fmt.Errorf("global_failures_per_minute must be >= 0, got %d", c.GlobalPerMinute)
	}
	return nil
}

// Option customises a Limiter.
type Option func(*Limiter)

// WithClock replaces time.Now, for tests.
func WithClock(now func() time.Time) Option {
	return func(l *Limiter) {
		if now != nil {
			l.now = now
		}
	}
}

// Key derives the limiter key for a client address. IPv4 (and IPv4-mapped
// IPv6) is keyed by the address, IPv6 by its /64 prefix so a single host
// cannot rotate through its own prefix, and an invalid address is "unknown".
func Key(addr netip.Addr) string {
	if !addr.IsValid() {
		return "unknown"
	}
	addr = addr.Unmap().WithZone("")
	if addr.Is4() {
		return addr.String()
	}
	p, err := addr.Prefix(64)
	if err != nil {
		return "unknown"
	}
	return p.String()
}

// Decision is the result of Attempt.
type Decision struct {
	Allowed bool
	// Scope is "" when allowed, "ip" when this key is locked out, "global"
	// when refused by the global cap.
	Scope string
	// RetryAfter is how long until an attempt could be allowed (refusals only).
	RetryAfter time.Duration
	// LockoutOnFailure (allowed only) is the lockout the key enters if the
	// attempt is not followed by Succeeded; 0 if none.
	LockoutOnFailure time.Duration
	// GlobalTripped is true only on the refusal that first trips the global cap.
	GlobalTripped bool
}

// RetryAfterSeconds is RetryAfter rounded up to whole seconds, at least 1,
// suitable for a Retry-After header.
func (d Decision) RetryAfterSeconds() int {
	s := int(math.Ceil(d.RetryAfter.Seconds()))
	if s < 1 {
		return 1
	}
	return s
}

type entry struct {
	key  string
	k    int       // charged attempts
	last time.Time // time of the last charge
}

// Limiter is safe for concurrent use.
type Limiter struct {
	cfg Config
	now func() time.Time

	mu      sync.Mutex
	entries map[string]*list.Element // value: *entry
	lru     *list.List               // front = most recently charged

	tokens     float64
	lastRefill time.Time
	tripped    bool
}

// New validates cfg and returns a Limiter.
func New(cfg Config, opts ...Option) (*Limiter, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	l := &Limiter{
		cfg:     cfg,
		now:     time.Now,
		entries: make(map[string]*list.Element),
		lru:     list.New(),
	}
	for _, o := range opts {
		o(l)
	}
	if l.now == nil {
		return nil, errors.New("authlimit: nil clock")
	}
	l.tokens = float64(cfg.GlobalPerMinute)
	l.lastRefill = l.now()
	return l, nil
}

// lockout is the lockout after k failures.
func (l *Limiter) lockout(k int) time.Duration {
	if k < l.cfg.FreeAttempts {
		return 0
	}
	d := l.cfg.BaseDelay
	for i := k - l.cfg.FreeAttempts; i > 0; i-- {
		if d >= l.cfg.MaxDelay || d > l.cfg.MaxDelay/2 {
			return l.cfg.MaxDelay
		}
		d *= 2
	}
	if d > l.cfg.MaxDelay {
		return l.cfg.MaxDelay
	}
	return d
}

// refill tops the global bucket up to now. Caller holds mu.
func (l *Limiter) refill(now time.Time) {
	capacity := float64(l.cfg.GlobalPerMinute)
	if el := now.Sub(l.lastRefill); el > 0 {
		l.tokens = math.Min(capacity, l.tokens+el.Seconds()*capacity/60)
		l.lastRefill = now
	}
}

// Attempt checks and charges one attempt for key, atomically.
func (l *Limiter) Attempt(key string) Decision {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()

	var e *entry
	el, ok := l.entries[key]
	if ok {
		e = el.Value.(*entry)
		if !now.Before(e.last.Add(l.cfg.ForgetAfter)) {
			e.k = 0 // expired: starts fresh
		} else if until := e.last.Add(l.lockout(e.k)); now.Before(until) {
			return Decision{Scope: "ip", RetryAfter: until.Sub(now)}
		}
	}

	if l.cfg.GlobalPerMinute > 0 {
		l.refill(now)
		if l.tokens < 1 {
			trip := !l.tripped
			l.tripped = true
			wait := time.Duration((1 - l.tokens) * 60 / float64(l.cfg.GlobalPerMinute) * float64(time.Second))
			return Decision{Scope: "global", RetryAfter: wait, GlobalTripped: trip}
		}
		l.tripped = false
		l.tokens--
	}

	if ok {
		l.lru.MoveToFront(el)
	} else {
		l.makeRoom(now)
		e = &entry{key: key}
		l.entries[key] = l.lru.PushFront(e)
	}
	e.k++
	e.last = now
	return Decision{Allowed: true, LockoutOnFailure: l.lockout(e.k)}
}

// makeRoom drops expired entries from the LRU tail, then evicts the least
// recently charged entry if the table is still full. Caller holds mu.
func (l *Limiter) makeRoom(now time.Time) {
	for el := l.lru.Back(); el != nil; el = l.lru.Back() {
		e := el.Value.(*entry)
		if now.Before(e.last.Add(l.cfg.ForgetAfter)) {
			break
		}
		l.remove(el)
	}
	for len(l.entries) >= l.cfg.MaxTracked {
		l.remove(l.lru.Back())
	}
}

func (l *Limiter) remove(el *list.Element) {
	l.lru.Remove(el)
	delete(l.entries, el.Value.(*entry).key)
}

// Succeeded refunds the charge of one attempt whose credential was valid. It
// does not wipe earlier failures, so a valid credential cannot be used to
// reset the backoff between guesses.
func (l *Limiter) Succeeded(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if el, ok := l.entries[key]; ok {
		e := el.Value.(*entry)
		if e.k > 0 {
			e.k--
		}
		if e.k == 0 {
			l.remove(el)
		}
	}
	if l.cfg.GlobalPerMinute > 0 {
		l.refill(l.now())
		l.tokens = math.Min(float64(l.cfg.GlobalPerMinute), l.tokens+1)
	}
}

// Len returns the number of tracked keys.
func (l *Limiter) Len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.entries)
}
