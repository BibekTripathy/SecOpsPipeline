package verify

import (
	"sync"
	"time"
)

// limiter is a token bucket shared by every provider and every push, so a
// push full of planted credentials cannot turn the gateway into a
// credential-stuffing client. take never blocks: no token means the caller
// reports Unknown/rate_limited instead of holding up a push.
type limiter struct {
	mu     sync.Mutex
	rate   float64 // tokens per second
	burst  float64
	tokens float64
	last   time.Time
	now    func() time.Time
}

func newLimiter(rate float64, burst int, now func() time.Time) *limiter {
	return &limiter{rate: rate, burst: float64(burst), tokens: float64(burst), last: now(), now: now}
}

func (l *limiter) take() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	t := l.now()
	if d := t.Sub(l.last); d > 0 {
		l.tokens += d.Seconds() * l.rate
		if l.tokens > l.burst {
			l.tokens = l.burst
		}
		l.last = t
	}
	if l.tokens < 1 {
		return false
	}
	l.tokens--
	return true
}
