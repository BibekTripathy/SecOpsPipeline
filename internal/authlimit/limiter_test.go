package authlimit

import (
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newClock() *fakeClock { return &fakeClock{t: time.Unix(1_700_000_000, 0)} }
func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}
func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func baseCfg() Config {
	return Config{
		FreeAttempts: 5,
		BaseDelay:    time.Second,
		MaxDelay:     16 * time.Second,
		ForgetAfter:  time.Hour,
		MaxTracked:   1000,
	}
}

func newLimiter(t *testing.T, cfg Config) (*Limiter, *fakeClock) {
	t.Helper()
	c := newClock()
	l, err := New(cfg, WithClock(c.now))
	if err != nil {
		t.Fatal(err)
	}
	return l, c
}

func TestValidate(t *testing.T) {
	if err := baseCfg().Validate(); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	tests := []struct {
		field string
		mod   func(*Config)
	}{
		{"free_attempts", func(c *Config) { c.FreeAttempts = 0 }},
		{"base_delay", func(c *Config) { c.BaseDelay = 0 }},
		{"max_delay", func(c *Config) { c.MaxDelay = c.BaseDelay - 1 }},
		{"forget_after", func(c *Config) { c.ForgetAfter = c.MaxDelay - 1 }},
		{"max_tracked_ips", func(c *Config) { c.MaxTracked = 0 }},
		{"global_failures_per_minute", func(c *Config) { c.GlobalPerMinute = -1 }},
	}
	for _, tt := range tests {
		t.Run(tt.field, func(t *testing.T) {
			c := baseCfg()
			tt.mod(&c)
			err := c.Validate()
			if err == nil || !strings.Contains(err.Error(), tt.field) {
				t.Fatalf("want error naming %q, got %v", tt.field, err)
			}
			if _, err := New(c); err == nil {
				t.Fatal("New accepted invalid config")
			}
		})
	}
}

func TestBackoffSequence(t *testing.T) {
	l, clk := newLimiter(t, baseCfg())
	want := []time.Duration{0, 0, 0, 0, time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second,
		16 * time.Second, 16 * time.Second, 16 * time.Second}
	for i, w := range want {
		d := l.Attempt("k")
		if !d.Allowed || d.LockoutOnFailure != w {
			t.Fatalf("attempt %d: %+v, want lockout %s", i+1, d, w)
		}
		if w == 0 {
			continue
		}
		clk.advance(w / 4)
		r := l.Attempt("k")
		if r.Allowed || r.Scope != "ip" || r.RetryAfter != w-w/4 {
			t.Fatalf("attempt %d follow-up: %+v, want ip refusal retry %s", i+1, r, w-w/4)
		}
		clk.advance(w - w/4)
	}
}

func TestRetryAfterSeconds(t *testing.T) {
	tests := []struct {
		d    time.Duration
		want int
	}{
		{0, 1}, {time.Millisecond, 1}, {time.Second, 1}, {1001 * time.Millisecond, 2}, {2500 * time.Millisecond, 3},
	}
	for _, tt := range tests {
		if got := (Decision{RetryAfter: tt.d}).RetryAfterSeconds(); got != tt.want {
			t.Errorf("RetryAfterSeconds(%s) = %d, want %d", tt.d, got, tt.want)
		}
	}
}

func TestLockoutOverflowGuard(t *testing.T) {
	cfg := baseCfg()
	cfg.MaxDelay = time.Duration(1<<62 - 1)
	cfg.ForgetAfter = cfg.MaxDelay
	l, _ := newLimiter(t, cfg)
	if got := l.lockout(100000); got != cfg.MaxDelay {
		t.Fatalf("lockout = %s, want MaxDelay", got)
	}
	if got := l.lockout(cfg.FreeAttempts); got != cfg.BaseDelay {
		t.Fatalf("lockout = %s, want BaseDelay", got)
	}
}

func lockKey(l *Limiter, clk *fakeClock, key string, n int) {
	for i := 0; i < n; i++ {
		l.Attempt(key)
		clk.advance(20 * time.Second) // longer than MaxDelay: never refused
	}
}

func TestKeysIndependent(t *testing.T) {
	l, _ := newLimiter(t, baseCfg())
	for i := 0; i < 5; i++ {
		l.Attempt("a")
	}
	if d := l.Attempt("a"); d.Allowed {
		t.Fatal("a should be locked")
	}
	if d := l.Attempt("b"); !d.Allowed || d.LockoutOnFailure != 0 {
		t.Fatalf("b affected by a: %+v", d)
	}
}

func TestRefund(t *testing.T) {
	t.Run("keeps history", func(t *testing.T) {
		l, clk := newLimiter(t, baseCfg())
		for i := 0; i < 5; i++ {
			l.Attempt("k")
		}
		if d := l.Attempt("k"); d.Allowed {
			t.Fatal("expected lockout after 5 failures")
		}
		clk.advance(time.Second)
		d := l.Attempt("k") // 6th charge
		if !d.Allowed || d.LockoutOnFailure != 2*time.Second {
			t.Fatalf("6th: %+v", d)
		}
		l.Succeeded("k") // refunds only itself: k back to 5
		clk.advance(time.Second)
		d = l.Attempt("k")
		if !d.Allowed || d.LockoutOnFailure != 2*time.Second {
			t.Fatalf("after refund the next failure should give 2s, got %+v", d)
		}
	})
	t.Run("lone success", func(t *testing.T) {
		l, _ := newLimiter(t, baseCfg())
		l.Attempt("k")
		l.Succeeded("k")
		if l.Len() != 0 {
			t.Fatalf("Len = %d, want 0", l.Len())
		}
		if d := l.Attempt("k"); !d.Allowed || d.LockoutOnFailure != 0 {
			t.Fatalf("%+v", d)
		}
	})
	t.Run("never below zero", func(t *testing.T) {
		l, _ := newLimiter(t, baseCfg())
		for i := 0; i < 10; i++ {
			l.Succeeded("k")
		}
		for i := 0; i < 4; i++ {
			if d := l.Attempt("k"); !d.Allowed || d.LockoutOnFailure != 0 {
				t.Fatalf("attempt %d: %+v", i, d)
			}
		}
		if d := l.Attempt("k"); d.LockoutOnFailure != time.Second {
			t.Fatalf("5th failure should lock for 1s, got %+v", d)
		}
	})
}

func TestGlobalCap(t *testing.T) {
	cfg := baseCfg()
	cfg.GlobalPerMinute = 6
	t.Run("trip once and refill", func(t *testing.T) {
		l, clk := newLimiter(t, cfg)
		for i := 0; i < 6; i++ {
			if d := l.Attempt("k" + strconv.Itoa(i)); !d.Allowed {
				t.Fatalf("attempt %d refused: %+v", i, d)
			}
		}
		d := l.Attempt("new1")
		if d.Allowed || d.Scope != "global" || !d.GlobalTripped || d.RetryAfter != 10*time.Second {
			t.Fatalf("first refusal: %+v", d)
		}
		if d = l.Attempt("new2"); d.Allowed || d.Scope != "global" || d.GlobalTripped {
			t.Fatalf("second refusal: %+v", d)
		}
		if l.Len() != 6 {
			t.Fatalf("refused attempts must not be charged, Len=%d", l.Len())
		}
		clk.advance(10 * time.Second)
		if d = l.Attempt("new3"); !d.Allowed {
			t.Fatalf("token should have refilled: %+v", d)
		}
		if d = l.Attempt("new4"); d.Allowed || !d.GlobalTripped {
			t.Fatalf("a new trip should be reported: %+v", d)
		}
	})
	t.Run("ip refusal costs no token", func(t *testing.T) {
		l, _ := newLimiter(t, cfg)
		for i := 0; i < 5; i++ {
			l.Attempt("a")
		}
		for i := 0; i < 20; i++ {
			if d := l.Attempt("a"); d.Scope != "ip" {
				t.Fatalf("%+v", d)
			}
		}
		if d := l.Attempt("b"); !d.Allowed {
			t.Fatalf("one token should remain: %+v", d)
		}
		if d := l.Attempt("c"); d.Allowed {
			t.Fatal("bucket should now be empty")
		}
	})
	t.Run("success returns token", func(t *testing.T) {
		l, _ := newLimiter(t, cfg)
		for i := 0; i < 6; i++ {
			l.Attempt("k" + strconv.Itoa(i))
		}
		l.Succeeded("k0")
		if d := l.Attempt("x"); !d.Allowed {
			t.Fatalf("refund should restore exactly one token: %+v", d)
		}
		if d := l.Attempt("y"); d.Allowed || d.Scope != "global" {
			t.Fatalf("only one token should have been returned: %+v", d)
		}
	})
	t.Run("refund capped at capacity", func(t *testing.T) {
		l, _ := newLimiter(t, cfg)
		for i := 0; i < 5; i++ {
			l.Succeeded("never" + strconv.Itoa(i))
		}
		n := 0
		for i := 0; i < 20; i++ {
			if l.Attempt("y" + strconv.Itoa(i)).Allowed {
				n++
			}
		}
		if n != 6 {
			t.Fatalf("allowed %d, want capacity 6", n)
		}
	})
	t.Run("zero disables", func(t *testing.T) {
		c := baseCfg()
		c.GlobalPerMinute = 0
		c.MaxTracked = 100
		l, _ := newLimiter(t, c)
		for i := 0; i < 10000; i++ {
			if d := l.Attempt("k" + strconv.Itoa(i)); !d.Allowed {
				t.Fatalf("refused at %d: %+v", i, d)
			}
		}
	})
}

func TestExpiry(t *testing.T) {
	l, clk := newLimiter(t, baseCfg())
	for i := 0; i < 5; i++ {
		l.Attempt("k")
	}
	clk.advance(baseCfg().ForgetAfter)
	if d := l.Attempt("k"); !d.Allowed || d.LockoutOnFailure != 0 {
		t.Fatalf("key should start fresh: %+v", d)
	}
	// Expired entries are also dropped when other keys arrive.
	l2, clk2 := newLimiter(t, baseCfg())
	l2.Attempt("old")
	clk2.advance(baseCfg().ForgetAfter)
	l2.Attempt("new")
	if l2.Len() != 1 {
		t.Fatalf("Len = %d, want 1", l2.Len())
	}
}

func TestMemoryBound(t *testing.T) {
	cfg := baseCfg()
	cfg.MaxTracked = 1000
	cfg.GlobalPerMinute = 0
	l, _ := newLimiter(t, cfg)
	start := time.Now()
	for i := 0; i < 1_000_000; i++ {
		l.Attempt(strconv.Itoa(i))
		if i%97 == 0 && l.Len() > 1000 {
			t.Fatalf("Len = %d at %d", l.Len(), i)
		}
	}
	if l.Len() > 1000 {
		t.Fatalf("Len = %d", l.Len())
	}
	if el := time.Since(start); el > 20*time.Second {
		t.Fatalf("too slow: %s", el)
	}
}

func TestKey(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"192.0.2.1", "192.0.2.1"},
		{"::ffff:192.0.2.1", "192.0.2.1"},
		{"2001:db8:1:2:aaaa::1", "2001:db8:1:2::/64"},
		{"2001:db8:1:2:bbbb::ffff", "2001:db8:1:2::/64"},
		{"2001:db8:1:3::1", "2001:db8:1:3::/64"},
	}
	for _, tt := range tests {
		if got := Key(netip.MustParseAddr(tt.in)); got != tt.want {
			t.Errorf("Key(%s) = %q, want %q", tt.in, got, tt.want)
		}
	}
	if Key(netip.MustParseAddr("2001:db8:1:2::1")) == Key(netip.MustParseAddr("2001:db8:1:3::1")) {
		t.Error("different /64s must differ")
	}
	if got := Key(netip.Addr{}); got != "unknown" {
		t.Errorf("invalid addr key = %q", got)
	}
}

func TestConcurrentSameKeyExactlyFree(t *testing.T) {
	l, _ := newLimiter(t, baseCfg())
	var wg sync.WaitGroup
	var mu sync.Mutex
	allowed := 0
	start := make(chan struct{})
	for i := 0; i < 200; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if l.Attempt("same").Allowed {
				mu.Lock()
				allowed++
				mu.Unlock()
			}
		}()
	}
	close(start)
	wg.Wait()
	if allowed != 5 {
		t.Fatalf("allowed %d, want exactly 5", allowed)
	}
}

func TestConcurrentMixed(t *testing.T) {
	cfg := baseCfg()
	cfg.MaxTracked = 50
	cfg.GlobalPerMinute = 500
	cfg.ForgetAfter = time.Minute
	cfg.MaxDelay = 2 * time.Second
	l, clk := newLimiter(t, cfg)
	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 2000; i++ {
				key := strconv.Itoa((g*7 + i) % 120)
				if d := l.Attempt(key); d.Allowed && i%3 == 0 {
					l.Succeeded(key)
				}
				if i%50 == 0 {
					clk.advance(time.Second)
				}
				_ = l.Len()
			}
		}(g)
	}
	wg.Wait()
	if l.Len() > 50 {
		t.Fatalf("Len = %d", l.Len())
	}
}
