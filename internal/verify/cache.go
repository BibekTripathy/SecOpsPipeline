package verify

import (
	"container/list"
	"sync"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/finding"
)

// cache remembers definitive answers (verified or unverified) in memory. It
// is keyed by a SHA-256 hash, so the secret is never stored, and holds only
// the status and reason. Unknown is never cached: it is not an answer, and a
// transient outage must not be remembered for an hour. Entries are bounded
// and expire after the TTL; when full the oldest entry goes first.
type cache struct {
	mu   sync.Mutex
	ttl  time.Duration
	max  int
	now  func() time.Time
	byID map[string]*list.Element
	ord  *list.List // front = oldest
}

type cacheEntry struct {
	key     string
	status  finding.Verification
	reason  string
	expires time.Time
}

func newCache(max int, ttl time.Duration, now func() time.Time) *cache {
	return &cache{ttl: ttl, max: max, now: now, byID: map[string]*list.Element{}, ord: list.New()}
}

func (c *cache) get(key string) (finding.Verification, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	el, ok := c.byID[key]
	if !ok {
		return "", false
	}
	e := el.Value.(*cacheEntry)
	if !c.now().Before(e.expires) {
		c.remove(el)
		return "", false
	}
	return e.status, true
}

func (c *cache) put(key string, status finding.Verification, reason string) {
	if status != finding.VerificationVerified && status != finding.VerificationUnverified {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.byID[key]; ok {
		c.remove(el)
	}
	for c.ord.Len() >= c.max {
		c.remove(c.ord.Front())
	}
	c.byID[key] = c.ord.PushBack(&cacheEntry{key: key, status: status, reason: reason, expires: c.now().Add(c.ttl)})
}

func (c *cache) remove(el *list.Element) {
	delete(c.byID, el.Value.(*cacheEntry).key)
	c.ord.Remove(el)
}

func (c *cache) len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ord.Len()
}
