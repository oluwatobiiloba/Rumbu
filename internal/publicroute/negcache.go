package publicroute

import (
	"time"

	"github.com/oluwatobiiloba/rumbufs/internal/key"
	"github.com/oluwatobiiloba/rumbufs/internal/lru"
)

// negCache remembers, for a short time, keys the route answered 404 for: a
// missing object, or one that is not effectively public (C14). It is keyed by
// the key's HMAC ref, so no raw key is held, and it never holds an error. A
// nil negCache, or one with a zero TTL, caches nothing.
type negCache struct {
	ttl   time.Duration
	now   func() time.Time
	onHit func()
	c     *lru.Cache[string, time.Time]
}

func newNegCache(ttl time.Duration, entries int, now func() time.Time, onHit func()) *negCache {
	if ttl <= 0 {
		return nil
	}
	return &negCache{ttl: ttl, now: now, onHit: onHit, c: lru.New[string, time.Time](entries)}
}

// hit reports whether ref is cached and still fresh, and counts the hit.
func (n *negCache) hit(ref string) bool {
	if n == nil || !key.HasSecret() {
		return false
	}
	exp, ok := n.c.Get(ref)
	if !ok {
		return false
	}
	if !n.now().Before(exp) {
		n.c.Remove(ref)
		return false
	}
	if n.onHit != nil {
		n.onHit()
	}
	return true
}

func (n *negCache) add(ref string) {
	// Without a secret every ref is the same constant: one entry would hide
	// every object.
	if n == nil || !key.HasSecret() {
		return
	}
	n.c.Add(ref, n.now().Add(n.ttl))
}

func (n *negCache) forget(ref string) {
	if n == nil {
		return
	}
	n.c.Remove(ref)
}
