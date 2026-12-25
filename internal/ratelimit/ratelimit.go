// Package ratelimit holds token-bucket limiters, per client address and per ID,
// whose memory is bounded: buckets live in an LRU cache, so the least recently
// seen clients are forgotten first.
package ratelimit

import (
	"net/netip"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"github.com/oluwatobiiloba/rumbufs/internal/lru"
)

// Config sets the limiter. PerSecond is the refill rate of one bucket, Burst
// its size, and Clients how many buckets are kept.
type Config struct {
	PerSecond      float64
	Burst, Clients int
}

// buckets is a limiter over any kind of key.
type buckets[K comparable] struct {
	cfg  Config
	now  func() time.Time
	mu   sync.Mutex // makes get-or-create atomic
	held *lru.Cache[K, *rate.Limiter]
}

func newBuckets[K comparable](c Config, now func() time.Time) *buckets[K] {
	return &buckets[K]{cfg: c, now: now, held: lru.New[K, *rate.Limiter](c.Clients)}
}

func (l *buckets[K]) allow(k K) bool {
	l.mu.Lock()
	b, ok := l.held.Get(k)
	if !ok {
		b = rate.NewLimiter(rate.Limit(l.cfg.PerSecond), l.cfg.Burst)
		l.held.Add(k, b)
	}
	l.mu.Unlock()
	return b.AllowN(l.now(), 1)
}

// Limiter limits requests per client address.
type Limiter struct{ b *buckets[netip.Addr] }

// New returns a limiter that reads time from now.
func New(c Config, now func() time.Time) *Limiter {
	return &Limiter{newBuckets[netip.Addr](c, now)}
}

// bucketKey is the address itself for IPv4 (after unmapping) and the /64
// prefix for IPv6. The zero address is its own bucket.
func bucketKey(a netip.Addr) netip.Addr {
	a = a.Unmap()
	if a.Is6() {
		if p, err := a.Prefix(64); err == nil {
			return p.Addr()
		}
	}
	return a
}

// Allow reports whether a request from a may proceed, and spends a token if so.
func (l *Limiter) Allow(a netip.Addr) bool { return l.b.allow(bucketKey(a)) }

// Len returns the number of buckets held.
func (l *Limiter) Len() int { return l.b.held.Len() }

// IDLimiter limits requests per ID, such as a token's. Config.Clients is then
// how many IDs are kept.
type IDLimiter struct{ b *buckets[string] }

// NewID returns an IDLimiter that reads time from now.
func NewID(c Config, now func() time.Time) *IDLimiter {
	return &IDLimiter{newBuckets[string](c, now)}
}

// Allow reports whether a request with id may proceed, and spends a token if so.
func (l *IDLimiter) Allow(id string) bool { return l.b.allow(id) }

// Len returns the number of buckets held.
func (l *IDLimiter) Len() int { return l.b.held.Len() }
