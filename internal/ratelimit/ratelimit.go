// Package ratelimit is a per-client token-bucket limiter whose memory is
// bounded: buckets live in an LRU cache, so the least recently seen clients
// are forgotten first.
package ratelimit

import (
	"net/netip"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"github.com/oluwatobiiloba/rumbu/internal/lru"
)

// Config sets the limiter. PerSecond is the refill rate of one bucket, Burst
// its size, and Clients how many buckets are kept.
type Config struct {
	PerSecond      float64
	Burst, Clients int
}

// Limiter limits requests per client address.
type Limiter struct {
	cfg     Config
	now     func() time.Time
	mu      sync.Mutex // makes get-or-create atomic
	buckets *lru.Cache[netip.Addr, *rate.Limiter]
}

// New returns a limiter that reads time from now.
func New(c Config, now func() time.Time) *Limiter {
	return &Limiter{cfg: c, now: now, buckets: lru.New[netip.Addr, *rate.Limiter](c.Clients)}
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
func (l *Limiter) Allow(a netip.Addr) bool {
	k := bucketKey(a)
	l.mu.Lock()
	b, ok := l.buckets.Get(k)
	if !ok {
		b = rate.NewLimiter(rate.Limit(l.cfg.PerSecond), l.cfg.Burst)
		l.buckets.Add(k, b)
	}
	l.mu.Unlock()
	return b.AllowN(l.now(), 1)
}

// Len returns the number of buckets held.
func (l *Limiter) Len() int { return l.buckets.Len() }
