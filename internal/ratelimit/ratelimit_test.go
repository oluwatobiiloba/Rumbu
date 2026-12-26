package ratelimit

import (
	"net/netip"
	"testing"
	"time"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func newClock() *clock { return &clock{t: time.Unix(1_700_000_000, 0)} }

func TestLimiterBurstThenRefuse(t *testing.T) {
	c := newClock()
	l := New(Config{PerSecond: 1, Burst: 2, Clients: 10}, c.now)
	a := netip.MustParseAddr("192.0.2.1")
	for range 2 {
		if !l.Allow(a) {
			t.Fatal("burst refused")
		}
	}
	if l.Allow(a) {
		t.Fatal("third allowed")
	}
	if !l.Allow(netip.MustParseAddr("192.0.2.2")) {
		t.Fatal("other address shares the bucket")
	}
}

func TestLimiterRefill(t *testing.T) {
	c := newClock()
	l := New(Config{PerSecond: 50, Burst: 100, Clients: 10}, c.now)
	a := netip.MustParseAddr("192.0.2.1")
	for range 100 {
		if !l.Allow(a) {
			t.Fatal("burst refused")
		}
	}
	if l.Allow(a) {
		t.Fatal("empty bucket allowed")
	}
	c.t = c.t.Add(time.Second)
	n := 0
	for l.Allow(a) {
		n++
	}
	if n != 50 {
		t.Fatalf("refilled %d, want 50", n)
	}
}

func TestLimiterIPv6Slash64(t *testing.T) {
	c := newClock()
	l := New(Config{PerSecond: 1, Burst: 1, Clients: 10}, c.now)
	if !l.Allow(netip.MustParseAddr("2001:db8::1")) {
		t.Fatal("first refused")
	}
	if l.Allow(netip.MustParseAddr("2001:db8::2")) {
		t.Fatal("same /64 not shared")
	}
	if !l.Allow(netip.MustParseAddr("2001:db8:0:1::1")) {
		t.Fatal("other /64 shared")
	}
}

func TestLimiterUnmapsIPv4(t *testing.T) {
	c := newClock()
	l := New(Config{PerSecond: 1, Burst: 1, Clients: 10}, c.now)
	if !l.Allow(netip.MustParseAddr("192.0.2.1")) {
		t.Fatal("first refused")
	}
	if l.Allow(netip.MustParseAddr("::ffff:192.0.2.1")) {
		t.Fatal("mapped form has its own bucket")
	}
}

func TestLimiterZeroAddrIsABucket(t *testing.T) {
	c := newClock()
	l := New(Config{PerSecond: 1, Burst: 1, Clients: 10}, c.now)
	if !l.Allow(netip.Addr{}) || l.Allow(netip.Addr{}) {
		t.Fatal("zero address bucket")
	}
}

func TestLimiterBounded(t *testing.T) {
	c := newClock()
	l := New(Config{PerSecond: 1, Burst: 1, Clients: 2}, c.now)
	for _, s := range []string{"192.0.2.1", "192.0.2.2", "192.0.2.3"} {
		l.Allow(netip.MustParseAddr(s))
	}
	if l.Len() != 2 {
		t.Fatalf("len = %d", l.Len())
	}
}

func TestIDLimiter(t *testing.T) {
	c := newClock()
	l := NewID(Config{PerSecond: 1, Burst: 2, Clients: 2}, c.now)
	for i, want := range []bool{true, true, false} {
		if l.Allow("a") != want {
			t.Fatalf("use %d allowed = %v, want a burst of 2", i+1, !want)
		}
	}
	if !l.Allow("b") {
		t.Fatal("two IDs share a bucket")
	}
	c.t = c.t.Add(time.Second)
	if !l.Allow("a") || l.Allow("a") {
		t.Fatal("the bucket did not refill by one")
	}
	l.Allow("c")
	if l.Len() != 2 {
		t.Fatalf("len = %d", l.Len())
	}
}
