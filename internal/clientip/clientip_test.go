package clientip

import (
	"net/http"
	"net/netip"
	"testing"
)

func req(remote string, xff ...string) *http.Request {
	r := &http.Request{RemoteAddr: remote, Header: http.Header{}}
	for _, v := range xff {
		r.Header.Add("X-Forwarded-For", v)
	}
	return r
}

func trusted(t *testing.T, cidrs ...string) []netip.Prefix {
	t.Helper()
	var out []netip.Prefix
	for _, c := range cidrs {
		out = append(out, netip.MustParsePrefix(c))
	}
	return out
}

func addr(s string) netip.Addr { return netip.MustParseAddr(s) }

func TestClientIPUntrustedIgnoresHeader(t *testing.T) {
	r := New(trusted(t, "10.0.0.0/8"), "X-Forwarded-For")
	if got := r.Addr(req("192.0.2.9:1234", "1.1.1.1")); got != addr("192.0.2.9") {
		t.Fatalf("got %v", got)
	}
	var zero Resolver
	if got := zero.Addr(req("10.0.0.9:1", "1.1.1.1")); got != addr("10.0.0.9") {
		t.Fatalf("zero resolver got %v", got)
	}
}

func TestClientIPRightmostUntrusted(t *testing.T) {
	r := New(trusted(t, "10.0.0.0/8"), "X-Forwarded-For")
	if got := r.Addr(req("10.0.0.9:80", "1.1.1.1, 2.2.2.2, 10.0.0.5")); got != addr("2.2.2.2") {
		t.Fatalf("got %v", got)
	}
}

func TestClientIPMultipleLines(t *testing.T) {
	r := New(trusted(t, "10.0.0.0/8"), "x-forwarded-for")
	if got := r.Addr(req("10.0.0.9:80", "1.1.1.1", "2.2.2.2, 10.0.0.5", "10.0.0.6")); got != addr("2.2.2.2") {
		t.Fatalf("got %v", got)
	}
}

func TestClientIPAllTrustedFallsBack(t *testing.T) {
	r := New(trusted(t, "10.0.0.0/8"), "X-Forwarded-For")
	if got := r.Addr(req("10.0.0.9:80", "10.0.0.1, 10.0.0.2")); got != addr("10.0.0.9") {
		t.Fatalf("got %v", got)
	}
	if got := r.Addr(req("10.0.0.9:80")); got != addr("10.0.0.9") {
		t.Fatalf("no header: got %v", got)
	}
}

func TestClientIPMalformedFallsBack(t *testing.T) {
	r := New(trusted(t, "10.0.0.0/8"), "X-Forwarded-For")
	for _, h := range []string{"unknown", "1.1.1.1, bogus", "1.1.1.1,, 10.0.0.1", "bogus, 10.0.0.1"} {
		if got := r.Addr(req("10.0.0.9:80", h)); got != addr("10.0.0.9") {
			t.Fatalf("%q: got %v", h, got)
		}
	}
}

func TestClientIPWithPort(t *testing.T) {
	r := New(trusted(t, "10.0.0.0/8"), "X-Forwarded-For")
	if got := r.Addr(req("10.0.0.9:80", "[2001:db8::1]:443")); got != addr("2001:db8::1") {
		t.Fatalf("got %v", got)
	}
	if got := r.Addr(req("10.0.0.9:80", "1.2.3.4:80")); got != addr("1.2.3.4") {
		t.Fatalf("got %v", got)
	}
	if got := r.Addr(req("10.0.0.9:80", "2001:db8::2")); got != addr("2001:db8::2") {
		t.Fatalf("bare v6: got %v", got)
	}
}

func TestClientIPUnmaps(t *testing.T) {
	r := New(trusted(t, "10.0.0.0/8"), "X-Forwarded-For")
	if got := r.Addr(req("[::ffff:10.0.0.9]:80", "::ffff:1.2.3.4")); got != addr("1.2.3.4") {
		t.Fatalf("got %v", got)
	}
	if got := r.Addr(req("[::ffff:192.0.2.7]:80")); got != addr("192.0.2.7") {
		t.Fatalf("got %v", got)
	}
}

func TestClientIPBadRemote(t *testing.T) {
	r := New(trusted(t, "10.0.0.0/8"), "X-Forwarded-For")
	if got := r.Addr(req("garbage", "1.1.1.1")); got.IsValid() {
		t.Fatalf("got %v", got)
	}
}

func TestClientIPZonedEntryIsMalformed(t *testing.T) {
	r := New(trusted(t, "10.0.0.0/8"), "X-Forwarded-For")
	for _, v := range []string{"fe80::1%a", "[fe80::1%a]:443", "1.1.1.1, fe80::1%eth0"} {
		if got := r.Addr(req("10.0.0.9:1", v)); got != addr("10.0.0.9") {
			t.Errorf("%q: got %v, want the socket address", v, got)
		}
	}
}
