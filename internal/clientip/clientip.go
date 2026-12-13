// Package clientip resolves the client address of a request. The forwarding
// header is read only when the socket peer is a trusted proxy (C15).
package clientip

import (
	"net/http"
	"net/netip"
	"strings"
)

// Resolver finds the client address. The zero value trusts no proxy: it
// returns the socket address and never reads a header.
type Resolver struct {
	trusted []netip.Prefix
	header  string
}

// New returns a resolver that reads header when the peer is in trusted.
func New(trusted []netip.Prefix, header string) Resolver {
	return Resolver{trusted: trusted, header: http.CanonicalHeaderKey(header)}
}

func (r Resolver) isTrusted(a netip.Addr) bool {
	for _, p := range r.trusted {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// Addr returns the client address, unmapped. If RemoteAddr does not parse it
// returns the zero Addr.
//
// When the peer is trusted, every line of the header is read, split on
// commas, and walked from the right, skipping trusted entries; the first
// untrusted entry (with or without a port) is the client. If none qualifies
// or an entry does not parse, the socket address is used.
func (r Resolver) Addr(req *http.Request) netip.Addr {
	ap, err := netip.ParseAddrPort(req.RemoteAddr)
	if err != nil {
		return netip.Addr{}
	}
	peer := ap.Addr().Unmap()
	if len(r.trusted) == 0 || r.header == "" || !r.isTrusted(peer) {
		return peer
	}
	var entries []string
	for _, line := range req.Header.Values(r.header) {
		for _, e := range strings.Split(line, ",") {
			entries = append(entries, strings.TrimSpace(e))
		}
	}
	for i := len(entries) - 1; i >= 0; i-- {
		a, ok := parseEntry(entries[i])
		if !ok {
			return peer
		}
		if !r.isTrusted(a) {
			return a
		}
	}
	return peer
}

// parseEntry reads an address with or without a port. A zoned IPv6 address
// (fe80::1%a) is malformed: a client could mint one identity per zone name.
func parseEntry(s string) (netip.Addr, bool) {
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().Unmap(), ap.Addr().Zone() == ""
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Unmap(), a.Zone() == ""
	}
	return netip.Addr{}, false
}
