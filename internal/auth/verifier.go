package auth

import (
	"crypto/subtle"
	"fmt"
	"strings"

	"github.com/oluwatobiiloba/rumbu/internal/key"
)

// ctCompare is the constant-time comparison; tests swap it to count calls.
var ctCompare = subtle.ConstantTimeCompare

// Entry is one configured API key.
type Entry struct {
	ID       string
	Hash     [32]byte
	Scopes   []Scope
	Prefixes []string
	All      bool
}

// Principal is an authenticated caller.
type Principal struct {
	KeyID    string
	scopes   []Scope
	prefixes []string
	all      bool
}

// Has reports whether the principal holds scope s.
func (p Principal) Has(s Scope) bool {
	for _, have := range p.scopes {
		if have == s {
			return true
		}
	}
	return false
}

// AllowsKey reports whether the principal may act on object key k.
func (p Principal) AllowsKey(k key.Key) bool {
	if p.all {
		return true
	}
	for _, pre := range p.prefixes {
		if key.HasPrefix(k, pre) {
			return true
		}
	}
	return false
}

// Verifier checks presented API keys against the configured entries.
type Verifier struct {
	entries map[string]Entry
	dummy   [32]byte
}

// NewVerifier builds a Verifier, refusing a duplicate id.
func NewVerifier(entries []Entry) (*Verifier, error) {
	m := make(map[string]Entry, len(entries))
	for _, e := range entries {
		if _, dup := m[e.ID]; dup {
			return nil, fmt.Errorf("auth: duplicate API key id %q", e.ID)
		}
		m[e.ID] = e
	}
	return &Verifier{entries: m}, nil
}

// Verify checks an Authorization header value. keyID is set whenever the key
// shape parsed, even if verification fails. An unknown id costs the same hash
// and comparison as a wrong secret.
func (v *Verifier) Verify(authorization string) (p Principal, keyID string, ok bool) {
	const scheme = "Bearer "
	if len(authorization) < len(scheme) || !strings.EqualFold(authorization[:len(scheme)], scheme) {
		return Principal{}, "", false
	}
	id, secret, shaped := parseKeyShape(authorization[len(scheme):])
	if !shaped {
		return Principal{}, "", false
	}
	got := sum256([]byte(secret))
	e, found := v.entries[id]
	want := v.dummy
	if found {
		want = e.Hash
	}
	match := ctCompare(got[:], want[:]) == 1
	if !found || !match {
		return Principal{}, id, false
	}
	return Principal{KeyID: id, scopes: e.Scopes, prefixes: e.Prefixes, all: e.All}, id, true
}
