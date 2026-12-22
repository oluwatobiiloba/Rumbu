package key

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"log/slog"
	"sync/atomic"
)

var secret atomic.Pointer[[]byte]

// Init sets the HMAC secret used by Sum. It is safe to call more than once;
// a later call replaces the secret.
func Init(s []byte) {
	c := append([]byte(nil), s...)
	secret.Store(&c)
}

// HasSecret reports whether Init has stored a non-empty secret. Until then
// every Sum is the same constant, so nothing may be keyed by it.
func HasSecret() bool {
	p := secret.Load()
	return p != nil && len(*p) > 0
}

// Sum returns "hmac:" plus the first 32 hex characters of HMAC-SHA256 of
// input, or "redacted" before Init.
func Sum(input string) string {
	p := secret.Load()
	if p == nil || len(*p) == 0 {
		return redacted
	}
	m := hmac.New(sha256.New, *p)
	m.Write([]byte(input))
	return "hmac:" + hex.EncodeToString(m.Sum(nil))[:32]
}

// Ref names an object for logs and errors: a store and a key.
type Ref struct {
	Store string
	Key   Key
}

// HMAC returns Sum of "store:key".
func (r Ref) HMAC() string { return Sum(r.Store + ":" + r.Key.s) }

// HMAC returns Sum of "store:prefix", the name of a prefix in the audit log
// (ADR 0016 section 6).
func (p Prefix) HMAC(store string) string { return Sum(store + ":" + p.s) }

// String returns the HMAC form.
func (r Ref) String() string { return r.HMAC() }

// GoString returns the HMAC form.
func (r Ref) GoString() string { return r.HMAC() }

// LogValue returns the HMAC form.
func (r Ref) LogValue() slog.Value { return slog.StringValue(r.HMAC()) }

// MarshalJSON returns the HMAC form as a JSON string.
func (r Ref) MarshalJSON() ([]byte, error) { return []byte(`"` + r.HMAC() + `"`), nil }
