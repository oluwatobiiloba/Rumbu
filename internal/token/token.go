// Package token mints and verifies RumbuFS's own signed tokens (ADR 0012):
// download tokens for /v1/d and upload tokens for /v1/u. A token is a PASETO
// v4.local token: its claims are encrypted, its footer names the key that made
// it, and its purpose is bound into the encryption, so one kind can never pass
// for the other. The package does no I/O, and no error or log value it returns
// holds a token or a claim.
package token

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"aidanwoods.dev/go-paseto"
)

var (
	// ErrInvalid means the token is malformed, was not made by this ring for
	// this purpose, or holds claims RumbuFS does not accept.
	ErrInvalid = errors.New("invalid token")
	// ErrExpired means a token this ring made is past its expiry. It is
	// returned only after the token has been decrypted and its claims checked.
	ErrExpired = errors.New("token expired")
	// ErrRevoked means the token names a key that is not in the ring.
	ErrRevoked = errors.New("token key revoked")
	// ErrTooLong means the claims do not fit in a token of MaxLen bytes.
	ErrTooLong = errors.New("token too long")
)

// MaxLen is the longest token that is minted or read.
const MaxLen = 8192

const (
	header          = "v4.local."
	purposeDownload = "rumbufs/download/v1"
	purposeUpload   = "rumbufs/upload/v1"
)

// Key is one key of the signing ring. Secret is exactly 32 bytes.
type Key struct {
	ID     string
	Secret []byte
}

// Ring mints with its first key and verifies with any of them.
type Ring struct {
	active string
	keys   map[string]paseto.V4SymmetricKey
	now    func() time.Time
}

// NewRing builds a ring that reads time from now.
func NewRing(keys []Key, now func() time.Time) (*Ring, error) {
	if len(keys) == 0 {
		return nil, errors.New("the signing ring has no keys")
	}
	r := &Ring{active: keys[0].ID, keys: make(map[string]paseto.V4SymmetricKey, len(keys)), now: now}
	for i, k := range keys {
		if k.ID == "" {
			return nil, fmt.Errorf("signing key %d has no ID", i+1)
		}
		if _, dup := r.keys[k.ID]; dup {
			return nil, fmt.Errorf("signing key %d repeats an ID", i+1)
		}
		sk, err := paseto.V4SymmetricKeyFromBytes(k.Secret)
		if err != nil {
			return nil, fmt.Errorf("signing key %d is not 32 bytes", i+1)
		}
		r.keys[k.ID] = sk
	}
	return r, nil
}

// lifetime returns the issue and expiry times of a token minted now. Tokens
// carry whole seconds, so ttl must be at least one.
func (r *Ring) lifetime(ttl time.Duration) (issued, expires time.Time, err error) {
	ttl = ttl.Truncate(time.Second)
	if ttl <= 0 {
		return time.Time{}, time.Time{}, invalid("lifetime under one second")
	}
	issued = r.now().UTC().Truncate(time.Second)
	return issued, issued.Add(ttl), nil
}

func (r *Ring) seal(claims []byte, purpose string) (string, error) {
	t, err := paseto.NewTokenFromClaimsJSON(claims, []byte(r.active))
	if err != nil {
		return "", invalid("claims do not encode")
	}
	s := t.V4Encrypt(r.keys[r.active], []byte(purpose))
	if len(s) > MaxLen {
		return "", ErrTooLong
	}
	return s, nil
}

// open returns the claims of a token this ring made for purpose. It does not
// look at the expiry: the caller does, once the claims are known to be good.
func (r *Ring) open(s, purpose string) ([]byte, error) {
	if len(s) > MaxLen || !canonical(s) {
		return nil, invalid("malformed")
	}
	p := paseto.NewParserWithoutExpiryCheck()
	kid, err := p.UnsafeParseFooter(paseto.V4Local, s)
	if err != nil || len(kid) == 0 {
		return nil, invalid("malformed")
	}
	k, ok := r.keys[string(kid)]
	if !ok {
		return nil, ErrRevoked
	}
	t, err := p.ParseV4Local(k, s, []byte(purpose))
	if err != nil {
		return nil, invalid("does not verify")
	}
	return t.ClaimsJSON(), nil
}

// expired reports whether a token with this expiry is no longer usable.
func (r *Ring) expired(expires time.Time) bool { return !r.now().Before(expires) }

// Left returns how long u is still valid, in whole seconds, rounded down.
func (r *Ring) Left(u Upload) time.Duration { return u.Expires.Sub(r.now()).Truncate(time.Second) }

// canonical reports whether s is a v4.local token with a footer, written the
// one way RumbuFS writes it. The audit log names a download token by the hash of
// its text, so a token must have one spelling. Go's base64 decoder accepts
// line breaks and stray trailing bits; the PASETO library refuses them today,
// and this check keeps that true whatever it does later.
func canonical(s string) bool {
	rest, ok := strings.CutPrefix(s, header)
	if !ok {
		return false
	}
	body, footer, ok := strings.Cut(rest, ".")
	return ok && canonicalB64(body) && canonicalB64(footer)
}

func canonicalB64(s string) bool {
	if s == "" || strings.ContainsAny(s, "\r\n") {
		return false
	}
	_, err := base64.RawURLEncoding.Strict().DecodeString(s)
	return err == nil
}

// invalid wraps ErrInvalid with a fixed reason, never a claim.
func invalid(reason string) error { return fmt.Errorf("%w: %s", ErrInvalid, reason) }
