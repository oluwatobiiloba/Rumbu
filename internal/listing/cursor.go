// Package listing owns the signed list cursor, the guarded provider walks and
// sorted mode. It never logs or puts a cursor, key or prefix in an error.
package listing

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
)

// ErrCursorInvalid is wrapped with a reason word for every refused cursor.
var ErrCursorInvalid = errors.New("cursor invalid")

// ErrSortRequiresIndex means a sorted listing would pass the sort cap.
var ErrSortRequiresIndex = errors.New("sort requires index")

// ErrListGuard is wrapped with the guard word when a provider walk is stopped.
var ErrListGuard = errors.New("list guard tripped")

// ErrCursorTooLong means the next page's cursor would pass maxCursorLen, so no
// client could send it back.
var ErrCursorTooLong = errors.New("listing: cursor too long")

const (
	maxCursorLen = 4096
	macTag       = "rumbufs-cursor-v1\x00"
	keyLen       = 32
)

type reasonError struct {
	base   error
	reason string
}

func (e *reasonError) Error() string { return e.base.Error() + ": " + e.reason }
func (e *reasonError) Unwrap() error { return e.base }

func withReason(base error, reason string) error { return &reasonError{base, reason} }

// Reason returns the fixed reason or guard word carried by err, or "".
func Reason(err error) string {
	var r *reasonError
	if errors.As(err, &r) {
		return r.reason
	}
	return ""
}

// Binding is what a cursor is tied to. A cursor decodes only for a request
// with the same binding.
type Binding struct{ Store, Prefix, Delim, Sort, Order string }

// Codec signs and verifies cursors with a key ring. The first key signs.
type Codec struct {
	keys  [][]byte
	onMAC func() // test hook: called once per MAC computed in Decode
}

// NewCodec returns a codec for a ring of at least one 32-byte key.
func NewCodec(keys [][]byte) (*Codec, error) {
	if len(keys) == 0 {
		return nil, errors.New("listing: no cursor keys")
	}
	c := &Codec{}
	for _, k := range keys {
		if len(k) != keyLen {
			return nil, errors.New("listing: cursor key is not 32 bytes")
		}
		c.keys = append(c.keys, bytes.Clone(k))
	}
	return c, nil
}

type payload struct {
	V      int             `json:"v"`
	Store  string          `json:"store"`
	Prefix string          `json:"prefix"`
	Delim  string          `json:"delim"`
	Sort   string          `json:"sort"`
	Order  string          `json:"order"`
	PT     json.RawMessage `json:"pt"`
}

func (c *Codec) mac(key, p []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(macTag))
	h.Write(p)
	return h.Sum(nil)
}

// marshal is json.Marshal without the HTML escapes, which take six bytes for
// each <, > and & of a name.
func marshal(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}

// Encode returns the wire form of a cursor carrying pt.
func (c *Codec) Encode(b Binding, pt json.RawMessage) (string, error) {
	p, err := marshal(payload{1, b.Store, b.Prefix, b.Delim, b.Sort, b.Order, pt})
	if err != nil {
		return "", errors.New("listing: cursor encode failed")
	}
	enc := base64.RawURLEncoding
	s := enc.EncodeToString(p) + "." + enc.EncodeToString(c.mac(c.keys[0], p))
	if len(s) > maxCursorLen {
		return "", ErrCursorTooLong
	}
	return s, nil
}

// Decode verifies s and returns its pt. Checks run in a fixed order: length,
// split, base64, MAC against each key, JSON, version, binding.
func (c *Codec) Decode(s string, want Binding) (json.RawMessage, error) {
	if len(s) > maxCursorLen {
		return nil, withReason(ErrCursorInvalid, "length")
	}
	if strings.Count(s, ".") != 1 {
		return nil, withReason(ErrCursorInvalid, "split")
	}
	ps, ms, _ := strings.Cut(s, ".")
	enc := base64.RawURLEncoding
	p, err := enc.DecodeString(ps)
	if err != nil {
		return nil, withReason(ErrCursorInvalid, "split")
	}
	m, err := enc.DecodeString(ms)
	if err != nil {
		return nil, withReason(ErrCursorInvalid, "split")
	}
	ok := false
	for _, k := range c.keys {
		if c.onMAC != nil {
			c.onMAC()
		}
		if hmac.Equal(c.mac(k, p), m) {
			ok = true
		}
	}
	if !ok {
		return nil, withReason(ErrCursorInvalid, "mac")
	}
	var pl payload
	dec := json.NewDecoder(bytes.NewReader(p))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&pl); err != nil || dec.More() {
		return nil, withReason(ErrCursorInvalid, "json")
	}
	if pl.V != 1 {
		return nil, withReason(ErrCursorInvalid, "version")
	}
	got := Binding{pl.Store, pl.Prefix, pl.Delim, pl.Sort, pl.Order}
	if got != want {
		return nil, withReason(ErrCursorInvalid, "binding")
	}
	return pl.PT, nil
}
