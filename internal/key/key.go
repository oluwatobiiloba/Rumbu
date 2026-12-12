// Package key holds the one constructor for object keys (ADR 0008). A Key
// can only be built by Parse, so every Key in the program is valid.
package key

import (
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

const (
	maxKeyBytes = 1024
	redacted    = "redacted"
	reserved    = ".rumbu/"
)

// ErrInvalid is wrapped by every error from Parse and ParsePrefix. The
// errors carry a fixed reason and never the key itself.
var ErrInvalid = errors.New("invalid key")

// Key is a validated object key. The zero value is the empty key and is
// never returned by Parse on success.
type Key struct{ s string }

// Parse applies ADR 0008 rules 1 to 4. It never rewrites the key. A trailing
// "/" is allowed; the caller applies the per-operation rule.
func Parse(s string) (Key, error) {
	if s == "" {
		return Key{}, invalid("empty")
	}
	if err := validate(s); err != nil {
		return Key{}, err
	}
	return Key{s: s}, nil
}

// ParsePrefix validates the prefix form of a key: the empty string and a
// trailing "/" are allowed.
func ParsePrefix(s string) (string, error) {
	if s == "" {
		return "", nil
	}
	if err := validate(s); err != nil {
		return "", err
	}
	return s, nil
}

func invalid(reason string) error {
	return fmt.Errorf("%w: %s", ErrInvalid, reason)
}

func validate(s string) error {
	if len(s) > maxKeyBytes {
		return invalid("longer than 1024 bytes")
	}
	if !utf8.ValidString(s) {
		return invalid("not valid UTF-8")
	}
	for i := range len(s) {
		if c := s[i]; c < 0x20 || c == 0x7f {
			return invalid("contains a control character")
		}
	}
	for seg := range strings.SplitSeq(s, "/") {
		if seg == "." || seg == ".." {
			return invalid("contains a dot segment")
		}
	}
	if !norm.NFC.IsNormalString(s) {
		return invalid("not in Unicode NFC")
	}
	return nil
}

// Raw returns the key text. Only the backend drivers and the response
// renderer may call it.
func (k Key) Raw() string { return k.s }

// IsFolderMarker reports whether the key ends with "/".
func (k Key) IsFolderMarker() bool { return strings.HasSuffix(k.s, "/") }

// IsReserved reports whether the key starts with ".rumbu/".
func (k Key) IsReserved() bool { return strings.HasPrefix(k.s, reserved) }

// HasPrefix is a byte-prefix test on the raw key, so callers such as auth
// never need Raw.
func HasPrefix(k Key, p string) bool { return strings.HasPrefix(k.s, p) }

// String, GoString, LogValue and MarshalJSON never reveal the key.

// String returns "redacted".
func (Key) String() string { return redacted }

// GoString returns "redacted".
func (Key) GoString() string { return redacted }

// LogValue returns "redacted".
func (Key) LogValue() slog.Value { return slog.StringValue(redacted) }

// MarshalJSON returns the JSON string "redacted".
func (Key) MarshalJSON() ([]byte, error) { return []byte(`"` + redacted + `"`), nil }
