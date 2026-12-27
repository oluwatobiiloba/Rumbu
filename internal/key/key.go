// Package key holds the one constructor for object keys (ADR 0008). A Key
// can only be built by Parse, so every Key in the program is valid.
package key

import (
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

const (
	maxKeyBytes = 1024
	redacted    = "redacted"
	reserved    = ".rumbufs/"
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

// Prefix is a validated key prefix: the empty string and a trailing "/" are
// allowed. It is redacted in logs and JSON like Key.
type Prefix struct{ s string }

// ParsePrefix validates the prefix form of a key.
func ParsePrefix(s string) (Prefix, error) {
	if s == "" {
		return Prefix{}, nil
	}
	if err := validate(s); err != nil {
		return Prefix{}, err
	}
	return Prefix{s: s}, nil
}

// Raw returns the prefix text. Only the backend drivers, the listing code and
// the response renderer may call it.
func (p Prefix) Raw() string { return p.s }

// IsReserved reports whether the prefix starts with ".rumbufs/".
func (p Prefix) IsReserved() bool { return strings.HasPrefix(p.s, reserved) }

// IsEmpty reports whether the prefix is the empty string.
func (p Prefix) IsEmpty() bool { return p.s == "" }

// String returns "redacted".
func (Prefix) String() string { return redacted }

// GoString returns "redacted".
func (Prefix) GoString() string { return redacted }

// LogValue returns "redacted".
func (Prefix) LogValue() slog.Value { return slog.StringValue(redacted) }

// MarshalJSON returns the JSON string "redacted".
func (Prefix) MarshalJSON() ([]byte, error) { return []byte(`"` + redacted + `"`), nil }

// LeadingSlash reports whether the prefix starts with "/".
func (p Prefix) LeadingSlash() bool { return leadingSlash(p.s) }

// DoubleSlash reports whether the prefix holds "//" or a backslash.
func (p Prefix) DoubleSlash() bool { return doubleSlash(p.s) }

// PrefixWithin is a byte-prefix test: it reports whether p starts with allowed.
func PrefixWithin(p Prefix, allowed string) bool { return strings.HasPrefix(p.s, allowed) }

var generatedID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

// Generated builds the key for a server-generated object: the prefix followed
// by a lowercase UUIDv7 id. The result goes through Parse.
func Generated(p Prefix, id string) (Key, error) {
	if !generatedID.MatchString(id) {
		return Key{}, invalid("generated id is not a lowercase UUIDv7")
	}
	return Parse(p.s + id)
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
	if strings.ContainsAny(s, "\ufffe\uffff") { // like most control characters, XML cannot carry them
		return invalid("contains U+FFFE or U+FFFF")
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

// IsReserved reports whether the key starts with ".rumbufs/".
func (k Key) IsReserved() bool { return strings.HasPrefix(k.s, reserved) }

// LeadingSlash reports whether the key starts with "/". Some stores drop it:
// to them "/a" is the file "a" (backend.Capabilities.LeadingSlash).
func (k Key) LeadingSlash() bool { return leadingSlash(k.s) }

// DoubleSlash reports whether the key holds "//" or a backslash. A store built on
// folders reads both as one "/" (backend.Capabilities.DoubleSlash).
func (k Key) DoubleSlash() bool { return doubleSlash(k.s) }

func leadingSlash(s string) bool { return strings.HasPrefix(s, "/") }

func doubleSlash(s string) bool { return strings.Contains(s, "//") || strings.Contains(s, `\`) }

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
