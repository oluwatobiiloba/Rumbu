package backend

import (
	"strings"
	"unicode/utf8"

	"github.com/google/uuid"
)

// Logical metadata names (ADR 0009 section 1).
const (
	metaVisibility     = "rumbufs-visibility"
	metaClassification = "rumbufs-classification"
	metaKey            = "rumbufs-key"
	metaID             = "rumbufs-id"
	metaVersion        = "rumbufs-v"
	metaFilename       = "rumbufs-filename"

	schemaVersion = "1"
	keyGenerated  = "generated"
	uuidVersion   = 7
)

// conflict is the value a name gets when it appears twice (differing only in
// case) with different values. It matches no valid value, so it fails closed.
const conflict = "\x00conflict"

// Visibility is who may read an object without credentials.
type Visibility uint8

// Visibility values. Private is the zero value, so an unset field is safe.
const (
	Private Visibility = iota
	Public
)

// String returns the stored value.
func (v Visibility) String() string {
	switch v {
	case Public:
		return "public"
	case Private:
		return "private"
	}
	return "private"
}

// Class is a data classification.
type Class uint8

// Class values. ClassUnset means no explicit class; access derives one.
const (
	ClassUnset Class = iota
	ClassNone
	ClassInternal
	ClassPII
	ClassSensitive
)

// String returns the stored value, or "" for ClassUnset.
func (c Class) String() string {
	switch c {
	case ClassUnset:
		return ""
	case ClassNone:
		return "none"
	case ClassInternal:
		return "internal"
	case ClassPII:
		return "pii"
	case ClassSensitive:
		return "sensitive"
	}
	return "sensitive"
}

// LookupVisibility accepts exactly "private" and "public".
func LookupVisibility(s string) (Visibility, bool) {
	switch s {
	case "private":
		return Private, true
	case "public":
		return Public, true
	}
	return Private, false
}

// LookupClass accepts exactly "none", "internal", "pii" and "sensitive".
func LookupClass(s string) (Class, bool) {
	switch s {
	case "none":
		return ClassNone, true
	case "internal":
		return ClassInternal, true
	case "pii":
		return ClassPII, true
	case "sensitive":
		return ClassSensitive, true
	}
	return ClassUnset, false
}

// ParseVisibility fails closed: only the exact value "public" is Public.
func ParseVisibility(s string) Visibility {
	if v, ok := LookupVisibility(s); ok {
		return v
	}
	return Private
}

// ParseClass fails closed: a missing value is ClassUnset, a known value is
// itself, and anything else (including present but empty) is ClassSensitive.
func ParseClass(s string, present bool) Class {
	if !present {
		return ClassUnset
	}
	if c, ok := LookupClass(s); ok {
		return c
	}
	return ClassSensitive
}

// Meta is the access state RumbuFS keeps on an object (ADR 0009).
type Meta struct {
	Visibility   Visibility
	Class        Class
	KeyGenerated bool
	// ID is the lowercase UUIDv7 object id, or "" when absent or malformed.
	ID string
	// Filename is the original file name, or "" when absent or malformed.
	Filename string
}

// DecodeMeta reads the six names RumbuFS knows from raw user metadata, fail
// closed (ADR 0009 section 3). Names match case-insensitively, values
// exactly, and every other name is ignored.
func DecodeMeta(m map[string]string) Meta {
	vals := make(map[string]string, 6)
	for name, v := range m {
		n := strings.ToLower(name)
		switch n {
		case metaVisibility, metaClassification, metaKey, metaID, metaVersion, metaFilename:
		default:
			continue
		}
		if prev, dup := vals[n]; dup && prev != v {
			v = conflict
		}
		vals[n] = v
	}

	class, hasClass := vals[metaClassification]
	out := Meta{
		Visibility:   ParseVisibility(vals[metaVisibility]),
		Class:        ParseClass(class, hasClass),
		KeyGenerated: vals[metaKey] == keyGenerated,
		ID:           validID(vals[metaID]),
		Filename:     decodeFilename(vals[metaFilename]),
	}
	if v, ok := vals[metaVersion]; ok && v != schemaVersion {
		out.Visibility = Private
		out.Class = ClassSensitive
	}
	return out
}

func validID(s string) string {
	u, err := uuid.Parse(s)
	if err != nil || u.Version() != uuidVersion || s != u.String() {
		return ""
	}
	return s
}

// Encode returns the logical metadata to write. The derived class is never
// written, so ClassUnset adds no classification entry.
func (m Meta) Encode() map[string]string {
	out := map[string]string{
		metaVisibility: m.Visibility.String(),
		metaVersion:    schemaVersion,
		metaID:         m.ID,
	}
	if m.Class != ClassUnset {
		out[metaClassification] = m.Class.String()
	}
	if m.KeyGenerated {
		out[metaKey] = keyGenerated
	}
	if m.Filename != "" {
		out[metaFilename] = EncodeFilename(m.Filename)
	}
	return out
}

// MaxMetadataBytes is the most user metadata a store accepts per object.
const MaxMetadataBytes = 2048

// MetadataSize is the sum of len(name)+len(value) over the entries.
func MetadataSize(m map[string]string) int {
	n := 0
	for k, v := range m {
		n += len(k) + len(v)
	}
	return n
}

// Foreign returns every entry whose name is not one of the six RumbuFS names
// (compared case-insensitively), with names as stored.
func Foreign(m map[string]string) map[string]string {
	out := make(map[string]string, len(m))
	for k, v := range m {
		switch strings.ToLower(k) {
		case metaVisibility, metaClassification, metaKey, metaID, metaVersion, metaFilename:
			continue
		}
		out[k] = v
	}
	return out
}

const hexUpper = "0123456789ABCDEF"

// attrChar reports whether c is an RFC 8187 attr-char.
func attrChar(c byte) bool {
	switch {
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		return true
	}
	return strings.IndexByte("!#$&+-.^_`|~", c) >= 0
}

// EncodeFilename percent-encodes every byte that is not an attr-char (RFC 8187
// value-chars). It serves rumbufs-filename and Content-Disposition filename*.
func EncodeFilename(s string) string {
	var b strings.Builder
	for i := range len(s) {
		if c := s[i]; attrChar(c) {
			b.WriteByte(c)
		} else {
			b.WriteByte('%')
			b.WriteByte(hexUpper[c>>4])
			b.WriteByte(hexUpper[c&15])
		}
	}
	return b.String()
}

func unhex(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	}
	return 0, false
}

// decodeFilename reverses EncodeFilename. Any invalid encoding gives "".
func decodeFilename(s string) string {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '%':
			if i+2 >= len(s) {
				return ""
			}
			hi, ok1 := unhex(s[i+1])
			lo, ok2 := unhex(s[i+2])
			if !ok1 || !ok2 {
				return ""
			}
			out = append(out, hi<<4|lo)
			i += 2
		case attrChar(c):
			out = append(out, c)
		default:
			return ""
		}
	}
	if !utf8.Valid(out) {
		return ""
	}
	return string(out)
}
