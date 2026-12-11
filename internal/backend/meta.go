package backend

import (
	"strings"

	"github.com/google/uuid"
)

// Logical metadata names (ADR 0009 section 1).
const (
	metaVisibility     = "rumbu-visibility"
	metaClassification = "rumbu-classification"
	metaKey            = "rumbu-key"
	metaID             = "rumbu-id"
	metaVersion        = "rumbu-v"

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

// Meta is the access state Rumbu keeps on an object (ADR 0009).
type Meta struct {
	Visibility   Visibility
	Class        Class
	KeyGenerated bool
	// ID is the lowercase UUIDv7 object id, or "" when absent or malformed.
	ID string
}

// DecodeMeta reads the five names Rumbu knows from raw user metadata, fail
// closed (ADR 0009 section 3). Names match case-insensitively, values
// exactly, and every other name is ignored.
func DecodeMeta(m map[string]string) Meta {
	vals := make(map[string]string, 5)
	for name, v := range m {
		n := strings.ToLower(name)
		switch n {
		case metaVisibility, metaClassification, metaKey, metaID, metaVersion:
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
	return out
}
