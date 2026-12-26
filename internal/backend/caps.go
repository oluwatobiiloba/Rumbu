package backend

import "sort"

// Capabilities says which optional operations a store supports. The zero
// value claims nothing, so an unknown store fails closed.
type Capabilities struct {
	// ListContinuation: List pages with a stable continuation token.
	ListContinuation bool
	// ServerSideCopy: Copy runs inside the store.
	ServerSideCopy bool
	// CopyReplaceMetadata: Copy honours the REPLACE metadata directive,
	// including a copy of an object onto itself.
	CopyReplaceMetadata bool
	// ConditionalCopy: Copy honours the source If-Match precondition.
	ConditionalCopy bool
	// ConditionalPut: Put and CompleteMultipart honour If-Match and
	// If-None-Match (R159).
	ConditionalPut bool
	// Presign: presigned GET, PUT and part URLs work, and the store refuses a
	// presigned PUT whose signed headers were changed, dropped or added to
	// (S1, R187).
	Presign bool
	// LeadingSlash: "/a" and "a" are two files. DoubleSlash: "a//b" and "a\b"
	// are not the file "a/b". On a store that lacks one, those names are
	// refused (KeepsApart).
	LeadingSlash, DoubleSlash bool
}

// Name is a key.Key or a key.Prefix.
type Name interface {
	LeadingSlash() bool
	DoubleSlash() bool
}

// KeepsApart reports whether n can only mean the file or folder that it spells. When it is false the store may read n as
// another name. The rules and prefixes were then compared with a name that is
// not the one of the file, so such a name must be refused before any of them
// is asked (ADR 0008).
func (c Capabilities) KeepsApart(n Name) bool {
	return (c.LeadingSlash || !n.LeadingSlash()) && (c.DoubleSlash || !n.DoubleSlash())
}

// LeadingSlash and DoubleSlash were measured on all four stores (ADR 0008).
// Setting one later breaks no one, clearing it would.
var presets = map[string]Capabilities{
	"aws":       {ListContinuation: true, ServerSideCopy: true, CopyReplaceMetadata: true, ConditionalCopy: true, ConditionalPut: true, Presign: true, LeadingSlash: true, DoubleSlash: true},
	"b2":        {},
	"custom":    {},
	"garage":    {ListContinuation: true, ServerSideCopy: true, CopyReplaceMetadata: true, ConditionalCopy: true, Presign: true, DoubleSlash: true},
	"gcs":       {},
	"r2":        {ListContinuation: true, ServerSideCopy: true, CopyReplaceMetadata: true, ConditionalCopy: true, ConditionalPut: true, Presign: true, LeadingSlash: true, DoubleSlash: true},
	"seaweedfs": {ListContinuation: true, ServerSideCopy: true, CopyReplaceMetadata: true, ConditionalCopy: true, ConditionalPut: true, Presign: true},
}

// Preset returns the capabilities of a named provider.
func Preset(name string) (Capabilities, bool) {
	c, ok := presets[name]
	return c, ok
}

// PresetNames lists the provider presets, sorted.
func PresetNames() []string {
	names := make([]string, 0, len(presets))
	for n := range presets {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// FlagNames lists the capability flag names, sorted.
func FlagNames() []string {
	return []string{"conditional_copy", "conditional_put", "copy_replace_metadata", "double_slash", "leading_slash", "list_continuation", "presign", "server_side_copy"}
}

func (c *Capabilities) field(name string) *bool {
	switch name {
	case "conditional_copy":
		return &c.ConditionalCopy
	case "conditional_put":
		return &c.ConditionalPut
	case "copy_replace_metadata":
		return &c.CopyReplaceMetadata
	case "double_slash":
		return &c.DoubleSlash
	case "leading_slash":
		return &c.LeadingSlash
	case "list_continuation":
		return &c.ListContinuation
	case "presign":
		return &c.Presign
	case "server_side_copy":
		return &c.ServerSideCopy
	}
	return nil
}

// Flag returns the named flag; known is false for an unknown name.
func (c Capabilities) Flag(name string) (value, known bool) {
	if p := c.field(name); p != nil {
		return *p, true
	}
	return false, false
}

// SetFlag sets the named flag; it reports false for an unknown name.
func (c *Capabilities) SetFlag(name string, v bool) (known bool) {
	p := c.field(name)
	if p == nil {
		return false
	}
	*p = v
	return true
}
