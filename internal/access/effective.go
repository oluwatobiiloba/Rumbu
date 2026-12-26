package access

import (
	"github.com/oluwatobiiloba/rumbu/internal/backend"
	"github.com/oluwatobiiloba/rumbu/internal/key"
)

// Source says where an object's effective class came from.
type Source uint8

// Source values.
const (
	// SourceDefault means neither a stamp nor a rule gave a class.
	SourceDefault Source = iota
	// SourceRule means a matching rule's class is higher than the stamp, or
	// there is no stamp.
	SourceRule
	// SourceObject means the stamped class is at least every rule's class.
	SourceObject
)

// String returns default, rule or object.
func (s Source) String() string {
	switch s {
	case SourceDefault:
		return "default"
	case SourceRule:
		return "rule"
	case SourceObject:
		return "object"
	}
	return "default"
}

// Effective is the access state decisions are made on.
type Effective struct {
	Visibility backend.Visibility
	Class      backend.Class
	Source     Source
}

// explicitClass is the class of the stamp and the matching rules together, or
// ClassUnset, and where it came from.
func explicitClass(ev Eval, m backend.Meta) (backend.Class, Source) {
	explicit := max(m.Class, ev.Class.Value)
	switch {
	case explicit == backend.ClassUnset:
		return explicit, SourceDefault
	case m.Class != backend.ClassUnset && m.Class >= ev.Class.Value:
		return explicit, SourceObject
	}
	return explicit, SourceRule
}

// Effective computes the effective visibility and class of a stored object
// at decision time (C1, C2). It reads only the Meta and the policy.
func (p *Policy) Effective(k key.Key, m backend.Meta) Effective {
	ev := p.Evaluate(k)
	cls, src := explicitClass(ev, m)
	if m.Visibility == backend.Public {
		pub := p.publicClass(cls)
		if publicBlock(ev, pub, m.KeyGenerated) == nil {
			return Effective{Visibility: backend.Public, Class: pub, Source: src}
		}
	}
	if cls == backend.ClassUnset {
		cls = p.def.classFor(backend.Private)
	}
	return Effective{Visibility: backend.Private, Class: cls, Source: src}
}

// ExplainStamp says how the public route treats an object of k stamped with m
// (ADR 0018 section 1). stamped is false when m is not public. block is nil when
// the object is served, else ErrVisibilityAboveCeiling, ErrSensitiveCannotBePublic
// or ErrPublicPIINeedsOpaqueKey. eff is the state the object has when public,
// also when it is blocked: that class is the one the refusal is about.
func (p *Policy) ExplainStamp(k key.Key, m backend.Meta) (eff Effective, stamped bool, block error) {
	if m.Visibility != backend.Public {
		return p.Effective(k, m), false, nil
	}
	ev := p.Evaluate(k)
	cls, src := explicitClass(ev, m)
	cls = p.publicClass(cls)
	return Effective{Visibility: backend.Public, Class: cls, Source: src}, true, publicBlock(ev, cls, m.KeyGenerated)
}
