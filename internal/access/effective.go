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

// Effective computes the effective visibility and class of a stored object
// at decision time (C1, C2). It reads only the Meta and the policy.
func (p *Policy) Effective(k key.Key, m backend.Meta) Effective {
	ev := p.Evaluate(k)
	explicit := max(m.Class, ev.Class.Value)
	var src Source
	switch {
	case explicit == backend.ClassUnset:
		src = SourceDefault
	case m.Class != backend.ClassUnset && m.Class >= ev.Class.Value:
		src = SourceObject
	default:
		src = SourceRule
	}
	if m.Visibility == backend.Public {
		cls := explicit
		if cls == backend.ClassUnset {
			cls = p.def.classFor(backend.Public)
		}
		legal := (!ev.MaxVisibility.Set || ev.MaxVisibility.Value == backend.Public) &&
			cls != backend.ClassSensitive &&
			(cls != backend.ClassPII || m.KeyGenerated)
		if legal {
			return Effective{Visibility: backend.Public, Class: cls, Source: src}
		}
	}
	cls := explicit
	if cls == backend.ClassUnset {
		cls = p.def.classFor(backend.Private)
	}
	return Effective{Visibility: backend.Private, Class: cls, Source: src}
}
