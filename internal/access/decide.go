package access

import (
	"errors"
	"unicode/utf8"

	"github.com/oluwatobiiloba/rumbu/internal/backend"
	"github.com/oluwatobiiloba/rumbu/internal/key"
)

var (
	// ErrPublicPIINeedsOpaqueKey is returned when a pii object under a
	// caller-chosen key would be public.
	ErrPublicPIINeedsOpaqueKey = errors.New("public pii needs an opaque key")
	// ErrSensitiveCannotBePublic is returned when a sensitive object would be
	// public.
	ErrSensitiveCannotBePublic = errors.New("sensitive cannot be public")
	// ErrAccessWriteNeeded is returned when a request asks for public above
	// the rule default without the access:write scope.
	ErrAccessWriteNeeded = errors.New("access:write needed")
	// ErrAboveMaxBytes is returned when content is larger than max_bytes.
	ErrAboveMaxBytes = errors.New("above max_bytes")
	// ErrTypeNotAllowed is returned when the content type is not allowed.
	ErrTypeNotAllowed = errors.New("content type not allowed")
	// ErrPresignNotAllowed is returned when a rule or the class forbids a
	// provider URL.
	ErrPresignNotAllowed = errors.New("presign not allowed")
)

// publicBlock says why an object of class cls (the derived public class when
// nothing is stamped) cannot be public now, or nil when it can (C1). It is
// the single legality test Effective and the decisions share.
func publicBlock(ev Eval, cls backend.Class, generated bool) error {
	switch {
	case ev.MaxVisibility.Set && ev.MaxVisibility.Value != backend.Public:
		return ErrVisibilityAboveCeiling
	case cls == backend.ClassSensitive:
		return ErrSensitiveCannotBePublic
	case cls == backend.ClassPII && !generated:
		return ErrPublicPIINeedsOpaqueKey
	}
	return nil
}

// publicClass is the class an object has when public: cls, or the default
// public class when nothing is stamped.
func (p *Policy) publicClass(class backend.Class) backend.Class {
	if class == backend.ClassUnset {
		return p.def.classFor(backend.Public)
	}
	return class
}

// keepFilename returns name when class is none or internal and name is valid
// UTF-8 of at most 255 bytes, otherwise "".
func keepFilename(class backend.Class, name string) string {
	if (class != backend.ClassNone && class != backend.ClassInternal) || len(name) > maxFilenameBytes || !utf8.ValidString(name) {
		return ""
	}
	return name
}

// CheckWriteRequest runs the checks that need only the configuration (step
// 8a). A request for public above the rule default needs mayWriteAccess,
// and public under a private ceiling is refused. It never reports the class
// conflicts; those need the stored object and belong to DecideWrite.
func (p *Policy) CheckWriteRequest(k key.Key, req WriteRequest, mayWriteAccess bool) error {
	if !req.VisibilitySet || req.Visibility != backend.Public {
		return nil
	}
	ev := p.Evaluate(k)
	if (!ev.Visibility.Set || ev.Visibility.Value != backend.Public) && !mayWriteAccess {
		return ErrAccessWriteNeeded
	}
	if ev.MaxVisibility.Set && ev.MaxVisibility.Value != backend.Public {
		return ErrVisibilityAboveCeiling
	}
	return nil
}

// CheckContent applies max_bytes and allowed_types. size is -1 when unknown.
func (p *Policy) CheckContent(k key.Key, size int64, contentType string) error {
	ev := p.Evaluate(k)
	if ev.MaxBytes.Set && size >= 0 && size > ev.MaxBytes.Value {
		return ErrAboveMaxBytes
	}
	if !ev.TypeAllowed(contentType) {
		return ErrTypeNotAllowed
	}
	return nil
}

// CheckPresign says whether a provider URL may be issued for an object of k
// whose effective class is cls. An upload is refused for sensitive. A download
// is refused for every class but none, because the store serves it without the
// audit record that ADR 0016 promises for the others (R199). A matching rule
// with presign_direct false refuses both.
func (p *Policy) CheckPresign(k key.Key, cls backend.Class, upload bool) error {
	highest := backend.ClassNone
	if upload {
		highest = backend.ClassPII
	}
	direct := p.Evaluate(k).PresignDirect
	if (direct.Set && !direct.Value) || cls < backend.ClassNone || cls > highest {
		return ErrPresignNotAllowed
	}
	return nil
}

// MayRedirect reports whether the rules let the public route answer some object
// of k with a link to the store (ADR 0018 section 2). It depends on the name
// alone, never on what is stored.
func (p *Policy) MayRedirect(k key.Key) bool {
	ev := p.Evaluate(k)
	return ev.PublicRedirect.Value && p.CheckPresign(k, max(ev.Class.Value, backend.ClassNone), false) == nil
}

// AllowRedirect reports whether a public read of an object of k with the state
// eff may be answered with a link to the store: the rules switch it on, the
// object is public and its class is none.
func (p *Policy) AllowRedirect(k key.Key, eff Effective) bool {
	return p.MayRedirect(k) && eff.Visibility == backend.Public && p.CheckPresign(k, eff.Class, false) == nil
}

// DecideWrite returns the Meta to stamp for a PUT of k and its effective
// state. existing is nil when the key holds no object. The ID is left empty.
// The class is the highest of the request, the existing explicit stamp and
// the matching rules; visibility is never inherited. A requested public that
// is illegal is an error; a rule default of public that is illegal is
// clamped to private. Errors: lowered, then ceiling, sensitive, pii.
func (p *Policy) DecideWrite(k key.Key, existing *backend.Meta, req WriteRequest) (backend.Meta, Effective, error) {
	ev := p.Evaluate(k)
	floor := ev.Class.Value
	if existing != nil {
		floor = max(floor, existing.Class)
	}
	if req.Class != backend.ClassUnset && req.Class < floor {
		return backend.Meta{}, Effective{}, ErrClassCannotBeLowered
	}
	m := backend.Meta{Class: max(req.Class, floor), KeyGenerated: req.Generated}
	explicit := req.VisibilitySet && req.Visibility == backend.Public
	ruleDefault := !req.VisibilitySet && ev.Visibility.Set && ev.Visibility.Value == backend.Public
	if explicit || ruleDefault {
		err := publicBlock(ev, p.publicClass(m.Class), req.Generated)
		switch {
		case err == nil:
			m.Visibility = backend.Public
		case explicit:
			return backend.Meta{}, Effective{}, err
		}
	}
	eff := p.Effective(k, m)
	m.Filename = keepFilename(eff.Class, req.Filename)
	return m, eff, nil
}

// DecideCopy returns the Meta to stamp on a copy of srcMeta (at src) over
// dst. dstExisting is nil when the destination is empty. The copy is private,
// has no generated-key mark and an empty ID. Its class is the highest of the
// source's stamp, the rules matching src now (C3), the destination's stamp
// and the destination's rules. The file name is carried only when the
// destination's effective class is none or internal.
func (p *Policy) DecideCopy(src key.Key, srcMeta backend.Meta, dst key.Key, dstExisting *backend.Meta) (backend.Meta, Effective) {
	class := max(srcMeta.Class, p.Evaluate(src).Class.Value, p.Evaluate(dst).Class.Value)
	if dstExisting != nil {
		class = max(class, dstExisting.Class)
	}
	m := backend.Meta{Class: class}
	eff := p.Effective(dst, m)
	m.Filename = keepFilename(eff.Class, srcMeta.Filename)
	return m, eff
}

// AccessChange is a change to an object's visibility and class. ClassUnset
// asks for no class change.
//
//nolint:revive // the name is fixed by the plan.
type AccessChange struct {
	Visibility    backend.Visibility
	VisibilitySet bool
	Class         backend.Class
}

// DecideFlip returns the Meta to stamp when c changes existing, and its
// effective state. It keeps ID and KeyGenerated and stamps the matching rule
// classes. The resulting stamped pair is checked whenever the resulting
// stamp is public, whether the visibility was requested or kept (C9, R168),
// so a stale public stamp that is illegal now must be resolved by sending
// visibility private.
func (p *Policy) DecideFlip(k key.Key, existing backend.Meta, c AccessChange) (backend.Meta, Effective, error) {
	ev := p.Evaluate(k)
	floor := max(existing.Class, ev.Class.Value)
	if c.Class != backend.ClassUnset && c.Class < floor {
		return backend.Meta{}, Effective{}, ErrClassCannotBeLowered
	}
	m := backend.Meta{
		Visibility:   existing.Visibility,
		Class:        max(c.Class, floor),
		KeyGenerated: existing.KeyGenerated,
		ID:           existing.ID,
	}
	if c.VisibilitySet {
		m.Visibility = c.Visibility
	}
	if m.Visibility == backend.Public {
		if err := publicBlock(ev, p.publicClass(m.Class), m.KeyGenerated); err != nil {
			return backend.Meta{}, Effective{}, err
		}
	}
	eff := p.Effective(k, m)
	m.Filename = keepFilename(eff.Class, existing.Filename)
	return m, eff, nil
}
