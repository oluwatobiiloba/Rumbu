// Package access holds the pure access rules: what a write may stamp, what a
// stored object's effective visibility and class are, and how a read is
// served. It is the alpha.1 seed of the alpha.3 access package and does no I/O.
package access

import (
	"errors"
	"mime"
	"strings"

	"github.com/oluwatobiiloba/rumbu/internal/backend"
)

var (
	// ErrVisibilityAboveCeiling is returned when a write asks for public.
	ErrVisibilityAboveCeiling = errors.New("visibility above ceiling")
	// ErrClassCannotBeLowered is returned when a write asks for a class below
	// the explicit class the object already has.
	ErrClassCannotBeLowered = errors.New("class cannot be lowered")
)

// WriteRequest is what the caller asked for. ClassUnset means no class was
// requested.
type WriteRequest struct {
	Visibility    backend.Visibility
	VisibilitySet bool
	Class         backend.Class
}

// DecideWrite applies the write rules (R42) and returns the Meta to stamp
// (without an ID). existing is nil when the key holds no object. Visibility is
// always Private in alpha.1; asking for public is refused.
func DecideWrite(existing *backend.Meta, req WriteRequest) (backend.Meta, error) {
	if req.Visibility == backend.Public {
		return backend.Meta{}, ErrVisibilityAboveCeiling
	}
	floor := backend.ClassUnset
	if existing != nil {
		floor = existing.Class
	}
	if req.Class != backend.ClassUnset && req.Class < floor {
		return backend.Meta{}, ErrClassCannotBeLowered
	}
	class := floor
	if req.Class != backend.ClassUnset {
		class = req.Class
	}
	return backend.Meta{Visibility: backend.Private, Class: class}, nil
}

// Source says whether a class was stamped on the object or derived.
type Source string

// Source values.
const (
	SourceExplicit Source = "explicit"
	SourceDerived  Source = "derived"
)

// Resolve returns the effective visibility and class of an object. Without an
// explicit class (auto), a private object derives pii and a public one none.
func Resolve(m backend.Meta) (backend.Visibility, backend.Class, Source) {
	if m.Class != backend.ClassUnset {
		return m.Visibility, m.Class, SourceExplicit
	}
	switch m.Visibility {
	case backend.Public:
		return m.Visibility, backend.ClassNone, SourceDerived
	case backend.Private:
		return m.Visibility, backend.ClassPII, SourceDerived
	}
	return m.Visibility, backend.ClassPII, SourceDerived
}

// ServeHeaders returns Content-Disposition and Cache-Control for an object
// response (C6). Disposition is inline only for class none and a PNG, JPEG,
// WebP or GIF content type; everything else is an attachment.
func ServeHeaders(c backend.Class, contentType string) (disposition, cacheControl string) {
	disposition = "attachment"
	if c == backend.ClassNone && inlineSafe(contentType) {
		disposition = "inline"
	}
	return disposition, "private, no-store"
}

func inlineSafe(contentType string) bool {
	mt, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		return false
	}
	switch strings.ToLower(mt) {
	case "image/png", "image/jpeg", "image/webp", "image/gif":
		return true
	}
	return false
}
