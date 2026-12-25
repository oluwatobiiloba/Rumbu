package transfer

import (
	"net/http"

	"github.com/oluwatobiiloba/rumbufs/internal/backend"
)

// ReadConditions extracts the four RFC 9110 preconditions from request
// headers. The entity-tag headers pass through verbatim; an unparsable
// HTTP-date is ignored (zero time).
func ReadConditions(h http.Header) backend.Conditions {
	c := backend.Conditions{
		IfMatch:     etagList(h, "If-Match"),
		IfNoneMatch: etagList(h, "If-None-Match"),
	}
	if t, err := http.ParseTime(h.Get("If-Modified-Since")); err == nil {
		c.IfModifiedSince = t
	}
	if t, err := http.ParseTime(h.Get("If-Unmodified-Since")); err == nil {
		c.IfUnmodifiedSince = t
	}
	return c
}
