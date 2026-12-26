package transfer

import (
	"net/http"
	"strings"
	"time"
)

// Precondition is the outcome of EvalPreconditions.
type Precondition uint8

const (
	// PreconditionPass means serve the request.
	PreconditionPass Precondition = iota
	// PreconditionNotModified means answer 304.
	PreconditionNotModified
	// PreconditionFailed means answer 412.
	PreconditionFailed
)

// EvalPreconditions evaluates the request's preconditions against an object's
// validators in RFC 9110 section 13.2.2 order: If-Match (strong), else
// If-Unmodified-Since, gives 412; then If-None-Match (weak), else
// If-Modified-Since, gives 304. It is for GET only. An If-Modified-Since later
// than now is ignored. Several If-Match or If-None-Match lines form one list;
// more than one If-Modified-Since or If-Unmodified-Since line, or one that
// does not parse, is ignored. Dates compare to the whole second.
func EvalPreconditions(h http.Header, etag string, lastModified, now time.Time) Precondition {
	mod := lastModified.Truncate(time.Second)
	if ifMatch := etagList(h, "If-Match"); ifMatch != "" {
		if !etagListMatches(ifMatch, etag, false) {
			return PreconditionFailed
		}
	} else if t, ok := singleDate(h, "If-Unmodified-Since"); ok && mod.After(t) {
		return PreconditionFailed
	}
	if inm := etagList(h, "If-None-Match"); inm != "" {
		if etagListMatches(inm, etag, true) {
			return PreconditionNotModified
		}
	} else if t, ok := singleDate(h, "If-Modified-Since"); ok && !t.After(now) && !mod.After(t) {
		return PreconditionNotModified
	}
	return PreconditionPass
}

// etagList returns the entity tags of a header, whose lines together form one
// list, or "" when it names none.
func etagList(h http.Header, name string) string {
	list := strings.Join(h.Values(name), ",")
	if strings.Trim(list, ", \t") == "" {
		return ""
	}
	return list
}

// singleDate parses a date header that must appear exactly once.
func singleDate(h http.Header, name string) (time.Time, bool) {
	v := h.Values(name)
	if len(v) != 1 {
		return time.Time{}, false
	}
	t, err := http.ParseTime(v[0])
	if err != nil {
		return time.Time{}, false
	}
	return t, true
}

// etagListMatches reports whether the header list matches etag. Strong
// comparison needs identical tags; weak comparison strips a W/ prefix first.
func etagListMatches(list, etag string, weak bool) bool {
	for _, tok := range strings.Split(list, ",") {
		tok = strings.TrimSpace(tok)
		if tok == "*" {
			return true
		}
		if weak {
			tok = strings.TrimPrefix(tok, "W/")
		}
		if tok != "" && tok == etag {
			return true
		}
	}
	return false
}

// IfRangeMatches reports whether an If-Range value still validates the
// object. It uses the strong comparison RFC 9110 requires: a weak entity tag
// never matches, and a date matches only on exact equality with the
// last-modified time truncated to the second.
func IfRangeMatches(v, etag string, lastModified time.Time) bool {
	switch {
	case strings.HasPrefix(v, `"`):
		return v == etag
	case strings.HasPrefix(v, "W/"):
		return false
	}
	t, err := http.ParseTime(v)
	if err != nil {
		return false
	}
	return t.UTC().Equal(lastModified.UTC().Truncate(time.Second))
}
