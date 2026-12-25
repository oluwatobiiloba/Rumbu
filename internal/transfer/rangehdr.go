package transfer

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/oluwatobiiloba/rumbufs/internal/backend"
)

// ByteRange is one normalised byte range. End is -1 for an open end
// ("bytes=S-"); Suffix is greater than 0 for "bytes=-N", and then Start is 0.
type ByteRange struct{ Start, End, Suffix int64 }

// RangeResult is the outcome of ParseRange.
type RangeResult uint8

const (
	// RangeNone means the header is absent or must be ignored (full body).
	RangeNone RangeResult = iota
	// RangeOK means the range is well formed.
	RangeOK
	// RangeUnsatisfiable means the range can never be satisfied ("bytes=-0").
	RangeUnsatisfiable
)

// ParseRange normalises a Range header value. Only a single "bytes" range of
// digits is accepted; anything else is ignored, as RFC 9110 permits.
func ParseRange(h string) (ByteRange, RangeResult) {
	unit, spec, ok := strings.Cut(h, "=")
	if !ok || !strings.EqualFold(unit, "bytes") {
		return ByteRange{}, RangeNone
	}
	first, last, ok := strings.Cut(spec, "-")
	if !ok || !digits(first) || !digits(last) || (first == "" && last == "") {
		return ByteRange{}, RangeNone
	}
	if first == "" {
		n, err := strconv.ParseInt(last, 10, 64)
		if err != nil {
			return ByteRange{}, RangeNone
		}
		if n == 0 {
			return ByteRange{}, RangeUnsatisfiable
		}
		return ByteRange{End: -1, Suffix: n}, RangeOK
	}
	start, err := strconv.ParseInt(first, 10, 64)
	if err != nil {
		return ByteRange{}, RangeNone
	}
	if last == "" {
		return ByteRange{Start: start, End: -1}, RangeOK
	}
	end, err := strconv.ParseInt(last, 10, 64)
	if err != nil || start > end {
		return ByteRange{}, RangeNone
	}
	return ByteRange{Start: start, End: end}, RangeOK
}

// ResolveRange applies the Range and If-Range headers of a request to an
// object already described by info. RangeOK gives absolute offsets with
// 0 <= start <= end < size. RangeNone means the whole object, which is also
// the answer to a stale If-Range, before any 416 (RFC 9110 13.1.5).
func ResolveRange(h http.Header, info backend.ObjectInfo) (start, end int64, res RangeResult) {
	br, res := ParseRange(h.Get("Range"))
	if ir, ok := h["If-Range"]; ok && !IfRangeMatches(ir[0], info.ETag, info.LastModified) {
		return 0, 0, RangeNone
	}
	if res != RangeOK {
		return 0, 0, res
	}
	start, end, ok := br.Resolve(info.Size)
	if !ok {
		return 0, 0, RangeUnsatisfiable
	}
	return start, end, RangeOK
}

func digits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// Header returns the canonical lower-case form of the range.
func (r ByteRange) Header() string {
	switch {
	case r.Suffix > 0:
		return "bytes=-" + strconv.FormatInt(r.Suffix, 10)
	case r.End < 0:
		return "bytes=" + strconv.FormatInt(r.Start, 10) + "-"
	default:
		return "bytes=" + strconv.FormatInt(r.Start, 10) + "-" + strconv.FormatInt(r.End, 10)
	}
}

// Resolve turns the range into absolute offsets for an object of size bytes.
// ok is false when the range cannot be satisfied (416): a zero-byte object, a
// start at or past the end, or an empty suffix. An end past the last byte
// clamps to size-1, and a suffix longer than the object gives all of it. When
// ok, 0 <= start <= end < size.
func (r ByteRange) Resolve(size int64) (start, end int64, ok bool) {
	if size <= 0 {
		return 0, 0, false
	}
	if r.Suffix > 0 {
		return max(size-r.Suffix, 0), size - 1, true
	}
	if r.Start < 0 || r.Start >= size {
		return 0, 0, false
	}
	if r.End < 0 {
		return r.Start, size - 1, true
	}
	if r.End < r.Start {
		return 0, 0, false
	}
	return r.Start, min(r.End, size-1), true
}
