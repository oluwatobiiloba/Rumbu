package transfer

import (
	"strconv"
	"strings"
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
