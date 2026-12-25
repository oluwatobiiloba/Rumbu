package transfer

import (
	"net/http"
	"testing"
	"time"

	"github.com/oluwatobiiloba/rumbufs/internal/backend"
)

func TestParseRange(t *testing.T) {
	cases := []struct {
		in   string
		want RangeResult
	}{
		{"bytes=0-9", RangeOK}, {"bytes=5-", RangeOK}, {"bytes=-10", RangeOK},
		{"BYTES=0-1", RangeOK}, {"bytes=-0", RangeUnsatisfiable},
		{"bytes=9-0", RangeNone}, {"bytes=0-1,4-5", RangeNone}, {"items=0-1", RangeNone},
		{"bytes=abc", RangeNone}, {"bytes= 0-1", RangeNone},
		{"bytes=0-99999999999999999999", RangeNone}, {"", RangeNone},
		{"bytes=", RangeNone}, {"bytes=-", RangeNone}, {"bytes=1-2-3", RangeNone},
		{"bytes=+1-2", RangeNone}, {"bytes=0-1 ", RangeNone},
	}
	for _, c := range cases {
		if _, got := ParseRange(c.in); got != c.want {
			t.Errorf("ParseRange(%q) = %d, want %d", c.in, got, c.want)
		}
	}
}

func TestRangeHeader(t *testing.T) {
	cases := map[string]string{
		"BYTES=0-9": "bytes=0-9", "bytes=5-": "bytes=5-", "bytes=-10": "bytes=-10",
	}
	for in, want := range cases {
		r, res := ParseRange(in)
		if res != RangeOK || r.Header() != want {
			t.Errorf("%q: got %q (%d), want %q", in, r.Header(), res, want)
		}
	}
}

func TestResolveRangeHeaders(t *testing.T) {
	info := backend.ObjectInfo{Size: 10, ETag: `"a"`, LastModified: time.Date(2026, 12, 22, 10, 0, 0, 5, time.UTC)}
	for _, tc := range []struct {
		rng, ifRange string
		start, end   int64
		res          RangeResult
	}{
		{"", "", 0, 0, RangeNone},
		{"bytes=2-4", "", 2, 4, RangeOK},
		{"bytes=8-", "", 8, 9, RangeOK},
		{"bytes=-20", "", 0, 9, RangeOK},
		{"bytes=10-", "", 0, 0, RangeUnsatisfiable},
		{"bytes=-0", "", 0, 0, RangeUnsatisfiable},
		{"bytes=0-1,3-4", "", 0, 0, RangeNone},
		{"bytes=2-4", `"a"`, 2, 4, RangeOK},
		{"bytes=2-4", "Tue, 22 Dec 2026 10:00:00 GMT", 2, 4, RangeOK},
		{"bytes=2-4", `"b"`, 0, 0, RangeNone},
		{"bytes=2-4", `W/"a"`, 0, 0, RangeNone},
		{"bytes=10-", `"b"`, 0, 0, RangeNone},
		{"", `"a"`, 0, 0, RangeNone},
	} {
		h := http.Header{}
		if tc.rng != "" {
			h.Set("Range", tc.rng)
		}
		if tc.ifRange != "" {
			h.Set("If-Range", tc.ifRange)
		}
		if start, end, res := ResolveRange(h, info); start != tc.start || end != tc.end || res != tc.res {
			t.Errorf("%q if %q = %d-%d %v, want %d-%d %v", tc.rng, tc.ifRange, start, end, res, tc.start, tc.end, tc.res)
		}
	}
}
