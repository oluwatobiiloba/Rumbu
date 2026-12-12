package transfer

import "testing"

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
