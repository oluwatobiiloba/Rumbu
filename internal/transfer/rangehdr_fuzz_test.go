package transfer

import "testing"

func FuzzParseRange(f *testing.F) {
	for _, s := range []string{"bytes=0-9", "bytes=5-", "bytes=-10", "BYTES=0-1", "bytes=-0", "bytes=9-0", "bytes=0-1,4-5", "", "bytes=0-99999999999999999999"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		r, res := ParseRange(s)
		if res != RangeOK {
			return
		}
		r2, res2 := ParseRange(r.Header())
		if res2 != RangeOK || r2 != r {
			t.Fatalf("round trip of %q: %+v -> %q -> %+v (%d)", s, r, r.Header(), r2, res2)
		}
	})
}
