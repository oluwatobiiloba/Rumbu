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

func FuzzResolve(f *testing.F) {
	f.Add(int64(0), int64(9), int64(0), int64(10))
	f.Add(int64(5), int64(-1), int64(0), int64(10))
	f.Add(int64(0), int64(-1), int64(20), int64(10))
	f.Add(int64(0), int64(0), int64(0), int64(0))
	f.Fuzz(func(t *testing.T, start, end, suffix, size int64) {
		s, e, ok := ByteRange{Start: start, End: end, Suffix: suffix}.Resolve(size)
		if ok && (s < 0 || s > e || e >= size) {
			t.Fatalf("Resolve(%d,%d,%d; size %d) = %d,%d", start, end, suffix, size, s, e)
		}
	})
}
