package access

import "testing"

func FuzzOverlap(f *testing.F) {
	f.Add("a/*/c", "a/**", "a/x/c")
	f.Add("**/x", "y/**", "y/x")
	f.Add("p/**", "p", "p/")
	f.Add("a//b", "*/*/b", "a//b")
	f.Fuzz(func(t *testing.T, a, b, k string) {
		pa, err := ParsePattern(a)
		if err != nil {
			t.Skip()
		}
		pb, err := ParsePattern(b)
		if err != nil {
			t.Skip()
		}
		ex, ok := Overlap(pa, pb)
		if pa.Match(k) && pb.Match(k) && !ok {
			t.Fatalf("both match %q but Overlap not ok", k)
		}
		if ok && (!pa.Match(ex) || !pb.Match(ex)) {
			t.Fatalf("example %q not matched by both", ex)
		}
	})
}
