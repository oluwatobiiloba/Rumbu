package access

import "testing"

func TestParsePatternRefuses(t *testing.T) {
	for _, s := range []string{"", "/a", "a/./b", "a/../b", ".", "**/**", "a/**/**/b", "img*", "a**", "a/*b/c", "é", "\xff"} {
		if _, err := ParsePattern(s); err == nil {
			t.Errorf("ParsePattern(%q) accepted, want error", s)
		}
	}
	for _, s := range []string{"a//b", "a/b/", "**", "*", "a/**/c"} {
		if _, err := ParsePattern(s); err != nil {
			t.Errorf("ParsePattern(%q) = %v, want ok", s, err)
		}
	}
}

func mustPattern(t testing.TB, s string) Pattern {
	t.Helper()
	p, err := ParsePattern(s)
	if err != nil {
		t.Fatalf("ParsePattern(%q): %v", s, err)
	}
	return p
}

func TestMatch(t *testing.T) {
	cases := []struct {
		pat, key string
		want     bool
	}{
		{"p/**", "p/", true}, {"p/**", "p/a", true}, {"p/**", "p/a/b", true}, {"p/**", "p//", true},
		{"p/**", "p", false}, {"p/**", "q/a", false},
		{"a/**/c", "a/c", true}, {"a/**/c", "a/x/c", true}, {"a/**/c", "a/x/y/c", true}, {"a/**/c", "a/c/d", false},
		{"**/c", "c", true}, {"**/c", "x/c", true},
		{"a/*/c", "a/x/c", true}, {"a/*/c", "a//c", true}, {"a/*/c", "a/x/y/c", false},
		{"*", "a", true}, {"*", "a/b", false},
		{"a/b", "a/b", true}, {"a/b", "a/b/", false},
		{"**", "a", true}, {"**", "a/b/", true},
		{"a//b", "a//b", true}, {"a//b", "a/b", false},
	}
	for _, c := range cases {
		if got := mustPattern(t, c.pat).Match(c.key); got != c.want {
			t.Errorf("%q.Match(%q) = %v, want %v", c.pat, c.key, got, c.want)
		}
	}
}

func TestSpecificity(t *testing.T) {
	for pat, want := range map[string]int{"public/**": 7, "a/*/c": 2, "a/b/**": 4, "**": 0, "a/b/": 4} {
		p := mustPattern(t, pat)
		if got := p.Specificity(); got != want {
			t.Errorf("%q.Specificity() = %d, want %d", pat, got, want)
		}
		if p.String() != pat {
			t.Errorf("String() = %q, want %q", p.String(), pat)
		}
	}
	if !mustPattern(t, "a/b/").Exact() || mustPattern(t, "a/b/**").Exact() {
		t.Error("Exact wrong")
	}
	if got := mustPattern(t, "a/*/c").Prefix(); got != "a/" {
		t.Errorf("Prefix = %q", got)
	}
}

func TestOverlap(t *testing.T) {
	cases := []struct {
		a, b, ex string
		ok       bool
	}{
		{"a/*/c", "a/**", "a/x/c", true},
		{"a/*/x", "a/*/y", "", false},
		{"p/**", "p", "", false},
		{"a/b/**", "a/*/c", "a/b/c", true},
		{"**/x", "y/**", "", true},
	}
	for _, c := range cases {
		a, b := mustPattern(t, c.a), mustPattern(t, c.b)
		ex, ok := Overlap(a, b)
		if ok != c.ok {
			t.Errorf("Overlap(%q,%q) ok = %v, want %v", c.a, c.b, ok, c.ok)
			continue
		}
		if ok && c.ex != "" && ex != c.ex {
			t.Errorf("Overlap(%q,%q) = %q, want %q", c.a, c.b, ex, c.ex)
		}
		if ok && (!a.Match(ex) || !b.Match(ex)) {
			t.Errorf("Overlap(%q,%q) example %q not matched by both", c.a, c.b, ex)
		}
	}
}
