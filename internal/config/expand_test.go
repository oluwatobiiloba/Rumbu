package config

import (
	"strings"
	"testing"
)

func TestExpand(t *testing.T) {
	env := map[string]string{"A": "val", "C": "${B}", "B": "nested"}
	lookup := func(n string) (string, bool) { v, ok := env[n]; return v, ok }
	cases := []struct {
		in, want, err string
	}{
		{"${A}", "val", ""},
		{"x${A}y", "xvaly", ""},
		{"$${A}", "${A}", ""},
		{"$$", "$$", ""},
		{"a$b", "a$b", ""},
		{"${C}", "${B}", ""}, // a value is not expanded again
		{"${A:-d}", "", "only ${NAME}"},
		{"${}", "", "only ${NAME}"},
		{"${1A}", "", "only ${NAME}"},
		{"${NOPE}", "", "NOPE is not set"},
		{"${bad", "", "unclosed"},
	}
	for _, tc := range cases {
		got, err := expand(tc.in, lookup)
		switch {
		case tc.err != "" && (err == nil || !strings.Contains(err.Error(), tc.err)):
			t.Errorf("expand(%q) error = %v, want %q", tc.in, err, tc.err)
		case tc.err == "" && (err != nil || got != tc.want):
			t.Errorf("expand(%q) = %q, %v; want %q", tc.in, got, err, tc.want)
		}
	}
}

func TestExpandKeysNotExpanded(t *testing.T) {
	_, err := loadYAML(t, "${A}: x\n", "A=bucket")
	if err == nil || !strings.Contains(err.Error(), "unknown key") {
		t.Fatalf("got %v", err)
	}
}
