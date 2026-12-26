package key

import (
	"errors"
	"strings"
	"testing"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

func oracleValid(s string) bool {
	if !utf8.ValidString(s) || len(s) < 1 || len(s) > 1024 {
		return false
	}
	for i := range len(s) {
		if s[i] < 0x20 || s[i] == 0x7f {
			return false
		}
	}
	for _, r := range s {
		if r == 0xFFFE || r == 0xFFFF {
			return false
		}
	}
	for _, seg := range strings.Split(s, "/") {
		if seg == "." || seg == ".." {
			return false
		}
	}
	return norm.NFC.IsNormalString(s)
}

func FuzzParse(f *testing.F) {
	for _, s := range rejectList() {
		f.Add(s)
	}
	for _, s := range acceptList() {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		k, err := Parse(s)
		if err == nil {
			if k.Raw() != s {
				t.Fatalf("Raw() changed the key")
			}
			if !oracleValid(s) {
				t.Fatalf("accepted a key the oracle rejects: %q", s)
			}
			return
		}
		if !errors.Is(err, ErrInvalid) {
			t.Fatalf("error does not wrap ErrInvalid: %v", err)
		}
		if len(s) > 3 && strings.Contains(err.Error(), s) {
			t.Fatalf("error leaks the key: %v", err)
		}
		if oracleValid(s) {
			t.Fatalf("rejected a key the oracle accepts: %q", s)
		}
	})
}
