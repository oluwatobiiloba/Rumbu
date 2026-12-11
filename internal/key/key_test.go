package key

import (
	"errors"
	"strings"
	"testing"
)

func rejectList() []string {
	return []string{"", "\x00a", "a\x1fb", "a\x7fb", strings.Repeat("a", 1025), "a/./b", "a/..", ".", "..",
		"./a", "../a", "a/.", "café", "\xff"}
}

func acceptList() []string {
	return []string{"a//b", "/a", "a%2Fb", strings.Repeat("a", 1024), strings.Repeat("é", 512), "café",
		".rumbu/x", "a/", "...", ".a", "a..b", ".rumbu", "%2E"}
}

func TestParse(t *testing.T) {
	for _, s := range rejectList() {
		k, err := Parse(s)
		if err == nil {
			t.Errorf("Parse(%q) accepted, want error", s)
			continue
		}
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("Parse(%q) error %v does not wrap ErrInvalid", s, err)
		}
		if k.Raw() != "" {
			t.Errorf("Parse(%q) returned a non-zero key on error", s)
		}
		if len(s) > 3 && strings.Contains(err.Error(), s) {
			t.Errorf("Parse(%q) error leaks the key: %v", s, err)
		}
	}
	for _, s := range acceptList() {
		k, err := Parse(s)
		if err != nil {
			t.Errorf("Parse(%q) = %v, want accept", s, err)
			continue
		}
		if k.Raw() != s {
			t.Errorf("Raw() changed the key for %q", s)
		}
	}
}

func TestFolderMarker(t *testing.T) {
	for s, want := range map[string]bool{"a/": true, "a": false, "a//": true, "/": true} {
		k, err := Parse(s)
		if err != nil {
			t.Fatal(err)
		}
		if k.IsFolderMarker() != want {
			t.Errorf("IsFolderMarker(%q) = %v", s, !want)
		}
	}
}

func TestIsReserved(t *testing.T) {
	for s, want := range map[string]bool{
		".rumbu/x": true, ".rumbu/": true, ".rumbu": false, ".rumbux/y": false, "a/.rumbu/x": false,
	} {
		k, err := Parse(s)
		if err != nil {
			t.Fatal(err)
		}
		if k.IsReserved() != want {
			t.Errorf("IsReserved(%q) = %v, want %v", s, !want, want)
		}
	}
}

func TestHasPrefix(t *testing.T) {
	k, err := Parse("docs/kyc/a.pdf")
	if err != nil {
		t.Fatal(err)
	}
	for p, want := range map[string]bool{"": true, "docs/": true, "docs/kyc/a.pdf": true, "doc": true, "kyc/": false, "docs/kyc/a.pdf/x": false} {
		if HasPrefix(k, p) != want {
			t.Errorf("HasPrefix(%q) = %v, want %v", p, !want, want)
		}
	}
}

func TestParsePrefix(t *testing.T) {
	for _, s := range []string{"", "docs/", "a//"} {
		got, err := ParsePrefix(s)
		if err != nil || got != s {
			t.Errorf("ParsePrefix(%q) = %q, %v", s, got, err)
		}
	}
	for _, s := range []string{"a/../", "a\x00"} {
		_, err := ParsePrefix(s)
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("ParsePrefix(%q) err = %v, want ErrInvalid", s, err)
		}
	}
}
