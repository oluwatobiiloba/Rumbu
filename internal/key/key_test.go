package key

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"unicode/utf8"
)

func rejectList() []string {
	return []string{"", "\x00a", "a\x1fb", "a\x7fb", strings.Repeat("a", 1025), "a/./b", "a/..", ".", "..",
		"./a", "../a", "a/.", "a\ufffeb", "a\uffff", "\uffff/b", "café", "\xff"}
}

func acceptList() []string {
	return []string{"a//b", "/a", "a%2Fb", strings.Repeat("a", 1024), strings.Repeat("é", 512), "café",
		".rumbufs/x", "a/", "...", ".a", "a..b", ".rumbufs", "%2E", "a\ufffdb", "a\U0001fffeb", "a\U0010ffff"}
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

// TestParseFitsXML: a store's answers are XML, so Parse accepts no character
// that XML 1.0 cannot carry (ADR 0008 rule 2).
func TestParseFitsXML(t *testing.T) {
	var b bytes.Buffer
	for r := rune(0); r <= utf8.MaxRune; r++ {
		if _, err := Parse("a" + string(r)); err != nil || !utf8.ValidRune(r) || r == utf8.RuneError {
			continue
		}
		b.Reset()
		if err := xml.EscapeText(&b, []byte(string(r))); err != nil {
			t.Fatal(err)
		}
		if bytes.ContainsRune(b.Bytes(), utf8.RuneError) { // what EscapeText writes instead
			t.Errorf("Parse accepts U+%04X, which XML cannot carry", r)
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
		".rumbufs/x": true, ".rumbufs/": true, ".rumbufs": false, ".rumbufsx/y": false, "a/.rumbufs/x": false,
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
		if err != nil || got.Raw() != s {
			t.Errorf("ParsePrefix(%q) = %q, %v", s, got.Raw(), err)
		}
	}
	for _, s := range []string{"a/../", "a\x00", "a\uffff/"} {
		_, err := ParsePrefix(s)
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("ParsePrefix(%q) err = %v, want ErrInvalid", s, err)
		}
	}
}

func TestPrefixIsReserved(t *testing.T) {
	for s, want := range map[string]bool{".rumbufs/": true, ".rumbufs/x/": true, ".rumbufs": false, "": false, "a/.rumbufs/": false} {
		p, err := ParsePrefix(s)
		if err != nil {
			t.Fatal(err)
		}
		if got := p.IsReserved(); got != want {
			t.Errorf("Prefix(%q).IsReserved() = %v, want %v", s, got, want)
		}
		if got := p.IsEmpty(); got != (s == "") {
			t.Errorf("Prefix(%q).IsEmpty() = %v", s, got)
		}
	}
}

func TestGenerated(t *testing.T) {
	const id = "01938a3c-7d2e-7b1a-9c4d-2f6e8a0b1c3d"
	p, _ := ParsePrefix("avatars/")
	k, err := Generated(p, id)
	if err != nil || k.Raw() != "avatars/"+id {
		t.Fatalf("Generated = %q, %v", k.Raw(), err)
	}
	long, err := ParsePrefix(strings.Repeat("a", 989))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Generated(long, id); !errors.Is(err, ErrInvalid) {
		t.Errorf("989-byte prefix err = %v, want ErrInvalid", err)
	}
	for _, bad := range []string{"ABC", strings.ToUpper(id), "", id + "x", "01938a3c-7d2e-4b1a-9c4d-2f6e8a0b1c3d"} {
		if _, err := Generated(p, bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("Generated id %q err = %v, want ErrInvalid", bad, err)
		}
	}
}

func TestPrefixRedaction(t *testing.T) {
	p, _ := ParsePrefix("secret/")
	for _, got := range []string{fmt.Sprintf("%v", p), strings.TrimSuffix(strings.TrimPrefix(fmt.Sprintf("<%s>", p), "<"), ">"), fmt.Sprintf("%#v", p)} {
		if got != "redacted" {
			t.Errorf("fmt = %q", got)
		}
	}
	var buf bytes.Buffer
	slog.New(slog.NewTextHandler(&buf, nil)).Info("m", "p", p)
	if strings.Contains(buf.String(), "secret") || !strings.Contains(buf.String(), "redacted") {
		t.Errorf("slog = %q", buf.String())
	}
	b, err := json.Marshal(p)
	if err != nil || string(b) != `"redacted"` {
		t.Errorf("json = %s, %v", b, err)
	}
}

func TestPrefixWithin(t *testing.T) {
	p, _ := ParsePrefix("docs/a/")
	if !PrefixWithin(p, "docs/") || !PrefixWithin(p, "") || PrefixWithin(p, "img/") || PrefixWithin(p, "docs/a/b/") {
		t.Error("PrefixWithin wrong")
	}
}

func TestSlashes(t *testing.T) {
	for s, want := range map[string][2]bool{
		"a/b": {}, "a/": {}, "a%2F%2Fb": {}, "a\u2215\u2215b": {}, "/a": {true, false}, "/": {true, false},
		"a//b": {false, true}, "a//": {false, true}, `a\b`: {false, true}, `\a`: {false, true}, "//a": {true, true},
	} {
		k, err := Parse(s)
		if err != nil {
			t.Fatal(err)
		}
		p, err := ParsePrefix(s)
		if err != nil {
			t.Fatal(err)
		}
		if got := [2]bool{k.LeadingSlash(), k.DoubleSlash()}; got != want {
			t.Errorf("key %q: leading, double = %v, want %v", s, got, want)
		}
		if got := [2]bool{p.LeadingSlash(), p.DoubleSlash()}; got != want {
			t.Errorf("prefix %q: leading, double = %v, want %v", s, got, want)
		}
	}
}
