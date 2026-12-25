package auth

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"
	"testing"

	"github.com/oluwatobiiloba/rumbufs/internal/key"
)

func mustGen(t *testing.T) (string, string) {
	t.Helper()
	k, s, err := Generate(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k, s
}

func entryFor(t *testing.T, stored string) Entry {
	t.Helper()
	id, h, err := ParseStored(stored)
	if err != nil {
		t.Fatal(err)
	}
	return Entry{ID: id, Hash: h, Scopes: []Scope{ObjectsRead}, All: true}
}

func TestGenerateFormat(t *testing.T) {
	k, s := mustGen(t)
	if !regexp.MustCompile(`^rmb_[a-z2-7]{12}_[a-z2-7]{52}$`).MatchString(k) || len(k) != 69 {
		t.Fatalf("bad key shape: %q", k)
	}
	if !regexp.MustCompile(`^[a-z2-7]{12}:sha256:[0-9a-f]{64}$`).MatchString(s) {
		t.Fatalf("bad stored shape: %q", s)
	}
	id, secret := k[4:16], k[17:]
	sum := sha256.Sum256([]byte(secret))
	if want := id + ":sha256:" + hex.EncodeToString(sum[:]); s != want {
		t.Fatalf("stored = %q, want %q", s, want)
	}
}

func TestGenerateShortRandom(t *testing.T) {
	if _, _, err := Generate(bytes.NewReader([]byte("short"))); err == nil {
		t.Fatal("want error on short random source")
	}
}

func TestParseStoredRejects(t *testing.T) {
	_, s := mustGen(t)
	for _, bad := range []string{"", "a:b", strings.ToUpper(s), s + "0", strings.Replace(s, "sha256", "md5", 1), "short:sha256:" + s[20:]} {
		if _, _, err := ParseStored(bad); err == nil {
			t.Errorf("ParseStored(%q) succeeded", bad)
		}
	}
}

func TestVerify(t *testing.T) {
	k, s := mustGen(t)
	v, err := NewVerifier([]Entry{entryFor(t, s)})
	if err != nil {
		t.Fatal(err)
	}
	id := k[4:16]
	other, _ := mustGen(t)
	wrongSecret := k[:17] + other[17:]
	unknownID := other
	tests := []struct {
		name   string
		header string
		wantOK bool
		wantID string
	}{
		{"bearer", "Bearer " + k, true, id},
		{"lowercase scheme", "bearer " + k, true, id},
		{"basic", "Basic x", false, ""},
		{"missing", "", false, ""},
		{"short", "Bearer rmb_short", false, ""},
		{"uppercase", "Bearer " + strings.ToUpper(k), false, ""},
		{"extra field", "Bearer " + k + " extra", false, ""},
		{"two spaces", "Bearer  " + k, false, ""},
		{"no scheme", k, false, ""},
		{"unknown id", "Bearer " + unknownID, false, unknownID[4:16]},
		{"wrong secret", "Bearer " + wrongSecret, false, id},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p, gotID, ok := v.Verify(tc.header)
			if ok != tc.wantOK || gotID != tc.wantID {
				t.Fatalf("Verify = (%v, %q), want (%v, %q)", ok, gotID, tc.wantOK, tc.wantID)
			}
			if ok && (p.KeyID != id || !p.Has(ObjectsRead) || p.Has(ObjectsWrite)) {
				t.Fatalf("bad principal %+v", p)
			}
			if !ok && p.KeyID != "" {
				t.Fatalf("principal set on failure: %+v", p)
			}
		})
	}
}

func TestVerifyAlwaysHashesOnce(t *testing.T) {
	k, s := mustGen(t)
	v, err := NewVerifier([]Entry{entryFor(t, s)})
	if err != nil {
		t.Fatal(err)
	}
	other, _ := mustGen(t)
	hashes, compares := 0, 0
	var lastWant []byte
	origSum, origCmp := sum256, ctCompare
	sum256 = func(b []byte) [32]byte { hashes++; return origSum(b) }
	ctCompare = func(x, y []byte) int {
		compares++
		lastWant = append([]byte(nil), y...)
		return origCmp(x, y)
	}
	t.Cleanup(func() { sum256, ctCompare = origSum, origCmp })

	cases := []struct {
		name, header string
		wantDummy    bool
	}{
		{"unknown id", "Bearer " + other, true},
		{"wrong secret", "Bearer " + k[:17] + other[17:], false},
		{"valid", "Bearer " + k, false},
	}
	for _, tc := range cases {
		hashes, compares, lastWant = 0, 0, nil
		v.Verify(tc.header)
		if hashes != 1 || compares != 1 {
			t.Errorf("%s: %d hashes, %d compares, want 1 and 1", tc.name, hashes, compares)
		}
		if got := bytes.Equal(lastWant, v.dummy[:]); got != tc.wantDummy {
			t.Errorf("%s: compared against dummy = %v, want %v", tc.name, got, tc.wantDummy)
		}
	}
}

func TestNewVerifierDuplicateID(t *testing.T) {
	_, s := mustGen(t)
	e := entryFor(t, s)
	if _, err := NewVerifier([]Entry{e, e}); err == nil {
		t.Fatal("want duplicate id error")
	}
}

func TestAllowsKey(t *testing.T) {
	mk := func(s string) key.Key {
		k, err := key.Parse(s)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	all := Principal{all: true}
	if !all.AllowsKey(mk("anything/x")) {
		t.Error("All must allow everything")
	}
	p := Principal{prefixes: []string{"docs/", "img/"}}
	for k, want := range map[string]bool{"docs/a": true, "img/b": true, "docsx/a": false, "img": false} {
		if got := p.AllowsKey(mk(k)); got != want {
			t.Errorf("AllowsKey(%q) = %v, want %v", k, got, want)
		}
	}
	if (Principal{}).AllowsKey(mk("docs/a")) {
		t.Error("no prefixes and not All must allow nothing")
	}
}

func TestParseScope(t *testing.T) {
	for _, s := range []Scope{ObjectsRead, ObjectsWrite, ObjectsDelete, AccessWrite} {
		if got, ok := ParseScope(string(s)); !ok || got != s {
			t.Errorf("ParseScope(%q) = %q, %v", s, got, ok)
		}
	}
	for _, s := range []string{"objects:admin", ""} {
		if _, ok := ParseScope(s); ok {
			t.Errorf("ParseScope(%q) succeeded", s)
		}
	}
}

func TestAllowsStore(t *testing.T) {
	if !(Principal{allStores: true}).AllowsStore("docs") {
		t.Error("AllStores should allow docs")
	}
	p := Principal{stores: []string{"docs"}}
	if !p.AllowsStore("docs") || p.AllowsStore("media") {
		t.Error("Stores [docs] wrong")
	}
	if (Principal{}).AllowsStore("docs") {
		t.Error("zero principal allowed a store")
	}
	v, err := NewVerifier([]Entry{{ID: "abcdefghijkl", Stores: []string{"docs"}, AllStores: false}})
	if err != nil || v == nil {
		t.Fatal(err)
	}
}

func TestAllowsPrefix(t *testing.T) {
	mk := func(s string) key.Prefix {
		p, err := key.ParsePrefix(s)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	if !(Principal{all: true}).AllowsPrefix(mk("")) {
		t.Error("All should allow empty prefix")
	}
	p := Principal{prefixes: []string{"docs/"}}
	for s, want := range map[string]bool{"docs/": true, "docs/a/": true, "": false, "doc": false, "img/": false} {
		if got := p.AllowsPrefix(mk(s)); got != want {
			t.Errorf("AllowsPrefix(%q) = %v, want %v", s, got, want)
		}
	}
}
