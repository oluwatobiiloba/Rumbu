package backend_test

import (
	"errors"
	"maps"
	"testing"

	"github.com/oluwatobiiloba/rumbufs/internal/backend"
)

const goodID = "0190a5f6-8c3e-7b4a-9d2e-3f1a5c7e9b01"

func TestDecodeMeta(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		in   map[string]string
		want backend.Meta
	}{
		{"empty", nil, backend.Meta{}},
		{"visibility public", map[string]string{"rumbufs-visibility": "public"}, backend.Meta{Visibility: backend.Public}},
		{"visibility Public", map[string]string{"rumbufs-visibility": "Public"}, backend.Meta{}},
		{"visibility leading space", map[string]string{"rumbufs-visibility": " public"}, backend.Meta{}},
		{"visibility joined", map[string]string{"rumbufs-visibility": "public,public"}, backend.Meta{}},
		{"visibility empty", map[string]string{"rumbufs-visibility": ""}, backend.Meta{}},
		{"class pii", map[string]string{"rumbufs-classification": "pii"}, backend.Meta{Class: backend.ClassPII}},
		{"class none", map[string]string{"rumbufs-classification": "none"}, backend.Meta{Class: backend.ClassNone}},
		{"class PII", map[string]string{"rumbufs-classification": "PII"}, backend.Meta{Class: backend.ClassSensitive}},
		{"class empty", map[string]string{"rumbufs-classification": ""}, backend.Meta{Class: backend.ClassSensitive}},
		{"class unknown", map[string]string{"rumbufs-classification": "secret"}, backend.Meta{Class: backend.ClassSensitive}},
		{"key generated", map[string]string{"rumbufs-key": "generated"}, backend.Meta{KeyGenerated: true}},
		{"key Generated", map[string]string{"rumbufs-key": "Generated"}, backend.Meta{}},
		{"v one", map[string]string{"rumbufs-v": "1", "rumbufs-visibility": "public"}, backend.Meta{Visibility: backend.Public}},
		{"v two", map[string]string{"rumbufs-v": "2", "rumbufs-visibility": "public", "rumbufs-classification": "none", "rumbufs-key": "generated", "rumbufs-id": goodID},
			backend.Meta{Class: backend.ClassSensitive, KeyGenerated: true, ID: goodID}},
		{"v x", map[string]string{"rumbufs-v": "x", "rumbufs-visibility": "public"}, backend.Meta{Class: backend.ClassSensitive}},
		{"id kept", map[string]string{"rumbufs-id": goodID}, backend.Meta{ID: goodID}},
		{"id nope", map[string]string{"rumbufs-id": "nope"}, backend.Meta{}},
		{"id uppercase", map[string]string{"rumbufs-id": "0190A5F6-8C3E-7B4A-9D2E-3F1A5C7E9B01"}, backend.Meta{}},
		{"id v4", map[string]string{"rumbufs-id": "9b2c4f3e-1a7d-4c8e-9f10-2b3c4d5e6f70"}, backend.Meta{}},
		{"id unhyphenated", map[string]string{"rumbufs-id": "0190a5f68c3e7b4a9d2e3f1a5c7e9b01"}, backend.Meta{}},
		{"names case-insensitive", map[string]string{"Rumbufs-Visibility": "public"}, backend.Meta{Visibility: backend.Public}},
		{"duplicate names disagree", map[string]string{"rumbufs-visibility": "public", "Rumbufs-Visibility": "private"}, backend.Meta{}},
		{"owner ignored", map[string]string{"rumbufs-owner": "public", "rumbufs-visibility": "private"}, backend.Meta{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := backend.DecodeMeta(tt.in); got != tt.want {
				t.Fatalf("DecodeMeta(%v) = %+v, want %+v", tt.in, got, tt.want)
			}
		})
	}
}

func TestEncodeMeta(t *testing.T) {
	t.Parallel()
	got := backend.Meta{ID: goodID}.Encode()
	want := map[string]string{"rumbufs-visibility": "private", "rumbufs-v": "1", "rumbufs-id": goodID}
	if !maps.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}

	got = backend.Meta{Visibility: backend.Public, Class: backend.ClassPII, KeyGenerated: true, ID: goodID}.Encode()
	want = map[string]string{
		"rumbufs-visibility": "public", "rumbufs-v": "1", "rumbufs-id": goodID,
		"rumbufs-classification": "pii", "rumbufs-key": "generated",
	}
	if !maps.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestEncodeDecodeRoundTrip(t *testing.T) {
	t.Parallel()
	for _, c := range []backend.Class{backend.ClassUnset, backend.ClassNone, backend.ClassInternal, backend.ClassPII, backend.ClassSensitive} {
		for _, v := range []backend.Visibility{backend.Private, backend.Public} {
			m := backend.Meta{Visibility: v, Class: c, KeyGenerated: true, ID: goodID}
			if got := backend.DecodeMeta(m.Encode()); got != m {
				t.Fatalf("round trip %+v gave %+v", m, got)
			}
		}
	}
}

func TestParseAndLookup(t *testing.T) {
	t.Parallel()
	if backend.ParseClass("", false) != backend.ClassUnset {
		t.Fatal("absent class must be unset")
	}
	if backend.ParseVisibility("public") != backend.Public || backend.ParseVisibility("PUBLIC") != backend.Private {
		t.Fatal("visibility must be exact")
	}
	if _, ok := backend.LookupClass("Pii"); ok {
		t.Fatal("lookup must be strict")
	}
	if _, ok := backend.LookupVisibility(""); ok {
		t.Fatal("lookup must be strict")
	}
}

func TestErrorString(t *testing.T) {
	t.Parallel()
	e := &backend.Error{Op: "Get", Kind: backend.ErrNotFound, Cause: "no such key"}
	if e.Error() != "Get: not found: no such key" {
		t.Fatalf("got %q", e.Error())
	}
	e = &backend.Error{Op: "Head", Kind: backend.ErrNotFound}
	if e.Error() != "Head: not found" {
		t.Fatalf("got %q", e.Error())
	}
	if !errors.Is(e, backend.ErrNotFound) || errors.Is(e, backend.ErrBackend) {
		t.Fatal("Is must match the kind only")
	}
}

func TestFilenameRoundTrip(t *testing.T) {
	t.Parallel()
	enc := backend.Meta{Filename: "résumé final.pdf"}.Encode()
	if enc["rumbufs-filename"] != "r%C3%A9sum%C3%A9%20final.pdf" {
		t.Fatalf("encoded = %q", enc["rumbufs-filename"])
	}
	if got := backend.DecodeMeta(enc).Filename; got != "résumé final.pdf" {
		t.Fatalf("decoded = %q", got)
	}
	if got := backend.DecodeMeta(map[string]string{"rumbufs-filename": "%zz"}).Filename; got != "" {
		t.Fatalf("invalid encoding decoded to %q", got)
	}
	if _, ok := (backend.Meta{}).Encode()["rumbufs-filename"]; ok {
		t.Fatal("an empty filename must not be written")
	}
}

func TestMetadataSize(t *testing.T) {
	t.Parallel()
	if got := backend.MetadataSize(map[string]string{"ab": "cde"}); got != 5 {
		t.Fatalf("MetadataSize = %d", got)
	}
	if backend.MaxMetadataBytes != 2048 {
		t.Fatal("MaxMetadataBytes")
	}
}

func TestForeign(t *testing.T) {
	t.Parallel()
	got := backend.Foreign(map[string]string{
		"Rumbufs-Visibility": "private", "rumbufs-owner": "x", "x-team": "a", "RUMBUFS-FILENAME": "f",
	})
	want := map[string]string{"rumbufs-owner": "x", "x-team": "a"}
	if !maps.Equal(got, want) {
		t.Fatalf("Foreign = %v", got)
	}
}
