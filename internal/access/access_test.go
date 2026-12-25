package access

import (
	"strings"
	"testing"

	"github.com/oluwatobiiloba/rumbufs/internal/backend"
	"github.com/oluwatobiiloba/rumbufs/internal/key"
)

func TestServeHeaders(t *testing.T) {
	cases := []struct {
		class backend.Class
		ct    string
		disp  string
	}{
		{backend.ClassNone, "image/png; charset=x", "inline"},
		{backend.ClassNone, "IMAGE/JPEG", "inline"},
		{backend.ClassNone, "image/webp", "inline"},
		{backend.ClassNone, "image/gif", "inline"},
		{backend.ClassNone, "image/svg+xml", "attachment"},
		{backend.ClassNone, "text/html", "attachment"},
		{backend.ClassNone, "", "attachment"},
		{backend.ClassNone, "image/png;;;=", "attachment"},
		{backend.ClassPII, "image/png", "attachment"},
		{backend.ClassUnset, "image/png", "attachment"},
		{backend.ClassInternal, "image/png", "attachment"},
	}
	for _, tc := range cases {
		d, cc := ServeHeaders(tc.class, tc.ct, "")
		if d != tc.disp {
			t.Errorf("ServeHeaders(%v, %q) disposition = %q, want %q", tc.class, tc.ct, d, tc.disp)
		}
		if cc != "private, no-store" {
			t.Errorf("cache-control = %q", cc)
		}
	}
}

func TestServeHeadersFilename(t *testing.T) {
	cases := []struct {
		class backend.Class
		ct    string
		name  string
		want  string
	}{
		{backend.ClassNone, "application/pdf", "résumé.pdf", "attachment; filename*=UTF-8''r%C3%A9sum%C3%A9.pdf"},
		{backend.ClassInternal, "application/pdf", "a b.pdf", "attachment; filename*=UTF-8''a%20b.pdf"},
		{backend.ClassNone, "image/png", "x.png", "inline; filename*=UTF-8''x.png"},
		{backend.ClassPII, "application/pdf", "x.pdf", "attachment"},
		{backend.ClassSensitive, "application/pdf", "x.pdf", "attachment"},
		{backend.ClassUnset, "application/pdf", "x.pdf", "attachment"},
		{backend.ClassNone, "application/pdf", "", "attachment"},
	}
	for _, tc := range cases {
		if d, _ := ServeHeaders(tc.class, tc.ct, tc.name); d != tc.want {
			t.Errorf("ServeHeaders(%v, %q, %q) = %q, want %q", tc.class, tc.ct, tc.name, d, tc.want)
		}
	}
}

func TestDecideWriteFilename(t *testing.T) {
	k, err := key.Parse("a/b")
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		req  WriteRequest
		want string
	}{
		{"none keeps", WriteRequest{Class: backend.ClassNone, Filename: "a.txt"}, "a.txt"},
		{"internal keeps", WriteRequest{Class: backend.ClassInternal, Filename: "a.txt"}, "a.txt"},
		{"unset drops", WriteRequest{Filename: "a.txt"}, ""},
		{"pii drops", WriteRequest{Class: backend.ClassPII, Filename: "a.txt"}, ""},
		{"256 bytes drops", WriteRequest{Class: backend.ClassNone, Filename: strings.Repeat("a", 256)}, ""},
		{"255 bytes keeps", WriteRequest{Class: backend.ClassNone, Filename: strings.Repeat("a", 255)}, strings.Repeat("a", 255)},
		{"invalid utf8 drops", WriteRequest{Class: backend.ClassNone, Filename: "a\xffb"}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, _, err := DefaultPolicy().DecideWrite(k, nil, tc.req)
			if err != nil {
				t.Fatal(err)
			}
			if got.Filename != tc.want {
				t.Errorf("filename = %q, want %q", got.Filename, tc.want)
			}
		})
	}
	got, _, err := DefaultPolicy().DecideWrite(k, nil, WriteRequest{Generated: true})
	if err != nil || !got.KeyGenerated {
		t.Errorf("Generated: got %+v, %v", got, err)
	}
}
