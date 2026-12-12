package access

import (
	"errors"
	"strings"
	"testing"

	"github.com/oluwatobiiloba/rumbu/internal/backend"
)

func meta(c backend.Class) *backend.Meta { return &backend.Meta{Class: c} }

func TestDecideWriteAlpha1(t *testing.T) {
	malformed := backend.DecodeMeta(map[string]string{"rumbu-classification": "PII"})
	cases := []struct {
		name     string
		existing *backend.Meta
		req      WriteRequest
		want     backend.Class
		err      error
	}{
		{"fresh no class", nil, WriteRequest{}, backend.ClassUnset, nil},
		{"fresh explicit", nil, WriteRequest{Class: backend.ClassInternal}, backend.ClassInternal, nil},
		{"public refused", nil, WriteRequest{Visibility: backend.Public, VisibilitySet: true}, 0, ErrVisibilityAboveCeiling},
		{"public refused even with existing", meta(backend.ClassNone), WriteRequest{Visibility: backend.Public, VisibilitySet: true}, 0, ErrVisibilityAboveCeiling},
		{"none over pii refused", meta(backend.ClassPII), WriteRequest{Class: backend.ClassNone}, 0, ErrClassCannotBeLowered},
		{"internal over pii refused", meta(backend.ClassPII), WriteRequest{Class: backend.ClassInternal}, 0, ErrClassCannotBeLowered},
		{"sensitive over pii allowed", meta(backend.ClassPII), WriteRequest{Class: backend.ClassSensitive}, backend.ClassSensitive, nil},
		{"same class allowed", meta(backend.ClassPII), WriteRequest{Class: backend.ClassPII}, backend.ClassPII, nil},
		{"no request keeps floor", meta(backend.ClassPII), WriteRequest{}, backend.ClassPII, nil},
		{"existing derived stays unset", meta(backend.ClassUnset), WriteRequest{}, backend.ClassUnset, nil},
		{"none over derived allowed", meta(backend.ClassUnset), WriteRequest{Class: backend.ClassNone}, backend.ClassNone, nil},
		{"malformed existing stamps sensitive", &malformed, WriteRequest{}, backend.ClassSensitive, nil},
		{"none over malformed refused", &malformed, WriteRequest{Class: backend.ClassNone}, 0, ErrClassCannotBeLowered},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := DecideWrite(tc.existing, tc.req)
			if !errors.Is(err, tc.err) {
				t.Fatalf("err = %v, want %v", err, tc.err)
			}
			if tc.err != nil {
				return
			}
			if got.Class != tc.want {
				t.Errorf("class = %v, want %v", got.Class, tc.want)
			}
			if got.Visibility != backend.Private {
				t.Errorf("visibility = %v, want private", got.Visibility)
			}
		})
	}
}

func TestResolve(t *testing.T) {
	cases := []struct {
		name string
		in   backend.Meta
		vis  backend.Visibility
		cls  backend.Class
		src  ClassSource
	}{
		{"private derived", backend.Meta{}, backend.Private, backend.ClassPII, SourceDerived},
		{"public derived", backend.Meta{Visibility: backend.Public}, backend.Public, backend.ClassNone, SourceDerived},
		{"explicit", backend.Meta{Class: backend.ClassInternal}, backend.Private, backend.ClassInternal, SourceExplicit},
		{"public explicit", backend.Meta{Visibility: backend.Public, Class: backend.ClassSensitive}, backend.Public, backend.ClassSensitive, SourceExplicit},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v, c, s := Resolve(tc.in)
			if v != tc.vis || c != tc.cls || s != tc.src {
				t.Errorf("got %v %v %v, want %v %v %v", v, c, s, tc.vis, tc.cls, tc.src)
			}
		})
	}
}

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

func TestDecideCopyAlpha1(t *testing.T) {
	cases := []struct {
		name     string
		src      backend.Meta
		dst      *backend.Meta
		wantCls  backend.Class
		wantName string
	}{
		{"internal over sensitive", backend.Meta{Class: backend.ClassInternal}, meta(backend.ClassSensitive), backend.ClassSensitive, ""},
		{"sensitive over none", backend.Meta{Class: backend.ClassSensitive}, meta(backend.ClassNone), backend.ClassSensitive, ""},
		{"unset over none", backend.Meta{}, meta(backend.ClassNone), backend.ClassNone, ""},
		{"unset to absent", backend.Meta{}, nil, backend.ClassUnset, ""},
		{"none to absent", backend.Meta{Class: backend.ClassNone}, nil, backend.ClassNone, ""},
		{"filename kept for none", backend.Meta{Class: backend.ClassNone, Filename: "a.txt"}, nil, backend.ClassNone, "a.txt"},
		{"filename kept for internal", backend.Meta{Class: backend.ClassInternal, Filename: "a.txt"}, meta(backend.ClassNone), backend.ClassInternal, "a.txt"},
		{"filename dropped by pii destination", backend.Meta{Class: backend.ClassNone, Filename: "a.txt"}, meta(backend.ClassPII), backend.ClassPII, ""},
		{"filename dropped when class unset", backend.Meta{Filename: "a.txt"}, nil, backend.ClassUnset, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			src := tc.src
			src.KeyGenerated = true
			src.ID = "keep-out"
			got := DecideCopy(src, tc.dst)
			if got.Class != tc.wantCls || got.Filename != tc.wantName {
				t.Errorf("class %v filename %q, want %v %q", got.Class, got.Filename, tc.wantCls, tc.wantName)
			}
			if got.Visibility != backend.Private || got.KeyGenerated || got.ID != "" {
				t.Errorf("got %+v: want private, not generated, no id", got)
			}
		})
	}
}

func TestDecideWriteFilename(t *testing.T) {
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
			got, err := DecideWrite(nil, tc.req)
			if err != nil {
				t.Fatal(err)
			}
			if got.Filename != tc.want {
				t.Errorf("filename = %q, want %q", got.Filename, tc.want)
			}
		})
	}
	got, err := DecideWrite(nil, WriteRequest{Generated: true})
	if err != nil || !got.KeyGenerated {
		t.Errorf("Generated: got %+v, %v", got, err)
	}
}
