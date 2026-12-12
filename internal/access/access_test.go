package access

import (
	"errors"
	"testing"

	"github.com/oluwatobiiloba/rumbu/internal/backend"
)

func meta(c backend.Class) *backend.Meta { return &backend.Meta{Class: c} }

func TestDecideWrite(t *testing.T) {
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
		src  Source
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
		d, cc := ServeHeaders(tc.class, tc.ct)
		if d != tc.disp {
			t.Errorf("ServeHeaders(%v, %q) disposition = %q, want %q", tc.class, tc.ct, d, tc.disp)
		}
		if cc != "private, no-store" {
			t.Errorf("cache-control = %q", cc)
		}
	}
}
