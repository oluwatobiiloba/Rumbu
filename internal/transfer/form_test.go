package transfer

import (
	"bytes"
	"context"
	"errors"
	"io"
	"mime/multipart"
	"net/textproto"
	"strings"
	"testing"

	"github.com/oluwatobiiloba/rumbufs/internal/access"
	"github.com/oluwatobiiloba/rumbufs/internal/backend/memfake"
)

type formPart struct {
	name, filename, ctype string
	body                  []byte
}

func field(name, v string) formPart { return formPart{name: name, body: []byte(v)} }

func buildForm(t *testing.T, parts ...formPart) (io.Reader, string) {
	t.Helper()
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	for _, p := range parts {
		h := textproto.MIMEHeader{}
		cd := `form-data; name="` + p.name + `"`
		if p.filename != "" {
			cd += `; filename="` + p.filename + `"`
		}
		h.Set("Content-Disposition", cd)
		if p.ctype != "" {
			h.Set("Content-Type", p.ctype)
		}
		pw, err := w.CreatePart(h)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = pw.Write(p.body)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return &buf, w.FormDataContentType()
}

func filePart(body []byte) formPart {
	return formPart{name: "file", filename: "f.bin", body: body}
}

func TestOpenFormFieldsThenFile(t *testing.T) {
	body, ct := buildForm(t, field("visibility", "private"), field("classification", "none"),
		formPart{name: "file", filename: "../x/résumé.pdf", ctype: "image/png", body: []byte("PNGDATA")})
	f, err := OpenForm(body, ct)
	if err != nil {
		t.Fatal(err)
	}
	if f.Visibility != "private" || !f.VisibilitySet || f.Classification != "none" || !f.ClassificationSet {
		t.Errorf("fields = %+v", f)
	}
	if f.Filename != "résumé.pdf" || f.ContentType != "image/png" {
		t.Errorf("file meta = %q %q", f.Filename, f.ContentType)
	}
	got, err := io.ReadAll(f.File)
	if err != nil || string(got) != "PNGDATA" {
		t.Fatalf("got %q err %v", got, err)
	}
	if _, err := f.File.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("final read = %v", err)
	}
}

func TestFormDefaultContentType(t *testing.T) {
	body, ct := buildForm(t, filePart([]byte("x")))
	f, err := OpenForm(body, ct)
	if err != nil || f.ContentType != "application/octet-stream" {
		t.Fatalf("%+v %v", f, err)
	}
}

func TestFormFieldAfterFile(t *testing.T) {
	body, ct := buildForm(t, filePart([]byte("abc")), field("late", "v"))
	f, err := OpenForm(body, ct)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(f.File); !errors.Is(err, ErrFormFieldAfterFile) {
		t.Fatalf("err = %v", err)
	}
}

func TestFormSecondFile(t *testing.T) {
	for _, second := range []formPart{filePart([]byte("2")), {name: "other", filename: "o.bin", body: []byte("2")}} {
		body, ct := buildForm(t, filePart([]byte("abc")), second)
		f, err := OpenForm(body, ct)
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(f.File)
		if !errors.Is(err, ErrMultipleFiles) || string(got) != "abc" {
			t.Fatalf("got %q err %v", got, err)
		}
	}
}

func TestFormFieldsLimit(t *testing.T) {
	for _, tc := range []struct {
		n    int
		want error
	}{{FormFieldLimit, nil}, {FormFieldLimit + 1, ErrFormFieldsTooLarge}} {
		body, ct := buildForm(t, field("submit", strings.Repeat("a", tc.n-3)), field("visibility", "pub"), filePart([]byte("x")))
		_, err := OpenForm(body, ct)
		if !errors.Is(err, tc.want) && (tc.want != nil || err != nil) {
			t.Errorf("n=%d err = %v, want %v", tc.n, err, tc.want)
		}
	}
	// A file-carrying part not named file counts as a field.
	body, ct := buildForm(t, formPart{name: "x", filename: "x.bin", body: bytes.Repeat([]byte("a"), FormFieldLimit+1)}, filePart([]byte("x")))
	if _, err := OpenForm(body, ct); !errors.Is(err, ErrFormFieldsTooLarge) {
		t.Errorf("err = %v", err)
	}
}

func TestFormNoFile(t *testing.T) {
	body, ct := buildForm(t, field("visibility", "private"))
	if _, err := OpenForm(body, ct); !errors.Is(err, ErrFormInvalid) {
		t.Fatalf("err = %v", err)
	}
	if _, err := OpenForm(strings.NewReader("x"), "text/plain"); !errors.Is(err, ErrFormInvalid) {
		t.Fatalf("not multipart: %v", err)
	}
}

func TestFormDuplicateVisibility(t *testing.T) {
	for _, name := range []string{"visibility", "classification"} {
		body, ct := buildForm(t, field(name, "a"), field(name, "b"), filePart([]byte("x")))
		if _, err := OpenForm(body, ct); !errors.Is(err, ErrFormInvalid) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestFormTrailingPartAbortsUpload(t *testing.T) {
	t.Run("field after a large file", func(t *testing.T) {
		fake := memfake.New()
		s, b := newSvc(testLimits(), Hooks{})
		data, _ := patterned(20 * mib)
		raw, _ := io.ReadAll(data)
		body, ct := buildForm(t, filePart(raw), field("late", "v"))
		f, err := OpenForm(body, ct)
		if err != nil {
			t.Fatal(err)
		}
		_, err = s.Put(context.Background(), fake, access.DefaultPolicy(), mustKey(t, "ff"), f.File, -1, f.ContentType, access.WriteRequest{}, nil)
		if !errors.Is(err, ErrFormFieldAfterFile) {
			t.Fatalf("err = %v", err)
		}
		if _, _, ok := fake.Object("ff"); ok || fake.OpenUploads() != 0 || b.InUse() != 0 {
			t.Errorf("object/open/inuse: %d %d", fake.OpenUploads(), b.InUse())
		}
	})
	t.Run("second file after a small file", func(t *testing.T) {
		fake := memfake.New()
		s, _ := newSvc(testLimits(), Hooks{})
		body, ct := buildForm(t, filePart([]byte("0123456789")), filePart([]byte("again")))
		f, err := OpenForm(body, ct)
		if err != nil {
			t.Fatal(err)
		}
		_, err = s.Put(context.Background(), fake, access.DefaultPolicy(), mustKey(t, "sf"), f.File, -1, f.ContentType, access.WriteRequest{}, nil)
		if !errors.Is(err, ErrMultipleFiles) {
			t.Fatalf("err = %v", err)
		}
		if _, _, ok := fake.Object("sf"); ok || contains(fake.Calls(), "Put") {
			t.Errorf("a write happened: %v", fake.Calls())
		}
	})
}
