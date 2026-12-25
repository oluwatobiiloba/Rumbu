package backend_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/oluwatobiiloba/rumbufs/internal/backend"
	"github.com/oluwatobiiloba/rumbufs/internal/key"
)

func TestPresignedRequestNeverPrints(t *testing.T) {
	t.Parallel()
	r := backend.PresignedRequest{URL: "https://s.example/b/secret-key?X-Amz-Signature=abc", Method: "PUT", Headers: map[string]string{"x-amz-meta-a": "secret-value"}}
	var logged bytes.Buffer
	slog.New(slog.NewTextHandler(&logged, nil)).Info("x", "req", r, "ptr", &r)
	slog.New(slog.NewJSONHandler(&logged, nil)).Info("x", "req", r, "ptr", &r)
	all := logged.String() + r.String() + r.GoString()
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
		all += fmt.Sprintf(verb, r) + fmt.Sprintf(verb, &r) + fmt.Sprintf(verb, []backend.PresignedRequest{r})
	}
	all += fmt.Sprint(struct{ R backend.PresignedRequest }{r})
	for _, leak := range []string{"secret", "Signature", "s.example"} {
		if strings.Contains(all, leak) {
			t.Errorf("%q leaks into %s", leak, all)
		}
	}
	if !strings.Contains(all, "[redacted]") {
		t.Error("nothing was printed at all")
	}
}

func TestCheckPresignTTL(t *testing.T) {
	t.Parallel()
	for ttl, ok := range map[time.Duration]bool{
		0: false, -time.Second: false, time.Second - 1: false, time.Second: true, time.Second + 1: false,
		time.Hour: true, backend.MaxPresignTTL: true, backend.MaxPresignTTL + time.Second: false,
	} {
		if err := backend.CheckPresignTTL("x", ttl); (err == nil) != ok {
			t.Errorf("CheckPresignTTL(%v) = %v, want ok %v", ttl, err, ok)
		}
	}
}

// pagedParts serves fixed pages, whatever After says.
type pagedParts struct {
	backend.Backend
	pages  []backend.PartPage
	afters []int32
	err    error
}

func (p *pagedParts) ListParts(_ context.Context, _ key.Key, _ string, o backend.ListPartsOptions) (backend.PartPage, error) {
	p.afters = append(p.afters, o.After)
	if len(p.afters) > len(p.pages) {
		return backend.PartPage{}, p.err
	}
	return p.pages[len(p.afters)-1], nil
}

func TestAllParts(t *testing.T) {
	t.Parallel()
	page := func(more bool, ns ...int32) backend.PartPage {
		out := backend.PartPage{Truncated: more}
		for _, n := range ns {
			out.Parts = append(out.Parts, backend.Part{Number: n})
		}
		return out
	}
	k, _ := key.Parse("a")
	for name, tc := range map[string]struct {
		pages []backend.PartPage
		want  int
		kind  error
	}{
		"no parts":            {[]backend.PartPage{page(false)}, 0, nil},
		"three pages":         {[]backend.PartPage{page(true, 1, 2), page(true, 5), page(false, 9, 10000)}, 5, nil},
		"the same page again": {[]backend.PartPage{page(true, 1, 2), page(true, 1, 2)}, 0, backend.ErrBackend},
		"out of order":        {[]backend.PartPage{page(false, 2, 1)}, 0, backend.ErrBackend},
		"a number twice":      {[]backend.PartPage{page(false, 2, 2)}, 0, backend.ErrBackend},
		"number zero":         {[]backend.PartPage{page(false, 0)}, 0, backend.ErrBackend},
		"number too high":     {[]backend.PartPage{page(false, 10001)}, 0, backend.ErrBackend},
		"empty page, then go": {[]backend.PartPage{page(true)}, 0, backend.ErrBackend},
		"second page fails":   {[]backend.PartPage{page(true, 1)}, 0, backend.ErrThrottled},
		"the upload is gone":  {nil, 0, backend.ErrThrottled},
	} {
		b := &pagedParts{pages: tc.pages, err: &backend.Error{Op: "ListParts", Kind: backend.ErrThrottled}}
		got, err := backend.AllParts(context.Background(), b, k, "id")
		if !errors.Is(err, tc.kind) || len(got) != tc.want {
			t.Errorf("%s: %d parts, %v; want %d, %v", name, len(got), err, tc.want, tc.kind)
		}
		if name == "three pages" && fmt.Sprint(b.afters) != "[0 2 5]" {
			t.Errorf("asked after %v", b.afters)
		}
	}
}
