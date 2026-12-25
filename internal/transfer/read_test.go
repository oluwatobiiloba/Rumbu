package transfer

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"reflect"
	"testing"

	"github.com/oluwatobiiloba/rumbufs/internal/backend"
	"github.com/oluwatobiiloba/rumbufs/internal/backend/memfake"
)

func seeded(t *testing.T) (*memfake.Fake, *Service, backend.ObjectInfo) {
	t.Helper()
	fk := memfake.New()
	info, err := fk.Put(context.Background(), mustKey(t, "a/b"), bytes.NewReader([]byte("0123456789")), 10, backend.PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	s, _ := newSvc(testLimits(), Hooks{})
	return fk, s, info
}

func getCalls(fk *memfake.Fake) int {
	n := 0
	for _, c := range fk.Calls() {
		if c == "Get" {
			n++
		}
	}
	return n
}

func TestGetIfRange(t *testing.T) {
	rng, _ := ParseRange("bytes=2-4")
	cases := []struct {
		name      string
		ifRange   func(backend.ObjectInfo) string
		wantRange bool
		gets      int
	}{
		{"strong etag match", func(i backend.ObjectInfo) string { return i.ETag }, true, 1},
		{"etag mismatch", func(backend.ObjectInfo) string { return `"nope"` }, false, 2},
		{"weak never matches", func(i backend.ObjectInfo) string { return "W/" + i.ETag }, false, 2},
		{"date match", func(i backend.ObjectInfo) string { return i.LastModified.UTC().Format(http.TimeFormat) }, true, 1},
		{"date mismatch", func(i backend.ObjectInfo) string {
			return i.LastModified.Add(-1e9).UTC().Format(http.TimeFormat)
		}, false, 2},
		{"unparsable", func(backend.ObjectInfo) string { return "garbage" }, false, 2},
		{"empty means unconditional range", func(backend.ObjectInfo) string { return "" }, true, 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fk, s, info := seeded(t)
			o, err := s.Get(context.Background(), fk, mustKey(t, "a/b"), ReadRequest{Range: rng, RangeSet: true, IfRange: c.ifRange(info)})
			if err != nil {
				t.Fatal(err)
			}
			var buf bytes.Buffer
			_, cpErr := io.Copy(&buf, o.Body)
			if cpErr != nil || o.Body.Close() != nil {
				t.Fatal(cpErr)
			}
			body := buf.Bytes()
			if c.wantRange {
				if o.Range == nil || string(body) != "234" {
					t.Fatalf("want 206 slice, got range=%v body=%q", o.Range, body)
				}
			} else if o.Range != nil || string(body) != "0123456789" {
				t.Fatalf("want full body, got range=%v body=%q", o.Range, body)
			}
			if o.Info.Size != 10 {
				t.Fatalf("Info.Size = %d", o.Info.Size)
			}
			if n := getCalls(fk); n != c.gets {
				t.Fatalf("Get calls = %d, want %d (%v)", n, c.gets, fk.Calls())
			}
		})
	}
}

func TestGetIfRangeIgnoredWithoutRange(t *testing.T) {
	fk, s, _ := seeded(t)
	o, err := s.Get(context.Background(), fk, mustKey(t, "a/b"), ReadRequest{IfRange: `"nope"`})
	if err != nil {
		t.Fatal(err)
	}
	if err := o.Body.Close(); err != nil {
		t.Fatal(err)
	}
	if o.Range != nil || getCalls(fk) != 1 {
		t.Fatalf("range=%v calls=%v", o.Range, fk.Calls())
	}
}

func TestGetConditionsKeptOnRefetch(t *testing.T) {
	fk, s, _ := seeded(t)
	rng, _ := ParseRange("bytes=0-1")
	_, err := s.Get(context.Background(), fk, mustKey(t, "a/b"), ReadRequest{
		Conditions: backend.Conditions{IfMatch: `"other"`}, Range: rng, RangeSet: true, IfRange: `"x"`})
	if !errors.Is(err, backend.ErrPreconditionFailed) {
		t.Fatalf("err = %v", err)
	}
}

func TestGetNotFound(t *testing.T) {
	fk, s, _ := seeded(t)
	_, err := s.Get(context.Background(), fk, mustKey(t, "missing"), ReadRequest{})
	if !errors.Is(err, backend.ErrNotFound) {
		t.Fatalf("err = %v", err)
	}
}

func TestHeadPassThrough(t *testing.T) {
	fk, s, info := seeded(t)
	got, err := s.Head(context.Background(), fk, mustKey(t, "a/b"), backend.Conditions{})
	if err != nil || got.ETag != info.ETag {
		t.Fatalf("got %+v, %v", got, err)
	}
	_, err = s.Head(context.Background(), fk, mustKey(t, "a/b"), backend.Conditions{IfNoneMatch: info.ETag})
	if !errors.Is(err, backend.ErrNotModified) {
		t.Fatalf("err = %v", err)
	}
}

func TestDeleteReturnsExisting(t *testing.T) {
	fk, s, info := seeded(t)
	ex, err := s.Delete(context.Background(), fk, mustKey(t, "a/b"))
	if err != nil || ex == nil || ex.ETag != info.ETag {
		t.Fatalf("ex=%+v err=%v", ex, err)
	}
	if want := []string{"Put", "Head", "Delete"}; !reflect.DeepEqual(fk.Calls(), want) {
		t.Fatalf("calls = %v", fk.Calls())
	}
}

func TestDeleteMissingStillDeletes(t *testing.T) {
	fk, s, _ := seeded(t)
	ex, err := s.Delete(context.Background(), fk, mustKey(t, "none"))
	if ex != nil {
		t.Fatalf("ex = %+v", ex)
	}
	if err != nil {
		t.Fatalf("memfake delete of missing should be ok: %v", err)
	}
	if c := fk.Calls(); c[len(c)-1] != "Delete" {
		t.Fatalf("calls = %v", c)
	}
}

func TestDeleteFailsClosedOnHeadError(t *testing.T) {
	fk, s, _ := seeded(t)
	boom := errors.New("boom")
	fk.Fail("Head", boom)
	_, err := s.Delete(context.Background(), fk, mustKey(t, "a/b"))
	if !errors.Is(err, boom) {
		t.Fatalf("err = %v", err)
	}
	for _, c := range fk.Calls() {
		if c == "Delete" {
			t.Fatal("Delete called after Head failure")
		}
	}
}

func TestDeleteReturnsDeleteError(t *testing.T) {
	fk, s, _ := seeded(t)
	boom := errors.New("boom")
	fk.Fail("Delete", boom)
	ex, err := s.Delete(context.Background(), fk, mustKey(t, "a/b"))
	if !errors.Is(err, boom) || ex == nil {
		t.Fatalf("ex=%v err=%v", ex, err)
	}
}

func TestGetStaleIfRangeUnsatisfiableIsFull(t *testing.T) {
	fk, s, info := seeded(t)
	rng, _ := ParseRange("bytes=20-")
	o, err := s.Get(context.Background(), fk, mustKey(t, "a/b"), ReadRequest{Range: rng, RangeSet: true, IfRange: `"stale"`})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(o.Body)
	_ = o.Body.Close()
	if o.Range != nil || string(body) != "0123456789" {
		t.Fatalf("range=%v body=%q", o.Range, body)
	}
	// A matching validator keeps the 416.
	_, err = s.Get(context.Background(), fk, mustKey(t, "a/b"), ReadRequest{Range: rng, RangeSet: true, IfRange: info.ETag})
	if !errors.Is(err, backend.ErrRangeNotSatisfiable) {
		t.Fatalf("err = %v", err)
	}
}

func TestSize(t *testing.T) {
	fk, s, _ := seeded(t)
	n, err := s.Size(context.Background(), fk, mustKey(t, "a/b"))
	if err != nil || n != 10 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	if _, err := s.Size(context.Background(), fk, mustKey(t, "missing")); !errors.Is(err, backend.ErrNotFound) {
		t.Fatalf("err = %v", err)
	}
}

// A delete that races a 416 leaves the HEAD that follows without an object:
// the caller must see not-found, not the stale 416 (C31).
func TestGetStaleIfRange416ThenNotFound(t *testing.T) {
	fk := memfake.New()
	fk.FailN("Get", &backend.Error{Op: "Get", Kind: backend.ErrRangeNotSatisfiable}, 1)
	s, _ := newSvc(testLimits(), Hooks{})
	rng, _ := ParseRange("bytes=20-")
	_, err := s.Get(context.Background(), fk, mustKey(t, "gone"), ReadRequest{Range: rng, RangeSet: true, IfRange: `"stale"`})
	if !errors.Is(err, backend.ErrNotFound) {
		t.Fatalf("err = %v, want not found", err)
	}
}
