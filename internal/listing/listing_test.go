package listing

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/oluwatobiiloba/rumbu/internal/backend"
	"github.com/oluwatobiiloba/rumbu/internal/backend/memfake"
	"github.com/oluwatobiiloba/rumbu/internal/key"
)

const store = "files"

type rec struct {
	mu      sync.Mutex
	omitted map[string]int
	trips   []string
}

func (r *rec) hooks() Hooks {
	return Hooks{
		Omitted: func(s, reason string, n int) {
			r.mu.Lock()
			defer r.mu.Unlock()
			if s != store {
				panic("store " + s)
			}
			r.omitted[reason] += n
		},
		GuardTrip: func(_ context.Context, _, g string) {
			r.mu.Lock()
			defer r.mu.Unlock()
			r.trips = append(r.trips, g)
		},
	}
}

func setup(t *testing.T) (*Service, *Codec, *memfake.Fake, *rec) {
	t.Helper()
	c := newCodec(t, key32(7))
	r := &rec{omitted: map[string]int{}}
	return NewService(c, Limits{HopLimit: 10, SortedCalls: 20, SortCap: 10000}, r.hooks()), c, memfake.New(), r
}

func put(f *memfake.Fake, size int, names ...string) {
	for _, n := range names {
		f.PutRaw(n, make([]byte, size), nil)
	}
}

func pfx(t *testing.T, s string) key.Prefix {
	t.Helper()
	p, err := key.ParsePrefix(s)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func name(e Entry) string {
	if e.Folder {
		return e.Prefix.Raw()
	}
	return e.Key.Raw()
}

func names(p Page) []string {
	var out []string
	for _, e := range p.Entries {
		out = append(out, name(e))
	}
	return out
}

func tok(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

func walkAll(t *testing.T, s *Service, f *memfake.Fake, r Request) (all []string, pages int) {
	t.Helper()
	for {
		p, err := s.List(context.Background(), f, r)
		if err != nil {
			t.Fatal(err)
		}
		pages++
		if len(p.Entries) == 0 && p.NextCursor != "" {
			t.Fatal("empty page with a cursor")
		}
		all = append(all, names(p)...)
		if p.NextCursor == "" {
			return all, pages
		}
		r.Cursor = p.NextCursor
		if pages > 200 {
			t.Fatal("walk does not end")
		}
	}
}

func TestDefaultModeMergesAndSortsPage(t *testing.T) {
	t.Parallel()
	s, _, f, _ := setup(t)
	put(f, 1, "a0", "a/x", "a-/x", "a")
	p, err := s.List(context.Background(), f, Request{Store: store, Delimiter: "/", Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"a", "a-/", "a/", "a0"}
	if got := names(p); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i, e := range p.Entries {
		if e.Folder != (i == 1 || i == 2) {
			t.Errorf("entry %d Folder = %v", i, e.Folder)
		}
	}
	if p.NextCursor != "" {
		t.Error("cursor on the last page")
	}
}

func TestDefaultModeWalkEachOnce(t *testing.T) {
	t.Parallel()
	s, _, f, _ := setup(t)
	var want []string
	for i := range 25 {
		n := fmt.Sprintf("k%02d", i)
		want = append(want, n)
		put(f, 1, n)
	}
	got, pages := walkAll(t, s, f, Request{Store: store, Limit: 4})
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("got %v", got)
	}
	if pages != 7 {
		t.Errorf("pages = %d, want 7", pages)
	}
}

func TestOmitsReservedAndInvalid(t *testing.T) {
	t.Parallel()
	nfd := "cafe\u0301"
	if _, err := key.Parse(nfd); err == nil {
		t.Skip("key.Parse accepts NFD")
	}
	setupFS := func() (*Service, *memfake.Fake, *rec) {
		s, _, f, r := setup(t)
		put(f, 1, ".rumbufs/probe/x", nfd, "docs/.rumbufs/x")
		return s, f, r
	}
	s, f, r := setupFS()
	p, err := s.List(context.Background(), f, Request{Store: store, Delimiter: "/", Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	if got := names(p); strings.Join(got, ",") != "docs/" {
		t.Fatalf("delimited = %v", got)
	}
	if r.omitted["reserved"] != 1 || r.omitted["invalid"] != 1 {
		t.Fatalf("omitted = %v", r.omitted)
	}
	s, f, r = setupFS()
	p, err = s.List(context.Background(), f, Request{Store: store, Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	if got := names(p); strings.Join(got, ",") != "docs/.rumbufs/x" {
		t.Fatalf("flat = %v", got)
	}
	if r.omitted["reserved"] != 1 || r.omitted["invalid"] != 1 {
		t.Fatalf("omitted = %v", r.omitted)
	}
}

// TestOmitsOtherNames: a name that no request may use on this store is left out
// and counted, like an invalid one.
func TestOmitsOtherNames(t *testing.T) {
	t.Parallel()
	s, _, _, r := setup(t)
	f := memfake.NewWithCaps(backend.Capabilities{ListContinuation: true})
	put(f, 1, "a//b", "c/d", "/e", `f\g`)
	p, err := s.List(context.Background(), f, Request{Store: store, Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	if got := names(p); strings.Join(got, ",") != "c/d" || r.omitted["invalid"] != 3 {
		t.Fatalf("flat = %v, omitted = %v", got, r.omitted)
	}
	if p, err = s.List(context.Background(), f, Request{Store: store, Delimiter: "/", Limit: 100}); err != nil {
		t.Fatal(err)
	}
	if got := names(p); strings.Join(got, ",") != "a/,c/" { // "a/" is a good name, "/" is not.
		t.Fatalf("delimited = %v", got)
	}
}

// inject makes the first n List calls return pages made by mk(i), then passes through.
func inject(f *memfake.Fake, n int, mk func(i int, o backend.ListOptions) backend.ListPage) *int {
	calls := new(int)
	f.SetListHook(func(o backend.ListOptions, p backend.ListPage) backend.ListPage {
		*calls++
		if *calls <= n {
			return mk(*calls, o)
		}
		return p
	})
	return calls
}

func emptyTruncated(i int, _ backend.ListOptions) backend.ListPage {
	return backend.ListPage{Truncated: true, NextToken: tok(fmt.Sprintf("!%02d", i))}
}

func TestEmptyTruncatedPageHops(t *testing.T) {
	t.Parallel()
	req := Request{Store: store, Limit: 10}
	for _, n := range []int{3, 9} {
		s, _, f, _ := setup(t)
		put(f, 1, "k1")
		calls := inject(f, n, emptyTruncated)
		p, err := s.List(context.Background(), f, req)
		if err != nil || len(p.Entries) != 1 || p.NextCursor != "" {
			t.Fatalf("%d empty pages: %v %+v", n, err, p)
		}
		if *calls != n+1 {
			t.Fatalf("%d empty pages: %d provider calls, want %d", n, *calls, n+1)
		}
	}
	for _, n := range []int{10, 11} {
		s, _, f, r := setup(t)
		put(f, 1, "k1")
		calls := inject(f, n, emptyTruncated)
		_, err := s.List(context.Background(), f, req)
		if !errors.Is(err, ErrListGuard) || Reason(err) != "hop_limit" {
			t.Fatalf("%d empty pages: %v", n, err)
		}
		if *calls != 10 {
			t.Fatalf("%d empty pages: %d provider calls, want 10", n, *calls)
		}
		if len(r.trips) != 1 || r.trips[0] != "hop_limit" {
			t.Fatalf("trips = %v", r.trips)
		}
	}
}

func TestRepeatedTokenTrips(t *testing.T) {
	t.Parallel()
	s, c, f, r := setup(t)
	put(f, 1, "k1")
	// the cursor's own pt is returned again
	cur, err := c.Encode(Binding{Store: store}, json.RawMessage(`"`+tok("!x")+`"`))
	if err != nil {
		t.Fatal(err)
	}
	inject(f, 1, func(_ int, o backend.ListOptions) backend.ListPage {
		return backend.ListPage{Objects: []backend.ListObject{{Key: "k1"}}, Truncated: true, NextToken: o.Token}
	})
	_, err = s.List(context.Background(), f, Request{Store: store, Limit: 10, Cursor: cur})
	if !errors.Is(err, ErrListGuard) || Reason(err) != "repeated_token" {
		t.Fatalf("err = %v", err)
	}
	// an empty-page chain that repeats the token it was sent
	inject(f, 2, func(_ int, _ backend.ListOptions) backend.ListPage {
		return backend.ListPage{Truncated: true, NextToken: tok("!same")}
	})
	_, err = s.List(context.Background(), f, Request{Store: store, Limit: 10})
	if Reason(err) != "repeated_token" {
		t.Fatalf("chain err = %v", err)
	}
	if len(r.trips) != 2 {
		t.Fatalf("trips = %v", r.trips)
	}
}

func TestTruncatedWithoutToken(t *testing.T) {
	t.Parallel()
	s, _, f, _ := setup(t)
	put(f, 1, "k1")
	inject(f, 1, func(int, backend.ListOptions) backend.ListPage {
		return backend.ListPage{Objects: []backend.ListObject{{Key: "k1"}}, Truncated: true}
	})
	_, err := s.List(context.Background(), f, Request{Store: store, Limit: 10})
	if !errors.Is(err, ErrListGuard) || Reason(err) != "truncated_without_token" {
		t.Fatalf("err = %v", err)
	}
}

func TestNeverEmptyPageWithCursor(t *testing.T) {
	t.Parallel()
	s, _, f, _ := setup(t)
	put(f, 1, "k1", "k2")
	inject(f, 2, func(i int, _ backend.ListOptions) backend.ListPage {
		if i == 1 {
			return backend.ListPage{
				Objects:   []backend.ListObject{{Key: "k1"}, {Key: "k2"}},
				Truncated: true, NextToken: tok("k2"),
			}
		}
		return backend.ListPage{}
	})
	p1, err := s.List(context.Background(), f, Request{Store: store, Limit: 2})
	if err != nil || len(p1.Entries) != 2 || p1.NextCursor == "" {
		t.Fatalf("page 1: %v %+v", err, p1)
	}
	p2, err := s.List(context.Background(), f, Request{Store: store, Limit: 2, Cursor: p1.NextCursor})
	if err != nil || len(p2.Entries) != 0 || p2.NextCursor != "" {
		t.Fatalf("page 2: %v %+v", err, p2)
	}
}

func TestSortedModeFoldersFirst(t *testing.T) {
	t.Parallel()
	s, _, f, _ := setup(t)
	put(f, 1, "d1/x", "d2/x", "f2", "f3")
	put(f, 3, "f1")
	cases := []struct {
		desc bool
		want string
	}{
		{false, "d1/,d2/,f2,f3,f1"},
		{true, "d2/,d1/,f1,f3,f2"},
	}
	for _, tc := range cases {
		p, err := s.List(context.Background(), f, Request{Store: store, Delimiter: "/", Limit: 100, Sort: "size", Desc: tc.desc})
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(names(p), ","); got != tc.want {
			t.Errorf("desc=%v: %s, want %s", tc.desc, got, tc.want)
		}
	}
}

func TestSortedModeKeysetPaging(t *testing.T) {
	t.Parallel()
	s, _, f, _ := setup(t)
	var want []string
	for i := range 30 {
		n := fmt.Sprintf("k%02d", i)
		want = append(want, n)
		put(f, 1, n)
	}
	r := Request{Store: store, Limit: 7, Sort: "name"}
	p, err := s.List(context.Background(), f, r)
	if err != nil || len(p.Entries) != 7 || p.NextCursor == "" {
		t.Fatalf("page 1: %v %+v", err, p)
	}
	got := names(p)
	put(f, 1, "a00", "z99") // before and after the position
	want = append(want, "z99")
	r.Cursor = p.NextCursor
	for r.Cursor != "" {
		p, err = s.List(context.Background(), f, r)
		if err != nil || len(p.Entries) == 0 {
			t.Fatalf("page: %v %+v", err, p)
		}
		got = append(got, names(p)...)
		r.Cursor = p.NextCursor
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("got %v", got)
	}
}

func TestSortCap(t *testing.T) {
	t.Parallel()
	s, _, f, _ := setup(t)
	for i := range 10000 {
		put(f, 1, fmt.Sprintf("k%05d", i))
	}
	req := Request{Store: store, Limit: 5, Sort: "name"}
	if _, err := s.List(context.Background(), f, req); err != nil {
		t.Fatalf("10000: %v", err)
	}
	put(f, 1, "k10000")
	_, err := s.List(context.Background(), f, req)
	if !errors.Is(err, ErrSortRequiresIndex) {
		t.Fatalf("10001: %v", err)
	}

	s, _, f, r := setup(t)
	for i := range 10000 {
		put(f, 1, fmt.Sprintf("k%05d", i))
	}
	for i := range 5 {
		put(f, 1, fmt.Sprintf("cafe\u0301%d", i))
	}
	if _, err := s.List(context.Background(), f, req); err != nil {
		t.Fatalf("10000 + 5 invalid: %v", err)
	}
	if r.omitted["invalid"] != 5 {
		t.Fatalf("omitted = %v", r.omitted)
	}
}

func TestSortedCallCap(t *testing.T) {
	t.Parallel()
	s, _, f, r := setup(t)
	calls := inject(f, 1000, func(i int, _ backend.ListOptions) backend.ListPage {
		return backend.ListPage{
			Objects:   []backend.ListObject{{Key: fmt.Sprintf("k%03d", i)}},
			Truncated: true, NextToken: tok(fmt.Sprintf("k%03d", i)),
		}
	})
	_, err := s.List(context.Background(), f, Request{Store: store, Limit: 5, Sort: "name"})
	if !errors.Is(err, ErrListGuard) || Reason(err) != "page_cap" {
		t.Fatalf("err = %v", err)
	}
	if *calls != 20 {
		t.Fatalf("calls = %d, want 20", *calls)
	}
	if len(r.trips) != 1 || r.trips[0] != "page_cap" {
		t.Fatalf("trips = %v", r.trips)
	}
}

func TestCursorBoundToRequest(t *testing.T) {
	t.Parallel()
	s, _, f, _ := setup(t)
	put(f, 1, "a/1", "a/2", "a/3", "b/1")
	p, err := s.List(context.Background(), f, Request{Store: store, Prefix: pfx(t, "a/"), Limit: 1})
	if err != nil || p.NextCursor == "" {
		t.Fatalf("%v %+v", err, p)
	}
	_, err = s.List(context.Background(), f, Request{Store: store, Prefix: pfx(t, "b/"), Limit: 1, Cursor: p.NextCursor})
	if !errors.Is(err, ErrCursorInvalid) || Reason(err) != "binding" {
		t.Fatalf("err = %v", err)
	}
}

func TestProviderInvalidTokenIsCursorInvalid(t *testing.T) {
	t.Parallel()
	s, c, f, _ := setup(t)
	put(f, 1, "k1")
	cur, err := c.Encode(Binding{Store: store}, json.RawMessage(`"!!!"`))
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.List(context.Background(), f, Request{Store: store, Limit: 5, Cursor: cur})
	if !errors.Is(err, ErrCursorInvalid) || Reason(err) != "provider" {
		t.Fatalf("err = %v", err)
	}
	if errors.Is(err, backend.ErrInvalidToken) {
		t.Log("provider error also wrapped")
	}
}

func TestLimitCapped(t *testing.T) {
	t.Parallel()
	s, _, f, _ := setup(t)
	var seen []int32
	f.SetListHook(func(o backend.ListOptions, p backend.ListPage) backend.ListPage {
		seen = append(seen, o.MaxKeys)
		return p
	})
	if _, err := s.List(context.Background(), f, Request{Store: store, Limit: 5000}); err != nil {
		t.Fatal(err)
	}
	if len(seen) != 1 || seen[0] != 1000 {
		t.Fatalf("MaxKeys = %v", seen)
	}
}

// TestProviderRejectsOwnToken: a token that the provider made during this very
// walk came from no client, so its refusal is the backend's failure.
func TestProviderRejectsOwnToken(t *testing.T) {
	t.Parallel()
	for _, sort := range []string{"", "name"} {
		s, _, f, _ := setup(t)
		put(f, 1, "k1", "k2")
		f.SetListHook(func(_ backend.ListOptions, p backend.ListPage) backend.ListPage {
			p.Objects, p.Truncated, p.NextToken = nil, true, "!!!"
			return p
		})
		_, err := s.List(context.Background(), f, Request{Store: store, Sort: sort})
		if errors.Is(err, ErrCursorInvalid) || !errors.Is(err, backend.ErrUnavailable) {
			t.Errorf("sort %q: err = %v", sort, err)
		}
	}
}

// TestLongNames: names that json escapes sixfold still fit in a cursor.
func TestLongNames(t *testing.T) {
	t.Parallel()
	s, _, f, _ := setup(t)
	dir := strings.Repeat("<", 500) + "/"
	for _, n := range []string{"a", "b", "c"} {
		put(f, 1, dir+strings.Repeat("&", 500)+n)
	}
	for _, sort := range []string{"", "name"} {
		all, pages := walkAll(t, s, f, Request{Store: store, Prefix: pfx(t, dir), Sort: sort, Limit: 1})
		if len(all) != 3 || pages != 3 {
			t.Errorf("sort %q: %d names on %d pages", sort, len(all), pages)
		}
	}
}

func TestCursorTooLong(t *testing.T) {
	t.Parallel()
	s, _, f, _ := setup(t)
	put(f, 1, "k1")
	f.SetListHook(func(_ backend.ListOptions, p backend.ListPage) backend.ListPage {
		p.Truncated, p.NextToken = true, strings.Repeat("t", 5000)
		return p
	})
	if _, err := s.List(context.Background(), f, Request{Store: store}); !errors.Is(err, ErrCursorTooLong) {
		t.Fatalf("err = %v", err)
	}
}
