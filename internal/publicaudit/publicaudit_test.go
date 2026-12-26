package publicaudit

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/oluwatobiiloba/rumbu/internal/access"
	"github.com/oluwatobiiloba/rumbu/internal/backend"
	"github.com/oluwatobiiloba/rumbu/internal/backend/memfake"
	"github.com/oluwatobiiloba/rumbu/internal/key"
)

func policy(t *testing.T, rules ...access.Rule) *access.Policy {
	t.Helper()
	p, _, err := access.NewPolicy(access.DefaultAuto, rules)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func prefix(t *testing.T, s string) key.Prefix {
	t.Helper()
	p, err := key.ParsePrefix(s)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// stamp is the metadata of an object, written out by hand: these are the names
// and values another program would write.
func stamp(vis, class, keyMark string) map[string]string {
	m := map[string]string{}
	for k, v := range map[string]string{"rumbufs-visibility": vis, "rumbufs-classification": class, "rumbufs-key": keyMark} {
		if v != "" {
			m[k] = v
		}
	}
	return m
}

func scan(t *testing.T, be backend.Backend, p *access.Policy, pre string) ([]Object, Counts, error) {
	t.Helper()
	var out []Object
	c, err := Scan(context.Background(), be, p, prefix(t, pre), func(o Object) error {
		out = append(out, o)
		return nil
	})
	return out, c, err
}

func line(o Object) string {
	block := "served"
	if o.Block != nil {
		block = o.Block.Error()
	}
	return strings.Join([]string{o.Key.Raw(), block, o.Class.String(), o.Source.String(), string(o.KeyType), fmt.Sprint(o.NeedsReview())}, " | ")
}

// TestScanTenThousand is the exit gate of v0.2: in a store of 10,000 objects
// the report names exactly the public ones.
func TestScanTenThousand(t *testing.T) {
	p := policy(
		t,
		access.Rule{Match: "closed/**", MaxVisibility: new(backend.Visibility)},
		access.Rule{Match: "kyc/**", Class: backend.ClassSensitive},
	)
	id := func(i int) string { return fmt.Sprintf("01938a3c-7d2e-7b1a-9c4d-%012x", i) }
	name := func(i int) string { return fmt.Sprintf("f%05d.bin", i) }
	ceiling, sensitive, pii := access.ErrVisibilityAboveCeiling.Error(), access.ErrSensitiveCannotBePublic.Error(), access.ErrPublicPIINeedsOpaqueKey.Error()
	kinds := []struct {
		key  func(i int) string
		meta map[string]string
		want string // what the report says after the name, or "" for not listed
	}{
		{func(i int) string { return "a/" + name(i) }, stamp("", "", ""), ""},
		{func(i int) string { return "b/" + name(i) }, stamp("private", "none", ""), ""},
		{func(i int) string { return "c/" + name(i) }, stamp("PUBLIC", "", ""), ""},
		{func(i int) string { return "d/" + name(i) }, stamp("public", "", ""), " | served | none | default | chosen | false"},
		{func(i int) string { return "e/" + id(i) }, stamp("public", "pii", "generated"), " | served | pii | object | generated | false"},
		{func(i int) string { return "f/" + name(i) }, stamp("public", "pii", ""), " | " + pii + " | pii | object | chosen | true"},
		{func(i int) string { return "g/" + name(i) }, stamp("public", "pii", "generated"), " | served | pii | object | forged | true"},
		{func(i int) string { return "closed/" + name(i) }, stamp("public", "none", ""), " | " + ceiling + " | none | object | chosen | true"},
		{func(i int) string { return "kyc/" + id(i) }, stamp("public", "", "generated"), " | " + sensitive + " | sensitive | rule | generated | true"},
		{func(i int) string { return "h/" + name(i) }, stamp("public", "internal", ""), " | served | internal | object | chosen | false"},
	}
	const total = 10000
	f := memfake.New()
	var want []string
	for i := range total {
		k := kinds[i%len(kinds)]
		f.PutRaw(k.key(i), []byte("x"), k.meta)
		if k.want != "" {
			want = append(want, k.key(i)+k.want)
		}
	}
	slices.Sort(want)

	objs, c, err := scan(t, f, p, "")
	if err != nil {
		t.Fatal(err)
	}
	got := make([]string, len(objs))
	for i, o := range objs {
		got[i] = line(o)
	}
	if !slices.Equal(got, want) { // the listing is in byte order, so the report is too.
		t.Errorf("the report has %d lines, want %d", len(got), len(want))
		for i := range min(len(got), len(want)) {
			if got[i] != want[i] {
				t.Fatalf("line %d:\n got %s\nwant %s", i, got[i], want[i])
			}
		}
	}
	const each = total / 10
	if w := (Counts{Checked: total, Public: 4 * each, PublicPII: 2 * each, Blocked: 3 * each, Forged: each, NeedsReview: 4 * each}); c != w {
		t.Errorf("counts = %+v, want %+v", c, w)
	}
	if n := f.PeakConcurrent("Head"); n > headWorkers {
		t.Errorf("%d reads at once, want at most %d", n, headWorkers)
	}

	for _, op := range f.Calls() {
		if op != "List" && op != "Head" {
			t.Fatalf("the report called %s, but it may only read", op)
		}
	}

	objs, c, err = scan(t, f, p, "kyc/")
	if err != nil || len(objs) != each || c.Checked != each {
		t.Errorf("under a prefix: %d objects, %+v, %v", len(objs), c, err)
	}
}

func TestScanSkipsNamesNobodyCanReach(t *testing.T) {
	f := memfake.New()
	pub := stamp("public", "", "")
	for _, k := range []string{"a/../b", "a/./b", ".rumbufs/probe", "folder/", "ctl\x01x", "ok"} {
		f.PutRaw(k, nil, pub)
	}
	objs, c, err := scan(t, f, policy(t), "")
	if err != nil || len(objs) != 1 || objs[0].Key.Raw() != "ok" || c != (Counts{Checked: 1, Public: 1, Skipped: 5}) {
		t.Fatalf("%d objects, %+v, %v", len(objs), c, err)
	}
}

func TestScanEmptyStore(t *testing.T) {
	if objs, c, err := scan(t, memfake.New(), policy(t), ""); err != nil || len(objs) != 0 || c != (Counts{}) {
		t.Fatalf("%v, %+v, %v", objs, c, err)
	}
}

// TestScanFollowsEmptyPages: a store may answer a page without objects and
// still have more.
func TestScanFollowsEmptyPages(t *testing.T) {
	f := memfake.New()
	f.PutRaw("a", nil, stamp("public", "", ""))
	first := true
	f.SetListHook(func(_ backend.ListOptions, p backend.ListPage) backend.ListPage {
		if first {
			first = false
			return backend.ListPage{Truncated: true, NextToken: "AA"}
		}
		return p
	})
	if objs, _, err := scan(t, f, policy(t), ""); err != nil || len(objs) != 1 {
		t.Fatalf("%d objects, %v", len(objs), err)
	}
}

// A report that is not complete must never look complete.
func TestScanNeverQuietlyIncomplete(t *testing.T) {
	store := func() *memfake.Fake {
		f := memfake.New()
		for i := range 2500 {
			f.PutRaw(fmt.Sprintf("k%04d", i), nil, stamp("public", "", ""))
		}
		return f
	}
	refused := &backend.Error{Op: "x", Kind: backend.ErrUnavailable}
	cases := []struct {
		name string
		prep func(*memfake.Fake)
		want error
	}{
		{"the listing fails", func(f *memfake.Fake) { f.Fail("List", refused) }, backend.ErrUnavailable},
		{"one read fails", func(f *memfake.Fake) { f.FailN("Head", refused, 1) }, backend.ErrUnavailable},
		{"more, but no token", func(f *memfake.Fake) {
			f.SetListHook(func(_ backend.ListOptions, p backend.ListPage) backend.ListPage { p.NextToken = ""; return p })
		}, ErrListing},
		{"the same token again", func(f *memfake.Fake) {
			f.SetListHook(func(_ backend.ListOptions, p backend.ListPage) backend.ListPage {
				p.Truncated, p.NextToken = true, "azA5OTk"
				return p
			})
		}, ErrListing},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := store()
			tc.prep(f)
			if _, _, err := scan(t, f, policy(t), ""); !errors.Is(err, tc.want) {
				t.Errorf("err = %v, want %v", err, tc.want)
			}
		})
	}

	t.Run("the output fails", func(t *testing.T) {
		full := errors.New("disk full")
		c, err := Scan(context.Background(), store(), policy(t), prefix(t, ""), func(Object) error { return full })
		if !errors.Is(err, full) || c.Public != 0 {
			t.Errorf("counts %+v, err = %v", c, err)
		}
	})
	t.Run("canceled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		n := 0
		_, err := Scan(ctx, store(), policy(t), prefix(t, ""), func(Object) error { n++; cancel(); return nil })
		if !errors.Is(err, context.Canceled) || n > 1000 {
			t.Errorf("%d objects, err = %v", n, err)
		}
	})
}

// odd answers Head for one key as it is told.
type odd struct {
	*memfake.Fake
	key  string
	head func() (backend.ObjectInfo, error)
}

func (o odd) Head(ctx context.Context, k key.Key, c backend.Conditions) (backend.ObjectInfo, error) {
	if k.Raw() == o.key {
		return o.head()
	}
	return o.Fake.Head(ctx, k, c)
}

// waiting counts the reads of every other key.
type waiting struct {
	odd
	others *sync.WaitGroup
}

func (w waiting) Head(ctx context.Context, k key.Key, c backend.Conditions) (backend.ObjectInfo, error) {
	if k.Raw() != w.key {
		defer w.others.Done()
	}
	return w.odd.Head(ctx, k, c)
}

func TestScanOneOddObject(t *testing.T) {
	f := memfake.New()
	for _, k := range []string{"a", "b", "c"} {
		f.PutRaw(k, nil, stamp("public", "", ""))
	}
	gone := odd{f, "b", func() (backend.ObjectInfo, error) {
		return backend.ObjectInfo{}, &backend.Error{Op: "Head", Kind: backend.ErrNotFound}
	}}
	objs, c, err := scan(t, gone, policy(t), "")
	if err != nil || len(objs) != 2 || c != (Counts{Checked: 2, Public: 2, Gone: 1}) {
		t.Errorf("deleted since the listing: %d objects, %+v, %v", len(objs), c, err)
	}
	// "b" fails after the others were read: they are still reported.
	var others sync.WaitGroup
	others.Add(2)
	refused := waiting{odd{f, "b", func() (backend.ObjectInfo, error) {
		others.Wait()
		return backend.ObjectInfo{}, &backend.Error{Op: "Head", Kind: backend.ErrBackend}
	}}, &others}
	objs, c, err = scan(t, refused, policy(t), "")
	if !errors.Is(err, backend.ErrBackend) || len(objs) != 2 || objs[0].Key.Raw() != "a" || objs[1].Key.Raw() != "c" || c != (Counts{Checked: 2, Public: 2}) {
		t.Errorf("refused by the store: %d objects, %+v, %v", len(objs), c, err)
	}
	broken := odd{f, "b", func() (backend.ObjectInfo, error) { panic("b") }}
	if _, _, err := scan(t, broken, policy(t), ""); !errors.Is(err, errPanic) {
		t.Errorf("a panic in a worker: err = %v", err)
	}
}
