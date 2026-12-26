//go:build compat

package compat

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/service/s3"

	"github.com/oluwatobiiloba/rumbu/internal/backend"
	s3drv "github.com/oluwatobiiloba/rumbu/internal/backend/s3"
	"github.com/oluwatobiiloba/rumbu/internal/key"
	"github.com/oluwatobiiloba/rumbu/internal/listing"
)

const lcLimit = 7

// lcTree is the tree the LC cases list: 150 keys on three levels. Every level
// holds the names that sort next to the delimiter: a, a-, a0, a/ and a-/.
type lcTree struct {
	target string
	d      *s3drv.Driver
	svc    *listing.Service
	codec  *listing.Codec
	base   string   // prefix of the tree, ending in "/"
	keys   []string // every key, full
}

func treeKeys(base string) []string {
	var out []string
	add := func(prefix string, names ...string) {
		for _, n := range names {
			out = append(out, base+prefix+n)
		}
	}
	edge := []string{"a", "a-", "a0"}
	add("", edge...)
	for i := range 17 {
		add("", fmt.Sprintf("f%02d", i))
	}
	for _, top := range []string{"a/", "a-/", "d0/", "d1/", "d2/"} {
		add(top, edge...)
		for i := range 8 {
			add(top, fmt.Sprintf("m%02d", i))
		}
		for _, sub := range []string{"a/", "a-/", "s0/"} {
			add(top+sub, edge...)
			add(top+sub, "z0", "z1")
		}
	}
	return out
}

func newListingService() (*listing.Service, *listing.Codec, error) {
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return nil, nil, err
	}
	codec, err := listing.NewCodec([][]byte{secret})
	if err != nil {
		return nil, nil, err
	}
	return listing.NewService(codec, listing.Limits{HopLimit: 10, SortedCalls: 20, SortCap: 10000}, listing.Hooks{}), codec, nil
}

// buildTree writes the tree and schedules its removal on t, the group's test.
func buildTree(t *testing.T, target string) (*lcTree, error) {
	t.Helper()
	svc, codec, err := newListingService()
	if err != nil {
		return nil, err
	}
	tr := &lcTree{target: target, d: newDriver(t, target), svc: svc, codec: codec}
	tr.base = testKey(t, "lc-"+newUUID(t)+"/")
	tr.keys = treeKeys(tr.base)
	t.Cleanup(func() { tr.forEach(func(ctx context.Context, k key.Key) error { return tr.d.Delete(ctx, k) }) })

	var firstErr error
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	ctx := opCtx(t)
	for _, raw := range tr.keys {
		k, err := key.Parse(raw)
		if err != nil {
			return nil, err
		}
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			if _, err := tr.d.Put(ctx, k, strings.NewReader("x"), 1, backend.PutOptions{}); err != nil {
				mu.Lock()
				if firstErr == nil {
					firstErr = fmt.Errorf("put of the tree: %s", errKind(err))
				}
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return tr, firstErr
}

func (tr *lcTree) forEach(fn func(context.Context, key.Key) error) {
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for _, raw := range tr.keys {
		k, err := key.Parse(raw)
		if err != nil {
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			_ = fn(ctx, k)
		}()
	}
	wg.Wait()
}

func (tr *lcTree) req(t *testing.T, prefix, delim string) listing.Request {
	t.Helper()
	p, err := key.ParsePrefix(prefix)
	if err != nil {
		t.Fatalf("prefix: %v", err)
	}
	return listing.Request{Store: "compat-" + tr.target, Prefix: p, Delimiter: delim, Limit: lcLimit}
}

func entryName(e listing.Entry) string {
	if e.Folder {
		return e.Prefix.Raw()
	}
	return e.Key.Raw()
}

func names(es []listing.Entry) []string {
	out := make([]string, len(es))
	for i, e := range es {
		out[i] = entryName(e)
	}
	return out
}

// walkAll follows the cursors of r to the end and returns every entry in the
// order served. A walk that does not end is an error.
func (tr *lcTree) walkAll(ctx context.Context, r listing.Request) ([]listing.Entry, error) {
	var all []listing.Entry
	for range 500 {
		page, err := tr.svc.List(ctx, tr.d, r)
		if err != nil {
			return all, err
		}
		if len(page.Entries) > r.Limit {
			return all, fmt.Errorf("a page of %d entries at limit %d", len(page.Entries), r.Limit)
		}
		if len(page.Entries) == 0 && page.NextCursor != "" {
			return all, errors.New("an empty page carries a cursor")
		}
		all = append(all, page.Entries...)
		if page.NextCursor == "" {
			return all, nil
		}
		r.Cursor = page.NextCursor
	}
	return all, errors.New("the walk did not end")
}

// expected returns the entries of one folder, in byte order, from the key list.
func (tr *lcTree) expected(prefix, delim string) []string {
	seen := map[string]bool{}
	for _, k := range tr.keys {
		rest, ok := strings.CutPrefix(k, prefix)
		if !ok {
			continue
		}
		if delim != "" {
			if i := strings.Index(rest, delim); i >= 0 {
				seen[prefix+rest[:i+1]] = true
				continue
			}
		}
		seen[k] = true
	}
	out := make([]string, 0, len(seen))
	for n := range seen {
		out = append(out, n)
	}
	slices.Sort(out)
	return out
}

func sorted(s []string) []string {
	c := slices.Clone(s)
	slices.Sort(c)
	return c
}

func sameStrings(t *testing.T, what string, got, want []string) {
	t.Helper()
	if slices.Equal(got, want) {
		return
	}
	t.Errorf("%s: %d entries, want %d (or a different set)", what, len(got), len(want))
}

func TestListing(t *testing.T) {
	cases := []struct {
		id string
		fn func(*testing.T, *lcTree)
	}{
		{"LC-WALK", lcWalk}, {"LC-REPLAY", lcReplay}, {"LC-MUT", lcMut}, {"LC-SORTED", lcSorted},
		{"LC-TOKPREFIX", lcTokPrefix}, {"LC-BADTOKEN", lcBadToken}, {"LC-CTRLKEY", lcCtrlKey},
		{"LC-URLENC", lcURLEncoding}, {"LC-UPLOADS", lcUploads},
	}
	for _, target := range targetList(t) {
		t.Run(target, func(t *testing.T) {
			caps, _ := backend.Preset(target)
			var tr *lcTree
			var treeErr error
			if caps.ListContinuation {
				tr, treeErr = buildTree(t, target)
			}
			for _, c := range cases {
				t.Run(c.id, func(t *testing.T) {
					rec(t, target, c.id, "list_continuation")
					if !caps.ListContinuation {
						t.Skip("preset lacks list_continuation")
					}
					if treeErr != nil {
						t.Fatalf("tree: %v", treeErr)
					}
					c.fn(t, tr)
				})
			}
		})
	}
}

// lcWalk: every folder, and the flat listing, gives each entry exactly once.
func lcWalk(t *testing.T, tr *lcTree) {
	ctx := opCtx(t)
	folders := []string{tr.base}
	walked := 0
	for len(folders) > 0 {
		p := folders[0]
		folders = folders[1:]
		got, err := tr.walkAll(ctx, tr.req(t, p, "/"))
		if err != nil {
			t.Fatalf("walk: %v", errKind(err))
		}
		walked++
		sameStrings(t, "folder walk", sorted(names(got)), tr.expected(p, "/"))
		for _, e := range got {
			if e.Folder {
				folders = append(folders, e.Prefix.Raw())
			}
		}
	}
	if walked != 21 {
		t.Errorf("walked %d folders, want 21", walked)
	}
	flat, err := tr.walkAll(ctx, tr.req(t, tr.base, ""))
	if err != nil {
		t.Fatalf("flat walk: %v", errKind(err))
	}
	if len(flat) != 150 {
		t.Errorf("flat walk: %d entries, want 150", len(flat))
	}
	sameStrings(t, "flat walk", sorted(names(flat)), sorted(tr.keys))
}

// lcReplay: a cursor replayed returns the same page.
func lcReplay(t *testing.T, tr *lcTree) {
	ctx := opCtx(t)
	r := tr.req(t, tr.base, "/")
	first, err := tr.svc.List(ctx, tr.d, r)
	if err != nil || first.NextCursor == "" {
		t.Fatalf("first page: err=%v cursor=%v", errKind(err), first.NextCursor != "")
	}
	r.Cursor = first.NextCursor
	a, errA := tr.svc.List(ctx, tr.d, r)
	b, errB := tr.svc.List(ctx, tr.d, r)
	if errA != nil || errB != nil {
		t.Fatalf("replay: %v / %v", errKind(errA), errKind(errB))
	}
	sameStrings(t, "replayed page", names(a.Entries), names(b.Entries))
	// The cursors' bytes may differ (AWS mints a fresh token per response);
	// each must lead to the same next page.
	if (a.NextCursor == "") != (b.NextCursor == "") {
		t.Fatalf("replayed pages: only one has a next cursor")
	}
	if a.NextCursor != "" {
		r.Cursor = a.NextCursor
		na, errA := tr.svc.List(ctx, tr.d, r)
		r.Cursor = b.NextCursor
		nb, errB := tr.svc.List(ctx, tr.d, r)
		if errA != nil || errB != nil {
			t.Fatalf("follow the cursors: %v / %v", errKind(errA), errKind(errB))
		}
		sameStrings(t, "pages after the replayed cursors", names(na.Entries), names(nb.Entries))
	}
}

// lcMut: a key added after the position appears in the walk; one added before
// it does not.
func lcMut(t *testing.T, tr *lcTree) {
	ctx := opCtx(t)
	r := tr.req(t, tr.base, "")
	first, err := tr.svc.List(ctx, tr.d, r)
	if err != nil || first.NextCursor == "" {
		t.Fatalf("first page: err=%v cursor=%v", errKind(err), first.NextCursor != "")
	}
	before, after := tr.base+"0-before", tr.base+"zz-after"
	sweep(t, tr.target, before, after)
	for _, raw := range []string{before, after} {
		if _, err := tr.d.Put(ctx, mustKey(t, raw), strings.NewReader("x"), 1, backend.PutOptions{}); err != nil {
			t.Fatalf("Put: %v", errKind(err))
		}
	}
	r.Cursor = first.NextCursor
	rest, err := tr.walkAll(ctx, r)
	if err != nil {
		t.Fatalf("walk: %v", errKind(err))
	}
	got := names(rest)
	if !slices.Contains(got, after) {
		t.Errorf("a key added after the position is missing")
	}
	if slices.Contains(got, before) {
		t.Errorf("a key added before the position appeared")
	}
	want := sorted(tr.keys)[len(first.Entries):]
	if !slices.Equal(sorted(slices.DeleteFunc(slices.Clone(got), func(s string) bool { return s == after })), want) {
		t.Errorf("the rest of the walk is not the rest of the original keys")
	}
}

// lcSorted: a sort=name walk is in byte order, folders first.
func lcSorted(t *testing.T, tr *lcTree) {
	ctx := opCtx(t)
	r := tr.req(t, tr.base, "/")
	r.Sort = "name"
	got, err := tr.walkAll(ctx, r)
	if err != nil {
		t.Fatalf("sorted walk: %v", errKind(err))
	}
	var folders, files []string
	for _, n := range tr.expected(tr.base, "/") {
		if strings.HasSuffix(n, "/") {
			folders = append(folders, n)
		} else {
			files = append(files, n)
		}
	}
	sameStrings(t, "sorted walk (folders first, then files, each in byte order)", names(got), append(folders, files...))

	r = tr.req(t, tr.base, "")
	r.Sort = "name"
	flat, err := tr.walkAll(ctx, r)
	if err != nil {
		t.Fatalf("sorted flat walk: %v", errKind(err))
	}
	if !slices.Equal(names(flat), sorted(tr.keys)) {
		t.Errorf("a flat sort=name walk is not in byte order")
	}
}

// lcTokPrefix records what the store does with a continuation token from one
// prefix used on another, and asserts that RumbuFS's cursor refuses it.
func lcTokPrefix(t *testing.T, tr *lcTree) {
	ctx := opCtx(t)
	a, b := tr.base+"d0/", tr.base+"d1/"
	pa, pb := mustPrefix(t, a), mustPrefix(t, b)
	page, err := tr.d.List(ctx, backend.ListOptions{Prefix: pa, Delimiter: "/", MaxKeys: 5})
	if err != nil || page.NextToken == "" {
		t.Fatalf("first provider page: err=%v token=%v", errKind(err), page.NextToken != "")
	}
	detail := ""
	if other, err := tr.d.List(ctx, backend.ListOptions{Prefix: pb, Delimiter: "/", Token: page.NextToken, MaxKeys: 5}); err != nil {
		detail = "provider_error=" + errKind(err)
	} else {
		detail = fmt.Sprintf("provider_entries=%d", len(other.Objects)+len(other.Prefixes))
	}

	r := tr.req(t, a, "/")
	r.Limit = 5
	first, err := tr.svc.List(ctx, tr.d, r)
	if err != nil || first.NextCursor == "" {
		t.Fatalf("first RumbuFS page: err=%v cursor=%v", errKind(err), first.NextCursor != "")
	}
	r = tr.req(t, b, "/")
	r.Limit, r.Cursor = 5, first.NextCursor
	if _, err := tr.svc.List(ctx, tr.d, r); !errors.Is(err, listing.ErrCursorInvalid) {
		t.Errorf("a cursor of one prefix on another: %v, want cursor_invalid", errKind(err))
	}
	observe(t, tr.target, "LC-TOKPREFIX", "list_continuation", detail+" rumbufs=cursor_invalid")
}

func mustPrefix(t *testing.T, raw string) key.Prefix {
	t.Helper()
	p, err := key.ParsePrefix(raw)
	if err != nil {
		t.Fatalf("prefix: %v", err)
	}
	return p
}

// lcBadToken answers ADR 0014 open question 1: what the store does with a
// continuation token that is not its own. Asserted: a cursor that is junk or
// cut short is cursor_invalid, and a validly signed cursor wrapping a token
// the store rejects is cursor_invalid or 503, never a page and never a 500.
// A store that accepts the junk token and serves a page is recorded as
// store_accepts_junk_token: RumbuFS cannot tell, because a signed cursor only
// ever holds a token the same store issued.
func lcBadToken(t *testing.T, tr *lcTree) {
	ctx := opCtx(t)
	prefix := tr.base + "d0/"
	p := mustPrefix(t, prefix)
	page, err := tr.d.List(ctx, backend.ListOptions{Prefix: p, Delimiter: "/", MaxKeys: 5})
	if err != nil || page.NextToken == "" {
		t.Fatalf("first provider page: err=%v token=%v", errKind(err), page.NextToken != "")
	}
	tokens := []struct{ name, token string }{
		{"junk", "Zm9v"},
		{"truncated", page.NextToken[:len(page.NextToken)/2]},
	}
	var parts []string
	for _, tk := range tokens {
		out, storeErr := tr.d.List(ctx, backend.ListOptions{Prefix: p, Delimiter: "/", Token: tk.token, MaxKeys: 5})

		// A cursor RumbuFS itself signed around the bad store token.
		pt, err := json.Marshal(tk.token)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		cur, err := tr.codec.Encode(listing.Binding{Store: "compat-" + tr.target, Prefix: prefix, Delim: "/"}, pt)
		if err != nil {
			t.Fatalf("encode: %v", err)
		}
		r := tr.req(t, prefix, "/")
		r.Limit, r.Cursor = 5, cur
		res, err := tr.svc.List(ctx, tr.d, r)

		if storeErr == nil {
			parts = append(parts, fmt.Sprintf("%s: store_accepts_junk_token entries=%d, rumbufs page_of_%d", tk.name, len(out.Objects)+len(out.Prefixes), len(res.Entries)))
			continue
		}
		answer := ""
		switch {
		case errors.Is(err, listing.ErrCursorInvalid):
			answer = "cursor_invalid"
		case errors.Is(err, backend.ErrUnavailable), errors.Is(err, backend.ErrThrottled), errors.Is(err, listing.ErrListGuard):
			answer = "503"
		case err != nil:
			answer = "other:" + errKind(err)
			t.Errorf("%s token rejected by the store: RumbuFS answered %s, want cursor_invalid or 503", tk.name, answer)
		default:
			answer = fmt.Sprintf("page_of_%d", len(res.Entries))
			t.Errorf("%s token rejected by the store: RumbuFS served a page, want cursor_invalid or 503", tk.name)
		}
		parts = append(parts, fmt.Sprintf("%s: store error=%s, rumbufs %s", tk.name, errKind(storeErr), answer))
	}

	// A cursor that is not RumbuFS's own never reaches the store.
	r := tr.req(t, prefix, "/")
	r.Limit = 5
	first, err := tr.svc.List(ctx, tr.d, r)
	if err != nil || first.NextCursor == "" {
		t.Fatalf("first RumbuFS page: err=%v cursor=%v", errKind(err), first.NextCursor != "")
	}
	for _, bad := range []string{"Zm9v", first.NextCursor[:len(first.NextCursor)/2]} {
		r.Cursor = bad
		if res, err := tr.svc.List(ctx, tr.d, r); !errors.Is(err, listing.ErrCursorInvalid) {
			t.Errorf("a cursor that is not RumbuFS's: err=%v entries=%d, want cursor_invalid", errKind(err), len(res.Entries))
		}
	}
	observe(t, tr.target, "LC-BADTOKEN", "list_continuation", strings.Join(parts, "; ")+"; unsigned or truncated cursors: cursor_invalid")
}

// oddNames are names that an encoded listing must give back unchanged. XML
// cannot carry 0x1f, U+FFFE and U+FFFF at all.
var oddNames = []string{"a b", "a+b", "a%20b", "a%2Bb", "x&y=z", "\u00e9", "c\x1fd", "c\x7fd", "c\uffffd", "c\ufffed", "f +/k"}

// unaddressable are the characters in oddNames that RumbuFS refuses (ADR 0008).
const unaddressable = "\x1f\x7f\ufffe\uffff"

// refused reports whether the store answered with an error status. A store
// that keeps the name but answers with XML that nobody can read did not refuse.
func refused(err error) bool {
	var re *awshttp.ResponseError
	return errors.As(err, &re) && re.HTTPStatusCode() >= 400
}

// putOdd writes the odd names under prefix and returns the keys the store took.
func putOdd(t *testing.T, tr *lcTree, prefix string) []string {
	t.Helper()
	sdk, bucket := sdkClient(t, tr.target), aws.String(env(t, tr.target, "BUCKET"))
	var keys []string
	for _, n := range oddNames {
		k := prefix + n
		sweep(t, tr.target, k)
		_, err := sdk.PutObject(opCtx(t), &s3.PutObjectInput{Bucket: bucket, Key: aws.String(k), Body: strings.NewReader("x")})
		switch {
		case err == nil:
			keys = append(keys, k)
		case refused(err) && strings.ContainsAny(n, unaddressable):
			t.Logf("the store refuses an odd name: %s", errKind(err))
		default:
			t.Fatalf("put: %v", errKind(err))
		}
	}
	return keys
}

// lcCtrlKey: a folder with names that XML cannot carry is listed. RumbuFS leaves
// out those it cannot address.
func lcCtrlKey(t *testing.T, tr *lcTree) {
	prefix := tr.base + "ctl/"
	var want []string
	for _, k := range putOdd(t, tr, prefix) {
		if !strings.ContainsAny(k, unaddressable) {
			want = append(want, k)
		}
	}
	got, err := tr.walkAll(opCtx(t), tr.req(t, prefix, ""))
	if err != nil {
		t.Fatalf("RumbuFS listing: %v", errKind(err))
	}
	sameStrings(t, "folder with odd names", sorted(names(got)), sorted(want))
}

// lcURLEncoding: the driver gives back every name and folder as it was written.
// A wrong decoding would turn one key into another (ADR 0014 section 5).
func lcURLEncoding(t *testing.T, tr *lcTree) {
	prefix := tr.base + "enc +/"
	var want, got []string
	for _, k := range putOdd(t, tr, prefix) {
		want = append(want, strings.TrimSuffix(k, "k"))
	}
	p, err := key.ParsePrefix(prefix)
	if err != nil {
		t.Fatalf("prefix: %v", err)
	}
	for o, page := (backend.ListOptions{Prefix: p, Delimiter: "/", MaxKeys: 3}), 0; ; page++ {
		out, err := tr.d.List(opCtx(t), o)
		if err != nil || page == 20 {
			t.Fatalf("page %d: %v", page, errKind(err))
		}
		for _, e := range out.Objects {
			got = append(got, e.Key)
		}
		got = append(got, out.Prefixes...)
		if !out.Truncated {
			break
		}
		o.Token = out.NextToken
	}
	sameStrings(t, "names", sorted(got), sorted(want))
}

// lcUploads: one open upload with a name that XML cannot carry does not hide the
// others from the sweeper, whatever the page size.
func lcUploads(t *testing.T, tr *lcTree) {
	ctx := opCtx(t)
	sdk, bucket := sdkClient(t, tr.target), aws.String(env(t, tr.target, "BUCKET"))
	prefix := tr.base + "up +/"
	walk := func(size int32) (ups []backend.Upload) {
		t.Helper()
		token := ""
		for range 2000 {
			page, err := tr.d.ListMultipartUploads(ctx, backend.ListUploadsOptions{Token: token, Max: size})
			if err != nil {
				t.Fatalf("list of uploads: %v", errKind(err))
			}
			for _, u := range page.Uploads {
				if strings.HasPrefix(u.Key, prefix) {
					ups = append(ups, u)
				}
			}
			if !page.Truncated {
				return ups
			}
			token = page.NextToken
		}
		t.Fatal("the list of uploads does not end")
		return nil
	}
	var want []string
	for _, n := range oddNames {
		_, err := sdk.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{Bucket: bucket, Key: aws.String(prefix + n)})
		if refused(err) {
			t.Logf("the store refuses an odd name: %s", errKind(err))
			continue
		}
		want = append(want, prefix+n) // an answer that cannot be read is an open upload too
	}
	var ups []backend.Upload
	for _, size := range []int32{1, 4, 0} {
		ups = walk(size)
		var got []string
		for _, u := range ups {
			got = append(got, u.Key)
		}
		sameStrings(t, fmt.Sprintf("uploads, page size %d", size), sorted(got), sorted(want))
	}
	for _, u := range ups {
		if _, err := sdk.AbortMultipartUpload(ctx, &s3.AbortMultipartUploadInput{Bucket: bucket, Key: aws.String(u.Key), UploadId: aws.String(u.ID)}); err != nil {
			t.Errorf("abort: %v", errKind(err))
		}
	}
	if left := walk(0); len(left) != 0 {
		t.Errorf("%d uploads left after the aborts", len(left))
	}
}
