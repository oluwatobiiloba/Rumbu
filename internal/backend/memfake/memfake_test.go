package memfake_test

import (
	"bytes"
	"context"
	"crypto/md5" //nolint:gosec // expected ETag values.
	"encoding/hex"
	"errors"
	"net/http"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/oluwatobiiloba/rumbufs/internal/backend"
	"github.com/oluwatobiiloba/rumbufs/internal/backend/backendtest"
	"github.com/oluwatobiiloba/rumbufs/internal/backend/memfake"
	"github.com/oluwatobiiloba/rumbufs/internal/key"
)

func TestMemfakeConformance(t *testing.T) {
	t.Parallel()
	backendtest.Run(t, func(t *testing.T) backend.Backend { return memfake.New().Serve(t) })
}

func mk(t *testing.T, s string) key.Key {
	t.Helper()
	k, err := key.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func put(t *testing.T, f *memfake.Fake, k key.Key, data string) backend.ObjectInfo {
	t.Helper()
	info, err := f.Put(context.Background(), k, bytes.NewReader([]byte(data)), int64(len(data)), backend.PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return info
}

func TestETags(t *testing.T) {
	t.Parallel()
	f := memfake.New()
	ctx := context.Background()
	k := mk(t, "k")
	sum := md5.Sum([]byte("hello")) //nolint:gosec // see import.
	if got := put(t, f, k, "hello").ETag; got != `"`+hex.EncodeToString(sum[:])+`"` {
		t.Fatalf("single-part etag %s", got)
	}

	id, _ := f.CreateMultipart(ctx, k, backend.PutOptions{})
	e1, _ := f.UploadPart(ctx, k, id, 1, bytes.NewReader([]byte("ab")), 2)
	e2, _ := f.UploadPart(ctx, k, id, 2, bytes.NewReader([]byte("c")), 1)
	info, err := f.CompleteMultipart(ctx, k, id, []backend.CompletedPart{{Number: 1, ETag: e1}, {Number: 2, ETag: e2}}, backend.WriteCondition{})
	if err != nil {
		t.Fatal(err)
	}
	s1, s2 := md5.Sum([]byte("ab")), md5.Sum([]byte("c")) //nolint:gosec // see import.
	total := md5.Sum(append(s1[:], s2[:]...))             //nolint:gosec // see import.
	if want := `"` + hex.EncodeToString(total[:]) + `-2"`; info.ETag != want {
		t.Fatalf("multipart etag %s, want %s", info.ETag, want)
	}
	if f.OpenUploads() != 0 {
		t.Fatal("completed upload still open")
	}
	_, err = f.CompleteMultipart(ctx, k, id, nil, backend.WriteCondition{})
	if !errors.Is(err, backend.ErrNoSuchUpload) {
		t.Fatalf("second complete: %v", err)
	}
	_, err = f.CompleteMultipart(ctx, k, "nope", nil, backend.WriteCondition{})
	if !errors.Is(err, backend.ErrNoSuchUpload) {
		t.Fatalf("unknown upload: %v", err)
	}
}

func TestConditionOrder(t *testing.T) {
	t.Parallel()
	f := memfake.New()
	ctx := context.Background()
	k := mk(t, "k")
	info := put(t, f, k, "x")
	future := time.Now().Add(time.Hour)
	past := time.Now().Add(-time.Hour)

	tests := []struct {
		name string
		c    backend.Conditions
		want error
	}{
		{"none", backend.Conditions{}, nil},
		{"if-match star", backend.Conditions{IfMatch: "*"}, nil},
		{"if-match list", backend.Conditions{IfMatch: `"zz", ` + info.ETag}, nil},
		{"if-match weak is not strong", backend.Conditions{IfMatch: "W/" + info.ETag}, backend.ErrPreconditionFailed},
		{"if-match beats if-none-match", backend.Conditions{IfMatch: `"zz"`, IfNoneMatch: info.ETag}, backend.ErrPreconditionFailed},
		{"if-match ok skips unmodified-since", backend.Conditions{IfMatch: info.ETag, IfUnmodifiedSince: past}, nil},
		{"unmodified-since fails", backend.Conditions{IfUnmodifiedSince: past}, backend.ErrPreconditionFailed},
		{"unmodified-since ok", backend.Conditions{IfUnmodifiedSince: future}, nil},
		{"if-none-match hit", backend.Conditions{IfNoneMatch: info.ETag}, backend.ErrNotModified},
		{"if-none-match weak", backend.Conditions{IfNoneMatch: "W/" + info.ETag}, backend.ErrNotModified},
		{"if-none-match star", backend.Conditions{IfNoneMatch: "*"}, backend.ErrNotModified},
		{"if-none-match miss", backend.Conditions{IfNoneMatch: `"zz"`}, nil},
		{"if-none-match miss ignores modified-since", backend.Conditions{IfNoneMatch: `"zz"`, IfModifiedSince: future}, nil},
		{"modified-since not modified", backend.Conditions{IfModifiedSince: future}, backend.ErrNotModified},
		{"modified-since modified", backend.Conditions{IfModifiedSince: past}, nil},
		{"unmodified-since before none-match", backend.Conditions{IfUnmodifiedSince: past, IfNoneMatch: info.ETag}, backend.ErrPreconditionFailed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, herr := f.Head(ctx, k, tt.c)
			_, gerr := f.Get(ctx, k, backend.GetOptions{Conditions: tt.c})
			for _, err := range []error{herr, gerr} {
				if tt.want == nil && err != nil || tt.want != nil && !errors.Is(err, tt.want) {
					t.Fatalf("got %v, want %v", err, tt.want)
				}
			}
			var be *backend.Error
			if errors.Is(tt.want, backend.ErrNotModified) && (!errors.As(gerr, &be) || be.ETag != info.ETag) {
				t.Fatalf("304 must carry the ETag, got %v", gerr)
			}
		})
	}
}

func TestRanges(t *testing.T) {
	t.Parallel()
	f := memfake.New()
	k := mk(t, "k")
	put(t, f, k, "0123456789")
	tests := []struct {
		rng     string
		want    string
		cr      *backend.ContentRange
		wantErr error
	}{
		{"bytes=2-4", "234", &backend.ContentRange{Start: 2, End: 4, Total: 10}, nil},
		{"bytes=7-", "789", &backend.ContentRange{Start: 7, End: 9, Total: 10}, nil},
		{"bytes=-3", "789", &backend.ContentRange{Start: 7, End: 9, Total: 10}, nil},
		{"bytes=-99", "0123456789", &backend.ContentRange{Start: 0, End: 9, Total: 10}, nil},
		{"bytes=5-99", "56789", &backend.ContentRange{Start: 5, End: 9, Total: 10}, nil},
		{"bytes=10-", "", nil, backend.ErrRangeNotSatisfiable},
		{"bytes=-0", "", nil, backend.ErrRangeNotSatisfiable},
		{"bytes=x-y", "0123456789", nil, nil},
		{"lines=1-2", "0123456789", nil, nil},
		{"", "0123456789", nil, nil},
	}
	for _, tt := range tests {
		o, err := f.Get(context.Background(), k, backend.GetOptions{Range: tt.rng})
		if tt.wantErr != nil {
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("%q: %v", tt.rng, err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%q: %v", tt.rng, err)
		}
		var buf bytes.Buffer
		if _, err := buf.ReadFrom(o.Body); err != nil {
			t.Fatal(err)
		}
		if o.Info.Size != 10 {
			t.Fatalf("%q: Info.Size = %d, want 10", tt.rng, o.Info.Size)
		}
		if buf.String() != tt.want || (tt.cr == nil) != (o.Range == nil) || (tt.cr != nil && *o.Range != *tt.cr) {
			t.Fatalf("%q: body %q range %+v", tt.rng, buf.String(), o.Range)
		}
	}
}

func TestLastModifiedWholeSeconds(t *testing.T) {
	t.Parallel()
	f := memfake.New()
	info := put(t, f, mk(t, "k"), "x")
	if info.LastModified.IsZero() || info.LastModified.Nanosecond() != 0 {
		t.Fatalf("LastModified = %v", info.LastModified)
	}
}

func TestCopiesAreIsolated(t *testing.T) {
	t.Parallel()
	f := memfake.New()
	k := mk(t, "dir/k")
	meta := map[string]string{"Rumbufs-ID": "a"}
	if _, err := f.Put(context.Background(), k, bytes.NewReader([]byte("abc")), 3, backend.PutOptions{Metadata: meta}); err != nil {
		t.Fatal(err)
	}
	meta["rumbufs-id"] = "changed"
	data, got, ok := f.Object("dir/k")
	if !ok || string(data) != "abc" || got["rumbufs-id"] != "a" {
		t.Fatalf("got %q %v %v", data, got, ok)
	}
	data[0] = 'z'
	got["rumbufs-id"] = "z"
	data, got, _ = f.Object("dir/k")
	if string(data) != "abc" || got["rumbufs-id"] != "a" {
		t.Fatal("Object must return copies")
	}
	if _, _, ok := f.Object("missing"); ok {
		t.Fatal("missing object reported present")
	}
}

func TestFailIsSticky(t *testing.T) {
	t.Parallel()
	f := memfake.New()
	ctx := context.Background()
	k := mk(t, "k")
	boom := &backend.Error{Op: "Put", Kind: backend.ErrUnavailable}
	f.Fail("Put", boom)
	for range 2 {
		if _, err := f.Put(ctx, k, bytes.NewReader(nil), 0, backend.PutOptions{}); !errors.Is(err, backend.ErrUnavailable) {
			t.Fatalf("got %v", err)
		}
	}
	if _, _, ok := f.Object("k"); ok {
		t.Fatal("failed Put stored an object")
	}
	f.Fail("Put", nil)
	put(t, f, k, "ok")
	want := []string{"Put", "Put", "Put"}
	if got := f.Calls(); !slices.Equal(got, want) {
		t.Fatalf("Calls = %v", got)
	}
}

func TestCallsReturnsCopyAndNames(t *testing.T) {
	t.Parallel()
	f := memfake.New()
	ctx := context.Background()
	k := mk(t, "k")
	_, _ = f.Head(ctx, k, backend.Conditions{})
	_, _ = f.Get(ctx, k, backend.GetOptions{})
	_ = f.Delete(ctx, k)
	_ = f.CheckBucket(ctx)
	id, _ := f.CreateMultipart(ctx, k, backend.PutOptions{})
	if f.OpenUploads() != 1 {
		t.Fatal("upload not counted")
	}
	_, _ = f.UploadPart(ctx, k, id, 1, bytes.NewReader(nil), 0)
	_ = f.AbortMultipart(ctx, k, id)
	if f.OpenUploads() != 0 {
		t.Fatal("aborted upload still open")
	}
	_, _ = f.CompleteMultipart(ctx, k, id, nil, backend.WriteCondition{})
	got := f.Calls()
	want := []string{"Head", "Get", "Delete", "CheckBucket", "CreateMultipart", "UploadPart", "AbortMultipart", "CompleteMultipart"}
	if !slices.Equal(got, want) {
		t.Fatalf("Calls = %v", got)
	}
	got[0] = "mutated"
	if f.Calls()[0] != "Head" {
		t.Fatal("Calls must return a copy")
	}
}

func TestBlock(t *testing.T) {
	t.Parallel()
	f := memfake.New()
	k := mk(t, "k")
	put(t, f, k, "x")

	release := f.Block("Head")
	done := make(chan error, 1)
	go func() {
		_, err := f.Head(context.Background(), k, backend.Conditions{})
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("Head returned while blocked: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	// The mutex is free while a call is blocked.
	if _, err := f.Get(context.Background(), k, backend.GetOptions{}); err != nil {
		t.Fatal(err)
	}
	release()
	release()
	if err := <-done; err != nil {
		t.Fatalf("after release: %v", err)
	}

	f.Block("Get")
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(20 * time.Millisecond); cancel() }()
	if _, err := f.Get(ctx, k, backend.GetOptions{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
}

func TestConcurrent(t *testing.T) {
	t.Parallel()
	f := memfake.New()
	k := mk(t, "k")
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			ctx := context.Background()
			for range 50 {
				_, _ = f.Put(ctx, k, bytes.NewReader([]byte("abc")), 3, backend.PutOptions{})
				_, _ = f.Head(ctx, k, backend.Conditions{})
				_ = f.Delete(ctx, k)
				_ = f.Calls()
			}
		})
	}
	wg.Wait()
}

func prefix(t *testing.T, s string) key.Prefix {
	t.Helper()
	p, err := key.ParsePrefix(s)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestMemfakeListHook(t *testing.T) {
	t.Parallel()
	f := memfake.New()
	put(t, f, mk(t, "a"), "1")
	f.SetListHook(func(_ backend.ListOptions, p backend.ListPage) backend.ListPage {
		p.Prefixes = append(p.Prefixes, "hooked/")
		return p
	})
	page, err := f.List(context.Background(), backend.ListOptions{})
	if err != nil || !slices.Equal(page.Prefixes, []string{"hooked/"}) || len(page.Objects) != 1 {
		t.Fatalf("page = %+v, %v", page, err)
	}
}

func TestMemfakePutRaw(t *testing.T) {
	t.Parallel()
	f := memfake.New()
	f.PutRaw("a/../b", []byte("x"), map[string]string{"X": "1"})
	data, meta, ok := f.Object("a/../b")
	if !ok || string(data) != "x" || meta["x"] != "1" {
		t.Fatalf("Object = %q %v %v", data, meta, ok)
	}
	page, err := f.List(context.Background(), backend.ListOptions{})
	if err != nil || len(page.Objects) != 1 || page.Objects[0].Key != "a/../b" {
		t.Fatalf("page = %+v, %v", page, err)
	}
}

func TestMemfakeListSemantics(t *testing.T) {
	t.Parallel()
	f := memfake.New()
	ctx := context.Background()
	for _, k := range []string{"p/a", "p/b/c", "p/b/d", "p/e"} {
		put(t, f, mk(t, k), "x")
	}
	o := backend.ListOptions{Prefix: prefix(t, "p/"), Delimiter: "/", MaxKeys: 2}
	var names []string
	for range 5 {
		page, err := f.List(ctx, o)
		if err != nil {
			t.Fatal(err)
		}
		for _, x := range page.Objects {
			names = append(names, x.Key)
		}
		names = append(names, page.Prefixes...)
		if !page.Truncated {
			break
		}
		o.Token = page.NextToken
	}
	slices.Sort(names)
	if want := []string{"p/a", "p/b/", "p/e"}; !slices.Equal(names, want) {
		t.Fatalf("names = %v", names)
	}
	o.Token = "!!not base64!!"
	if _, err := f.List(ctx, o); !errors.Is(err, backend.ErrInvalidToken) {
		t.Fatalf("got %v", err)
	}
}

func TestMemfakeUnverified(t *testing.T) {
	t.Parallel()
	f := memfake.New()
	f.Unverified("Put", true)
	info, err := f.Put(context.Background(), mk(t, "k"), bytes.NewReader([]byte("x")), 1, backend.PutOptions{})
	var be *backend.Error
	if !errors.Is(err, backend.ErrUnverified) || !errors.As(err, &be) || be.ETag == "" || be.LastModified.IsZero() {
		t.Fatalf("err = %v", err)
	}
	if info.ETag == "" || info.LastModified.IsZero() || info.Size != 0 {
		t.Fatalf("info = %+v", info)
	}
	if _, _, ok := f.Object("k"); !ok {
		t.Fatal("the write must have happened")
	}
}

func TestMemfakeIgnoreCopyIfMatch(t *testing.T) {
	t.Parallel()
	f := memfake.New()
	ctx := context.Background()
	src, dst := mk(t, "s"), mk(t, "d")
	put(t, f, src, "x")
	if _, err := f.Copy(ctx, src, dst, backend.CopyOptions{IfMatch: `"stale"`}); !errors.Is(err, backend.ErrPreconditionFailed) {
		t.Fatalf("got %v", err)
	}
	f.IgnoreCopyIfMatch(true)
	if _, err := f.Copy(ctx, src, dst, backend.CopyOptions{IfMatch: `"stale"`}); err != nil {
		t.Fatalf("got %v", err)
	}
}

func TestMemfakePeakConcurrent(t *testing.T) {
	t.Parallel()
	f := memfake.New()
	release := f.Block("CheckBucket")
	var wg sync.WaitGroup
	for range 3 {
		wg.Go(func() { _ = f.CheckBucket(context.Background()) })
	}
	deadline := time.Now().Add(5 * time.Second)
	for f.PeakConcurrent("CheckBucket") < 3 {
		if time.Now().After(deadline) {
			release()
			wg.Wait()
			t.Fatalf("peak concurrency %d did not reach 3 in time", f.PeakConcurrent("CheckBucket"))
		}
		time.Sleep(time.Millisecond)
	}
	release()
	wg.Wait()
	if got := f.PeakConcurrent("CheckBucket"); got != 3 {
		t.Fatalf("peak = %d", got)
	}
}

func TestMemfakeCopyKeepsHeaders(t *testing.T) {
	t.Parallel()
	f := memfake.New()
	ctx := context.Background()
	src, dst := mk(t, "s"), mk(t, "d")
	src0 := put(t, f, src, "x")
	h := backend.ContentHeaders{ContentType: "text/csv", CacheControl: "no-store", ContentDisposition: "inline", ContentEncoding: "gzip", ContentLanguage: "en", Expires: "Tue, 01 Jan 2030 00:00:00 GMT"}
	info, err := f.Copy(ctx, src, dst, backend.CopyOptions{Headers: h, Metadata: map[string]string{"A": "b"}, Preserve: map[string]string{"p": "q"}})
	if err != nil || info.ETag != src0.ETag {
		t.Fatalf("Copy = %+v, %v", info, err)
	}
	got, err := f.Head(ctx, dst, backend.Conditions{})
	if err != nil || got.Headers() != h || got.Preserve["p"] != "q" || got.Metadata["a"] != "b" {
		t.Fatalf("Head = %+v, %v", got, err)
	}
	if _, err := f.Copy(ctx, mk(t, "nope"), dst, backend.CopyOptions{}); !errors.Is(err, backend.ErrNotFound) {
		t.Fatalf("got %v", err)
	}
}

func TestMemfakeConformanceSkipsWithoutCaps(t *testing.T) {
	t.Parallel()
	backendtest.Run(t, func(*testing.T) backend.Backend { return memfake.NewWithCaps(backend.Capabilities{}) })
}

func TestMemfakeFailN(t *testing.T) {
	t.Parallel()
	f := memfake.New()
	boom := &backend.Error{Op: "CheckBucket", Kind: backend.ErrUnavailable}
	f.FailN("CheckBucket", boom, 2)
	for i := range 2 {
		if err := f.CheckBucket(context.Background()); !errors.Is(err, backend.ErrUnavailable) {
			t.Fatalf("call %d: got %v", i, err)
		}
	}
	if err := f.CheckBucket(context.Background()); err != nil {
		t.Fatalf("third call: got %v", err)
	}
	if got := len(f.Calls()); got != 3 {
		t.Fatalf("calls = %d, want 3", got)
	}
}

func TestServeKeepsHooksForRumbuFS(t *testing.T) {
	t.Parallel()
	f := memfake.New().Serve(t)
	ctx := context.Background()
	p, err := f.PresignPut(ctx, mk(t, "a"), backend.PutOptions{}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	f.Fail("Put", backend.ErrUnavailable) // RumbuFS's writes fail, the client's do not
	req, err := http.NewRequestWithContext(ctx, p.Method, p.URL, bytes.NewReader([]byte("x")))
	if err != nil {
		t.Fatal(err)
	}
	for n, v := range p.Headers {
		req.Header.Set(n, v)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if data, _, ok := f.Object("a"); res.StatusCode != http.StatusOK || !ok || string(data) != "x" {
		t.Fatalf("status %d, stored %q, %v", res.StatusCode, data, ok)
	}
	if got := f.Calls(); !slices.Equal(got, []string{"PresignPut"}) {
		t.Fatalf("calls = %v", got)
	}
	f.Fail("PresignGet", backend.ErrUnavailable)
	if _, err := f.PresignGet(ctx, mk(t, "a"), backend.PresignGetOptions{}, time.Minute); !errors.Is(err, backend.ErrUnavailable) {
		t.Fatalf("injected failure: got %v", err)
	}
}
