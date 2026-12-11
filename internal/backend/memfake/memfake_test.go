package memfake_test

import (
	"bytes"
	"context"
	"crypto/md5" //nolint:gosec // expected ETag values.
	"encoding/hex"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/oluwatobiiloba/rumbu/internal/backend"
	"github.com/oluwatobiiloba/rumbu/internal/backend/backendtest"
	"github.com/oluwatobiiloba/rumbu/internal/backend/memfake"
	"github.com/oluwatobiiloba/rumbu/internal/key"
)

func TestMemfakeConformance(t *testing.T) {
	t.Parallel()
	backendtest.Run(t, func(*testing.T) backend.Backend { return memfake.New() })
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
	info, err := f.CompleteMultipart(ctx, k, id, []backend.CompletedPart{{Number: 1, ETag: e1}, {Number: 2, ETag: e2}})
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
	_, err = f.CompleteMultipart(ctx, k, id, nil)
	if !errors.Is(err, backend.ErrNotFound) {
		t.Fatalf("second complete: %v", err)
	}
	_, err = f.CompleteMultipart(ctx, k, "nope", nil)
	if !errors.Is(err, backend.ErrNotFound) {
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
	meta := map[string]string{"Rumbu-ID": "a"}
	if _, err := f.Put(context.Background(), k, bytes.NewReader([]byte("abc")), 3, backend.PutOptions{Metadata: meta}); err != nil {
		t.Fatal(err)
	}
	meta["rumbu-id"] = "changed"
	data, got, ok := f.Object("dir/k")
	if !ok || string(data) != "abc" || got["rumbu-id"] != "a" {
		t.Fatalf("got %q %v %v", data, got, ok)
	}
	data[0] = 'z'
	got["rumbu-id"] = "z"
	data, got, _ = f.Object("dir/k")
	if string(data) != "abc" || got["rumbu-id"] != "a" {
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
	_, _ = f.CompleteMultipart(ctx, k, id, nil)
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
