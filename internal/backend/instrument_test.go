package backend_test

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/oluwatobiiloba/rumbufs/internal/backend"
	"github.com/oluwatobiiloba/rumbufs/internal/backend/memfake"
	"github.com/oluwatobiiloba/rumbufs/internal/key"
)

func TestInstrument(t *testing.T) {
	t.Parallel()
	type call struct {
		op  string
		err error
	}
	var got []call
	obs := func(op string, err error, d time.Duration) {
		if d < 0 {
			t.Errorf("negative duration for %s", op)
		}
		got = append(got, call{op, err})
	}
	fake := memfake.New()
	b := backend.Instrument(fake, obs)
	ctx := context.Background()
	k, err := key.Parse("a/b")
	if err != nil {
		t.Fatal(err)
	}

	_, _ = b.Head(ctx, k, backend.Conditions{})
	_, _ = b.Get(ctx, k, backend.GetOptions{})
	_, _ = b.Put(ctx, k, bytes.NewReader([]byte("x")), 1, backend.PutOptions{})
	id, _ := b.CreateMultipart(ctx, k, backend.PutOptions{})
	etag, _ := b.UploadPart(ctx, k, id, 1, bytes.NewReader([]byte("y")), 1)
	_, _ = b.CompleteMultipart(ctx, k, id, []backend.CompletedPart{{Number: 1, ETag: etag}}, backend.WriteCondition{})
	id2, _ := b.CreateMultipart(ctx, k, backend.PutOptions{})
	_ = b.AbortMultipart(ctx, k, id2)
	_ = b.CheckBucket(ctx)
	_ = b.Delete(ctx, k)

	wantOps := []string{"Head", "Get", "Put", "CreateMultipart", "UploadPart", "CompleteMultipart", "CreateMultipart", "AbortMultipart", "CheckBucket", "Delete"}
	if len(got) != len(wantOps) {
		t.Fatalf("observed %d calls, want %d: %v", len(got), len(wantOps), got)
	}
	for i, op := range wantOps {
		if got[i].op != op {
			t.Fatalf("call %d = %s, want %s", i, got[i].op, op)
		}
	}
	if !errors.Is(got[0].err, backend.ErrNotFound) || !errors.Is(got[1].err, backend.ErrNotFound) {
		t.Fatalf("Head and Get on a missing key must report ErrNotFound, got %v and %v", got[0].err, got[1].err)
	}
	for _, c := range got[2:] {
		if c.err != nil {
			t.Fatalf("%s: unexpected error %v", c.op, c.err)
		}
	}
	// Errors injected by the fake pass through unchanged.
	boom := &backend.Error{Op: "Delete", Kind: backend.ErrUnavailable}
	fake.Fail("Delete", boom)
	got = nil
	if err := b.Delete(ctx, k); !errors.Is(err, backend.ErrUnavailable) {
		t.Fatalf("got %v", err)
	}
	if len(got) != 1 || got[0].op != "Delete" || !errors.Is(got[0].err, backend.ErrUnavailable) {
		t.Fatalf("observer saw %v", got)
	}
}

func TestInstrumentPassesListCopyCapabilities(t *testing.T) {
	t.Parallel()
	var ops []string
	fake := memfake.New()
	b := backend.Instrument(fake, func(op string, _ error, _ time.Duration) { ops = append(ops, op) })
	ctx := context.Background()
	src, _ := key.Parse("a/src")
	dst, _ := key.Parse("a/dst")
	if _, err := b.Put(ctx, src, bytes.NewReader([]byte("x")), 1, backend.PutOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Copy(ctx, src, dst, backend.CopyOptions{}); err != nil {
		t.Fatal(err)
	}
	p, _ := key.ParsePrefix("a/")
	page, err := b.List(ctx, backend.ListOptions{Prefix: p})
	if err != nil || len(page.Objects) != 2 {
		t.Fatalf("List = %+v, %v", page, err)
	}
	if b.Capabilities() != fake.Capabilities() || !b.Capabilities().ServerSideCopy {
		t.Fatal("Capabilities must pass through")
	}
	if want := []string{"Put", "Copy", "List"}; !slices.Equal(ops, want) {
		t.Fatalf("observed %v, want %v (Capabilities is not observed)", ops, want)
	}
	fake.Fail("List", &backend.Error{Op: "List", Kind: backend.ErrThrottled})
	if _, err := b.List(ctx, backend.ListOptions{Prefix: p}); !errors.Is(err, backend.ErrThrottled) {
		t.Fatalf("got %v", err)
	}
}

func TestInstrumentDirect(t *testing.T) {
	t.Parallel()
	var ops []string
	fake := memfake.New()
	b := backend.Instrument(fake, func(op string, _ error, _ time.Duration) { ops = append(ops, op) })
	ctx := context.Background()
	k, _ := key.Parse("a/b")
	id, err := b.CreateMultipart(ctx, k, backend.PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.UploadPart(ctx, k, id, 4, bytes.NewReader([]byte("y")), 1); err != nil {
		t.Fatal(err)
	}
	if parts, err := backend.AllParts(ctx, b, k, id); err != nil || len(parts) != 1 || parts[0].Number != 4 {
		t.Fatalf("AllParts = %+v, %v", parts, err)
	}
	if page, err := b.ListMultipartUploads(ctx, backend.ListUploadsOptions{}); err != nil || len(page.Uploads) != 1 || page.Uploads[0].ID != id {
		t.Fatalf("ListMultipartUploads = %+v, %v", page, err)
	}
	get, err1 := b.PresignGet(ctx, k, backend.PresignGetOptions{}, time.Minute)
	put, err2 := b.PresignPut(ctx, k, backend.PutOptions{}, time.Minute)
	part, err3 := b.PresignPart(ctx, k, id, 1, time.Minute)
	if err := errors.Join(err1, err2, err3); err != nil {
		t.Fatal(err)
	}
	if get.Method != "GET" || put.Method != "PUT" || part.Method != "PUT" || get.URL == "" || put.URL == part.URL {
		t.Fatal("the presigned requests are mixed up")
	}
	if want := []string{"CreateMultipart", "UploadPart", "ListParts", "ListMultipartUploads"}; !slices.Equal(ops, want) {
		t.Fatalf("observed %v, want %v (signing makes no backend call)", ops, want)
	}
}
