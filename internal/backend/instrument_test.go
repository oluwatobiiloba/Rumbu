package backend_test

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/oluwatobiiloba/rumbu/internal/backend"
	"github.com/oluwatobiiloba/rumbu/internal/backend/memfake"
	"github.com/oluwatobiiloba/rumbu/internal/key"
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
	_, _ = b.CompleteMultipart(ctx, k, id, []backend.CompletedPart{{Number: 1, ETag: etag}})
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
