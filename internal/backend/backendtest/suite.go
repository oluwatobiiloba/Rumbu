// Package backendtest is the conformance suite every backend.Backend must
// pass: the in-memory fake and, through the same Run, the S3 driver against
// real providers. It sticks to S3 semantics, so it checks ETags only for
// shape and LastModified only for presence.
package backendtest

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"maps"
	"testing"
	"time"

	"github.com/oluwatobiiloba/rumbu/internal/backend"
	"github.com/oluwatobiiloba/rumbu/internal/key"
)

const (
	opTimeout = 60 * time.Second
	minPart   = 5 << 20 // S3 minimum size of every part but the last
)

// Run executes the suite. newBackend is called once per subtest. Every object
// is created under a prefix unique to this call and deleted on cleanup.
func Run(t *testing.T, newBackend func(t *testing.T) backend.Backend) {
	t.Helper()
	var rnd [4]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		t.Fatal(err)
	}
	prefix := "betest-" + hex.EncodeToString(rnd[:]) + "/"

	cases := []struct {
		name string
		fn   func(t *testing.T, e *env)
	}{
		{"BE-PutHeadGetDelete", testPutHeadGetDelete},
		{"BE-HeadMissing", testHeadMissing},
		{"BE-GetMissing", testGetMissing},
		{"BE-DeleteMissing", testDeleteMissing},
		{"BE-Range206", testRange206},
		{"BE-RangePastEnd", testRangePastEnd},
		{"BE-IfNoneMatch304", testIfNoneMatch304},
		{"BE-IfMatch412", testIfMatch412},
		{"BE-HeadIfNoneMatch304", testHeadIfNoneMatch304},
		{"BE-Multipart", testMultipart},
		{"BE-AbortMultipart", testAbortMultipart},
		{"BE-MetadataRoundTrip", testMetadataRoundTrip},
		{"BE-ContentType", testContentType},
		{"BE-ZeroByte", testZeroByte},
		{"BE-CheckBucket", testCheckBucket},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := &env{b: newBackend(t), prefix: prefix}
			c.fn(t, e)
		})
	}
}

type env struct {
	b      backend.Backend
	prefix string
}

func ctx(t *testing.T) context.Context {
	t.Helper()
	c, cancel := context.WithTimeout(context.Background(), opTimeout)
	t.Cleanup(cancel)
	return c
}

// key returns a key under the suite prefix and schedules its deletion.
func (e *env) key(t *testing.T, name string) key.Key {
	t.Helper()
	k, err := key.Parse(e.prefix + name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		c, cancel := context.WithTimeout(context.Background(), opTimeout)
		defer cancel()
		if err := e.b.Delete(c, k); err != nil {
			t.Errorf("cleanup delete: %v", err)
		}
	})
	return k
}

func (e *env) put(t *testing.T, name string, data []byte, o backend.PutOptions) (key.Key, backend.ObjectInfo) {
	t.Helper()
	k := e.key(t, name)
	info, err := e.b.Put(ctx(t), k, bytes.NewReader(data), int64(len(data)), o)
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	return k, info
}

func pattern(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*7 + i/251)
	}
	return b
}

func drain(t *testing.T, o *backend.Object) []byte {
	t.Helper()
	defer func() {
		if err := o.Body.Close(); err != nil {
			t.Errorf("close body: %v", err)
		}
	}()
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(o.Body); err != nil {
		t.Fatalf("read body: %v", err)
	}
	return buf.Bytes()
}

func wantKind(t *testing.T, err, kind error) {
	t.Helper()
	if !errors.Is(err, kind) {
		t.Fatalf("got error %v, want kind %v", err, kind)
	}
}

func looksLikeETag(s string) bool {
	return len(s) > 2 && s[0] == '"' && s[len(s)-1] == '"'
}

func testPutHeadGetDelete(t *testing.T, e *env) {
	data := pattern(1000)
	k, put := e.put(t, "phgd", data, backend.PutOptions{})
	if put.Size != int64(len(data)) || !looksLikeETag(put.ETag) {
		t.Fatalf("Put info = %+v", put)
	}
	head, err := e.b.Head(ctx(t), k, backend.Conditions{})
	if err != nil {
		t.Fatalf("Head: %v", err)
	}
	if head.Size != int64(len(data)) || head.ETag != put.ETag || head.LastModified.IsZero() {
		t.Fatalf("Head info = %+v, Put etag %s", head, put.ETag)
	}
	got, err := e.b.Get(ctx(t), k, backend.GetOptions{})
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.Range != nil || got.Info.ETag != put.ETag || got.Info.Size != int64(len(data)) {
		t.Fatalf("Get info = %+v range %v", got.Info, got.Range)
	}
	if !bytes.Equal(drain(t, got), data) {
		t.Fatal("body differs")
	}
	if err := e.b.Delete(ctx(t), k); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	_, err = e.b.Head(ctx(t), k, backend.Conditions{})
	wantKind(t, err, backend.ErrNotFound)
}

func testHeadMissing(t *testing.T, e *env) {
	_, err := e.b.Head(ctx(t), e.key(t, "missing"), backend.Conditions{})
	wantKind(t, err, backend.ErrNotFound)
}

func testGetMissing(t *testing.T, e *env) {
	_, err := e.b.Get(ctx(t), e.key(t, "missing"), backend.GetOptions{})
	wantKind(t, err, backend.ErrNotFound)
}

func testDeleteMissing(t *testing.T, e *env) {
	if err := e.b.Delete(ctx(t), e.key(t, "missing")); err != nil {
		t.Fatalf("Delete of a missing key: %v", err)
	}
}

func testRange206(t *testing.T, e *env) {
	data := pattern(100)
	k, _ := e.put(t, "range", data, backend.PutOptions{})
	got, err := e.b.Get(ctx(t), k, backend.GetOptions{Range: "bytes=10-19"})
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.Range == nil || *got.Range != (backend.ContentRange{Start: 10, End: 19, Total: 100}) {
		t.Fatalf("Range = %+v", got.Range)
	}
	if got.Info.Size != 100 {
		t.Fatalf("Info.Size = %d on a ranged Get, want the whole object size 100", got.Info.Size)
	}
	if !bytes.Equal(drain(t, got), data[10:20]) {
		t.Fatal("range body differs")
	}
}

func testRangePastEnd(t *testing.T, e *env) {
	k, _ := e.put(t, "range", pattern(100), backend.PutOptions{})
	_, err := e.b.Get(ctx(t), k, backend.GetOptions{Range: "bytes=1000-"})
	wantKind(t, err, backend.ErrRangeNotSatisfiable)
}

func testIfNoneMatch304(t *testing.T, e *env) {
	k, put := e.put(t, "inm", pattern(10), backend.PutOptions{})
	_, err := e.b.Get(ctx(t), k, backend.GetOptions{Conditions: backend.Conditions{IfNoneMatch: put.ETag}})
	wantKind(t, err, backend.ErrNotModified)
	var be *backend.Error
	if !errors.As(err, &be) || be.ETag != put.ETag {
		t.Fatalf("ErrNotModified must carry the ETag %s, got %+v", put.ETag, be)
	}
}

func testIfMatch412(t *testing.T, e *env) {
	k, put := e.put(t, "im", pattern(10), backend.PutOptions{})
	_, err := e.b.Get(ctx(t), k, backend.GetOptions{Conditions: backend.Conditions{IfMatch: `"0000"`}})
	wantKind(t, err, backend.ErrPreconditionFailed)
	got, err := e.b.Get(ctx(t), k, backend.GetOptions{Conditions: backend.Conditions{IfMatch: put.ETag}})
	if err != nil {
		t.Fatalf("matching If-Match: %v", err)
	}
	drain(t, got)
}

func testHeadIfNoneMatch304(t *testing.T, e *env) {
	k, put := e.put(t, "hinm", pattern(10), backend.PutOptions{})
	_, err := e.b.Head(ctx(t), k, backend.Conditions{IfNoneMatch: put.ETag})
	wantKind(t, err, backend.ErrNotModified)
}

func testMultipart(t *testing.T, e *env) {
	k := e.key(t, "multipart")
	id, err := e.b.CreateMultipart(ctx(t), k, backend.PutOptions{ContentType: "text/plain"})
	if err != nil {
		t.Fatalf("CreateMultipart: %v", err)
	}
	t.Cleanup(func() {
		c, cancel := context.WithTimeout(context.Background(), opTimeout)
		defer cancel()
		// Ignored: after a successful complete or abort the upload is gone.
		_ = e.b.AbortMultipart(c, k, id)
	})
	p1, p2 := pattern(minPart), []byte{0x42}
	e1, err := e.b.UploadPart(ctx(t), k, id, 1, bytes.NewReader(p1), int64(len(p1)))
	if err != nil || !looksLikeETag(e1) {
		t.Fatalf("UploadPart 1: %q, %v", e1, err)
	}
	e2, err := e.b.UploadPart(ctx(t), k, id, 2, bytes.NewReader(p2), int64(len(p2)))
	if err != nil || !looksLikeETag(e2) {
		t.Fatalf("UploadPart 2: %q, %v", e2, err)
	}
	info, err := e.b.CompleteMultipart(ctx(t), k, id, []backend.CompletedPart{{Number: 1, ETag: e1}, {Number: 2, ETag: e2}})
	if err != nil {
		t.Fatalf("CompleteMultipart: %v", err)
	}
	if info.Size != int64(len(p1)+len(p2)) || !looksLikeETag(info.ETag) {
		t.Fatalf("Complete info = %+v", info)
	}
	got, err := e.b.Get(ctx(t), k, backend.GetOptions{})
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if !bytes.Equal(drain(t, got), append(bytes.Clone(p1), p2...)) {
		t.Fatal("assembled body differs")
	}
}

func testAbortMultipart(t *testing.T, e *env) {
	k := e.key(t, "abort")
	id, err := e.b.CreateMultipart(ctx(t), k, backend.PutOptions{})
	if err != nil {
		t.Fatalf("CreateMultipart: %v", err)
	}
	t.Cleanup(func() {
		c, cancel := context.WithTimeout(context.Background(), opTimeout)
		defer cancel()
		// Ignored: after a successful complete or abort the upload is gone.
		_ = e.b.AbortMultipart(c, k, id)
	})
	part := pattern(minPart)
	if _, err := e.b.UploadPart(ctx(t), k, id, 1, bytes.NewReader(part), int64(len(part))); err != nil {
		t.Fatalf("UploadPart: %v", err)
	}
	if err := e.b.AbortMultipart(ctx(t), k, id); err != nil {
		t.Fatalf("AbortMultipart: %v", err)
	}
	_, err = e.b.Get(ctx(t), k, backend.GetOptions{})
	wantKind(t, err, backend.ErrNotFound)
}

func testMetadataRoundTrip(t *testing.T, e *env) {
	meta := backend.Meta{
		Visibility: backend.Public, Class: backend.ClassInternal, KeyGenerated: true,
		ID: "0190a5f6-8c3e-7b4a-9d2e-3f1a5c7e9b01",
	}.Encode()
	k, _ := e.put(t, "meta", pattern(10), backend.PutOptions{Metadata: meta})
	head, err := e.b.Head(ctx(t), k, backend.Conditions{})
	if err != nil {
		t.Fatalf("Head: %v", err)
	}
	if !maps.Equal(head.Metadata, meta) {
		t.Fatalf("Head metadata = %v, want %v", head.Metadata, meta)
	}
	got, err := e.b.Get(ctx(t), k, backend.GetOptions{})
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if !maps.Equal(got.Info.Metadata, meta) {
		t.Fatalf("Get metadata = %v, want %v", got.Info.Metadata, meta)
	}
	drain(t, got)
}

func testContentType(t *testing.T, e *env) {
	const ct = "image/png"
	k, _ := e.put(t, "ct", pattern(10), backend.PutOptions{ContentType: ct})
	head, err := e.b.Head(ctx(t), k, backend.Conditions{})
	if err != nil {
		t.Fatalf("Head: %v", err)
	}
	if head.ContentType != ct {
		t.Fatalf("Head content type = %q", head.ContentType)
	}
	got, err := e.b.Get(ctx(t), k, backend.GetOptions{})
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.Info.ContentType != ct {
		t.Fatalf("Get content type = %q", got.Info.ContentType)
	}
	drain(t, got)
}

func testZeroByte(t *testing.T, e *env) {
	k, put := e.put(t, "zero", nil, backend.PutOptions{})
	if put.Size != 0 {
		t.Fatalf("Put size = %d", put.Size)
	}
	got, err := e.b.Get(ctx(t), k, backend.GetOptions{})
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if body := drain(t, got); len(body) != 0 || got.Info.Size != 0 {
		t.Fatalf("body %d bytes, size %d", len(body), got.Info.Size)
	}
}

func testCheckBucket(t *testing.T, e *env) {
	if err := e.b.CheckBucket(ctx(t)); err != nil {
		t.Fatalf("CheckBucket: %v", err)
	}
}
