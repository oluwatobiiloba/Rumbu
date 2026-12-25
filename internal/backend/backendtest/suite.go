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
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/oluwatobiiloba/rumbufs/internal/backend"
	"github.com/oluwatobiiloba/rumbufs/internal/key"
)

const (
	opTimeout = 60 * time.Second
	minPart   = 5 << 20 // S3 minimum size of every part but the last
)

// Case is one conformance case. Capability names a flag from
// backend.FlagNames; the case is skipped on a backend that lacks it. An empty
// Capability means every backend must pass.
type Case struct {
	Name, Capability string
	Fn               func(*testing.T, *Env)
}

// Cases returns every conformance case.
func Cases() []Case {
	return []Case{
		{"BE-PutHeadGetDelete", "", testPutHeadGetDelete},
		{"BE-HeadMissing", "", testHeadMissing},
		{"BE-GetMissing", "", testGetMissing},
		{"BE-DeleteMissing", "", testDeleteMissing},
		{"BE-Range206", "", testRange206},
		{"BE-RangePastEnd", "", testRangePastEnd},
		{"BE-IfNoneMatch304", "", testIfNoneMatch304},
		{"BE-IfMatch412", "", testIfMatch412},
		{"BE-HeadIfNoneMatch304", "", testHeadIfNoneMatch304},
		{"BE-Multipart", "", testMultipart},
		{"BE-AbortMultipart", "", testAbortMultipart},
		{"BE-MetadataRoundTrip", "", testMetadataRoundTrip},
		{"BE-ContentType", "", testContentType},
		{"BE-ZeroByte", "", testZeroByte},
		{"BE-CheckBucket", "", testCheckBucket},
		{"BE-ListFlat", "list_continuation", testListFlat},
		{"BE-ListDelimiter", "list_continuation", testListDelimiter},
		{"BE-ListPaging", "list_continuation", testListPaging},
		{"BE-ListPrefixScoping", "list_continuation", testListPrefixScoping},
		{"BE-CopyNewKey", "server_side_copy", testCopyNewKey},
		{"BE-CopySelfReplace", "copy_replace_metadata", testCopySelfReplace},
		{"BE-CopyStaleIfMatch", "conditional_copy", testCopyStaleIfMatch},
		{"BE-CopyMissingSource", "server_side_copy", testCopyMissingSource},
		{"BE-CopyAwkwardKeys", "server_side_copy", testCopyAwkwardKeys},
		{"BE-PutIfNoneMatchExisting", "conditional_put", testPutIfNoneMatchExisting},
		{"BE-PutIfMatchStale", "conditional_put", testPutIfMatchStale},
		{"BE-PutIfMatchCurrent", "conditional_put", testPutIfMatchCurrent},
		{"BE-CompleteIfNoneMatchExisting", "conditional_put", testCompleteIfNoneMatchExisting},
		{"BE-HeadersRoundTrip", "", testHeadersRoundTrip},
		{"BE-ListParts", "", testListParts},
		{"BE-ListUploads", "", testListUploads},
		{"BE-NoSuchUpload", "", testNoSuchUpload},
		{"BE-PresignPut", "presign", testPresignPut},
		{"BE-PresignPutTampered", "presign", testPresignPutTampered},
		{"BE-PresignPutIfNoneMatch", "conditional_put", testPresignPutIfNoneMatch},
		{"BE-PresignGet", "presign", testPresignGet},
		{"BE-PresignPart", "presign", testPresignPart},
		{"BE-PresignExpires", "presign", testPresignExpires},
	}
}

// Run executes every case as a subtest. newBackend is called once per case.
func Run(t *testing.T, newBackend func(t *testing.T) backend.Backend) {
	t.Helper()
	for _, c := range Cases() {
		t.Run(c.Name, func(t *testing.T) { RunCase(t, c, newBackend) })
	}
}

// RunCase runs one case on t. It skips the case when the backend lacks the
// case's capability. Every object is created under a prefix unique to this
// call and deleted on cleanup.
func RunCase(t *testing.T, c Case, newBackend func(t *testing.T) backend.Backend) {
	t.Helper()
	RunCaseIn(t, c, "", newBackend)
}

// RunCaseIn is RunCase with every key placed under keyPrefix, which goes in
// front of the case's own betest-<hex>/ namespace. A shared bucket uses it to
// keep a run under one prefix; keyPrefix is "" or ends in "/".
func RunCaseIn(t *testing.T, c Case, keyPrefix string, newBackend func(t *testing.T) backend.Backend) {
	t.Helper()
	b := newBackend(t)
	if c.Capability != "" {
		have, known := b.Capabilities().Flag(c.Capability)
		if !known {
			t.Fatalf("case %s names the unknown capability %q", c.Name, c.Capability)
		}
		if !have {
			t.Skipf("backend lacks %s", c.Capability)
		}
	}
	var rnd [4]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		t.Fatal(err)
	}
	c.Fn(t, &Env{b: b, prefix: keyPrefix + "betest-" + hex.EncodeToString(rnd[:]) + "/"})
}

// Env is what a case runs against.
type Env struct {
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
func (e *Env) key(t *testing.T, name string) key.Key {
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

func (e *Env) put(t *testing.T, name string, data []byte, o backend.PutOptions) (key.Key, backend.ObjectInfo) {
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

func testPutHeadGetDelete(t *testing.T, e *Env) {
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

func testHeadMissing(t *testing.T, e *Env) {
	_, err := e.b.Head(ctx(t), e.key(t, "missing"), backend.Conditions{})
	wantKind(t, err, backend.ErrNotFound)
}

func testGetMissing(t *testing.T, e *Env) {
	_, err := e.b.Get(ctx(t), e.key(t, "missing"), backend.GetOptions{})
	wantKind(t, err, backend.ErrNotFound)
}

func testDeleteMissing(t *testing.T, e *Env) {
	if err := e.b.Delete(ctx(t), e.key(t, "missing")); err != nil {
		t.Fatalf("Delete of a missing key: %v", err)
	}
}

func testRange206(t *testing.T, e *Env) {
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

func testRangePastEnd(t *testing.T, e *Env) {
	k, _ := e.put(t, "range", pattern(100), backend.PutOptions{})
	_, err := e.b.Get(ctx(t), k, backend.GetOptions{Range: "bytes=1000-"})
	wantKind(t, err, backend.ErrRangeNotSatisfiable)
}

func testIfNoneMatch304(t *testing.T, e *Env) {
	k, put := e.put(t, "inm", pattern(10), backend.PutOptions{})
	_, err := e.b.Get(ctx(t), k, backend.GetOptions{Conditions: backend.Conditions{IfNoneMatch: put.ETag}})
	wantKind(t, err, backend.ErrNotModified)
	var be *backend.Error
	if !errors.As(err, &be) || be.ETag != put.ETag {
		t.Fatalf("ErrNotModified must carry the ETag %s, got %+v", put.ETag, be)
	}
}

func testIfMatch412(t *testing.T, e *Env) {
	k, put := e.put(t, "im", pattern(10), backend.PutOptions{})
	_, err := e.b.Get(ctx(t), k, backend.GetOptions{Conditions: backend.Conditions{IfMatch: `"0000"`}})
	wantKind(t, err, backend.ErrPreconditionFailed)
	got, err := e.b.Get(ctx(t), k, backend.GetOptions{Conditions: backend.Conditions{IfMatch: put.ETag}})
	if err != nil {
		t.Fatalf("matching If-Match: %v", err)
	}
	drain(t, got)
}

func testHeadIfNoneMatch304(t *testing.T, e *Env) {
	k, put := e.put(t, "hinm", pattern(10), backend.PutOptions{})
	_, err := e.b.Head(ctx(t), k, backend.Conditions{IfNoneMatch: put.ETag})
	wantKind(t, err, backend.ErrNotModified)
}

func testMultipart(t *testing.T, e *Env) {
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
	info, err := e.b.CompleteMultipart(ctx(t), k, id, []backend.CompletedPart{{Number: 1, ETag: e1}, {Number: 2, ETag: e2}}, backend.WriteCondition{})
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

func testAbortMultipart(t *testing.T, e *Env) {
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

func testMetadataRoundTrip(t *testing.T, e *Env) {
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

func testContentType(t *testing.T, e *Env) {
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

func testZeroByte(t *testing.T, e *Env) {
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

func testCheckBucket(t *testing.T, e *Env) {
	if err := e.b.CheckBucket(ctx(t)); err != nil {
		t.Fatalf("CheckBucket: %v", err)
	}
}

func (e *Env) list(t *testing.T, p string, delim, token string, maxKeys int32) backend.ListPage {
	t.Helper()
	pre, err := key.ParsePrefix(p)
	if err != nil {
		t.Fatal(err)
	}
	page, err := e.b.List(ctx(t), backend.ListOptions{Prefix: pre, Delimiter: delim, Token: token, MaxKeys: maxKeys})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	return page
}

func objectKeys(p backend.ListPage) []string {
	out := make([]string, len(p.Objects))
	for i, o := range p.Objects {
		out[i] = o.Key
	}
	return out
}

func wantStrings(t *testing.T, what string, got, want []string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Fatalf("%s = %q, want %q", what, got, want)
	}
}

func testListFlat(t *testing.T, e *Env) {
	sub := e.prefix + "flat/"
	for _, n := range []string{"z", "a", "B", "0", "_"} {
		e.put(t, "flat/"+n, pattern(3), backend.PutOptions{})
	}
	page := e.list(t, sub, "", "", 100)
	wantStrings(t, "keys", objectKeys(page), []string{sub + "0", sub + "B", sub + "_", sub + "a", sub + "z"})
	if page.Truncated || page.NextToken != "" || len(page.Prefixes) != 0 {
		t.Fatalf("page = %+v", page)
	}
	for _, o := range page.Objects {
		if o.Size != 3 || !looksLikeETag(o.ETag) || o.LastModified.IsZero() {
			t.Fatalf("object = %+v", o)
		}
	}
}

func testListDelimiter(t *testing.T, e *Env) {
	for _, n := range []string{"p/a", "p/b/c", "p/b/d"} {
		e.put(t, "delim/"+n, pattern(1), backend.PutOptions{})
	}
	sub := e.prefix + "delim/p/"
	page := e.list(t, sub, "/", "", 100)
	wantStrings(t, "files", objectKeys(page), []string{sub + "a"})
	wantStrings(t, "folders", page.Prefixes, []string{sub + "b/"})
}

// pageEntries renders what a page holds, without its NextToken.
func pageEntries(p backend.ListPage) string {
	return fmt.Sprintf("%+v %q %v", p.Objects, p.Prefixes, p.Truncated)
}

func testListPaging(t *testing.T, e *Env) {
	sub := e.prefix + "paging/"
	for _, n := range []string{"f1", "f2", "f3", "f4", "d1/x", "d1/y", "d2/x", "d3/x"} {
		e.put(t, "paging/"+n, pattern(1), backend.PutOptions{})
	}
	want := []string{"d1/", "d2/", "d3/", "f1", "f2", "f3", "f4"}
	var got []string
	var firstToken string
	token := ""
	for range 20 {
		page := e.list(t, sub, "/", token, 2)
		if n := len(page.Objects) + len(page.Prefixes); n == 0 || n > 2 {
			t.Fatalf("page holds %d entries at MaxKeys 2", n)
		}
		for _, o := range page.Objects {
			got = append(got, strings.TrimPrefix(o.Key, sub))
		}
		for _, p := range page.Prefixes {
			got = append(got, strings.TrimPrefix(p, sub))
		}
		switch token {
		case "":
			firstToken = page.NextToken
		case firstToken:
			// Replaying the token returns the same entries. The next token's
			// bytes may differ (AWS mints a fresh one per response), so the
			// two tokens must each lead to the same next page instead.
			again := e.list(t, sub, "/", token, 2)
			if a, b := pageEntries(page), pageEntries(again); a != b {
				t.Fatalf("replayed page differs: %s vs %s", b, a)
			}
			if page.Truncated {
				if page.NextToken == "" || again.NextToken == "" {
					t.Fatal("truncated page without a token")
				}
				na, nb := e.list(t, sub, "/", page.NextToken, 2), e.list(t, sub, "/", again.NextToken, 2)
				if pageEntries(na) != pageEntries(nb) {
					t.Fatalf("tokens of a replayed page lead to different pages: %s vs %s", pageEntries(na), pageEntries(nb))
				}
			}
		}
		if !page.Truncated {
			break
		}
		if page.NextToken == "" {
			t.Fatal("truncated page without a token")
		}
		token = page.NextToken
	}
	slices.Sort(got)
	wantStrings(t, "all entries", got, want)
	if firstToken == "" {
		t.Fatal("first page has no token")
	}
}

func testListPrefixScoping(t *testing.T, e *Env) {
	for _, n := range []string{"scope/a", "scope/b", "scope2/x", "scop/y", "other"} {
		e.put(t, n, pattern(1), backend.PutOptions{})
	}
	sub := e.prefix + "scope/"
	wantStrings(t, "keys", objectKeys(e.list(t, sub, "", "", 100)), []string{sub + "a", sub + "b"})
}

// copyHeaders are six distinct header values every provider must keep.
func copyHeaders(contentType string) backend.ContentHeaders {
	return backend.ContentHeaders{
		ContentType:        contentType,
		CacheControl:       "max-age=60",
		ContentDisposition: `attachment; filename="a.txt"`,
		ContentEncoding:    "gzip",
		ContentLanguage:    "en",
		Expires:            "Tue, 01 Jan 2030 00:00:00 GMT",
	}
}

func (e *Env) head(t *testing.T, k key.Key) backend.ObjectInfo {
	t.Helper()
	info, err := e.b.Head(ctx(t), k, backend.Conditions{})
	if err != nil {
		t.Fatalf("Head: %v", err)
	}
	return info
}

func (e *Env) bytesOf(t *testing.T, k key.Key) []byte {
	t.Helper()
	got, err := e.b.Get(ctx(t), k, backend.GetOptions{})
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	return drain(t, got)
}

func metaWith(vis backend.Visibility, class backend.Class) map[string]string {
	return backend.Meta{Visibility: vis, Class: class, ID: "0190a5f6-8c3e-7b4a-9d2e-3f1a5c7e9b01"}.Encode()
}

func testCopyNewKey(t *testing.T, e *Env) {
	data := pattern(500)
	src, _ := e.put(t, "cn-src", data, backend.PutOptions{ContentType: "text/plain", Metadata: metaWith(backend.Public, backend.ClassNone)})
	before := e.head(t, src)
	dst := e.key(t, "cn-dst")
	h := copyHeaders("text/csv")
	meta := metaWith(backend.Private, backend.ClassPII)
	info, err := e.b.Copy(ctx(t), src, dst, backend.CopyOptions{Headers: h, Metadata: meta, Preserve: before.Preserve})
	if err != nil {
		t.Fatalf("Copy: %v", err)
	}
	if !looksLikeETag(info.ETag) {
		t.Fatalf("Copy info = %+v", info)
	}
	got := e.head(t, dst)
	if got.Headers() != h || !maps.Equal(got.Metadata, meta) || got.Size != int64(len(data)) {
		t.Fatalf("destination = %+v, want headers %+v metadata %v", got, h, meta)
	}
	if !bytes.Equal(e.bytesOf(t, dst), data) {
		t.Fatal("destination bytes differ")
	}
	after := e.head(t, src)
	if after.ETag != before.ETag || after.Headers() != before.Headers() || !maps.Equal(after.Metadata, before.Metadata) {
		t.Fatalf("source changed: %+v -> %+v", before, after)
	}
	if !bytes.Equal(e.bytesOf(t, src), data) {
		t.Fatal("source bytes differ")
	}
}

func testCopySelfReplace(t *testing.T, e *Env) {
	k, _ := e.put(t, "csr", pattern(200), backend.PutOptions{ContentType: "text/plain", Metadata: metaWith(backend.Private, backend.ClassNone)})
	before := e.head(t, k)
	h := copyHeaders("text/html")
	meta := metaWith(backend.Public, backend.ClassInternal)
	if _, err := e.b.Copy(ctx(t), k, k, backend.CopyOptions{Headers: h, Metadata: meta, Preserve: before.Preserve}); err != nil {
		t.Fatalf("Copy onto itself: %v", err)
	}
	after := e.head(t, k)
	if !maps.Equal(after.Metadata, meta) || after.Headers() != h || after.ETag != before.ETag {
		t.Fatalf("after = %+v, want headers %+v metadata %v etag %s", after, h, meta, before.ETag)
	}
}

func testCopyStaleIfMatch(t *testing.T, e *Env) {
	k, v1 := e.put(t, "csim-src", []byte("first"), backend.PutOptions{})
	dst := e.key(t, "csim-dst")
	second := []byte("second, written by someone else")
	if _, err := e.b.Put(ctx(t), k, bytes.NewReader(second), int64(len(second)), backend.PutOptions{}); err != nil {
		t.Fatalf("overwrite: %v", err)
	}
	_, err := e.b.Copy(ctx(t), k, dst, backend.CopyOptions{IfMatch: v1.ETag, Headers: copyHeaders("text/plain")})
	wantKind(t, err, backend.ErrPreconditionFailed)
	if !bytes.Equal(e.bytesOf(t, k), second) {
		t.Fatal("the writer's object changed")
	}
	_, err = e.b.Head(ctx(t), dst, backend.Conditions{})
	wantKind(t, err, backend.ErrNotFound)
	cur := e.head(t, k)
	if _, err := e.b.Copy(ctx(t), k, dst, backend.CopyOptions{IfMatch: cur.ETag, Headers: copyHeaders("text/plain")}); err != nil {
		t.Fatalf("Copy with the current ETag: %v", err)
	}
}

func (e *Env) overwrite(t *testing.T, k key.Key, data []byte, c backend.WriteCondition) error {
	t.Helper()
	_, err := e.b.Put(ctx(t), k, bytes.NewReader(data), int64(len(data)), backend.PutOptions{Cond: c})
	return err
}

func testPutIfNoneMatchExisting(t *testing.T, e *Env) {
	k, _ := e.put(t, "pinm", []byte("first"), backend.PutOptions{})
	wantKind(t, e.overwrite(t, k, []byte("second"), backend.WriteCondition{IfNoneMatch: true}), backend.ErrPreconditionFailed)
	if got := e.bytesOf(t, k); !bytes.Equal(got, []byte("first")) {
		t.Fatalf("the object changed: %q", got)
	}
	// On an absent key If-None-Match: * stores the object.
	fresh := e.key(t, "pinm-fresh")
	if err := e.overwrite(t, fresh, []byte("new"), backend.WriteCondition{IfNoneMatch: true}); err != nil {
		t.Fatalf("Put on an absent key: %v", err)
	}
}

func testPutIfMatchStale(t *testing.T, e *Env) {
	k, v1 := e.put(t, "pims", []byte("first"), backend.PutOptions{})
	if err := e.overwrite(t, k, []byte("second"), backend.WriteCondition{}); err != nil {
		t.Fatalf("overwrite: %v", err)
	}
	wantKind(t, e.overwrite(t, k, []byte("third"), backend.WriteCondition{IfMatch: v1.ETag}), backend.ErrPreconditionFailed)
	if got := e.bytesOf(t, k); !bytes.Equal(got, []byte("second")) {
		t.Fatalf("the object changed: %q", got)
	}
}

func testPutIfMatchCurrent(t *testing.T, e *Env) {
	k, v1 := e.put(t, "pimc", []byte("first"), backend.PutOptions{})
	if err := e.overwrite(t, k, []byte("second"), backend.WriteCondition{IfMatch: v1.ETag}); err != nil {
		t.Fatalf("Put with the current ETag: %v", err)
	}
	if got := e.bytesOf(t, k); !bytes.Equal(got, []byte("second")) {
		t.Fatalf("object = %q", got)
	}
}

func testCompleteIfNoneMatchExisting(t *testing.T, e *Env) {
	k, _ := e.put(t, "cinm", []byte("first"), backend.PutOptions{})
	id, err := e.b.CreateMultipart(ctx(t), k, backend.PutOptions{})
	if err != nil {
		t.Fatalf("CreateMultipart: %v", err)
	}
	t.Cleanup(func() {
		c, cancel := context.WithTimeout(context.Background(), opTimeout)
		defer cancel()
		_ = e.b.AbortMultipart(c, k, id)
	})
	p1 := pattern(minPart)
	e1, err := e.b.UploadPart(ctx(t), k, id, 1, bytes.NewReader(p1), int64(len(p1)))
	if err != nil {
		t.Fatalf("UploadPart: %v", err)
	}
	_, err = e.b.CompleteMultipart(ctx(t), k, id, []backend.CompletedPart{{Number: 1, ETag: e1}}, backend.WriteCondition{IfNoneMatch: true})
	wantKind(t, err, backend.ErrPreconditionFailed)
	if got := e.bytesOf(t, k); !bytes.Equal(got, []byte("first")) {
		t.Fatalf("the object changed: %d bytes", len(got))
	}
}

func testCopyMissingSource(t *testing.T, e *Env) {
	_, err := e.b.Copy(ctx(t), e.key(t, "cms-src"), e.key(t, "cms-dst"), backend.CopyOptions{})
	wantKind(t, err, backend.ErrNotFound)
}

func testCopyAwkwardKeys(t *testing.T, e *Env) {
	names := []string{"sp ace", "plus+sign", "pct%25x", "q?mark", "hash#x", "amp&eq=1", "a//b", "/lead", "é/ü"}
	for i, name := range names {
		data := pattern(10 + i)
		src, _ := e.put(t, "awkward/"+name, data, backend.PutOptions{})
		dst := e.key(t, "awkward/"+name+".copy")
		if _, err := e.b.Copy(ctx(t), src, dst, backend.CopyOptions{Headers: copyHeaders("text/plain")}); err != nil {
			t.Fatalf("Copy of awkward key %q: %v", name, err)
		}
		if !bytes.Equal(e.bytesOf(t, dst), data) {
			t.Fatalf("awkward key %q: bytes differ", name)
		}
	}
}

func testHeadersRoundTrip(t *testing.T, e *Env) {
	src, _ := e.put(t, "hrt-src", pattern(20), backend.PutOptions{})
	dst := e.key(t, "hrt-dst")
	h := copyHeaders("application/json")
	if _, err := e.b.Copy(ctx(t), src, dst, backend.CopyOptions{Headers: h, Preserve: e.head(t, src).Preserve}); err != nil {
		t.Fatalf("Copy: %v", err)
	}
	if got := e.head(t, dst).Headers(); got != h {
		t.Fatalf("Head headers = %+v, want %+v", got, h)
	}
	g, err := e.b.Get(ctx(t), dst, backend.GetOptions{})
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got := g.Info.Headers(); got != h {
		t.Fatalf("Get headers = %+v, want %+v", got, h)
	}
	drain(t, g)
}
