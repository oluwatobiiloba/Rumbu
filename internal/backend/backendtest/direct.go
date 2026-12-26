package backendtest

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/oluwatobiiloba/rumbu/internal/backend"
	"github.com/oluwatobiiloba/rumbu/internal/key"
)

const presignTTL = 5 * time.Minute

// client sends presigned requests as a browser would: it has no credentials
// and never follows a redirect.
var client = &http.Client{
	Timeout:       opTimeout,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// answer is what a store replied to a presigned request.
type answer struct {
	status int
	header http.Header
	body   []byte
}

func (a answer) accepted() bool { return a.status >= 200 && a.status < 300 }

// refused includes 501: a store may not know a header it was sent.
func (a answer) refused() bool {
	return a.status >= 400 && a.status < 500 || a.status == http.StatusNotImplemented
}

// send sends p with body after change, when set, has altered the request. A
// failure never prints the URL.
func send(t *testing.T, p backend.PresignedRequest, body []byte, change func(*http.Request)) answer {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx(t), p.Method, p.URL, bytes.NewReader(body))
	if err != nil {
		t.Fatal("the presigned URL does not parse")
	}
	for n, v := range p.Headers {
		req.Header.Set(n, v)
	}
	if change != nil {
		change(req)
	}
	res, err := client.Do(req)
	if err != nil {
		t.Fatalf("presigned %s: no answer (%T)", p.Method, err)
	}
	defer func() { _ = res.Body.Close() }()
	var buf bytes.Buffer
	if _, err := io.Copy(&buf, io.LimitReader(res.Body, 16<<20)); err != nil {
		t.Fatalf("presigned %s: reading the answer failed (%T)", p.Method, err)
	}
	return answer{status: res.StatusCode, header: res.Header, body: buf.Bytes()}
}

// privateMeta is the metadata a direct upload is stamped with.
func privateMeta() map[string]string {
	return backend.Meta{
		Visibility: backend.Private, Class: backend.ClassPII, KeyGenerated: true,
		ID: "0190a5f6-8c3e-7b4a-9d2e-3f1a5c7e9b01",
	}.Encode()
}

func (e *Env) presignPut(t *testing.T, k key.Key, o backend.PutOptions) backend.PresignedRequest {
	t.Helper()
	p, err := e.b.PresignPut(ctx(t), k, o, presignTTL)
	if err != nil {
		t.Fatalf("PresignPut: %v", err)
	}
	if p.Method != http.MethodPut || p.URL == "" {
		t.Fatalf("PresignPut: method %q, URL of %d bytes", p.Method, len(p.URL))
	}
	return p
}

func (e *Env) wantMissing(t *testing.T, k key.Key) {
	t.Helper()
	_, err := e.b.Head(ctx(t), k, backend.Conditions{})
	wantKind(t, err, backend.ErrNotFound)
}

func testPresignPut(t *testing.T, e *Env) {
	k := e.key(t, "presign/a b+c%é.png")
	meta := privateMeta()
	p := e.presignPut(t, k, backend.PutOptions{ContentType: "image/png", Metadata: meta})
	want := map[string]string{"content-type": "image/png"}
	for n, v := range meta {
		want["x-amz-meta-"+n] = v
	}
	if !maps.Equal(p.Headers, want) {
		t.Fatalf("headers to send = %v, want %v", p.Headers, want)
	}
	data := pattern(1000)
	if a := send(t, p, data, nil); !a.accepted() {
		t.Fatalf("presigned PUT = %d", a.status)
	}
	got, err := e.b.Get(ctx(t), k, backend.GetOptions{})
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.Info.ContentType != "image/png" || !maps.Equal(got.Info.Metadata, meta) {
		t.Fatalf("stored type %q, metadata %v; want %v", got.Info.ContentType, got.Info.Metadata, meta)
	}
	if !bytes.Equal(drain(t, got), data) {
		t.Fatal("body differs")
	}

	// With no type named, the default is signed: the client cannot pick one.
	k = e.key(t, "presign/untyped")
	p = e.presignPut(t, k, backend.PutOptions{Metadata: meta})
	if p.Headers["content-type"] != backend.DefaultContentType {
		t.Fatalf("untyped: content-type to send = %q", p.Headers["content-type"])
	}
	if a := send(t, p, data, func(r *http.Request) { r.Header.Set("Content-Type", "text/html") }); !a.refused() {
		t.Fatalf("untyped: a PUT as text/html = %d, want refused", a.status)
	}
	e.wantMissing(t, k)
}

// testPresignPutTampered holds the S1 cases a client could use to change what
// RumbuFS decided: each must be refused and store nothing (ADR 0011 section 4).
func testPresignPutTampered(t *testing.T, e *Env) {
	const vis, class = "X-Amz-Meta-Rumbufs-Visibility", "X-Amz-Meta-Rumbufs-Classification"
	addQuery := func(r *http.Request, s string) { r.URL.RawQuery += "&" + s }
	k := e.key(t, "presign/tampered")
	other := e.key(t, "presign/tamperedx")
	secret, _ := e.put(t, "presign/secret", pattern(14), backend.PutOptions{})
	cases := []struct {
		name   string
		change func(*http.Request)
	}{
		{"S1-T1 visibility dropped", func(r *http.Request) { r.Header.Del(vis) }},
		{"S1-T2 visibility changed", func(r *http.Request) { r.Header.Set(vis, "public") }},
		{"class changed", func(r *http.Request) { r.Header.Set(class, "none") }},
		{"class dropped", func(r *http.Request) { r.Header.Del(class) }},
		{"S1-T3 visibility twice", func(r *http.Request) { r.Header[vis] = []string{"private", "public"} }},
		{"S1-T4 visibility re-cased", func(r *http.Request) { r.Header["x-amz-meta-rumbufs-visibility"] = []string{"public"} }},
		{"S1-T5 metadata added", func(r *http.Request) { r.Header.Set("X-Amz-Meta-Rumbufs-Owner", "x") }},
		{"S1-T6 ACL added", func(r *http.Request) { r.Header.Set("X-Amz-Acl", "public-read") }},
		{"S1-T7 grant added", func(r *http.Request) {
			r.Header.Set("X-Amz-Grant-Read", `uri="http://acs.amazonaws.com/groups/global/AllUsers"`)
		}},
		{"copy source added", func(r *http.Request) { r.Header.Set("X-Amz-Copy-Source", copySource(r, k, secret)) }},
		{"S1-T8 type changed", func(r *http.Request) { r.Header.Set("Content-Type", "text/html") }},
		{"S1-T9 visibility in the query", func(r *http.Request) { addQuery(r, "x-amz-meta-rumbufs-visibility=public") }},
		{"S1-T11 visibility only in the query", func(r *http.Request) {
			r.Header.Del(vis)
			addQuery(r, "x-amz-meta-rumbufs-visibility=public")
		}},
		{"S1-T12 no metadata", func(r *http.Request) {
			for n := range r.Header {
				if strings.HasPrefix(strings.ToLower(n), "x-amz-meta-") {
					delete(r.Header, n)
				}
			}
		}},
		{"another key", func(r *http.Request) { r.URL.Path += "x"; r.URL.RawPath = "" }},
		{"another method", func(r *http.Request) { r.Method = http.MethodDelete }},
	}
	p := e.presignPut(t, k, backend.PutOptions{ContentType: "image/png", Metadata: privateMeta()})
	for _, c := range cases {
		if a := send(t, p, pattern(14), c.change); !a.refused() {
			t.Errorf("%s: status %d, want refused", c.name, a.status)
		}
		e.wantMissing(t, k)
		e.wantMissing(t, other)
	}
	// The untouched request still works, so the refusals above mean something.
	if a := send(t, p, pattern(14), nil); !a.accepted() {
		t.Errorf("the untouched request = %d", a.status)
	}
}

// copySource names the object from for a presigned request r to the key to. A
// store that took the header unsigned would copy any object of the bucket into
// the upload.
func copySource(r *http.Request, to, from key.Key) string {
	base := strings.TrimSuffix(r.URL.Path, to.Raw())
	if base == "/" { // the bucket is in the host name.
		bucket, _, _ := strings.Cut(r.URL.Host, ".")
		base += bucket + "/"
	}
	return base + from.Raw()
}

func testPresignPutIfNoneMatch(t *testing.T, e *Env) {
	if !e.b.Capabilities().Presign {
		t.Skip("backend lacks presign")
	}
	k := e.key(t, "presign/once")
	p := e.presignPut(t, k, backend.PutOptions{Metadata: privateMeta(), Cond: backend.WriteCondition{IfNoneMatch: true}})
	if p.Headers["if-none-match"] != "*" {
		t.Fatalf("if-none-match to send = %q", p.Headers["if-none-match"])
	}
	if a := send(t, p, []byte("first"), nil); !a.accepted() {
		t.Fatalf("first PUT = %d", a.status)
	}
	if a := send(t, p, []byte("second"), nil); a.status != http.StatusPreconditionFailed {
		t.Fatalf("second PUT = %d, want 412", a.status)
	}
	if a := send(t, p, []byte("third"), func(r *http.Request) { r.Header.Del("If-None-Match") }); !a.refused() {
		t.Fatalf("PUT without the signed condition = %d, want refused", a.status)
	}
	got, err := e.b.Get(ctx(t), k, backend.GetOptions{})
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if body := drain(t, got); string(body) != "first" {
		t.Fatalf("the object was replaced: %d bytes", len(body))
	}
}

func testPresignGet(t *testing.T, e *Env) {
	data := pattern(1000)
	k, _ := e.put(t, "presign/get é+.bin", data, backend.PutOptions{ContentType: "image/png", Metadata: privateMeta()})
	const disposition = `attachment; filename="a b.png"; filename*=UTF-8''a%20b.png`
	p, err := e.b.PresignGet(ctx(t), k, backend.PresignGetOptions{
		ContentType: "application/pdf", ContentDisposition: disposition, CacheControl: "private, no-store",
	}, presignTTL)
	if err != nil {
		t.Fatalf("PresignGet: %v", err)
	}
	if p.Method != http.MethodGet || len(p.Headers) != 0 {
		t.Fatalf("method %q, headers %v; a link needs GET and none", p.Method, p.Headers)
	}
	a := send(t, p, nil, nil)
	if a.status != http.StatusOK || !bytes.Equal(a.body, data) {
		t.Fatalf("presigned GET = %d with %d bytes", a.status, len(a.body))
	}
	for n, want := range map[string]string{"Content-Type": "application/pdf", "Content-Disposition": disposition, "Cache-Control": "private, no-store"} {
		if got := a.header.Get(n); got != want {
			t.Errorf("%s = %q, want %q", n, got, want)
		}
	}
	if a := send(t, p, nil, func(r *http.Request) { r.Header.Set("Range", "bytes=10-19") }); a.status != http.StatusPartialContent || !bytes.Equal(a.body, data[10:20]) {
		t.Errorf("ranged presigned GET = %d with %d bytes", a.status, len(a.body))
	}
	for name, change := range map[string]func(*http.Request){
		"response header changed": func(r *http.Request) {
			q := r.URL.Query()
			q.Set("response-content-disposition", "inline")
			r.URL.RawQuery = q.Encode()
		},
		"lifetime changed": func(r *http.Request) {
			q := r.URL.Query()
			q.Set("X-Amz-Expires", "86400")
			r.URL.RawQuery = q.Encode()
		},
		"another key": func(r *http.Request) { r.URL.Path += "x"; r.URL.RawPath = "" },
	} {
		if a := send(t, p, nil, change); !a.refused() {
			t.Errorf("%s: status %d, want refused", name, a.status)
		}
	}

	// Without overrides the store's own headers stay.
	p, err = e.b.PresignGet(ctx(t), k, backend.PresignGetOptions{}, presignTTL)
	if err != nil {
		t.Fatalf("PresignGet: %v", err)
	}
	if a := send(t, p, nil, nil); a.status != http.StatusOK || a.header.Get("Content-Type") != "image/png" {
		t.Errorf("plain presigned GET = %d, type %q", a.status, a.header.Get("Content-Type"))
	}
}

func testPresignExpires(t *testing.T, e *Env) {
	for _, ttl := range []time.Duration{0, -time.Second, 500 * time.Millisecond, 1500 * time.Millisecond, backend.MaxPresignTTL + time.Second} {
		k := e.key(t, "presign/ttl")
		if _, err := e.b.PresignGet(ctx(t), k, backend.PresignGetOptions{}, ttl); err == nil {
			t.Errorf("PresignGet with a lifetime of %v was signed", ttl)
		}
		if _, err := e.b.PresignPut(ctx(t), k, backend.PutOptions{}, ttl); err == nil {
			t.Errorf("PresignPut with a lifetime of %v was signed", ttl)
		}
		if _, err := e.b.PresignPart(ctx(t), k, "id", 1, ttl); err == nil {
			t.Errorf("PresignPart with a lifetime of %v was signed", ttl)
		}
	}
	k, _ := e.put(t, "presign/expired", pattern(10), backend.PutOptions{})
	p, err := e.b.PresignGet(ctx(t), k, backend.PresignGetOptions{}, time.Second)
	if err != nil {
		t.Fatalf("PresignGet: %v", err)
	}
	time.Sleep(3 * time.Second) // a store may allow a little clock skew
	if a := send(t, p, nil, nil); !a.refused() {
		t.Errorf("a URL used after its lifetime = %d, want refused", a.status)
	}
}

// create starts a multipart upload that is aborted when the case ends.
func (e *Env) create(t *testing.T, k key.Key, o backend.PutOptions) string {
	t.Helper()
	id, err := e.b.CreateMultipart(ctx(t), k, o)
	if err != nil {
		t.Fatalf("CreateMultipart: %v", err)
	}
	t.Cleanup(func() {
		c, cancel := context.WithTimeout(context.Background(), opTimeout)
		defer cancel()
		// Ignored: after a successful complete or abort the upload is gone.
		_ = e.b.AbortMultipart(c, k, id)
	})
	return id
}

func testPresignPart(t *testing.T, e *Env) {
	k := e.key(t, "presign/parts")
	meta := privateMeta()
	id := e.create(t, k, backend.PutOptions{ContentType: "image/png", Metadata: meta})
	bodies := [][]byte{pattern(minPart), []byte("tail")}
	var done []backend.CompletedPart
	var last backend.PresignedRequest
	for i, body := range bodies {
		n := int32(i + 1) //nolint:gosec // two parts.
		p, err := e.b.PresignPart(ctx(t), k, id, n, presignTTL)
		if err != nil {
			t.Fatalf("PresignPart %d: %v", n, err)
		}
		if p.Method != http.MethodPut || len(p.Headers) != 0 {
			t.Fatalf("part %d: method %q, headers %v", n, p.Method, p.Headers)
		}
		if n == 1 {
			moved := func(r *http.Request) {
				q := r.URL.Query()
				q.Set("partNumber", "3")
				r.URL.RawQuery = q.Encode()
			}
			if a := send(t, p, []byte("x"), moved); !a.refused() {
				t.Errorf("a changed part number = %d, want refused", a.status)
			}
			secret, _ := e.put(t, "presign/secretpart", pattern(14), backend.PutOptions{})
			if a := send(t, p, nil, func(r *http.Request) { r.Header.Set("X-Amz-Copy-Source", copySource(r, k, secret)) }); !a.refused() {
				t.Errorf("a part copied from another object = %d, want refused", a.status)
			}
		}
		a := send(t, p, body, nil)
		if !a.accepted() || !looksLikeETag(a.header.Get("ETag")) {
			t.Fatalf("part %d = %d, ETag %q", n, a.status, a.header.Get("ETag"))
		}
		done = append(done, backend.CompletedPart{Number: n, ETag: a.header.Get("ETag")})
		last = p
	}
	parts, err := backend.AllParts(ctx(t), e.b, k, id)
	if err != nil {
		t.Fatalf("AllParts: %v", err)
	}
	if len(parts) != len(bodies) {
		t.Fatalf("%d parts listed, want %d", len(parts), len(bodies))
	}
	for i, p := range parts {
		if p.Number != done[i].Number || p.ETag != done[i].ETag || p.Size != int64(len(bodies[i])) {
			t.Errorf("part %d listed as %+v, sent %d bytes with ETag %s", i+1, p, len(bodies[i]), done[i].ETag)
		}
	}
	info, err := e.b.CompleteMultipart(ctx(t), k, id, done, backend.WriteCondition{})
	if err != nil {
		t.Fatalf("CompleteMultipart: %v", err)
	}
	if info.Size != int64(minPart+len("tail")) || info.ContentType != "image/png" || !maps.Equal(info.Metadata, meta) {
		t.Fatalf("stored %d bytes as %q with %v", info.Size, info.ContentType, info.Metadata)
	}

	// A part URL ends with its upload. Where a presigned PUT works more than
	// once, that is why clients are sent to multipart uploads (R213).
	if a := send(t, last, []byte("late"), nil); a.accepted() {
		t.Errorf("a part URL after the upload was completed = %d, want refused", a.status)
	}
	if now, err := e.b.Head(ctx(t), k, backend.Conditions{}); err != nil || now.ETag != info.ETag || now.Size != info.Size {
		t.Errorf("the object after a late part: %d bytes, %v", now.Size, err)
	}
}

func testListParts(t *testing.T, e *Env) {
	k := e.key(t, "parts")
	id := e.create(t, k, backend.PutOptions{})
	if page, err := e.b.ListParts(ctx(t), k, id, backend.ListPartsOptions{}); err != nil || len(page.Parts) != 0 || page.Truncated {
		t.Fatalf("an upload without parts: %+v, %v", page, err)
	}
	etags := map[int32]string{}
	for _, n := range []int32{11, 2, 1, 7, 2} { // out of order, and 2 twice
		body := pattern(int(n) * 10)
		etag, err := e.b.UploadPart(ctx(t), k, id, n, bytes.NewReader(body), int64(len(body)))
		if err != nil {
			t.Fatalf("UploadPart %d: %v", n, err)
		}
		etags[n] = etag
	}
	want := []int32{1, 2, 7, 11}
	for _, size := range []int32{1, 2, 3, 0} {
		var got []backend.Part
		var after int32
		for pages := 0; ; pages++ {
			if pages > len(want) {
				t.Fatalf("page size %d: the listing does not end", size)
			}
			page, err := e.b.ListParts(ctx(t), k, id, backend.ListPartsOptions{After: after, Max: size})
			if err != nil {
				t.Fatalf("ListParts: %v", err)
			}
			if size > 0 && len(page.Parts) > int(size) {
				t.Fatalf("page size %d: a page of %d", size, len(page.Parts))
			}
			got = append(got, page.Parts...)
			if !page.Truncated {
				break
			}
			if len(page.Parts) == 0 {
				t.Fatalf("page size %d: an empty page before the end", size)
			}
			after = page.Parts[len(page.Parts)-1].Number
		}
		if len(got) != len(want) {
			t.Fatalf("page size %d: %d parts, want %d", size, len(got), len(want))
		}
		for i, p := range got {
			if p.Number != want[i] || p.ETag != etags[p.Number] || p.Size != int64(p.Number)*10 {
				t.Errorf("page size %d: part %d = %+v, want number %d, ETag %s", size, i, p, want[i], etags[want[i]])
			}
		}
	}
}

// uploads walks the bucket's open uploads and returns the IDs of those under the
// case's prefix, by key. A shared bucket can hold uploads of others.
func (e *Env) uploads(t *testing.T, size int32) map[string][]string {
	t.Helper()
	found := map[string][]string{}
	token := ""
	for range 2000 {
		page, err := e.b.ListMultipartUploads(ctx(t), backend.ListUploadsOptions{Token: token, Max: size})
		if err != nil {
			t.Fatalf("ListMultipartUploads: %v", err)
		}
		if size > 0 && len(page.Uploads) > int(size) {
			t.Fatalf("page size %d: a page of %d", size, len(page.Uploads))
		}
		for _, u := range page.Uploads {
			if strings.HasPrefix(u.Key, e.prefix) {
				if u.Initiated.IsZero() || time.Since(u.Initiated).Abs() > time.Hour {
					t.Errorf("an upload started just now is dated %s", u.Initiated.Format(time.RFC3339))
				}
				if slices.Contains(found[u.Key], u.ID) {
					t.Errorf("page size %d: one upload is listed twice", size)
				}
				found[u.Key] = append(found[u.Key], u.ID)
			}
		}
		if !page.Truncated {
			return found
		}
		if page.NextToken == "" || page.NextToken == token {
			t.Fatal("a truncated page without a new token")
		}
		token = page.NextToken
	}
	t.Fatal("the listing does not end")
	return nil
}

func testListUploads(t *testing.T, e *Env) {
	want := map[string]int{}
	add := func(name string) (key.Key, string) {
		k := e.key(t, name)
		want[k.Raw()]++
		return k, e.create(t, k, backend.PutOptions{})
	}
	first, firstID := add("uploads/0 é+%2B&")
	add("uploads/1 é+%2B&")
	add("uploads/2 é+%2B&")
	same, _ := add("uploads/same") // three uploads of one key: the marker needs the ID too
	add("uploads/same")
	add("uploads/same")
	// The IDs are not compared with those from CreateMultipart: R2 returns
	// others in every listing. What counts is that one of them ends its upload.
	check := func(when string, got map[string][]string) {
		t.Helper()
		counts := map[string]int{}
		for k, ids := range got {
			counts[k] = len(ids)
		}
		if !maps.Equal(counts, want) {
			t.Errorf("%s: %d keys listed with %v uploads, want %d with %v", when, len(counts), slices.Sorted(maps.Values(counts)), len(want), slices.Sorted(maps.Values(want)))
		}
	}
	var got map[string][]string
	for _, size := range []int32{1, 2, 0} {
		got = e.uploads(t, size)
		check(fmt.Sprintf("page size %d", size), got)
	}
	for _, k := range []key.Key{first, same} {
		if len(got[k.Raw()]) == 0 {
			t.Fatal("no ID to abort")
		}
		if err := e.b.AbortMultipart(ctx(t), k, got[k.Raw()][0]); err != nil {
			t.Fatalf("AbortMultipart with a listed ID: %v", err)
		}
		if want[k.Raw()]--; want[k.Raw()] == 0 {
			delete(want, k.Raw())
		}
	}
	check("after two aborts", e.uploads(t, 0))
	_, err := e.b.ListParts(ctx(t), first, firstID, backend.ListPartsOptions{})
	wantKind(t, err, backend.ErrNoSuchUpload)
	_, err = e.b.ListMultipartUploads(ctx(t), backend.ListUploadsOptions{Token: "not a token"})
	wantKind(t, err, backend.ErrInvalidToken)
}

func testNoSuchUpload(t *testing.T, e *Env) {
	k := e.key(t, "gone")
	id := e.create(t, k, backend.PutOptions{})
	etag, err := e.b.UploadPart(ctx(t), k, id, 1, strings.NewReader("x"), 1)
	if err != nil {
		t.Fatalf("UploadPart: %v", err)
	}
	if err := e.b.AbortMultipart(ctx(t), k, id); err != nil {
		t.Fatalf("AbortMultipart: %v", err)
	}
	_, err = e.b.ListParts(ctx(t), k, id, backend.ListPartsOptions{})
	wantKind(t, err, backend.ErrNoSuchUpload)
	_, err = e.b.UploadPart(ctx(t), k, id, 2, strings.NewReader("y"), 1)
	wantKind(t, err, backend.ErrNoSuchUpload)
	_, err = e.b.CompleteMultipart(ctx(t), k, id, []backend.CompletedPart{{Number: 1, ETag: etag}}, backend.WriteCondition{})
	wantKind(t, err, backend.ErrNoSuchUpload)
	e.wantMissing(t, k)
}
