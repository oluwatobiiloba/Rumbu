//go:build compat

package compat

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"testing"
)

type directUpload struct {
	URL     string            `json:"url"`
	Method  string            `json:"method"`
	Headers map[string]string `json:"headers"`
	Token   string            `json:"upload_token"`
}

func (e *httpEnv) presign(t *testing.T, op string, body map[string]any) apiResp {
	t.Helper()
	return e.call(t, http.MethodPost, "/v1/stores/"+e.target+"/presign/"+op, jsonHdr, e.jsonBody(t, body))
}

// send sends a request straight to the store and returns the status, the
// headers and up to 1 MiB of the body. An error never names the URL, which is a
// secret.
func send(method, url string, hdr map[string]string, body []byte) (int, http.Header, []byte, error) {
	req, err := http.NewRequest(method, url, bytes.NewReader(body))
	if err != nil {
		return 0, nil, nil, errors.New("the presigned URL does not parse")
	}
	for n, v := range hdr {
		req.Header.Set(n, v)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return 0, nil, nil, fmt.Errorf("the store did not answer a presigned request: %s", netReason(err))
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return 0, nil, nil, errors.New("reading the store's answer failed")
	}
	return resp.StatusCode, resp.Header, b, nil
}

// store is send for a request that the store must answer.
func (e *httpEnv) store(t *testing.T, method, url string, hdr map[string]string, body []byte) (int, http.Header, []byte) {
	t.Helper()
	status, h, b, err := send(method, url, hdr, body)
	if err != nil {
		t.Fatal(err)
	}
	return status, h, b
}

// upload mints a presigned PUT for k and sends data with it.
func (e *httpEnv) upload(t *testing.T, k string, data []byte, extra map[string]any) directUpload {
	t.Helper()
	sweep(t, e.target, k)
	body := map[string]any{"key": k, "ttl_seconds": 300}
	for n, v := range extra {
		body[n] = v
	}
	r := e.presign(t, "put", body)
	e.want(t, "presign put", r, http.StatusOK)
	d := decode[directUpload](t, r)
	if status, _, _ := e.store(t, d.Method, d.URL, d.Headers, data); status != http.StatusOK {
		t.Fatalf("the presigned PUT: status %d", status)
	}
	return d
}

func (e *httpEnv) complete(t *testing.T, d directUpload) apiResp {
	t.Helper()
	return e.anonBody(t, http.MethodPost, "/v1/u/"+d.Token+"/complete", nil, nil)
}

// httpDirect: files go straight to the store and count only once complete has
// checked them.
func httpDirect(t *testing.T, e *httpEnv) {
	base := "direct-" + newUUID(t) + "/"
	data := payload(2048)

	k := testKey(t, base+"private")
	d := e.upload(t, k, data, map[string]any{"size": len(data), "content_type": "text/plain"})
	for range 2 { // a repeat succeeds.
		r := e.complete(t, d)
		e.want(t, "complete", r, http.StatusOK)
		if info := decode[objectInfo](t, r); info.Key != k || info.Size != int64(len(data)) || info.ObjectID == "" {
			t.Error("complete does not describe the object")
		}
	}
	e.wantAccess(t, "direct upload", k, "private", "pii", "default")
	if !bytes.Equal(e.getBody(t, k).body, data) {
		t.Error("the stored bytes differ")
	}
	e.wantProblem(t, "a key that exists", e.presign(t, "put", map[string]any{"key": k}), http.StatusConflict, "object_exists")
	e.wantProblem(t, "presign get of derived pii", e.presign(t, "get", map[string]any{"key": k}), http.StatusConflict, "presign_not_allowed")

	pub := testKey(t, base+"public")
	d = e.upload(t, pub, data, map[string]any{"visibility": "public", "classification": "none", "content_type": "text/plain"})
	if s := e.pub(t, pub, nil).status; s != http.StatusNotFound {
		t.Errorf("public GET before complete: status %d, want 404", s)
	}
	e.want(t, "complete, public", e.complete(t, d), http.StatusOK)
	if r := e.pub(t, pub, nil); r.status != http.StatusOK || !bytes.Equal(r.body, data) {
		t.Errorf("public GET after complete: status %d", r.status)
	}
	r := e.presign(t, "get", map[string]any{"key": pub, "ttl_seconds": 60})
	e.want(t, "presign get", r, http.StatusOK)
	status, hdr, got := e.store(t, http.MethodGet, decode[signedURL](t, r).URL, nil, nil)
	if status != http.StatusOK || !bytes.Equal(got, data) {
		t.Errorf("the presigned GET: status %d, body match %v", status, bytes.Equal(got, data))
	}
	if hdr.Get("Content-Disposition") != "attachment" || hdr.Get("Cache-Control") != "private, no-store" {
		t.Errorf("the presigned GET: Content-Disposition %q, Cache-Control %q", hdr.Get("Content-Disposition"), hdr.Get("Cache-Control"))
	}

	wrong := testKey(t, base+"wrong-size")
	d = e.upload(t, wrong, data, map[string]any{"size": 1})
	e.wantProblem(t, "wrong size", e.complete(t, d), http.StatusUnprocessableEntity, "upload_mismatch")
	e.want(t, "GET of the refused upload", e.call(t, http.MethodGet, e.objectPath(wrong), nil, nil), http.StatusNotFound)

	// Another writer takes the key before complete. Its object stays.
	foreign := testKey(t, base+"foreign")
	d = e.upload(t, foreign, data, nil)
	e.put(t, foreign, "text/plain", "somebody else's")
	e.wantProblem(t, "foreign object", e.complete(t, d), http.StatusUnprocessableEntity, "upload_mismatch")
	if string(e.getBody(t, foreign).body) != "somebody else's" {
		t.Error("complete changed another writer's object")
	}
}

type multipartUpload struct {
	Token    string `json:"upload_token"`
	PartSize int64  `json:"part_size"`
}

// startMultipart mints a multipart upload of size bytes. It is aborted when the
// test ends, so a failed test leaves no parts.
func (e *httpEnv) startMultipart(t *testing.T, k string, size int64, extra map[string]any) multipartUpload {
	t.Helper()
	sweep(t, e.target, k)
	body := map[string]any{"key": k, "size": size, "ttl_seconds": 600}
	for n, v := range extra {
		body[n] = v
	}
	r := e.call(t, http.MethodPost, "/v1/stores/"+e.target+"/multipart", jsonHdr, e.jsonBody(t, body))
	e.want(t, "create multipart", r, http.StatusCreated)
	m := decode[multipartUpload](t, r)
	t.Cleanup(func() { e.anon(t, http.MethodDelete, "/v1/u/"+m.Token, nil) })
	return m
}

type partETag struct {
	Number int    `json:"part_number"`
	ETag   string `json:"etag"`
}

type partURL struct {
	Number  int               `json:"part_number"`
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers"`
}

// partURLs asks for the presigned URLs of the parts in numbers.
func (e *httpEnv) partURLs(t *testing.T, m multipartUpload, numbers []int) []partURL {
	t.Helper()
	r := e.anonBody(t, http.MethodPost, "/v1/u/"+m.Token+"/parts", jsonHdr, e.jsonBody(t, map[string]any{"part_numbers": numbers}))
	e.want(t, "part URLs", r, http.StatusOK)
	urls := decode[struct {
		Parts []partURL `json:"parts"`
	}](t, r).Parts
	if len(urls) != len(numbers) {
		t.Fatalf("%d part URLs, want %d", len(urls), len(numbers))
	}
	return urls
}

// sendParts cuts data as the mint said, stores every part with its presigned
// URL and returns the list for complete.
func (e *httpEnv) sendParts(t *testing.T, m multipartUpload, data []byte) []partETag {
	t.Helper()
	var numbers []int
	for n := 0; int64(n)*m.PartSize < int64(len(data)); n++ {
		numbers = append(numbers, n+1)
	}
	var list []partETag
	for _, p := range e.partURLs(t, m, numbers) {
		from := int64(p.Number-1) * m.PartSize
		status, hdr, _ := e.store(t, http.MethodPut, p.URL, p.Headers, data[from:min(from+m.PartSize, int64(len(data)))])
		if status != http.StatusOK || hdr.Get("ETag") == "" {
			t.Fatalf("part %d: status %d", p.Number, status)
		}
		list = append(list, partETag{p.Number, hdr.Get("ETag")})
	}
	return list
}

func (e *httpEnv) completeParts(t *testing.T, m multipartUpload, list []partETag) apiResp {
	t.Helper()
	return e.anonBody(t, http.MethodPost, "/v1/u/"+m.Token+"/complete", jsonHdr, e.jsonBody(t, map[string]any{"parts": list}))
}

// httpMultipart: a large file goes to the store in parts and becomes an object
// only when complete has checked them.
func httpMultipart(t *testing.T, e *httpEnv) {
	base := "multipart-" + newUUID(t) + "/"
	data := payload(8<<20 + 4096) // two parts.

	k := testKey(t, base+"public")
	m := e.startMultipart(t, k, int64(len(data)), map[string]any{"visibility": "public", "classification": "none", "content_type": "text/plain"})
	list := e.sendParts(t, m, data)
	e.want(t, "GET before complete", e.call(t, http.MethodGet, e.objectPath(k), nil, nil), http.StatusNotFound)
	wrong := []partETag{list[0], {2, `"00000000000000000000000000000000"`}}
	e.wantProblem(t, "a wrong list", e.completeParts(t, m, wrong), http.StatusBadRequest, "invalid_request")
	for range 2 { // a repeat succeeds.
		r := e.completeParts(t, m, list)
		e.want(t, "complete", r, http.StatusOK)
		if info := decode[objectInfo](t, r); info.Key != k || info.Size != int64(len(data)) {
			t.Error("complete does not describe the object")
		}
	}
	if r := e.pub(t, k, nil); r.status != http.StatusOK || !bytes.Equal(r.body, data) {
		t.Errorf("public GET after complete: status %d", r.status)
	}

	// A file of another size than declared never becomes an object.
	short := testKey(t, base+"wrong-size")
	m = e.startMultipart(t, short, 4096, nil)
	list = e.sendParts(t, m, data[:100])
	e.wantProblem(t, "wrong size", e.completeParts(t, m, list), http.StatusUnprocessableEntity, "upload_mismatch")
	e.wantProblem(t, "complete after the abort", e.completeParts(t, m, list), http.StatusNotFound, "not_found")

	// Another writer takes the key first. Its object stays, on every store.
	foreign := testKey(t, base+"foreign")
	m = e.startMultipart(t, foreign, 4096, nil)
	list = e.sendParts(t, m, data[:4096])
	e.put(t, foreign, "text/plain", "somebody else's")
	e.wantProblem(t, "foreign object", e.completeParts(t, m, list), http.StatusUnprocessableEntity, "upload_mismatch")
	if string(e.getBody(t, foreign).body) != "somebody else's" {
		t.Error("complete changed another writer's object")
	}

	// The holder can give up. A store may answer a repeat as if it worked.
	gone := testKey(t, base+"aborted")
	m = e.startMultipart(t, gone, 4096, nil)
	list = e.sendParts(t, m, data[:4096])
	e.want(t, "abort", e.anon(t, http.MethodDelete, "/v1/u/"+m.Token, nil), http.StatusNoContent)
	if s := e.anon(t, http.MethodDelete, "/v1/u/"+m.Token, nil).status; s != http.StatusNotFound && s != http.StatusNoContent {
		t.Errorf("a repeated abort: status %d", s)
	}
	e.wantProblem(t, "complete after an abort", e.completeParts(t, m, list), http.StatusNotFound, "not_found")
}
