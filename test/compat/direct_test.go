//go:build compat

package compat

import (
	"bytes"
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

// store sends a request straight to the store and returns the status, the
// headers and up to 1 MiB of the body. A failure never names the URL, which is
// a secret.
func (e *httpEnv) store(t *testing.T, method, url string, hdr map[string]string, body []byte) (int, http.Header, []byte) {
	t.Helper()
	req, err := http.NewRequest(method, url, bytes.NewReader(body))
	if err != nil {
		t.Fatal("the presigned URL does not parse")
	}
	for n, v := range hdr {
		req.Header.Set(n, v)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		t.Fatal("the store did not answer a presigned request")
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		t.Fatal("reading the store's answer failed")
	}
	return resp.StatusCode, resp.Header, b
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
