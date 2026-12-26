//go:build compat

package compat

import (
	"bytes"
	"net/http"
	"strings"
	"testing"
)

type signedURL struct {
	URL string `json:"url"`
}

// mintDownload mints a signed URL for k that lives for a minute.
func (e *httpEnv) mintDownload(t *testing.T, k string) string {
	t.Helper()
	r := e.call(t, http.MethodPost, "/v1/stores/"+e.target+"/download-urls", jsonHdr, e.jsonBody(t, map[string]any{"key": k, "ttl_seconds": 60}))
	e.want(t, "mint", r, http.StatusOK)
	u := decode[signedURL](t, r).URL
	if !strings.HasPrefix(u, "/v1/d/") {
		t.Fatal("the mint did not return a /v1/d/ path")
	}
	return u
}

// httpSignedGet: a private object is read through a signed URL with no API
// key, whole and by range; the same URL stops working when the object goes.
func httpSignedGet(t *testing.T, e *httpEnv) {
	k := testKey(t, "signed-"+newUUID(t))
	data := payload(2048)
	e.put(t, k, "text/plain", string(data))
	u := e.mintDownload(t, k)

	g := e.anon(t, http.MethodGet, u, nil)
	if g.status != http.StatusOK || !bytes.Equal(g.body, data) {
		t.Fatalf("signed GET: status %d, body match %v", g.status, bytes.Equal(g.body, data))
	}
	if g.header.Get("Cache-Control") != "private, no-store" || !strings.HasPrefix(g.header.Get("Content-Disposition"), "attachment") {
		t.Errorf("200: Cache-Control %q, Content-Disposition %q", g.header.Get("Cache-Control"), g.header.Get("Content-Disposition"))
	}
	etag := g.header.Get("ETag")
	for _, tc := range []struct {
		name string
		hdr  map[string]string
		want int
		body []byte
	}{
		{"range", map[string]string{"Range": "bytes=10-19"}, http.StatusPartialContent, data[10:20]},
		{"suffix", map[string]string{"Range": "bytes=-5"}, http.StatusPartialContent, data[2043:]},
		{"range with a current If-Range", map[string]string{"Range": "bytes=0-0", "If-Range": etag}, http.StatusPartialContent, data[:1]},
		{"range with a stale If-Range", map[string]string{"Range": "bytes=0-0", "If-Range": `"stale"`}, http.StatusOK, data},
	} {
		if r := e.anon(t, http.MethodGet, u, tc.hdr); r.status != tc.want || !bytes.Equal(r.body, tc.body) {
			t.Errorf("%s: status %d, want %d, body match %v", tc.name, r.status, tc.want, bytes.Equal(r.body, tc.body))
		}
	}
	r := e.anon(t, http.MethodGet, u, map[string]string{"Range": "bytes=999999-"})
	e.wantProblem(t, "unsatisfiable range", r, http.StatusRequestedRangeNotSatisfiable, "range_not_satisfiable")
	if got := r.header.Get("Content-Range"); got != "bytes */2048" {
		t.Errorf("416 Content-Range = %q", got)
	}
	e.wantProblem(t, "broken token", e.anon(t, http.MethodGet, u[:len(u)-8], nil), http.StatusUnauthorized, "token_invalid")

	e.want(t, "DELETE", e.call(t, http.MethodDelete, e.objectPath(k), nil, nil), http.StatusNoContent)
	e.wantProblem(t, "deleted object", e.anon(t, http.MethodGet, u, nil), http.StatusNotFound, "not_found")
}
