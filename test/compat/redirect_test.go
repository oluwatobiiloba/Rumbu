//go:build compat

package compat

import (
	"bytes"
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/oluwatobiiloba/rumbu/internal/backend"
	"github.com/oluwatobiiloba/rumbu/internal/key"
)

// redirectRules are the rules of the server for HTTP-PUB-REDIRECT, under the
// run prefix p: links under "short/" live two seconds.
func redirectRules(p string) string {
	return "      - match: \"" + p + "pubredir/**\"\n        public_redirect: true\n" +
		"      - match: \"" + p + "pubredir/short/**\"\n        signed_url_max_ttl: 2s\n"
}

// httpPubRedirect: under a rule with public_redirect a visitor without a
// credential gets a link to the store, which serves the file with the headers
// RumbuFS chose, refuses a changed link and an expired one. Every other object
// is answered as without the rule.
func httpPubRedirect(t *testing.T, e *httpEnv) {
	base := testKey(t, "pubredir/"+newUUID(t)+"/")
	data := payload(2048)
	put := func(k, contentType string, m backend.Meta) {
		t.Helper()
		pk, err := key.Parse(k)
		if err != nil {
			t.Fatal(err)
		}
		sweep(t, e.target, k)
		if _, err := newDriver(t, e.target).Put(context.Background(), pk, bytes.NewReader(data), int64(len(data)), backend.PutOptions{ContentType: contentType, Metadata: m.Encode()}); err != nil {
			t.Fatalf("put: %s", errKind(err))
		}
	}
	link := func(k string, hdr map[string]string) string {
		t.Helper()
		r := e.pub(t, k, hdr)
		e.want(t, "public GET", r, http.StatusFound)
		loc := r.header.Get("Location")
		if loc == "" || len(r.body) != 0 || r.header.Get("Cache-Control") != "no-store" || r.header.Get("Referrer-Policy") != "no-referrer" {
			t.Error("the redirect has no Location, a body, or the wrong headers")
		}
		return loc
	}

	k := base + "app.zip"
	put(k, "application/zip", backend.Meta{Visibility: backend.Public, Class: backend.ClassNone, Filename: "naïve app.zip"})
	loc := link(k, nil)
	status, hdr, got := e.store(t, http.MethodGet, loc, nil, nil)
	if status != http.StatusOK || !bytes.Equal(got, data) {
		t.Errorf("the link: status %d, body match %v", status, bytes.Equal(got, data))
	}
	for n, want := range map[string]string{
		"Content-Type": "application/zip", "Cache-Control": "no-store",
		"Content-Disposition": "attachment; filename*=UTF-8''na%C3%AFve%20app.zip",
	} {
		if v := hdr.Get(n); v != want {
			t.Errorf("the link: %s = %q, want %q", n, v, want)
		}
	}
	for n := range hdr {
		if l := strings.ToLower(n); strings.HasPrefix(l, "x-amz-meta-") && !strings.HasPrefix(l, "x-amz-meta-rumbufs-") {
			t.Errorf("the store shows visitors the header %s", n)
		}
	}
	status, hdr, got = e.store(t, http.MethodGet, loc, map[string]string{"Range": "bytes=10-19"}, nil)
	if status != http.StatusPartialContent || !bytes.Equal(got, data[10:20]) || hdr.Get("Content-Range") != "bytes 10-19/2048" {
		t.Errorf("the link with a range: status %d, body match %v", status, bytes.Equal(got, data[10:20]))
	}

	// A visitor cannot turn the download into a web page.
	u, err := url.Parse(loc)
	if err != nil {
		t.Fatal("the Location is not a URL")
	}
	for name, change := range map[string]func(url.Values){
		"another type":        func(q url.Values) { q.Set("response-content-type", "text/html") },
		"another disposition": func(q url.Values) { q.Set("response-content-disposition", "inline") },
		"no type":             func(q url.Values) { q.Del("response-content-type") },
		"a longer life":       func(q url.Values) { q.Set("X-Amz-Expires", "3600") },
	} {
		c, q := *u, u.Query()
		change(q)
		c.RawQuery = q.Encode()
		if status, _, b := e.store(t, http.MethodGet, c.String(), nil, nil); status < 400 || bytes.Contains(b, data[:64]) {
			t.Errorf("a link with %s: status %d", name, status)
		}
	}
	if sig := u.Query().Get("X-Amz-Signature"); sig == "" || e.srv.stdout.contains(sig) || e.srv.stderr.contains(sig) {
		t.Error("the link has no signature, or the server wrote it to its output")
	}

	// RumbuFS answers a condition itself.
	etag := e.call(t, http.MethodHead, e.objectPath(k), nil, nil).header.Get("ETag")
	e.want(t, "If-None-Match", e.pub(t, k, map[string]string{"If-None-Match": etag}), http.StatusNotModified)
	link(k, map[string]string{"Range": "bytes=0-1"})

	// Classified, private and missing objects never redirect.
	internal := base + "internal.txt"
	put(internal, "text/plain", backend.Meta{Visibility: backend.Public, Class: backend.ClassInternal})
	if r := e.pub(t, internal, nil); r.status != http.StatusOK || !bytes.Equal(r.body, data) || r.header.Get("Location") != "" {
		t.Errorf("class internal: status %d", r.status)
	}
	// Nor does one with metadata of another program, which the store would show.
	noted := base + "noted.txt"
	nk, err := key.Parse(noted)
	if err != nil {
		t.Fatal(err)
	}
	sweep(t, e.target, noted)
	m := backend.Meta{Visibility: backend.Public, Class: backend.ClassNone}.Encode()
	m["uploaded-by"] = "someone"
	if _, err := newDriver(t, e.target).Put(context.Background(), nk, bytes.NewReader(data), int64(len(data)), backend.PutOptions{ContentType: "text/plain", Metadata: m}); err != nil {
		t.Fatalf("put: %s", errKind(err))
	}
	if r := e.pub(t, noted, nil); r.status != http.StatusOK || !bytes.Equal(r.body, data) || r.header.Get("X-Amz-Meta-Uploaded-By") != "" {
		t.Errorf("metadata of another program: status %d", r.status)
	}
	missing := e.pub(t, base+"missing", nil)
	e.want(t, "a missing object", missing, http.StatusNotFound)
	put(k, "application/zip", backend.Meta{Visibility: backend.Private, Class: backend.ClassNone})
	if r := e.pub(t, k, nil); r.status != http.StatusNotFound || !bytes.Equal(r.body, missing.body) {
		t.Errorf("after the change to private: status %d", r.status)
	}

	// The rule's limit ends a link early.
	short := testKey(t, "pubredir/short/"+newUUID(t))
	put(short, "text/plain", backend.Meta{Visibility: backend.Public, Class: backend.ClassNone})
	loc = link(short, nil)
	if !strings.Contains(loc, "X-Amz-Expires=2&") {
		t.Error("signed_url_max_ttl does not shorten the link")
	}
	time.Sleep(10 * time.Second) // two seconds, and a store's clock that is behind.
	if status, _, b := e.store(t, http.MethodGet, loc, nil, nil); status < 400 || bytes.Contains(b, data[:64]) {
		t.Errorf("an expired link: status %d", status)
	}
}
