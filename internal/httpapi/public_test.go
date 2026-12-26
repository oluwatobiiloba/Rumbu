package httpapi

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/oluwatobiiloba/rumbu/internal/access"
	"github.com/oluwatobiiloba/rumbu/internal/auth"
	"github.com/oluwatobiiloba/rumbu/internal/backend"
	"github.com/oluwatobiiloba/rumbu/internal/clientip"
	"github.com/oluwatobiiloba/rumbu/internal/key"
	"github.com/oluwatobiiloba/rumbu/internal/publicroute"
	"github.com/oluwatobiiloba/rumbu/internal/ratelimit"
)

const pubBase = "/p/files/"

// publicKey returns a credential that may write and flip objects to public.
func (hn *harness) publicKey() string {
	hn.t.Helper()
	return hn.addKey([]auth.Scope{auth.ObjectsRead, auth.ObjectsWrite, auth.AccessWrite})
}

// rawPublicBytes sends one anonymous request with the path exactly as given
// and returns every byte of the response, without the Date line.
func rawPublicBytes(t *testing.T, addr, method, path string, hdr ...string) []byte {
	t.Helper()
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s HTTP/1.1\r\nHost: x\r\n", method, path)
	for i := 0; i+1 < len(hdr); i += 2 {
		fmt.Fprintf(&b, "%s: %s\r\n", hdr[i], hdr[i+1])
	}
	b.WriteString("Connection: close\r\n\r\n")
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := c.Write([]byte(b.String())); err != nil {
		t.Fatal(err)
	}
	all, err := io.ReadAll(bufio.NewReader(c))
	if err != nil {
		t.Fatal(err)
	}
	var out [][]byte
	for _, ln := range bytes.SplitAfter(all, []byte("\r\n")) {
		if !bytes.HasPrefix(ln, []byte("Date: ")) {
			out = append(out, ln)
		}
	}
	return bytes.Join(out, nil)
}

// headOf is a raw response up to and including the blank line.
func headOf(raw []byte) []byte {
	h, _, _ := bytes.Cut(raw, []byte("\r\n\r\n"))
	return h
}

// TestPublicWire404Identical: a missing, a private and an unstamped object,
// two invalid keys, an unknown store, HEAD and a missing key answer the same
// bytes, with and without Range and If-None-Match. The first run has the
// negative cache off, so every variant reaches the backend path (asserted by
// counting calls); the second has it on and must answer the same bytes.
func TestPublicWire404Identical(t *testing.T) {
	uncached := wire404(t, 0, nil)
	wire404(t, 5*time.Second, uncached)
}

// wire404 runs the comparison against a fresh harness. With ttl 0 it also
// asserts that each backend-bound request made a call (Head for a Range or
// If-Range request, Get otherwise). want, when set, is the uncached baseline.
func wire404(t *testing.T, ttl time.Duration, want []byte) []byte {
	t.Helper()
	hn := newHarness(t)
	hn.public.NegativeTTL = ttl
	hn.rebuild()
	hn.put("priv", "x")
	hn.mem.PutRaw("unstamped", []byte("x"), nil)
	addr := liveServer(t, hn).Listener.Addr().String()

	extras := [][]string{nil, {"Range", "bytes=0-1"}, {"If-None-Match", `"a"`}, {"Range", "bytes=0-1", "If-None-Match", `"a"`}}
	for _, ex := range extras {
		ranged := len(ex) > 0 && ex[0] == "Range"
		// reached asserts the request hit the backend when the cache is off.
		reached := func(method, what string, f func() []byte) []byte {
			before := len(hn.mem.Calls())
			got := f()
			if ttl == 0 && method == "GET" {
				calls := hn.mem.Calls()[before:]
				wantCall := "Get"
				if ranged {
					wantCall = "Head"
				}
				if !containsCall(calls, wantCall) {
					t.Errorf("%s %v: backend calls = %v, want %s", what, ex, calls, wantCall)
				}
			}
			return got
		}
		missing := reached("GET", "missing", func() []byte { return rawPublicBytes(t, addr, "GET", pubBase+"missing", ex...) })
		if want == nil {
			want = missing
		}
		if !bytes.HasPrefix(want, []byte("HTTP/1.1 404 ")) || !bytes.Contains(want, []byte(`"code":"not_found"`)) {
			t.Fatalf("missing object answered %q", want)
		}
		if !bytes.Equal(missing, want) {
			t.Errorf("missing %v:\n%q\nwant\n%q", ex, missing, want)
		}
		for _, p := range []string{"priv", "unstamped", "missing"} {
			got := reached("GET", p, func() []byte { return rawPublicBytes(t, addr, "GET", pubBase+p, ex...) })
			if !bytes.Equal(got, want) {
				t.Errorf("GET %s %v:\n%q\nwant\n%q", p, ex, got, want)
			}
		}
		for _, p := range []string{"%2E%2E", "a%2F..%2Fb"} { // refused before any backend call.
			before := len(hn.mem.Calls())
			if got := rawPublicBytes(t, addr, "GET", pubBase+p, ex...); !bytes.Equal(got, want) {
				t.Errorf("GET %s %v:\n%q\nwant\n%q", p, ex, got, want)
			}
			if len(hn.mem.Calls()) != before {
				t.Errorf("GET %s reached the backend", p)
			}
		}
		if got := rawPublicBytes(t, addr, "GET", "/p/nostore/x", ex...); !bytes.Equal(got, want) {
			t.Errorf("unknown store %v:\n%q\nwant\n%q", ex, got, want)
		}
		if got := rawPublicBytes(t, addr, "GET", "/p/files", ex...); !bytes.Equal(got, want) {
			t.Errorf("no key %v:\n%q\nwant\n%q", ex, got, want)
		}
		// HEAD sends no body, but the head, Content-Length included, is the same.
		wantHead := headOf(want)
		for _, p := range []string{"x", "priv", "unstamped"} {
			got := rawPublicBytes(t, addr, "HEAD", pubBase+p, ex...)
			if !bytes.Equal(headOf(got), wantHead) || bytes.Contains(got, []byte("\r\n\r\n{")) {
				t.Errorf("HEAD %s %v:\n%q\nwant head\n%q", p, ex, got, wantHead)
			}
		}
	}

	// The fixed answer carries exactly its own headers: no request id header
	// or anything else a middleware could add.
	rs, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(want)), nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = rs.Body.Close()
	var names []string
	for n := range rs.Header {
		names = append(names, n)
	}
	sort.Strings(names)
	if got := strings.Join(names, ","); got != "Cache-Control,Content-Length,Content-Type" {
		t.Errorf("404 headers = %s", got)
	}
	return want
}

// TestPublicAfterFlipSameReplica: a miss is cached, and a write that makes
// the object public on this replica clears the entry (C14).
func TestPublicAfterFlipSameReplica(t *testing.T) {
	hn := newHarness(t)
	authz := hn.publicKey()

	if r := hn.obj(http.MethodGet, pubBase+"flip", nil, "Authorization", "-"); r.Status != 404 {
		t.Fatalf("before = %d", r.Status)
	}
	calls := len(hn.mem.Calls())
	if r := hn.obj(http.MethodGet, pubBase+"flip", nil, "Authorization", "-"); r.Status != 404 || len(hn.mem.Calls()) != calls {
		t.Fatalf("the miss was not cached: %d, calls %v", r.Status, hn.mem.Calls()[calls:])
	}
	if r := hn.put("flip", "hello", "Authorization", authz, "Rumbufs-Visibility", "public"); r.Status != 201 {
		t.Fatalf("PUT = %d %s", r.Status, r.Body)
	}
	r := hn.obj(http.MethodGet, pubBase+"flip", nil, "Authorization", "-")
	if r.Status != 200 || string(r.Body) != "hello" {
		t.Fatalf("after PUT = %d %s", r.Status, r.Body)
	}

	// The access PATCH does the same.
	hn.put("flip2", "hi", "Authorization", authz)
	if r := hn.obj(http.MethodGet, pubBase+"flip2", nil, "Authorization", "-"); r.Status != 404 {
		t.Fatalf("private = %d", r.Status)
	}
	if r := hn.obj(http.MethodPatch, accessBase+"flip2", []byte(`{"visibility":"public"}`), "Authorization", authz, "Content-Type", "application/json"); r.Status != 200 {
		t.Fatalf("PATCH = %d %s", r.Status, r.Body)
	}
	if r := hn.obj(http.MethodGet, pubBase+"flip2", nil, "Authorization", "-"); r.Status != 200 || string(r.Body) != "hi" {
		t.Fatalf("after PATCH = %d %s", r.Status, r.Body)
	}
}

// TestPublicAfterCreateSameReplica: a generated key that was cached as a
// miss is served at once after a createObject leaves it public. The id of the
// generated key is fixed for the test so the key can be primed.
func TestPublicAfterCreateSameReplica(t *testing.T) {
	const id = "01a26e86-6044-7b94-8dc0-80bc24d0f595"
	old := generatedID
	generatedID = func() string { return id }
	t.Cleanup(func() { generatedID = old })

	hn := newHarness(t)
	authz := hn.publicKey()
	k, err := key.Generated(key.Prefix{}, id)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 { // the second miss comes from the cache.
		if r := hn.obj(http.MethodGet, pubBase+k.Raw(), nil, "Authorization", "-"); r.Status != 404 {
			t.Fatalf("before = %d", r.Status)
		}
	}
	if n := len(hn.mem.Calls()); n != 1 {
		t.Fatalf("backend calls = %v, want one (the second miss cached)", hn.mem.Calls())
	}
	cr := hn.obj(http.MethodPost, "/v1/stores/files/objects", []byte("hello"), "Authorization", authz,
		"Rumbufs-Visibility", "public", "Content-Type", "text/plain")
	if cr.Status != 201 || !strings.Contains(string(cr.Body), k.Raw()) {
		t.Fatalf("create = %d %s, want key %s", cr.Status, cr.Body, k.Raw())
	}
	if r := hn.obj(http.MethodGet, pubBase+k.Raw(), nil, "Authorization", "-"); r.Status != 200 || string(r.Body) != "hello" {
		t.Fatalf("after create = %d %s", r.Status, r.Body)
	}
}

// TestPublicAccessLogNoPath: the access line of a public request names the
// route pattern and carries no key, no path and no client-chosen text.
func TestPublicAccessLogNoPath(t *testing.T) {
	hn := newHarness(t)
	hn.logs.Reset()
	for _, p := range []string{"kyc/secret-name.pdf", "nostore-key"} {
		hn.obj(http.MethodGet, pubBase+p, nil, "Authorization", "-")
	}
	hn.obj(http.MethodGet, "/p/nostore/zzz-leaky", nil, "Authorization", "-")
	lines := hn.logLines("request")
	if len(lines) != 3 {
		t.Fatalf("request lines = %v", lines)
	}
	for _, l := range lines {
		if l["route"] != "/p/*" || l["status"] != float64(404) {
			t.Errorf("line = %v", l)
		}
		if _, has := l["key"]; has {
			t.Errorf("line carries a key: %v", l)
		}
	}
	for _, leak := range []string{"secret-name", "nostore-key", "zzz-leaky", "kyc/"} {
		if strings.Contains(hn.logs.String(), leak) {
			t.Errorf("log carries %q: %s", leak, hn.logs.String())
		}
	}
	_, mb := hn.serve(http.MethodGet, "/metrics", "", "192.0.2.10:4000")
	if !strings.Contains(string(mb), `route="/p/*"`) || strings.Contains(string(mb), "secret-name") || strings.Contains(string(mb), "zzz-leaky") {
		t.Errorf("metrics:\n%s", grepLines(string(mb), "rumbufs_http_requests"))
	}
}

// declaredHeaders lists the response headers the spec declares.
func declaredHeaders(t *testing.T, method, path string, status int) map[string]bool {
	t.Helper()
	op := specOperation(t, method, path)
	if op == nil {
		t.Fatalf("no spec operation for %s %s", method, path)
	}
	r, ok := op.Responses.Codes.Get(fmt.Sprint(status))
	if !ok {
		t.Fatalf("%s %s: status %d is not declared", method, path, status)
	}
	out := map[string]bool{}
	if r.Content != nil && r.Content.Len() > 0 {
		out["Content-Type"] = true // OpenAPI declares it by the media type, not as a header.
	}
	if r.Headers != nil {
		for n := range r.Headers.KeysFromOldest() {
			out[http.CanonicalHeaderKey(n)] = true
		}
	}
	return out
}

// wantDeclared fails for every header the response sent that the spec does
// not declare for that status (Date is the server's, not the handler's).
func wantDeclared(t *testing.T, method, path string, status int, h http.Header) {
	t.Helper()
	decl := declaredHeaders(t, method, path, status)
	for n := range h {
		if n != "Date" && !decl[n] {
			t.Errorf("%s %s -> %d sends %s, which the spec does not declare", method, path, status, n)
		}
	}
}

// TestPublicRedirectContract: a redirect matches the contract, lives five
// minutes or as long as the caps and rules allow, and follows a change of the
// class or the visibility at once.
func TestPublicRedirectContract(t *testing.T) {
	hn := newHarness(t)
	on := true
	hn.setRules(
		access.Rule{Match: "dl/**", PublicRedirect: &on},
		access.Rule{Match: "dl/short/**", SignedURLMaxTTL: 90 * time.Second},
	)
	authz := hn.publicKey()
	get := func(p string) resp { return hn.obj(http.MethodGet, pubBase+p, nil, "Authorization", "-") }
	expires := func(p string) string {
		t.Helper()
		r := get(p)
		if r.Status != http.StatusFound || len(r.Body) != 0 {
			t.Fatalf("%s: %d %s", p, r.Status, r.Body)
		}
		wantDeclared(t, http.MethodGet, "/p/files/k", 302, r.Header)
		u, err := url.Parse(r.Header.Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		return u.Query().Get("X-Amz-Expires")
	}
	for _, k := range []string{"dl/app.zip", "dl/short/app.zip", "other/app.zip"} {
		hn.put(k, "0123456789", "Authorization", authz, "Rumbufs-Visibility", "public", "Content-Type", "application/zip")
	}
	if got := expires("dl/app.zip"); got != "300" {
		t.Errorf("the link lives %s seconds, want 300", got)
	}
	if got := expires("dl/short/app.zip"); got != "90" {
		t.Errorf("the link lives %s seconds under signed_url_max_ttl 90s", got)
	}
	if r := get("other/app.zip"); r.Status != 200 {
		t.Errorf("without a rule: %d", r.Status)
	}

	hn.accPatch("dl/app.zip", `{"classification":"internal"}`, "Authorization", authz)
	if r := get("dl/app.zip"); r.Status != 200 || r.Header.Get("Location") != "" {
		t.Errorf("after a change to internal: %d", r.Status)
	}
	hn.accPatch("dl/short/app.zip", `{"visibility":"private"}`, "Authorization", authz)
	if r := get("dl/short/app.zip"); r.Status != 404 || r.Header.Get("Location") != "" {
		t.Errorf("after a change to private: %d", r.Status)
	}

	hn.tokens.Caps.None = 2 * time.Minute
	hn.rebuild()
	hn.put("dl/b.zip", "x", "Authorization", authz, "Rumbufs-Visibility", "public")
	if got := expires("dl/b.zip"); got != "120" {
		t.Errorf("the link lives %s seconds under a cap of 2m", got)
	}
}

// TestPublicContract validates every answer of the public route, and of the
// access routes, against the spec, headers included.
func TestPublicContract(t *testing.T) {
	hn := newHarness(t)
	authz := hn.publicKey()
	hn.put("pub/img.png", "0123456789", "Authorization", authz, "Rumbufs-Visibility", "public", "Content-Type", "image/png")
	hn.put("pub/doc.txt", "0123456789", "Authorization", authz, "Rumbufs-Visibility", "public", "Rumbufs-Classification", "internal", "Content-Type", "text/plain")
	hn.put("priv", "x", "Authorization", authz)

	get := func(p string, hdr ...string) resp {
		return hn.obj(http.MethodGet, pubBase+p, nil, append([]string{"Authorization", "-"}, hdr...)...)
	}
	check := func(r resp, status int) {
		t.Helper()
		if r.Status != status {
			t.Fatalf("status = %d %s, want %d", r.Status, r.Body, status)
		}
		wantDeclared(t, http.MethodGet, "/p/files/k", status, r.Header)
	}
	for _, p := range []string{"pub/img.png", "pub/doc.txt"} {
		r := get(p)
		check(r, 200)
		etag := r.Header.Get("ETag")
		check(get(p, "Range", "bytes=2-4"), 206)
		check(get(p, "If-None-Match", etag), 304)
		check(get(p, "If-Match", `"nope"`), 412)
		r = get(p, "Range", "bytes=50-60")
		check(r, 416)
		if r.Header.Get("Content-Range") != "bytes */10" {
			t.Errorf("416 Content-Range = %q", r.Header.Get("Content-Range"))
		}
	}
	for _, h := range []string{"X-Content-Type-Options", "Content-Security-Policy", "Content-Type", "Content-Length", "X-Robots-Tag", "Referrer-Policy"} {
		if !declaredHeaders(t, http.MethodGet, "/p/files/k", 200)[h] || !declaredHeaders(t, http.MethodGet, "/p/files/k", 304)[h] && h != "Content-Type" && h != "Content-Length" {
			t.Errorf("spec does not declare %s on getPublicObject", h)
		}
	}
	check(get("priv"), 404)
	check(get("missing"), 404)
	hn.mem.Fail("Get", &backend.Error{Op: "Get", Kind: backend.ErrUnavailable, Cause: "x"})
	check(get("pub/never-seen"), 503)
	hn.mem.Fail("Get", nil)

	hn.public.RateLimit = ratelimit.Config{PerSecond: 0.001, Burst: 1, Clients: 10}
	hn.rebuild()
	get("priv")
	r := get("priv")
	check(r, 429)
	if r.Header.Get("Retry-After") != "1" {
		t.Errorf("429 Retry-After = %q", r.Header.Get("Retry-After"))
	}

	// The access routes.
	hn.public = publicroute.Settings{RateLimit: ratelimit.Config{PerSecond: 1000, Burst: 1000, Clients: 10}, NegativeTTL: time.Second, NegativeEntries: 10}
	hn.rebuild()
	for _, c := range []struct {
		method, body string
		want         int
	}{
		{http.MethodGet, "", 200},
		{http.MethodPatch, `{"classification":"pii"}`, 200},
		{http.MethodPatch, `{}`, 400},
		{http.MethodPatch, `{"visibility":"public"}`, 409},
	} {
		var b []byte
		if c.body != "" {
			b = []byte(c.body)
		}
		if r := hn.obj(c.method, accessBase+"priv", b, "Authorization", authz, "Content-Type", "application/json"); r.Status != c.want {
			t.Errorf("%s access = %d %s, want %d", c.method, r.Status, r.Body, c.want)
		}
	}
}

// TestObjectHeadersDeclared: the getObject and headObject header lists in the
// spec match what the code sends.
func TestObjectHeadersDeclared(t *testing.T) {
	hn := newHarness(t)
	hn.put("a", "0123456789", "Content-Type", "text/plain")
	etag := hn.obj(http.MethodHead, objBase+"a", nil).Header.Get("ETag")
	for _, c := range []struct {
		method string
		status int
		hdr    []string
	}{
		{http.MethodGet, 200, nil},
		{http.MethodGet, 206, []string{"Range", "bytes=1-2"}},
		{http.MethodGet, 304, []string{"If-None-Match", etag}},
		{http.MethodHead, 200, nil},
		{http.MethodHead, 304, []string{"If-None-Match", etag}},
	} {
		r := hn.obj(c.method, objBase+"a", nil, c.hdr...)
		if r.Status != c.status {
			t.Fatalf("%s = %d, want %d", c.method, r.Status, c.status)
		}
		wantDeclared(t, c.method, objBase+"a", c.status, r.Header)
	}
}

// publicStatusLines returns the status of every /p/* access line.
func (hn *harness) publicStatusLines() []float64 {
	hn.t.Helper()
	var out []float64
	for _, l := range hn.logLines("request") {
		if l["route"] == "/p/*" {
			out = append(out, l["status"].(float64))
		}
	}
	return out
}

// waitPublicLines waits for n /p/* access lines, the handler having finished
// on the server's own goroutine.
func (hn *harness) waitPublicLines(n int) []float64 {
	hn.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		if got := hn.publicStatusLines(); len(got) >= n || time.Now().After(deadline) {
			return got
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestPublicAbortedStreamIs499: a client that closes in the middle of a public
// body leaves exactly one /p/* access line, with status 499, and a metric.
func TestPublicAbortedStreamIs499(t *testing.T) {
	hn := newHarness(t)
	authz := hn.publicKey()
	if r := hn.put("big", strings.Repeat("x", 32<<20), "Authorization", authz, "Rumbufs-Visibility", "public"); r.Status != 201 {
		t.Fatalf("PUT = %d %s", r.Status, r.Body)
	}
	hn.logs.Reset()
	addr := liveServer(t, hn).Listener.Addr().String()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fmt.Fprintf(c, "GET %sbig HTTP/1.1\r\nHost: x\r\n\r\n", pubBase); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 100)
	if _, err := io.ReadFull(c, buf); err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	hn.waitPublicLines(1)
	time.Sleep(100 * time.Millisecond) // a second line would be a bug: give it time.
	got := hn.publicStatusLines()
	if len(got) != 1 || got[0] != 499 {
		t.Fatalf("/p/* access lines = %v, want one 499", got)
	}
	_, mb := hn.serve(http.MethodGet, "/metrics", "", "192.0.2.10:4000")
	if !strings.Contains(string(mb), `rumbufs_http_requests_total{method="GET",route="/p/*",status="499"} 1`) {
		t.Errorf("metrics:\n%s", grepLines(string(mb), "rumbufs_http_requests"))
	}
	if n := len(hn.logLines("request failed")); n != 0 {
		t.Errorf("an ERROR line for a client that left: %s", hn.logs.String())
	}
}

// TestPublicClientGoneBeforeHeaders: the client left while the backend call ran.
// Nothing is written and the line is 499, not 503.
func TestPublicClientGoneBeforeHeaders(t *testing.T) {
	hn := newHarness(t)
	authz := hn.publicKey()
	hn.put("o", "hello", "Authorization", authz, "Rumbufs-Visibility", "public")
	for _, hdr := range [][]string{nil, {"Range", "bytes=0-1"}} {
		hn.logs.Reset()
		hn.mem.Fail("Get", context.Canceled)
		hn.mem.Fail("Head", context.Canceled)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		r := httptest.NewRequest(http.MethodGet, pubBase+"o", nil).WithContext(ctx)
		r.RemoteAddr = "192.0.2.10:4000"
		for i := 0; i+1 < len(hdr); i += 2 {
			r.Header.Set(hdr[i], hdr[i+1])
		}
		rec := serveReq(hn.h, r)
		if rec.Body.Len() != 0 || len(rec.Header()) != 0 {
			t.Errorf("wrote to a gone client: %d %q", rec.Code, rec.Body.String())
		}
		if got := hn.publicStatusLines(); len(got) != 1 || got[0] != 499 {
			t.Errorf("%v: access lines = %v, want one 499", hdr, got)
		}
		if n := len(hn.logLines("request failed")); n != 0 {
			t.Errorf("an ERROR line for a client that left: %s", hn.logs.String())
		}
	}
}

// TestPublicClientIPThroughProxy: the public limiter and the audit use the
// trusted-proxy resolver that server.go wires in.
func TestPublicClientIPThroughProxy(t *testing.T) {
	hn := newHarness(t)
	hn.deps.ClientIP = clientip.New([]netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}, "X-Forwarded-For")
	hn.deps.Public.RateLimit.PerSecond, hn.deps.Public.RateLimit.Burst = 0.001, 1
	hn.h = New(hn.deps)
	hn.seedAccess("pub", &backend.Meta{Class: backend.ClassInternal, Visibility: backend.Public, ID: accID})
	hn.audit.Reset()
	get := func(remote, xff string) int {
		r := newReq(http.MethodGet, pubBase+"pub", remote)
		r.Header.Set("X-Forwarded-For", xff)
		return serveReq(hn.h, r).Code
	}
	for _, c := range []string{"203.0.113.1", "203.0.113.2", "203.0.113.3"} {
		if got := get("10.0.0.2:1", c); got != 200 {
			t.Errorf("trusted peer, client %s: %d, want 200", c, got)
		}
	}
	if got := get("198.51.100.1:1", "203.0.113.50"); got != 200 {
		t.Fatalf("untrusted first request: %d", got)
	}
	if got := get("198.51.100.1:1", "203.0.113.51"); got != 429 {
		t.Errorf("untrusted peer rotating X-Forwarded-For: %d, want 429", got)
	}
	lines := hn.auditLines()
	if len(lines) != 4 {
		t.Fatalf("audit lines = %v", lines)
	}
	for i, want := range []string{"203.0.113.1", "203.0.113.2", "203.0.113.3", "198.51.100.1"} {
		if lines[i]["client_ip"] != key.Sum("ip|"+want) {
			t.Errorf("line %d client_ip = %v, want the hash of %s", i, lines[i]["client_ip"], want)
		}
	}
	if strings.Contains(hn.audit.String()+hn.logs.String(), "203.0.113.") {
		t.Error("a raw client address was logged")
	}
}
