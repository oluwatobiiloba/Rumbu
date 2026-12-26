package httpapi

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/oluwatobiiloba/rumbu/internal/auth"
	"github.com/oluwatobiiloba/rumbu/internal/backend"
)

const objBase = "/v1/stores/files/objects/"

// resp is one served response.
type resp struct {
	Status int
	Header http.Header
	Body   []byte
}

func (r resp) problemCode(t *testing.T) string {
	t.Helper()
	var m struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal(r.Body, &m); err != nil {
		t.Fatalf("status %d body %q is not a problem: %v", r.Status, r.Body, err)
	}
	return m.Code
}

// addKey adds an API key with the given scopes and prefixes and rebuilds the
// server. An empty prefix list means the whole store.
func (hn *harness) addKey(scopes []auth.Scope, prefixes ...string) string {
	hn.t.Helper()
	apiKey, stored, err := auth.Generate(rand.Reader)
	if err != nil {
		hn.t.Fatal(err)
	}
	id, hash, err := auth.ParseStored(stored)
	if err != nil {
		hn.t.Fatal(err)
	}
	hn.entries = append(hn.entries, auth.Entry{ID: id, Hash: hash, Scopes: scopes, Prefixes: prefixes, All: len(prefixes) == 0, AllStores: true})
	hn.rebuild()
	return "Bearer " + apiKey
}

// obj serves one request with the default API key and checks the response
// against the contract. hdr is a list of name, value pairs; an Authorization
// pair replaces the default credential, and "-" removes it.
func (hn *harness) obj(method, target string, body []byte, hdr ...string) resp {
	hn.t.Helper()
	return hn.objCtx(context.Background(), method, target, body, hdr...)
}

func (hn *harness) objCtx(ctx context.Context, method, target string, body []byte, hdr ...string) resp {
	hn.t.Helper()
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	r := httptest.NewRequest(method, target, rd).WithContext(ctx)
	r.RemoteAddr = "192.0.2.10:4000"
	authz := hn.bearer()
	for i := 0; i+1 < len(hdr); i += 2 {
		if hdr[i] == "Authorization" {
			authz = hdr[i+1]
			continue
		}
		r.Header.Set(hdr[i], hdr[i+1])
	}
	if authz != "-" {
		r.Header.Set("Authorization", authz)
	}
	rec := serveReq(hn.h, r)
	out := resp{rec.Code, rec.Header(), rec.Body.Bytes()}
	if ctx.Err() == nil {
		checkContract(hn.t, httptest.NewRequest(method, target, nil), &http.Response{StatusCode: out.Status, Header: out.Header, Body: http.NoBody}, out.Body) //nolint:bodyclose // http.NoBody.
	}
	return out
}

func (hn *harness) wantProblem(r resp, status int, code string) {
	hn.t.Helper()
	if r.Status != status || r.problemCode(hn.t) != code {
		hn.t.Fatalf("got %d %s, want %d %s", r.Status, r.Body, status, code)
	}
}

func (hn *harness) auditLines() []map[string]any {
	hn.t.Helper()
	var out []map[string]any
	for _, ln := range strings.Split(strings.TrimSpace(hn.audit.String()), "\n") {
		if ln == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(ln), &m); err != nil {
			hn.t.Fatalf("audit line %q: %v", ln, err)
		}
		out = append(out, m)
	}
	return out
}

func (hn *harness) put(k, body string, hdr ...string) resp {
	hn.t.Helper()
	return hn.obj(http.MethodPut, objBase+k, []byte(body), hdr...)
}

func TestObjectLifecycle(t *testing.T) {
	hn := newHarness(t)
	data := "hello, rumbufs"
	p := hn.put("docs/a.txt", data, "Content-Type", "text/plain")
	if p.Status != 201 {
		t.Fatalf("PUT = %d %s", p.Status, p.Body)
	}
	var info map[string]any
	if err := json.Unmarshal(p.Body, &info); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"key", "size", "etag", "last_modified", "content_type", "object_id"} {
		if _, ok := info[f]; !ok {
			t.Errorf("201 body lacks %s: %s", f, p.Body)
		}
	}
	if len(info) != 6 {
		t.Errorf("201 body has %d members: %s", len(info), p.Body)
	}
	if info["key"] != "docs/a.txt" || info["size"] != float64(len(data)) || info["content_type"] != "text/plain" {
		t.Errorf("201 body = %s", p.Body)
	}
	if _, err := time.Parse(time.RFC3339, info["last_modified"].(string)); err != nil {
		t.Errorf("last_modified: %v", err)
	}
	id, err := uuid.Parse(info["object_id"].(string))
	if err != nil || id.Version() != 7 {
		t.Errorf("object_id = %v (%v)", info["object_id"], err)
	}

	g := hn.obj(http.MethodGet, objBase+"docs/a.txt", nil)
	if g.Status != 200 || string(g.Body) != data {
		t.Fatalf("GET = %d %q", g.Status, g.Body)
	}
	h := hn.obj(http.MethodHead, objBase+"docs/a.txt", nil)
	if h.Status != 200 || len(h.Body) != 0 {
		t.Fatalf("HEAD = %d %q", h.Status, h.Body)
	}
	for name, r := range map[string]resp{"GET": g, "HEAD": h} {
		want := map[string]string{
			"Content-Type":            "text/plain",
			"Content-Length":          fmt.Sprint(len(data)),
			"Accept-Ranges":           "bytes",
			"Content-Disposition":     "attachment",
			"Cache-Control":           "private, no-store",
			"X-Content-Type-Options":  "nosniff",
			"Content-Security-Policy": "sandbox",
		}
		for k, v := range want {
			if got := r.Header.Get(k); got != v {
				t.Errorf("%s %s = %q, want %q", name, k, got, v)
			}
		}
		if r.Header.Get("ETag") != info["etag"] {
			t.Errorf("%s ETag = %q", name, r.Header.Get("ETag"))
		}
		if _, err := http.ParseTime(r.Header.Get("Last-Modified")); err != nil {
			t.Errorf("%s Last-Modified: %v", name, err)
		}
	}

	if d := hn.obj(http.MethodDelete, objBase+"docs/a.txt", nil); d.Status != 204 || len(d.Body) != 0 {
		t.Fatalf("DELETE = %d", d.Status)
	}
	hn.wantProblem(hn.obj(http.MethodGet, objBase+"docs/a.txt", nil), 404, "not_found")
}

func TestPutDefaultContentType(t *testing.T) {
	hn := newHarness(t)
	p := hn.put("a", "x")
	if p.Status != 201 || !strings.Contains(string(p.Body), `"content_type":"application/octet-stream"`) {
		t.Fatalf("PUT = %d %s", p.Status, p.Body)
	}
	if ct := hn.obj(http.MethodGet, objBase+"a", nil).Header.Get("Content-Type"); ct != "application/octet-stream" {
		t.Errorf("GET Content-Type = %q", ct)
	}
}

func TestPutIgnoresClientMetadata(t *testing.T) {
	hn := newHarness(t)
	p := hn.put("a", "x", "x-amz-meta-rumbufs-visibility", "public", "x-amz-meta-foo", "1")
	if p.Status != 201 {
		t.Fatalf("PUT = %d %s", p.Status, p.Body)
	}
	_, meta, ok := hn.mem.Object("a")
	if !ok {
		t.Fatal("object not stored")
	}
	if _, has := meta["foo"]; has {
		t.Errorf("client metadata was stored: %v", meta)
	}
	if m := backend.DecodeMeta(meta); m.Visibility != backend.Private {
		t.Errorf("visibility = %v", m.Visibility)
	}
	if meta["rumbufs-visibility"] != "private" || meta["rumbufs-v"] != "1" {
		t.Errorf("meta = %v", meta)
	}
}

func TestPutAccessHeaders(t *testing.T) {
	hn := newHarness(t)
	hn.wantProblem(hn.put("a", "x", "Rumbufs-Visibility", "public"), 403, "scope_missing")
	hn.wantProblem(hn.put("a", "x", "Rumbufs-Visibility", "pubic"), 400, "invalid_request")
	hn.wantProblem(hn.put("a", "x", "Rumbufs-Classification", "PII"), 400, "invalid_request")
	if p := hn.put("a", "x", "Rumbufs-Classification", "sensitive"); p.Status != 201 {
		t.Fatalf("PUT sensitive = %d %s", p.Status, p.Body)
	}
	_, meta, _ := hn.mem.Object("a")
	if meta["rumbufs-classification"] != "sensitive" {
		t.Errorf("meta = %v", meta)
	}
	hn.wantProblem(hn.put("a", "y", "Rumbufs-Classification", "none"), 409, "class_cannot_be_lowered")
	if data, _, _ := hn.mem.Object("a"); string(data) != "x" {
		t.Errorf("a refused write changed the object: %q", data)
	}
}

func TestRangeAndConditions(t *testing.T) {
	hn := newHarness(t)
	data := "0123456789abcdef"
	hn.put("r", data)
	etag := hn.obj(http.MethodHead, objBase+"r", nil).Header.Get("ETag")

	g := hn.obj(http.MethodGet, objBase+"r", nil, "Range", "bytes=0-4")
	if g.Status != 206 || string(g.Body) != "01234" {
		t.Fatalf("range = %d %q", g.Status, g.Body)
	}
	if g.Header.Get("Content-Range") != "bytes 0-4/16" || g.Header.Get("Content-Length") != "5" {
		t.Errorf("Content-Range %q Content-Length %q", g.Header.Get("Content-Range"), g.Header.Get("Content-Length"))
	}

	// bytes=-0 never reaches a Get: one HEAD gives the size for Content-Range.
	before := hn.mem.Calls()
	hn.wantProblem(hn.obj(http.MethodGet, objBase+"r", nil, "Range", "bytes=-0"), 416, "range_not_satisfiable")
	if got := hn.mem.Calls()[len(before):]; len(got) != 1 || got[0] != "Head" {
		t.Errorf("bytes=-0 made calls %v, want one Head", got)
	}

	if m := hn.obj(http.MethodGet, objBase+"r", nil, "Range", "bytes=0-1,3-4"); m.Status != 200 || string(m.Body) != data {
		t.Errorf("multi-range = %d %q", m.Status, m.Body)
	}
	nm := hn.obj(http.MethodGet, objBase+"r", nil, "If-None-Match", etag)
	if nm.Status != 304 || len(nm.Body) != 0 || nm.Header.Get("ETag") != etag {
		t.Errorf("If-None-Match = %d etag %q body %q", nm.Status, nm.Header.Get("ETag"), nm.Body)
	}
	hn.wantProblem(hn.obj(http.MethodGet, objBase+"r", nil, "If-Match", `"nope"`), 412, "precondition_failed")
	if h := hn.obj(http.MethodHead, objBase+"r", nil, "If-None-Match", etag); h.Status != 304 {
		t.Errorf("HEAD If-None-Match = %d", h.Status)
	}
}

func TestTrailingSlash(t *testing.T) {
	hn := newHarness(t)
	hn.wantProblem(hn.obj(http.MethodGet, objBase+"a/", nil), 400, "invalid_key")
	hn.wantProblem(hn.put("a/", "x"), 400, "invalid_key")
	if h := hn.obj(http.MethodHead, objBase+"a/", nil); h.Status != 404 {
		t.Errorf("HEAD a/ = %d", h.Status)
	}
	if d := hn.obj(http.MethodDelete, objBase+"a/", nil); d.Status != 204 {
		t.Errorf("DELETE a/ = %d", d.Status)
	}
}

func TestCheckOrder(t *testing.T) {
	hn := newHarness(t)
	readOnly := hn.addKey([]auth.Scope{auth.ObjectsRead})
	docs := hn.addKey([]auth.Scope{auth.ObjectsRead, auth.ObjectsWrite}, "docs/")
	unknown := "/v1/stores/nostore/objects/a"
	steps := []struct {
		name     string
		method   string
		target   string
		hdr      []string
		status   int
		code     string
		nilCalls bool
	}{
		{"no credentials, unknown store", "PUT", unknown, []string{"Authorization", "-"}, 401, "unauthenticated", true},
		{"scope before store", "PUT", unknown, []string{"Authorization", readOnly}, 403, "scope_missing", true},
		{"store before key", "PUT", "/v1/stores/nostore/objects/..", nil, 404, "not_found", true},
		{"bad key", "PUT", objBase + "..", nil, 400, "invalid_key", true},
		{"a name that XML cannot carry", "PUT", objBase + "a%EF%BF%BF", nil, 400, "invalid_key", true},
		{"reserved", "PUT", objBase + ".rumbufs/x", nil, 403, "reserved_prefix", true},
		{"reserved before prefix", "PUT", objBase + ".rumbufs/x", []string{"Authorization", docs}, 403, "reserved_prefix", true},
		{"prefix", "PUT", objBase + "other", []string{"Authorization", docs}, 403, "prefix_not_allowed", true},
		{"bad header", "PUT", objBase + "docs/a", []string{"Authorization", docs, "Rumbufs-Visibility", "pubic"}, 400, "invalid_request", true},
		{"prefix before header", "PUT", objBase + "other", []string{"Authorization", docs, "Rumbufs-Visibility", "pubic"}, 403, "prefix_not_allowed", true},
		{"get unknown store", "GET", unknown, nil, 404, "not_found", true},
	}
	for _, s := range steps {
		t.Run(s.name, func(t *testing.T) {
			var body []byte
			if s.method == "PUT" {
				body = []byte("x")
			}
			r := hn.obj(s.method, s.target, body, s.hdr...)
			hn.wantProblem(r, s.status, s.code)
			if calls := hn.mem.Calls(); len(calls) != 0 {
				t.Errorf("backend calls = %v", calls)
			}
		})
	}
}

func TestPrefixOnDecodedKey(t *testing.T) {
	hn := newHarness(t)
	docs := hn.addKey([]auth.Scope{auth.ObjectsRead, auth.ObjectsWrite}, "docs/")
	hn.wantProblem(hn.put("docs%2F..%2Fsecret", "x", "Authorization", docs), 400, "invalid_key")
	hn.wantProblem(hn.put("secret%2Fx", "x", "Authorization", docs), 403, "prefix_not_allowed")
	p := hn.put("docs%2Fa", "x", "Authorization", docs)
	if p.Status != 201 || !strings.Contains(string(p.Body), `"key":"docs/a"`) {
		t.Fatalf("PUT = %d %s", p.Status, p.Body)
	}
}

func TestBackendErrorsNotRelayed(t *testing.T) {
	hn := newHarness(t)
	hn.put("a", "x")
	hn.mem.Fail("Get", &backend.Error{Op: "Get", Kind: backend.ErrUnavailable, Cause: "x-amz-request-id CANARYERR"})
	r := hn.obj(http.MethodGet, objBase+"a", nil)
	hn.wantProblem(r, 503, "backend_unavailable")
	if strings.Contains(string(r.Body), "CANARYERR") || fmt.Sprint(r.Header) != "" && strings.Contains(fmt.Sprint(r.Header), "CANARYERR") {
		t.Errorf("backend cause leaked: %s %v", r.Body, r.Header)
	}
	hn.mem.Fail("Get", &backend.Error{Op: "Get", Kind: backend.ErrNotFound})
	hn.wantProblem(hn.obj(http.MethodGet, objBase+"a", nil), 404, "not_found")
	hn.mem.Fail("Get", &backend.Error{Op: "Get", Kind: backend.ErrBackend, Cause: "CANARYERR"})
	r = hn.obj(http.MethodGet, objBase+"a", nil)
	hn.wantProblem(r, 500, "internal")
	if strings.Contains(string(r.Body), "CANARYERR") {
		t.Errorf("backend cause leaked: %s", r.Body)
	}
	hn.mem.Fail("Get", fmt.Errorf("surprise"))
	hn.wantProblem(hn.obj(http.MethodGet, objBase+"a", nil), 500, "internal")
}

func TestBudgetExhaustedHTTP(t *testing.T) {
	hn := newHarness(t)
	hn.limits.MaxUploads = 1
	hn.rebuild()
	release := hn.mem.Block("Put")
	done := make(chan resp, 1)
	go func() {
		r := httptest.NewRequest(http.MethodPut, objBase+"a", strings.NewReader("x"))
		r.Header.Set("Authorization", hn.bearer())
		rec := serveReq(hn.h, r)
		done <- resp{rec.Code, rec.Header(), rec.Body.Bytes()}
	}()
	deadline := time.Now().Add(5 * time.Second)
	for !containsCall(hn.mem.Calls(), "Put") {
		if time.Now().After(deadline) {
			t.Fatal("first upload never reached the backend")
		}
		time.Sleep(5 * time.Millisecond)
	}
	r := hn.put("b", "x")
	hn.wantProblem(r, 503, "budget_exhausted")
	if r.Header.Get("Retry-After") != "1" {
		t.Errorf("Retry-After = %q", r.Header.Get("Retry-After"))
	}
	release()
	if a := <-done; a.Status != 201 {
		t.Errorf("first PUT = %d", a.Status)
	}
}

func containsCall(calls []string, op string) bool {
	for _, c := range calls {
		if c == op {
			return true
		}
	}
	return false
}

// liveServer serves hn.h on a real socket.
func liveServer(t *testing.T, hn *harness) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(hn.h)
	t.Cleanup(srv.Close)
	return srv
}

// rawRes is the head of a response read off a raw socket.
type rawRes struct {
	StatusCode int
	Header     http.Header
	Close      bool
}

func (r rawRes) http() *http.Response {
	return &http.Response{StatusCode: r.StatusCode, Header: r.Header, Body: http.NoBody}
}

// rawExchange sends raw bytes and reads one response.
func rawExchange(t *testing.T, addr, method string, parts ...[]byte) (rawRes, []byte) {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	for _, p := range parts {
		if _, err := c.Write(p); err != nil {
			t.Fatal(err)
		}
	}
	return readRaw(t, c, method)
}

func readRaw(t *testing.T, c net.Conn, method string) (rawRes, []byte) {
	t.Helper()
	rs, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: method})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rs.Body.Close() }()
	body, err := io.ReadAll(rs.Body)
	if err != nil {
		t.Fatal(err)
	}
	return rawRes{rs.StatusCode, rs.Header, rs.Close}, body
}

func TestSlowClient408(t *testing.T) {
	hn := newHarness(t)
	hn.limits.PartReadTimeout = 200 * time.Millisecond
	hn.rebuild()
	srv := liveServer(t, hn)
	c, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	head := "PUT " + objBase + "slow HTTP/1.1\r\nHost: x\r\nAuthorization: " + hn.bearer() + "\r\nTransfer-Encoding: chunked\r\n\r\n"
	chunk := "400\r\n" + strings.Repeat("a", 1024) + "\r\n"
	if _, err := c.Write([]byte(head + chunk)); err != nil {
		t.Fatal(err)
	}
	rs, body := readRaw(t, c, http.MethodPut)
	if rs.StatusCode != 408 || !strings.Contains(string(body), `"code":"client_timeout"`) {
		t.Fatalf("got %d %s", rs.StatusCode, body)
	}
	if !rs.Close && rs.Header.Get("Connection") != "close" {
		t.Errorf("Connection = %q", rs.Header.Get("Connection"))
	}
	if n := hn.mem.OpenUploads(); n != 0 {
		t.Errorf("open uploads = %d", n)
	}
	if _, _, ok := hn.mem.Object("slow"); ok {
		t.Error("a timed-out upload stored an object")
	}
}

func TestBrokenChunkedBody(t *testing.T) {
	hn := newHarness(t)
	srv := liveServer(t, hn)
	head := "PUT " + objBase + "broken HTTP/1.1\r\nHost: x\r\nAuthorization: " + hn.bearer() + "\r\nTransfer-Encoding: chunked\r\n\r\n"
	big := fmt.Sprintf("%x\r\n", 9<<20) + strings.Repeat("a", 9<<20) + "\r\n"
	rs, body := rawExchange(t, srv.Listener.Addr().String(), http.MethodPut, []byte(head+big+"ZZ\r\n"))
	if rs.StatusCode != 400 || !strings.Contains(string(body), `"code":"invalid_request"`) {
		t.Fatalf("got %d %s", rs.StatusCode, body)
	}
	if n := hn.mem.OpenUploads(); n != 0 {
		t.Errorf("open uploads = %d", n)
	}
	if !containsCall(hn.mem.Calls(), "AbortMultipart") {
		t.Errorf("no abort: %v", hn.mem.Calls())
	}
	if _, _, ok := hn.mem.Object("broken"); ok {
		t.Error("a broken upload stored an object")
	}
}

func TestClientGone499(t *testing.T) {
	hn := newHarness(t)
	hn.put("a", "x")
	hn.mem.Fail("Get", &backend.Error{Op: "Get", Kind: backend.ErrUnavailable, Cause: "context canceled"})
	hn.audit.Reset()
	hn.logs.Reset()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := hn.objCtx(ctx, http.MethodGet, objBase+"a", nil)
	if len(r.Body) != 0 || r.Header.Get("Content-Type") != "" {
		t.Errorf("a response was written: %d %q %v", r.Status, r.Body, r.Header)
	}
	if lines := hn.auditLines(); len(lines) != 0 {
		t.Errorf("audit lines: %v", lines)
	}
	if !strings.Contains(hn.logs.String(), `"status":499`) {
		t.Errorf("access log has no status 499: %s", hn.logs.String())
	}
	_, mb := hn.serve(http.MethodGet, "/metrics", "", "192.0.2.10:4000")
	if !strings.Contains(string(mb), `status="499"`) {
		t.Errorf("metrics lack status 499")
	}
}
