package httpapi

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/oluwatobiiloba/rumbufs/internal/audit"
	"github.com/oluwatobiiloba/rumbufs/internal/auth"
	"github.com/oluwatobiiloba/rumbufs/internal/backend"
	"github.com/oluwatobiiloba/rumbufs/internal/backend/memfake"
	"github.com/oluwatobiiloba/rumbufs/internal/key"
)

// logLines returns the parsed log lines whose msg is msg.
func (hn *harness) logLines(msg string) []map[string]any {
	hn.t.Helper()
	var out []map[string]any
	for _, l := range strings.Split(strings.TrimSpace(hn.logs.String()), "\n") {
		if l == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			hn.t.Fatalf("log line %q: %v", l, err)
		}
		if m["msg"] == msg {
			out = append(out, m)
		}
	}
	return out
}

// signalServer serves hn.h on a real socket and sends on done after each
// handler returns, so a test waits on the handler instead of sleeping.
func signalServer(t *testing.T, hn *harness) (addr string, done <-chan struct{}) {
	t.Helper()
	ch := make(chan struct{}, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hn.h.ServeHTTP(w, r)
		ch <- struct{}{}
	}))
	t.Cleanup(srv.Close)
	return srv.Listener.Addr().String(), ch
}

func waitDone(t *testing.T, done <-chan struct{}, d time.Duration) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(d):
		t.Fatalf("the handler did not return within %v", d)
	}
}

func TestStoreScopingIdentical404(t *testing.T) {
	hn := newHarness(t)
	apiKey, stored, err := auth.Generate(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id, hash, err := auth.ParseStored(stored)
	if err != nil {
		t.Fatal(err)
	}
	hn.entries = append(hn.entries, auth.Entry{
		ID: id, Hash: hash, Stores: []string{"files"}, All: true,
		Scopes: []auth.Scope{auth.ObjectsRead, auth.ObjectsWrite, auth.ObjectsDelete},
	})
	hn.rebuild()
	authz := "Bearer " + apiKey
	hn.other.PutRaw("a", []byte("x"), nil)
	hn.mem.PutRaw("a", []byte("x"), nil)

	hn.audit.Reset()
	other := hn.obj(http.MethodGet, "/v1/stores/other/objects/a", nil, "Authorization", authz)
	nope := hn.obj(http.MethodGet, "/v1/stores/nope/objects/a", nil, "Authorization", authz)
	hn.wantProblem(other, 404, "not_found")
	hn.wantProblem(nope, 404, "not_found")
	if !strings.Contains(string(other.Body), "No such store.") {
		t.Errorf("detail: %s", other.Body)
	}
	if a, b := stripRequestID(t, other.Body), stripRequestID(t, nope.Body); a != b {
		t.Errorf("bodies differ:\n%s\n%s", a, b)
	}
	hn.onlyAudit(0)
	if containsCall(hn.other.Calls(), "Get") || containsCall(hn.other.Calls(), "Head") {
		t.Errorf("the forbidden store was called: %v", hn.other.Calls())
	}
	if r := hn.obj(http.MethodGet, objBase+"a", nil, "Authorization", authz); r.Status != 200 {
		t.Errorf("the allowed store answered %d", r.Status)
	}
}

func TestRouteTimeoutIs503(t *testing.T) {
	hn := newHarness(t)
	hn.timeouts.Object = 50 * time.Millisecond
	hn.rebuild()
	hn.put("t", "x")
	release := hn.mem.Block("Head")
	defer release()
	hn.audit.Reset()
	hn.logs.Reset()

	r := hn.obj(http.MethodDelete, objBase+"t", nil)
	hn.wantProblem(r, 503, "backend_unavailable")
	if len(r.Body) == 0 {
		t.Error("empty body")
	}
	_, mb := hn.serve(http.MethodGet, "/metrics", "", "192.0.2.10:4000")
	if !strings.Contains(string(mb), `rumbufs_route_timeouts_total{route="deleteObject"} 1`) {
		t.Errorf("metric missing:\n%s", grepLines(string(mb), "route_timeouts"))
	}
	lines := hn.logLines("route timeout")
	if len(lines) != 1 || lines[0]["level"] != "WARN" || lines[0]["request_id"] == "" || lines[0]["request_id"] == nil {
		t.Fatalf("route timeout lines = %v", lines)
	}
	if _, has := lines[0]["key"]; has {
		t.Errorf("route timeout line carries a key: %v", lines[0])
	}
	if !strings.Contains(hn.logs.String(), `"status":503`) {
		t.Errorf("access log lacks 503: %s", hn.logs.String())
	}
}

func grepLines(s, sub string) string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if strings.Contains(l, sub) {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}

func TestClientCancelStill499(t *testing.T) {
	hn := newHarness(t)
	hn.timeouts.Object = time.Minute
	hn.rebuild()
	hn.put("t", "x")
	release := hn.mem.Block("Head")
	defer release()
	hn.audit.Reset()
	hn.logs.Reset()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := hn.objCtx(ctx, http.MethodDelete, objBase+"t", nil)
	if len(r.Body) != 0 {
		t.Errorf("a response was written: %d %q", r.Status, r.Body)
	}
	if !strings.Contains(hn.logs.String(), `"status":499`) {
		t.Errorf("access log has no 499: %s", hn.logs.String())
	}
	if n := len(hn.logLines("route timeout")); n != 0 {
		t.Errorf("a client cancel logged %d route timeouts", n)
	}
	hn.onlyAudit(0)
	_, mb := hn.serve(http.MethodGet, "/metrics", "", "192.0.2.10:4000")
	if strings.Contains(string(mb), `rumbufs_route_timeouts_total{`) {
		t.Errorf("a client cancel counted as a timeout:\n%s", grepLines(string(mb), "route_timeouts"))
	}
}

func TestThrottledHasRetryAfter(t *testing.T) {
	hn := newHarness(t)
	hn.put("t", "x")
	hn.mem.Fail("Get", &backend.Error{Op: "Get", Kind: backend.ErrThrottled, Cause: "slow down"})
	r := hn.obj(http.MethodGet, objBase+"t", nil)
	hn.wantProblem(r, 503, "backend_unavailable")
	if got := r.Header.Get("Retry-After"); got != "1" {
		t.Errorf("Retry-After = %q, want 1", got)
	}
	hn.mem.Fail("Get", &backend.Error{Op: "Get", Kind: backend.ErrUnavailable})
	if r := hn.obj(http.MethodGet, objBase+"t", nil); r.Header.Get("Retry-After") != "" {
		t.Errorf("a plain outage carries Retry-After %q", r.Header.Get("Retry-After"))
	}
}

func TestClientDropMidPutIs499(t *testing.T) {
	hn := newHarness(t)
	addr, done := signalServer(t, hn)
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	head := fmt.Sprintf("PUT %sdrop HTTP/1.1\r\nHost: x\r\nAuthorization: %s\r\nContent-Length: 2097152\r\n\r\n", objBase, hn.bearer())
	if _, err := c.Write([]byte(head + strings.Repeat("a", 100<<10))); err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	waitDone(t, done, 10*time.Second)
	if !strings.Contains(hn.logs.String(), `"status":499`) {
		t.Errorf("access log has no 499: %s", hn.logs.String())
	}
	hn.onlyAudit(0)
	if _, _, ok := hn.mem.Object("drop"); ok {
		t.Error("a dropped upload stored an object")
	}
}

func TestGetWriteIdleDeadline(t *testing.T) {
	hn := newHarness(t)
	hn.timeouts.WriteIdle = 200 * time.Millisecond
	hn.rebuild()
	if r := hn.put("big", strings.Repeat("x", 64<<20)); r.Status != 201 {
		t.Fatalf("PUT = %d %s", r.Status, r.Body)
	}
	hn.audit.Reset()
	hn.logs.Reset()
	addr, done := signalServer(t, hn)
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	if _, err := fmt.Fprintf(c, "GET %sbig HTTP/1.1\r\nHost: x\r\nAuthorization: %s\r\n\r\n", objBase, hn.bearer()); err != nil {
		t.Fatal(err)
	}
	rs, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rs.Body.Close() }()
	if rs.StatusCode != 200 {
		t.Fatalf("GET = %d", rs.StatusCode)
	}
	// The client now stops reading; the handler must give up on its own.
	waitDone(t, done, 2*time.Second)
	if !strings.Contains(hn.logs.String(), `"status":499`) {
		t.Errorf("access log has no 499: %s", hn.logs.String())
	}
	l := hn.onlyAudit(1)[0]
	if l["event"] != audit.EventObjectRead || l["outcome"] != "allow" {
		t.Errorf("audit = %v", l)
	}
}

// failingGet is a backend whose Get body breaks after a few bytes.
type failingGet struct{ *memfake.Fake }

func (f failingGet) Get(ctx context.Context, k key.Key, o backend.GetOptions) (*backend.Object, error) {
	obj, err := f.Fake.Get(ctx, k, o)
	if err != nil {
		return nil, err
	}
	obj.Body = io.NopCloser(io.MultiReader(io.LimitReader(obj.Body, 4), errReader{}))
	return obj, nil
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("connection reset by peer") }

func TestGetBackendReadFailureAudited(t *testing.T) {
	hn := newHarness(t)
	hn.put("f", "0123456789")
	hn.deps.Stores["files"] = failingGet{hn.mem}
	hn.h = New(hn.deps)
	hn.audit.Reset()
	hn.logs.Reset()
	hn.obj(http.MethodGet, objBase+"f", nil)
	l := hn.onlyAudit(1)[0]
	if l["event"] != audit.EventObjectRead || l["outcome"] != "error" || l["reason"] != "backend_unavailable" {
		t.Errorf("audit = %v", l)
	}
	if strings.Contains(hn.logs.String(), `"status":499`) {
		t.Errorf("a backend failure was logged as client gone: %s", hn.logs.String())
	}
}

func Test416HasContentRange(t *testing.T) {
	hn := newHarness(t)
	hn.put("r", "0123456789")
	r := hn.obj(http.MethodGet, objBase+"r", nil, "Range", "bytes=20-")
	hn.wantProblem(r, 416, "range_not_satisfiable")
	if got := r.Header.Get("Content-Range"); got != "bytes */10" {
		t.Errorf("Content-Range = %q", got)
	}
	r = hn.obj(http.MethodGet, objBase+"r", nil, "Range", "bytes=-0")
	hn.wantProblem(r, 416, "range_not_satisfiable")
	if got := r.Header.Get("Content-Range"); got != "bytes */10" {
		t.Errorf("bytes=-0 Content-Range = %q", got)
	}
	hn.wantProblem(hn.obj(http.MethodGet, objBase+"missing", nil, "Range", "bytes=-0"), 404, "not_found")
}

func Test304HasLastModified(t *testing.T) {
	hn := newHarness(t)
	hn.put("m", "x")
	head := hn.obj(http.MethodHead, objBase+"m", nil)
	lm := head.Header.Get("Last-Modified")
	if lm == "" {
		t.Fatal("HEAD has no Last-Modified")
	}
	for _, m := range []string{http.MethodGet, http.MethodHead} {
		r := hn.obj(m, objBase+"m", nil, "If-None-Match", head.Header.Get("ETag"))
		if r.Status != 304 || r.Header.Get("Last-Modified") != lm {
			t.Errorf("%s = %d Last-Modified %q, want %q", m, r.Status, r.Header.Get("Last-Modified"), lm)
		}
	}
}

func TestStaleIfRangeUnsatisfiableIs200(t *testing.T) {
	hn := newHarness(t)
	hn.put("s", "0123456789")
	r := hn.obj(http.MethodGet, objBase+"s", nil, "Range", "bytes=20-", "If-Range", `"stale"`)
	if r.Status != 200 || string(r.Body) != "0123456789" {
		t.Fatalf("got %d %q, want the whole object", r.Status, r.Body)
	}
	if r.Header.Get("Content-Range") != "" {
		t.Errorf("Content-Range = %q on a 200", r.Header.Get("Content-Range"))
	}
}

// wantUnverifiedWarn checks the one unverified-write WARN line: its op, and a
// request_id and store that match the request's access-log line.
func (hn *harness) wantUnverifiedWarn(t *testing.T, op string) {
	t.Helper()
	lines := hn.logLines("write result unverified")
	if len(lines) != 1 || lines[0]["level"] != "WARN" || lines[0]["op"] != op {
		t.Fatalf("WARN lines = %v", lines)
	}
	access := hn.logLines("request")
	if len(access) == 0 {
		t.Fatal("no access log line")
	}
	id := access[len(access)-1]["request_id"]
	if id == nil || id == "" || lines[0]["request_id"] != id {
		t.Errorf("WARN request_id = %v, access log has %v", lines[0]["request_id"], id)
	}
	if lines[0]["store"] != "files" {
		t.Errorf("WARN store = %v, want files", lines[0]["store"])
	}
}

func TestUnverifiedCopyIs201(t *testing.T) {
	hn := newHarness(t)
	hn.put("docs/a", "hello")
	hn.mem.Unverified("Copy", true)
	hn.logs.Reset()
	r := hn.copyReq("copy", "docs/a", "docs/b")
	if r.Status != 201 {
		t.Fatalf("copy = %d %s", r.Status, r.Body)
	}
	var info struct {
		ETag         string `json:"etag"`
		LastModified string `json:"last_modified"`
	}
	if err := json.Unmarshal(r.Body, &info); err != nil {
		t.Fatal(err)
	}
	if info.ETag == "" || info.LastModified == "" || strings.HasPrefix(info.LastModified, "0001") {
		t.Errorf("ObjectInfo = %s", r.Body)
	}
	hn.wantUnverifiedWarn(t, "Copy")
	if strings.Contains(hn.logs.String(), "docs/") {
		t.Errorf("a log line carries a key: %s", hn.logs.String())
	}
}

func TestPutUnverifiedIs201(t *testing.T) {
	hn := newHarness(t)
	hn.mem.Unverified("Put", true)
	hn.logs.Reset()
	r := hn.put("u", "hello")
	if r.Status != 201 {
		t.Fatalf("PUT = %d %s", r.Status, r.Body)
	}
	var info struct {
		Key  string `json:"key"`
		Size int64  `json:"size"`
		ETag string `json:"etag"`
	}
	if err := json.Unmarshal(r.Body, &info); err != nil {
		t.Fatal(err)
	}
	if info.Key != "u" || info.Size != 5 || info.ETag == "" {
		t.Errorf("ObjectInfo = %+v", info)
	}
	hn.wantUnverifiedWarn(t, "Put")
	if strings.Contains(hn.logs.String(), `"key":"u"`) {
		t.Errorf("a log line carries the raw key: %s", hn.logs.String())
	}
}

func TestDecodeJSON(t *testing.T) {
	type dst struct {
		A string `json:"a"`
	}
	const limit = 64
	pad := func(n int) string { return `{"a":"` + strings.Repeat("x", n-8) + `"}` }
	cases := []struct {
		name, ct, body string
		want           int
		code           string
	}{
		{"ok", "application/json", `{"a":"b"}`, 200, ""},
		{"charset", "application/json; charset=utf-8", `{"a":"b"}`, 200, ""},
		{"text", "text/plain", `{"a":"b"}`, 415, "unsupported_media_type"},
		{"no type", "", `{"a":"b"}`, 415, "unsupported_media_type"},
		{"at limit", "application/json", pad(limit), 200, ""},
		{"over limit", "application/json", pad(limit + 1), 413, "payload_too_large"},
		{"unknown member", "application/json", `{"z":1}`, 400, "invalid_request"},
		{"two documents", "application/json", `{}{}`, 400, "invalid_request"},
		{"trailing junk", "application/json", `{} x`, 400, "invalid_request"},
		{"empty", "application/json", ``, 400, "invalid_request"},
		{"wrong type", "application/json", `{"a":1}`, 400, "invalid_request"},
		{"padding past limit", "application/json", `{}` + strings.Repeat(" ", limit), 413, "payload_too_large"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var got dst
			ok := false
			h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if ok = decodeJSON(w, r, limit, &got); ok {
					w.WriteHeader(http.StatusOK)
				}
			})
			r := httptest.NewRequest(http.MethodPost, "/x", strings.NewReader(c.body))
			if c.ct != "" {
				r.Header.Set("Content-Type", c.ct)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, r)
			if rec.Code != c.want || ok != (c.want == 200) {
				t.Fatalf("status %d ok=%v body %s", rec.Code, ok, rec.Body.String())
			}
			if c.code != "" {
				if got := (resp{rec.Code, rec.Header(), rec.Body.Bytes()}).problemCode(t); got != c.code {
					t.Errorf("code = %q, want %q", got, c.code)
				}
			}
		})
	}
}

func TestRequireCap(t *testing.T) {
	hn := newHarness(t)
	hn.deps.Stores["files"] = memfake.NewWithCaps(backend.Capabilities{ServerSideCopy: true})
	// The route table has no key-less route yet, so drive the helpers directly.
	s := newServer(hn.deps)
	call := func(flag, event string) (*httptest.ResponseRecorder, bool) {
		r := httptest.NewRequest(http.MethodPost, "/v1/stores/files/copy", nil)
		r.RemoteAddr = "192.0.2.10:4000"
		rec := httptest.NewRecorder()
		var ok bool
		hh := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			o, got := s.prepareStore(w, r, auth.ObjectsRead)
			if !got {
				return
			}
			ok = s.requireCap(w, r, o, flag, event)
		})
		rt := chi.NewRouter()
		rt.Use(s.requestID, s.authn)
		rt.Method(http.MethodPost, "/v1/stores/{store}/copy", hh)
		r.Header.Set("Authorization", hn.bearer())
		rt.ServeHTTP(rec, r)
		return rec, ok
	}

	if rec, ok := call("ServerSideCopy", audit.EventObjectCopy); !ok || rec.Code != 200 {
		t.Fatalf("a present capability: ok=%v code=%d", ok, rec.Code)
	}
	hn.audit.Reset()
	rec, ok := call("ConditionalCopy", audit.EventObjectCopy)
	if ok || rec.Code != 501 {
		t.Fatalf("a missing capability: ok=%v code=%d", ok, rec.Code)
	}
	if c := (resp{rec.Code, rec.Header(), rec.Body.Bytes()}).problemCode(t); c != "capability_not_supported" {
		t.Errorf("code = %q", c)
	}
	l := hn.onlyAudit(1)[0]
	if l["event"] != audit.EventObjectCopy || l["outcome"] != "error" || l["reason"] != "capability_not_supported" {
		t.Errorf("audit = %v", l)
	}
	hn.audit.Reset()
	if _, ok := call("ConditionalCopy", ""); ok {
		t.Error("capability granted")
	}
	hn.onlyAudit(0)
}

// TestHalfClosedShortPutAnswers400 is the wire case of A1: a client that
// half-closes after a short body is still connected and reads a problem, not
// an empty 200. The access log keeps 499 and nothing is audited or stored.
func TestHalfClosedShortPutAnswers400(t *testing.T) {
	for _, tc := range []struct{ name, method, path string }{
		{"put", "PUT", objBase + "half"},
		{"create", "POST", createPath},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hn := newHarness(t)
			addr, done := signalServer(t, hn)
			c, err := net.Dial("tcp", addr)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = c.Close() }()
			_ = c.SetDeadline(time.Now().Add(10 * time.Second))
			head := fmt.Sprintf("%s %s HTTP/1.1\r\nHost: x\r\nAuthorization: %s\r\nContent-Length: 2097152\r\n\r\n", tc.method, tc.path, hn.bearer())
			if _, err := c.Write([]byte(head + strings.Repeat("a", 100<<10))); err != nil {
				t.Fatal(err)
			}
			if err := c.(*net.TCPConn).CloseWrite(); err != nil {
				t.Fatal(err)
			}
			rs, body := readRaw(t, c, tc.method)
			if rs.StatusCode != 400 || !strings.Contains(string(body), `"code":"invalid_request"`) ||
				!strings.Contains(string(body), "The request body ended early.") {
				t.Errorf("got %d %s, want 400 invalid_request", rs.StatusCode, body)
			}
			waitDone(t, done, 10*time.Second)
			if !strings.Contains(hn.logs.String(), `"status":499`) {
				t.Errorf("access log has no 499: %s", hn.logs.String())
			}
			hn.onlyAudit(0)
			if n := hn.mem.OpenUploads(); n != 0 {
				t.Errorf("open uploads = %d", n)
			}
		})
	}
}

// TestFormWithoutClosingBoundaryIs400 is A1 part 2: a form that ends cleanly
// at its Content-Length without the closing boundary is a malformed body, not
// a client that went away.
func TestFormWithoutClosingBoundaryIs400(t *testing.T) {
	hn := newHarness(t)
	addr, done := signalServer(t, hn)
	body, ct := formBody(t, formPart{name: "file", filename: "a.bin", value: strings.Repeat("a", 1000)})
	i := strings.LastIndex(body, "\r\n--")
	if i < 0 {
		t.Fatalf("no closing boundary in %q", body)
	}
	body = body[:i] // the file part's data, without the closing boundary
	req := fmt.Sprintf("POST %s?prefix=f/ HTTP/1.1\r\nHost: x\r\nAuthorization: %s\r\nContent-Type: %s\r\nContent-Length: %d\r\n\r\n%s",
		createPath, hn.bearer(), ct, len(body), body)
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := c.Write([]byte(req)); err != nil {
		t.Fatal(err)
	}
	rs, b := readRaw(t, c, http.MethodPost)
	if rs.StatusCode != 400 || !strings.Contains(string(b), `"code":"invalid_request"`) {
		t.Errorf("got %d %s, want 400 invalid_request", rs.StatusCode, b)
	}
	waitDone(t, done, 10*time.Second)
	if strings.Contains(hn.logs.String(), `"status":499`) {
		t.Errorf("a malformed form was logged as client gone: %s", hn.logs.String())
	}
	if n := hn.mem.OpenUploads(); n != 0 {
		t.Errorf("open uploads = %d", n)
	}
	l, err := hn.mem.List(context.Background(), backend.ListOptions{Prefix: mustPrefix(t, "f/")})
	if err != nil || len(l.Objects) != 0 {
		t.Errorf("objects = %v %v", l.Objects, err)
	}
}
