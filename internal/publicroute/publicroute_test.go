package publicroute

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/oluwatobiiloba/rumbu/internal/access"
	"github.com/oluwatobiiloba/rumbu/internal/audit"
	"github.com/oluwatobiiloba/rumbu/internal/backend"
	"github.com/oluwatobiiloba/rumbu/internal/backend/memfake"
	"github.com/oluwatobiiloba/rumbu/internal/key"
	"github.com/oluwatobiiloba/rumbu/internal/obs"
	"github.com/oluwatobiiloba/rumbu/internal/ratelimit"
)

const (
	want404 = `{"type":"urn:rumbufs:problem:not_found","title":"Not found","status":404,"code":"not_found"}`
	want429 = `{"type":"urn:rumbufs:problem:rate_limited","title":"Too many requests","status":429,"code":"rate_limited"}`
	want503 = `{"type":"urn:rumbufs:problem:backend_unavailable","title":"Backend unavailable","status":503,"code":"backend_unavailable"}`
)

// hookBE wraps a backend to inject behaviour around Head and Get.
type hookBE struct {
	backend.Backend
	beforeGet func()
	panicOn   string
	noPresign bool
	bodyErr   error
	tweak     func(*backend.Object)
}

func (h *hookBE) Head(ctx context.Context, k key.Key, c backend.Conditions) (backend.ObjectInfo, error) {
	if h.panicOn == "Head" {
		panic("boom")
	}
	return h.Backend.Head(ctx, k, c)
}

func (h *hookBE) Capabilities() backend.Capabilities {
	c := h.Backend.Capabilities()
	c.Presign = c.Presign && !h.noPresign
	return c
}

func (h *hookBE) Get(ctx context.Context, k key.Key, o backend.GetOptions) (*backend.Object, error) {
	if h.panicOn == "Get" {
		panic("boom")
	}
	if h.beforeGet != nil {
		h.beforeGet()
	}
	obj, err := h.Backend.Get(ctx, k, o)
	if err == nil && h.bodyErr != nil {
		obj.Body = io.NopCloser(errReader{h.bodyErr})
	}
	if err == nil && h.tweak != nil {
		h.tweak(obj)
	}
	return obj, err
}

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) Add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type rig struct {
	h       *Handler
	mem     *memfake.Fake
	be      *hookBE
	clk     *clock
	audit   *bytes.Buffer
	logs    *bytes.Buffer
	metrics *obs.Metrics
	gone    int
}

type opts struct {
	pol   *access.Policy
	ttl   time.Duration
	burst int
}

func newRig(t *testing.T, o opts) *rig {
	t.Helper()
	key.Init([]byte("publicroute-test-secret-0123456789"))
	mem := memfake.New()
	be := &hookBE{Backend: mem}
	clk := &clock{t: time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)}
	r := &rig{mem: mem, be: be, clk: clk, audit: &bytes.Buffer{}, logs: &bytes.Buffer{}, metrics: obs.NewMetrics()}
	pol := o.pol
	if pol == nil {
		pol = access.DefaultPolicy()
	}
	burst := o.burst
	if burst == 0 {
		burst = 1000
	}
	r.h = New(Deps{
		Stores:   map[string]backend.Backend{"s": be},
		Policies: map[string]*access.Policy{"s": pol},
		Settings: Settings{
			RateLimit:       ratelimit.Config{PerSecond: 1000, Burst: burst, Clients: 100},
			NegativeTTL:     o.ttl,
			NegativeEntries: 100,
		},
		Audit:     audit.NewLogger(r.audit, "r1", false, clk.Now),
		Log:       slog.New(slog.NewJSONHandler(r.logs, nil)),
		Metrics:   r.metrics,
		WriteIdle: time.Second,
		RequestID: func(context.Context) string { return "req-1" },
		Now:       clk.Now,

		OnClientGone: func(*http.Request) { r.gone++ },
	})
	return r
}

func mk(t *testing.T, s string) key.Key {
	t.Helper()
	k, err := key.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func (r *rig) put(t *testing.T, k string, body string, ct string, m backend.Meta) {
	t.Helper()
	if m.ID == "" {
		m.ID = "0190a000-0000-7000-8000-000000000001"
	}
	_, err := r.mem.Put(context.Background(), mk(t, k), strings.NewReader(body), int64(len(body)),
		backend.PutOptions{ContentType: ct, Metadata: m.Encode()})
	if err != nil {
		t.Fatal(err)
	}
}

func (r *rig) do(method, target string, hdr ...string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, nil)
	req.RemoteAddr = "192.0.2.1:1234"
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Add(hdr[i], hdr[i+1])
	}
	w := httptest.NewRecorder()
	r.h.ServeHTTP(w, req)
	return w
}

func (r *rig) calls() int { return len(r.mem.Calls()) }

func pub(c backend.Class) backend.Meta {
	return backend.Meta{Visibility: backend.Public, Class: c, KeyGenerated: true}
}

func headerNames(w *httptest.ResponseRecorder) []string {
	var out []string
	for k := range w.Header() {
		out = append(out, k)
	}
	return out
}

func assertFixed(t *testing.T, name string, w *httptest.ResponseRecorder, status int, body string) {
	t.Helper()
	if w.Code != status || w.Body.String() != body {
		t.Errorf("%s: got %d %q, want %d %q", name, w.Code, w.Body.String(), status, body)
	}
	h := w.Header()
	if h.Get("Content-Type") != "application/problem+json" || h.Get("Cache-Control") != "no-store" ||
		h.Get("Content-Length") != itoa(len(body)) {
		t.Errorf("%s: headers %v", name, h)
	}
	n := 3
	if status == 429 {
		n = 4
		if h.Get("Retry-After") != "1" {
			t.Errorf("%s: Retry-After %q", name, h.Get("Retry-After"))
		}
	}
	if len(h) != n {
		t.Errorf("%s: header set %v", name, headerNames(w))
	}
}

func itoa(n int) string { return strconv.Itoa(n) }

func TestIdentical404s(t *testing.T) {
	maxPriv := backend.Private
	rules := []access.Rule{
		{Match: "capped/**", MaxVisibility: &maxPriv},
		{Match: "sens/**", Class: backend.ClassSensitive},
	}
	pol, _, err := access.NewPolicy(access.DefaultAuto, rules)
	if err != nil {
		t.Fatal(err)
	}
	r := newRig(t, opts{pol: pol})
	ctx := context.Background()
	if _, err := r.mem.Put(ctx, mk(t, "unstamped"), strings.NewReader("x"), 1, backend.PutOptions{}); err != nil {
		t.Fatal(err)
	}
	r.put(t, "private", "x", "text/plain", backend.Meta{Visibility: backend.Private})
	r.put(t, "pub-pii", "x", "text/plain", backend.Meta{Visibility: backend.Public, Class: backend.ClassPII}) // caller key
	r.put(t, "pub-none", "x", "text/plain", backend.Meta{Visibility: backend.Public})
	v2 := pub(backend.ClassNone).Encode()
	v2["rumbufs-v"] = "2"
	if _, err := r.mem.Put(ctx, mk(t, "v2"), strings.NewReader("x"), 1, backend.PutOptions{Metadata: v2}); err != nil {
		t.Fatal(err)
	}
	r.put(t, "capped/a", "x", "text/plain", pub(backend.ClassNone))
	r.put(t, "sens/a", "x", "text/plain", pub(backend.ClassNone))
	r.put(t, "pub-pii-sens", "x", "text/plain", pub(backend.ClassSensitive))

	// pub-none is public with class none and so would be served: drop it
	// from the 404 set but keep pub-pii (a caller key).
	targets := []struct{ name, method, path string }{
		{"missing", "GET", "/p/s/missing"},
		{"unstamped", "GET", "/p/s/unstamped"},
		{"private", "GET", "/p/s/private"},
		{"public pii caller key", "GET", "/p/s/pub-pii"},
		{"rumbufs-v 2", "GET", "/p/s/v2"},
		{"max private", "GET", "/p/s/capped/a"},
		{"sensitive rule", "GET", "/p/s/sens/a"},
		{"public sensitive", "GET", "/p/s/pub-pii-sens"},
		{"invalid key", "GET", "/p/s/a/../b"},
		{"invalid key encoded", "GET", "/p/s/a%2F..%2Fb"},
		{"unknown store", "GET", "/p/nope/private"},
		{"reserved", "GET", "/p/s/.rumbufs/x"},
		{"folder", "GET", "/p/s/dir/"},
		{"no key", "GET", "/p/s/"},
		{"no slash", "GET", "/p/s"},
		{"no store", "GET", "/p//x"},
		{"POST", "POST", "/p/s/pub-none"},
		{"HEAD", "HEAD", "/p/s/pub-none"},
	}
	variants := [][]string{
		nil,
		{"Range", "bytes=0-0"},
		{"If-None-Match", "*"},
		{"If-Match", `"x"`},
		{"If-Range", `"x"`, "Range", "bytes=0-0"},
		{"Range", "bytes=x"},
		{"Range", "bytes=-0"},
		{"Range", "bytes=100-"},
	}
	for _, tg := range targets {
		for _, v := range variants {
			r.h.neg = newNegCache(0, 1, nil, nil) // keep every request on the full path
			w := r.do(tg.method, tg.path, v...)
			assertFixed(t, tg.name+" "+strings.Join(v, ","), w, 404, want404)
		}
	}
}

func TestBackendCallsPerRequest(t *testing.T) {
	r := newRig(t, opts{})
	r.put(t, "priv", "x", "text/plain", backend.Meta{Visibility: backend.Private})
	r.put(t, "pub", "0123456789", "text/plain", pub(backend.ClassNone))
	cases := []struct {
		name, path string
		hdr        []string
		want       []string
	}{
		{"private plain", "/p/s/priv", nil, []string{"Get"}},
		{"private range", "/p/s/priv", []string{"Range", "bytes=0-1"}, []string{"Head"}},
		{"missing plain", "/p/s/gone", nil, []string{"Get"}},
		{"missing range", "/p/s/gone", []string{"Range", "bytes=0-1"}, []string{"Head"}},
		{"public plain", "/p/s/pub", nil, []string{"Get"}},
		{"public range", "/p/s/pub", []string{"Range", "bytes=0-1"}, []string{"Head", "Get"}},
		{"public if-range only", "/p/s/pub", []string{"If-Range", "x"}, []string{"Head", "Get"}},
		{"public bad range", "/p/s/pub", []string{"Range", "bytes=x"}, []string{"Head", "Get"}},
		{"public unsatisfiable", "/p/s/pub", []string{"Range", "bytes=100-"}, []string{"Head"}},
	}
	for _, c := range cases {
		before := len(r.mem.Calls())
		r.do("GET", c.path, c.hdr...)
		got := r.mem.Calls()[before:]
		if strings.Join(got, ",") != strings.Join(c.want, ",") {
			t.Errorf("%s: calls %v, want %v", c.name, got, c.want)
		}
	}
	before := r.calls()
	r.do("POST", "/p/s/pub")
	r.do("GET", "/p/zz/pub")
	r.do("GET", "/p/s/.rumbufs/a")
	if r.calls() != before {
		t.Error("early 404s reached the backend")
	}
}

func TestServePublicNone(t *testing.T) {
	r := newRig(t, opts{})
	r.put(t, "a.png", "PNGDATA", "image/png", pub(backend.ClassNone))
	w := r.do("GET", "/p/s/a.png")
	if w.Code != 200 || w.Body.String() != "PNGDATA" {
		t.Fatalf("got %d %q", w.Code, w.Body.String())
	}
	h := w.Header()
	for k, v := range map[string]string{
		"Accept-Ranges": "bytes", "Content-Type": "image/png", "Content-Length": "7",
		"X-Content-Type-Options": "nosniff", "Content-Security-Policy": "sandbox",
		"Content-Disposition": "inline", "Cache-Control": "no-store",
	} {
		if h.Get(k) != v {
			t.Errorf("%s = %q, want %q", k, h.Get(k), v)
		}
	}
	if h.Get("ETag") == "" || h.Get("Last-Modified") == "" {
		t.Errorf("validators missing: %v", h)
	}
	if h.Get("X-Robots-Tag") != "" || h.Get("Referrer-Policy") != "" {
		t.Errorf("hardened headers on class none: %v", h)
	}
	if r.audit.Len() != 0 {
		t.Errorf("class none was audited: %s", r.audit.String())
	}
}

func TestServePublicPII(t *testing.T) {
	r := newRig(t, opts{})
	r.put(t, "p.png", "PNG", "image/png", pub(backend.ClassPII))
	r.put(t, "p.svg", "<svg/>", "image/svg+xml", pub(backend.ClassPII))
	w := r.do("GET", "/p/s/p.png")
	h := w.Header()
	if w.Code != 200 || h.Get("Content-Disposition") != "inline" || h.Get("Cache-Control") != "no-store" ||
		h.Get("X-Robots-Tag") != "noindex, nofollow" || h.Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("got %d %v", w.Code, h)
	}
	line := r.audit.String()
	for _, want := range []string{`"event":"object.read"`, `"outcome":"allow"`, `"actor":{"type":"public"}`, `"class":"pii"`,
		`"visibility":"public"`, `"request_id":"req-1"`, `"store":"s"`, `"object_id":"0190a000-0000-7000-8000-000000000001"`} {
		if !strings.Contains(line, want) {
			t.Errorf("audit line lacks %s: %s", want, line)
		}
	}
	if !strings.Contains(line, `"key_hmac":"hmac:`) || !strings.Contains(line, `"client_ip":"hmac:`) {
		t.Errorf("audit refs not hashed: %s", line)
	}
	if strings.Contains(line, "192.0.2.1") || strings.Contains(line, "p.png") {
		t.Errorf("audit leaks: %s", line)
	}
	w = r.do("GET", "/p/s/p.svg")
	if w.Code != 200 || w.Header().Get("Content-Disposition") != "attachment" {
		t.Errorf("svg: %d %q", w.Code, w.Header().Get("Content-Disposition"))
	}
}

func TestPublicCacheTTL(t *testing.T) {
	ttl := 10 * time.Minute
	pol, _, err := access.NewPolicy(access.DefaultAuto, []access.Rule{{Match: "**", PublicCacheTTL: &ttl}})
	if err != nil {
		t.Fatal(err)
	}
	r := newRig(t, opts{pol: pol})
	r.put(t, "n", "x", "text/plain", pub(backend.ClassNone))
	r.put(t, "p", "x", "text/plain", pub(backend.ClassPII))
	if got := r.do("GET", "/p/s/n").Header().Get("Cache-Control"); got != "public, max-age=600" {
		t.Errorf("none: %q", got)
	}
	if got := r.do("GET", "/p/s/p").Header().Get("Cache-Control"); got != "private, max-age=600" {
		t.Errorf("pii: %q", got)
	}
}

func TestPublicPIIRangedAndConditionalHeaders(t *testing.T) {
	ttl := 10 * time.Minute
	pol, _, err := access.NewPolicy(access.DefaultAuto, []access.Rule{{Match: "**", PublicCacheTTL: &ttl}})
	if err != nil {
		t.Fatal(err)
	}
	r := newRig(t, opts{pol: pol})
	r.put(t, "p", "0123456789", "text/plain", pub(backend.ClassPII))
	etag := r.do("GET", "/p/s/p").Header().Get("ETag")
	for name, w := range map[string]*httptest.ResponseRecorder{
		"206": r.do("GET", "/p/s/p", "Range", "bytes=0-3"),
		"304": r.do("GET", "/p/s/p", "If-None-Match", etag),
	} {
		h := w.Header()
		if (name == "206") != (w.Code == 206) || (name == "304") != (w.Code == 304) {
			t.Errorf("%s: status %d", name, w.Code)
		}
		if h.Get("X-Robots-Tag") != "noindex, nofollow" || h.Get("Referrer-Policy") != "no-referrer" ||
			h.Get("Cache-Control") != "private, max-age=600" {
			t.Errorf("%s: headers %v", name, h)
		}
	}
}

func TestPublicConditions(t *testing.T) {
	r := newRig(t, opts{})
	r.put(t, "o", "0123456789", "text/plain", pub(backend.ClassNone))
	first := r.do("GET", "/p/s/o")
	etag, lm := first.Header().Get("ETag"), first.Header().Get("Last-Modified")
	lmt, _ := http.ParseTime(lm)

	w := r.do("GET", "/p/s/o", "If-None-Match", etag)
	if w.Code != 304 || w.Body.Len() != 0 || w.Header().Get("ETag") != etag || w.Header().Get("Last-Modified") != lm ||
		w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" ||
		w.Header().Get("Content-Security-Policy") != "sandbox" {
		t.Errorf("304: %d %v", w.Code, w.Header())
	}
	w = r.do("GET", "/p/s/o", "If-Match", `"stale"`)
	if w.Code != 412 || w.Body.Len() != 0 || w.Header().Get("Content-Length") != "0" ||
		w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("412: %d %v %q", w.Code, w.Header(), w.Body.String())
	}
	r.clk.t = lmt.Add(time.Hour)
	w = r.do("GET", "/p/s/o", "If-Modified-Since", lmt.Add(time.Minute).UTC().Format(http.TimeFormat))
	if w.Code != 304 {
		t.Errorf("IMS after LM: %d", w.Code)
	}
	w = r.do("GET", "/p/s/o", "If-Modified-Since", lmt.Add(48*time.Hour).UTC().Format(http.TimeFormat))
	if w.Code != 200 || w.Body.String() != "0123456789" {
		t.Errorf("future IMS: %d", w.Code)
	}
	// Conditions on the ranged path are evaluated from the HEAD.
	w = r.do("GET", "/p/s/o", "Range", "bytes=0-1", "If-None-Match", etag)
	if w.Code != 304 {
		t.Errorf("ranged INM: %d", w.Code)
	}
	if r.audit.Len() != 0 {
		t.Error("audited")
	}
}

func TestPublicRange(t *testing.T) {
	r := newRig(t, opts{})
	r.put(t, "o", "0123456789", "text/plain", pub(backend.ClassInternal))
	r.put(t, "empty", "", "text/plain", pub(backend.ClassNone))
	first := r.do("GET", "/p/s/o")
	etag := first.Header().Get("ETag")
	r.audit.Reset()

	w := r.do("GET", "/p/s/o", "Range", "bytes=0-3")
	if w.Code != 206 || w.Body.String() != "0123" || w.Header().Get("Content-Range") != "bytes 0-3/10" ||
		w.Header().Get("Content-Length") != "4" || w.Header().Get("Accept-Ranges") != "bytes" ||
		w.Header().Get("X-Content-Type-Options") != "nosniff" || w.Header().Get("ETag") != etag {
		t.Errorf("206: %d %q %v", w.Code, w.Body.String(), w.Header())
	}
	if !strings.Contains(r.audit.String(), `"class":"internal"`) {
		t.Errorf("206 of internal not audited: %q", r.audit.String())
	}
	r.audit.Reset()
	w = r.do("GET", "/p/s/o", "Range", "bytes=100-")
	if w.Code != 416 || w.Body.Len() != 0 || w.Header().Get("Content-Range") != "bytes */10" ||
		w.Header().Get("Content-Length") != "0" || w.Header().Get("Cache-Control") != "no-store" ||
		w.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("416: %d %v", w.Code, w.Header())
	}
	w = r.do("GET", "/p/s/o", "Range", "bytes=-0")
	if w.Code != 416 {
		t.Errorf("bytes=-0: %d", w.Code)
	}
	w = r.do("GET", "/p/s/empty", "Range", "bytes=0-0")
	if w.Code != 416 || w.Header().Get("Content-Range") != "bytes */0" {
		t.Errorf("empty: %d %v", w.Code, w.Header())
	}
	w = r.do("GET", "/p/s/o", "Range", "bytes=0-1,3-4")
	if w.Code != 200 || w.Body.String() != "0123456789" {
		t.Errorf("multi: %d %q", w.Code, w.Body.String())
	}
	w = r.do("GET", "/p/s/o", "Range", "bytes=0-3", "If-Range", `"stale"`)
	if w.Code != 200 || w.Body.String() != "0123456789" {
		t.Errorf("stale If-Range: %d %q", w.Code, w.Body.String())
	}
	w = r.do("GET", "/p/s/o", "Range", "bytes=2-3", "If-Range", etag)
	if w.Code != 206 || w.Body.String() != "23" {
		t.Errorf("matching If-Range: %d %q", w.Code, w.Body.String())
	}
	r.audit.Reset()
	r.do("GET", "/p/s/o", "Range", "bytes=100-")
	r.do("GET", "/p/s/o", "If-None-Match", etag)
	if r.audit.Len() != 0 {
		t.Errorf("416/304 audited: %s", r.audit.String())
	}
}

func TestRangeRaceFlippedPrivate(t *testing.T) {
	r := newRig(t, opts{ttl: time.Minute})
	r.put(t, "o", "0123456789", "text/plain", pub(backend.ClassNone))
	r.be.beforeGet = func() {
		r.put(t, "o", "0123456789", "text/plain", backend.Meta{Visibility: backend.Private})
	}
	w := r.do("GET", "/p/s/o", "Range", "bytes=0-3")
	assertFixed(t, "flipped", w, 404, want404)
	r.be.beforeGet = nil
	before := r.calls()
	assertFixed(t, "cached", r.do("GET", "/p/s/o"), 404, want404)
	if r.calls() != before {
		t.Error("post-GET not-public was not cached")
	}
}

func TestRangeRaceChanged(t *testing.T) {
	r := newRig(t, opts{ttl: time.Minute})
	r.put(t, "o", "0123456789", "text/plain", pub(backend.ClassNone))
	r.be.beforeGet = func() { r.put(t, "o", "ABCDEFGHIJ", "text/plain", pub(backend.ClassNone)) }
	w := r.do("GET", "/p/s/o", "Range", "bytes=0-3")
	assertFixed(t, "changed", w, 503, want503)
	// Not cached: the next request reaches the backend.
	r.be.beforeGet = nil
	before := r.calls()
	if w := r.do("GET", "/p/s/o"); w.Code != 200 {
		t.Errorf("after race: %d", w.Code)
	}
	if r.calls() == before {
		t.Error("503 was cached")
	}
}

func TestBackendFailure503(t *testing.T) {
	r := newRig(t, opts{ttl: time.Minute})
	r.put(t, "secret-name.txt", "x", "text/plain", pub(backend.ClassNone))
	r.mem.Fail("Get", &backend.Error{Op: "Get", Kind: backend.ErrUnavailable, Cause: "dial tcp: timeout"})
	w := r.do("GET", "/p/s/secret-name.txt")
	assertFixed(t, "unavailable", w, 503, want503)
	lines := strings.Split(strings.TrimSpace(r.logs.String()), "\n")
	if len(lines) != 1 {
		t.Fatalf("log lines: %q", r.logs.String())
	}
	for _, want := range []string{`"level":"ERROR"`, `"request_id":"req-1"`, `"op":"Get"`, `"kind":"backend unavailable"`, `"cause":"dial tcp: timeout"`} {
		if !strings.Contains(lines[0], want) {
			t.Errorf("log lacks %s: %s", want, lines[0])
		}
	}
	if strings.Contains(r.logs.String(), "secret-name") || strings.Contains(r.logs.String(), "192.0.2.1") {
		t.Errorf("log leaks: %s", r.logs.String())
	}
	r.mem.Fail("Get", nil)
	before := r.calls()
	if w := r.do("GET", "/p/s/secret-name.txt"); w.Code != 200 || r.calls() == before {
		t.Errorf("503 was cached: %d", w.Code)
	}
	// The same on the HEAD path.
	r.mem.Fail("Head", &backend.Error{Op: "Head", Kind: backend.ErrBackend})
	assertFixed(t, "head failure", r.do("GET", "/p/s/secret-name.txt", "Range", "bytes=0-0"), 503, want503)
}

func TestNegativeCache(t *testing.T) {
	r := newRig(t, opts{ttl: 5 * time.Second})
	assertFixed(t, "first", r.do("GET", "/p/s/gone"), 404, want404)
	before := r.calls()
	assertFixed(t, "second", r.do("GET", "/p/s/gone"), 404, want404)
	assertFixed(t, "second ranged", r.do("GET", "/p/s/gone", "Range", "bytes=0-1"), 404, want404)
	if r.calls() != before {
		t.Error("cached 404 reached the backend")
	}
	if got := hits(t, r.metrics); got != 2 {
		t.Errorf("hits = %v", got)
	}
	// Forget lets the next request through (the object now exists).
	r.put(t, "gone", "x", "text/plain", pub(backend.ClassNone))
	assertFixed(t, "still cached", r.do("GET", "/p/s/gone"), 404, want404)
	r.h.Forget("s", mk(t, "gone"))
	if w := r.do("GET", "/p/s/gone"); w.Code != 200 {
		t.Errorf("after Forget: %d", w.Code)
	}
	// Expiry.
	r.put(t, "later", "x", "text/plain", backend.Meta{Visibility: backend.Private})
	r.do("GET", "/p/s/later")
	r.put(t, "later", "x", "text/plain", pub(backend.ClassNone))
	r.clk.Add(4 * time.Second)
	if w := r.do("GET", "/p/s/later"); w.Code != 404 {
		t.Errorf("before expiry: %d", w.Code)
	}
	r.clk.Add(2 * time.Second)
	if w := r.do("GET", "/p/s/later"); w.Code != 200 {
		t.Errorf("after expiry: %d", w.Code)
	}
	// TTL 0 disables it.
	r0 := newRig(t, opts{})
	r0.do("GET", "/p/s/gone")
	before = r0.calls()
	r0.do("GET", "/p/s/gone")
	if r0.calls() == before {
		t.Error("TTL 0 still cached")
	}
	if hits(t, r0.metrics) != 0 {
		t.Error("hit counted with TTL 0")
	}
}

func TestRateLimited(t *testing.T) {
	r := newRig(t, opts{burst: 1})
	r.put(t, "o", "x", "text/plain", pub(backend.ClassNone))
	r.h.limiter = ratelimit.New(ratelimit.Config{PerSecond: 0.001, Burst: 1, Clients: 10}, r.clk.Now)
	if w := r.do("GET", "/p/s/o"); w.Code != 200 {
		t.Fatalf("first: %d", w.Code)
	}
	before := r.calls()
	assertFixed(t, "limited", r.do("GET", "/p/s/o"), 429, want429)
	assertFixed(t, "limited POST", r.do("POST", "/p/s/o"), 429, want429)
	if r.calls() != before {
		t.Error("limited request reached the backend")
	}
}

func TestMidStreamFailureAborts(t *testing.T) {
	r := newRig(t, opts{})
	r.put(t, "o", "0123456789", "text/plain", pub(backend.ClassNone))
	r.be.bodyErr = errors.New("read failed")
	defer func() {
		if p := recover(); p != http.ErrAbortHandler { //nolint:errorlint // net/http compares by identity.
			t.Fatalf("recovered %v, want ErrAbortHandler", p)
		}
		out := r.logs.String()
		if n := strings.Count(out, `"level":"ERROR"`); n != 1 || !strings.Contains(out, `"request_id":"req-1"`) {
			t.Errorf("backend failure log: %s", out)
		}
		if r.gone != 0 {
			t.Error("a backend failure was recorded as client gone")
		}
	}()
	r.do("GET", "/p/s/o")
	t.Fatal("no panic")
}

// failWriter is a response writer whose client has stopped reading.
type failWriter struct{ *httptest.ResponseRecorder }

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("broken pipe") }

func TestMidStreamClientGone(t *testing.T) {
	r := newRig(t, opts{})
	r.put(t, "o", "0123456789", "text/plain", pub(backend.ClassNone))
	req := httptest.NewRequest("GET", "/p/s/o", nil)
	req.RemoteAddr = "192.0.2.1:1234"
	func() {
		defer func() {
			if p := recover(); p != http.ErrAbortHandler { //nolint:errorlint // net/http compares by identity.
				t.Fatalf("recovered %v, want ErrAbortHandler", p)
			}
		}()
		r.h.ServeHTTP(failWriter{httptest.NewRecorder()}, req)
		t.Fatal("no panic")
	}()
	if r.gone != 1 {
		t.Errorf("client gone hook calls: %d", r.gone)
	}
	if r.logs.Len() != 0 {
		t.Errorf("logged: %s", r.logs.String())
	}
}

func TestPanicAfterHeadersLogs(t *testing.T) {
	r := newRig(t, opts{})
	r.put(t, "o", "0123456789", "text/plain", pub(backend.ClassNone))
	r.be.tweak = func(o *backend.Object) { o.Body = io.NopCloser(panicReader{}) }
	func() {
		defer func() {
			if p := recover(); p != http.ErrAbortHandler { //nolint:errorlint // net/http compares by identity.
				t.Fatalf("recovered %v, want ErrAbortHandler", p)
			}
		}()
		r.do("GET", "/p/s/o")
		t.Fatal("no panic")
	}()
	out := r.logs.String()
	if n := strings.Count(out, `"level":"ERROR"`); n != 1 || !strings.Contains(out, `"request_id":"req-1"`) ||
		!strings.Contains(out, `"panic_type":"string"`) || strings.Contains(out, "kaboom") {
		t.Errorf("panic log: %s", out)
	}
}

type panicReader struct{}

func (panicReader) Read([]byte) (int, error) { panic("kaboom") }

func TestPanicBeforeHeaders503(t *testing.T) {
	for _, op := range []string{"Get", "Head"} {
		r := newRig(t, opts{})
		r.put(t, "o", "x", "text/plain", pub(backend.ClassNone))
		r.be.panicOn = op
		var w *httptest.ResponseRecorder
		if op == "Get" {
			w = r.do("GET", "/p/s/o")
		} else {
			w = r.do("GET", "/p/s/o", "Range", "bytes=0-0")
		}
		assertFixed(t, "panic "+op, w, 503, want503)
		if n := strings.Count(r.logs.String(), `"level":"ERROR"`); n != 1 || !strings.Contains(r.logs.String(), `"request_id":"req-1"`) {
			t.Errorf("panic log: %s", r.logs.String())
		}
		if strings.Contains(r.logs.String(), "boom") {
			t.Errorf("panic value logged: %s", r.logs.String())
		}
	}
}

func hits(t *testing.T, m *obs.Metrics) float64 {
	t.Helper()
	return counter(t, m, "rumbufs_public_negative_cache_hits_total")
}

func counter(t *testing.T, m *obs.Metrics, name string) float64 {
	t.Helper()
	fams, err := m.Registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range fams {
		if f.GetName() == name {
			return f.GetMetric()[0].GetCounter().GetValue()
		}
	}
	t.Fatal("metric not registered")
	return 0
}

func TestNegativeCacheWithoutSecret(t *testing.T) {
	r := newRig(t, opts{ttl: time.Minute})
	r.put(t, "pub", "x", "text/plain", pub(backend.ClassNone))
	key.Init(nil)
	t.Cleanup(func() { key.Init([]byte("publicroute-test-secret-0123456789")) })
	assertFixed(t, "missing a", r.do("GET", "/p/s/gone-a"), 404, want404)
	assertFixed(t, "missing b", r.do("GET", "/p/s/gone-b"), 404, want404)
	if w := r.do("GET", "/p/s/pub"); w.Code != 200 || w.Body.String() != "x" {
		t.Errorf("public object after 404s: %d %q", w.Code, w.Body.String())
	}
	if r.h.neg.c.Len() != 0 {
		t.Error("cache filled without a secret")
	}
}

func TestStaleIfRangeBeforeUnsatisfiable(t *testing.T) {
	r := newRig(t, opts{})
	r.put(t, "o", "0123456789", "text/plain", pub(backend.ClassNone))
	etag := r.do("GET", "/p/s/o").Header().Get("ETag")
	w := r.do("GET", "/p/s/o", "Range", "bytes=100-", "If-Range", `"stale"`)
	if w.Code != 200 || w.Body.String() != "0123456789" {
		t.Errorf("stale: %d %q", w.Code, w.Body.String())
	}
	w = r.do("GET", "/p/s/o", "Range", "bytes=100-", "If-Range", etag)
	if w.Code != 416 || w.Header().Get("Content-Range") != "bytes */10" {
		t.Errorf("matching: %d %v", w.Code, w.Header())
	}
	w = r.do("GET", "/p/s/o", "Range", "bytes=-0", "If-Range", `"stale"`)
	if w.Code != 200 {
		t.Errorf("bytes=-0 stale: %d", w.Code)
	}
}

func TestIfRangeWithoutRange(t *testing.T) {
	r := newRig(t, opts{})
	r.put(t, "o", "0123456789", "text/plain", pub(backend.ClassNone))
	for _, v := range []string{`"stale"`, r.do("GET", "/p/s/o").Header().Get("ETag")} {
		w := r.do("GET", "/p/s/o", "If-Range", v)
		if w.Code != 200 || w.Body.String() != "0123456789" || w.Header().Get("Content-Length") != "10" ||
			w.Header().Get("Content-Range") != "" {
			t.Errorf("If-Range %q: %d %q %v", v, w.Code, w.Body.String(), w.Header())
		}
	}
}

func TestRangeMismatchFromBackend503(t *testing.T) {
	r := newRig(t, opts{})
	r.put(t, "o", "0123456789", "text/plain", pub(backend.ClassNone))
	r.be.tweak = func(o *backend.Object) {
		if o.Range != nil {
			o.Range = &backend.ContentRange{Start: 1, End: 4, Total: 10}
		}
	}
	w := r.do("GET", "/p/s/o", "Range", "bytes=0-3")
	assertFixed(t, "mismatch", w, 503, want503)
	r.be.tweak = func(o *backend.Object) { o.Range = nil }
	assertFixed(t, "nil range", r.do("GET", "/p/s/o", "Range", "bytes=0-3"), 503, want503)
}

func TestShortBodyAborts(t *testing.T) {
	r := newRig(t, opts{})
	r.put(t, "o", "0123456789", "text/plain", pub(backend.ClassNone))
	r.be.tweak = func(o *backend.Object) { o.Body = io.NopCloser(strings.NewReader("012")) }
	defer func() {
		if p := recover(); p != http.ErrAbortHandler { //nolint:errorlint // net/http compares by identity.
			t.Fatalf("recovered %v, want ErrAbortHandler", p)
		}
	}()
	r.do("GET", "/p/s/o")
	t.Fatal("no panic")
}

func TestClientGoneLogsNothing(t *testing.T) {
	r := newRig(t, opts{})
	r.put(t, "o", "x", "text/plain", pub(backend.ClassNone))
	r.mem.Fail("Get", context.Canceled)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	req := httptest.NewRequest("GET", "/p/s/o", nil).WithContext(ctx)
	req.RemoteAddr = "192.0.2.1:1234"
	w := httptest.NewRecorder()
	r.h.ServeHTTP(w, req)
	if w.Body.Len() != 0 || w.Flushed || len(w.Header()) != 0 {
		t.Errorf("wrote to a gone client: %d %q %v", w.Code, w.Body.String(), w.Header())
	}
	if r.gone != 1 {
		t.Errorf("client gone hook calls: %d", r.gone)
	}
	if r.logs.Len() != 0 {
		t.Errorf("logged: %s", r.logs.String())
	}
}

func TestAuditOmitsInvalidClientIP(t *testing.T) {
	r := newRig(t, opts{})
	r.put(t, "p.png", "PNG", "image/png", pub(backend.ClassPII))
	req := httptest.NewRequest("GET", "/p/s/p.png", nil)
	req.RemoteAddr = "not-an-address"
	w := httptest.NewRecorder()
	r.h.ServeHTTP(w, req)
	if w.Code != 200 {
		t.Fatalf("status %d", w.Code)
	}
	if line := r.audit.String(); !strings.Contains(line, `"event":"object.read"`) || strings.Contains(line, "client_ip") {
		t.Errorf("audit line: %s", line)
	}
}
