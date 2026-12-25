package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/oluwatobiiloba/rumbufs/internal/audit"
	"github.com/oluwatobiiloba/rumbufs/internal/auth"
	"github.com/oluwatobiiloba/rumbufs/internal/backend"
	"github.com/oluwatobiiloba/rumbufs/internal/backend/memfake"
	"github.com/oluwatobiiloba/rumbufs/internal/key"
)

// store swaps the backend of the store "files".
func (hn *harness) store(be backend.Backend) {
	hn.t.Helper()
	hn.deps.Stores["files"] = be
	hn.h = New(hn.deps)
	hn.audit.Reset()
	hn.logs.Reset()
}

// panics is a backend that panics for one key, with a value that holds it.
type panics struct {
	*memfake.Fake
	on string
}

func (p panics) Delete(ctx context.Context, k key.Key) error {
	if k.Raw() == p.on {
		panic("value with " + k.Raw())
	}
	return p.Fake.Delete(ctx, k)
}

func (p panics) Head(ctx context.Context, k key.Key, c backend.Conditions) (backend.ObjectInfo, error) {
	if "head/"+k.Raw() == p.on {
		panic("value with " + k.Raw())
	}
	return p.Fake.Head(ctx, k, c)
}

// TestWorkerPanic: a panic in a goroutine of a request fails that key or that
// request. Unrecovered it would end the process, with every other request.
func TestWorkerPanic(t *testing.T) {
	hn := newHarness(t)
	for _, k := range []string{"a", "b-" + canary, "c"} {
		hn.put(k, "x")
	}
	hn.store(panics{hn.mem, "b-" + canary})
	r := hn.batch([]string{"a", "b-" + canary, "c"})
	want := `{"deleted":["a","c"],"errors":[{"key":"b-` + canary + `","code":"internal"}]}`
	if r.Status != 200 || string(r.Body) != want {
		t.Errorf("batch = %d %s, want %s", r.Status, r.Body, want)
	}
	failed := 0
	for _, l := range hn.onlyAudit(3) {
		if l["outcome"] == "error" && l["reason"] == "internal" {
			failed++
		}
	}
	if l := hn.errLines(); failed != 1 || len(l) != 1 || l[0]["code"] != "internal" || l[0]["cause"] != "panic" || strings.Contains(hn.logs.String(), canary) {
		t.Errorf("%d failed audit lines, log %s", failed, hn.logs.String())
	}

	hn.put("a", "x")
	hn.store(panics{hn.mem, "head/a"})
	hn.wantProblem(hn.list("include=access"), 500, "internal")
	if l := hn.errLines(); len(l) != 1 || l[0]["cause"] != "panic" {
		t.Errorf("log = %v", l)
	}
}

// TestBatchOutageLogsOnce: an outage writes one line for the request, not one
// per key; the audit log keeps its line per key.
func TestBatchOutageLogsOnce(t *testing.T) {
	hn := newHarness(t)
	var keys []string
	for i := range 40 {
		keys = append(keys, fmt.Sprintf("k%02d", i))
		hn.put(keys[i], "x")
	}
	hn.audit.Reset()
	hn.logs.Reset()
	hn.mem.Fail("Head", &backend.Error{Op: "Head", Kind: backend.ErrUnavailable, Cause: "status 503"})
	if r := hn.batch(keys); r.Status != 200 {
		t.Fatalf("batch = %d %s", r.Status, r.Body)
	}
	hn.onlyAudit(40)
	l := hn.errLines()
	if len(l) != 1 || l[0]["keys"] != 40.0 || l[0]["code"] != "backend_unavailable" || l[0]["op"] != "Head" || l[0]["cause"] != "status 503" {
		t.Errorf("log = %v", l)
	}
}

// TestJSONBodyEnds: a connection that ends inside a JSON body is a client that
// left (499), a body that is cut short but complete on the wire is a 400.
func TestJSONBodyEnds(t *testing.T) {
	for _, c := range []struct {
		name, method, target string
		body                 io.Reader
		logged               float64
	}{
		{"left", http.MethodPost, "/v1/stores/files/batch-delete", io.MultiReader(strings.NewReader(`{"keys":["a"`), iotest.ErrReader(io.ErrUnexpectedEOF)), 499},
		{"left after the document", http.MethodPost, "/v1/stores/files/batch-delete", io.MultiReader(strings.NewReader(`{"keys":["a"]}`), iotest.ErrReader(io.ErrUnexpectedEOF)), 499},
		{"cut document", http.MethodPost, "/v1/stores/files/batch-delete", strings.NewReader(`{"keys":["a"`), 400},
		{"bad chunk", http.MethodPost, "/v1/stores/files/batch-delete", iotest.ErrReader(errors.New("invalid byte in chunk length")), 400},
		{"left in a body nobody reads", http.MethodGet, objBase + "a", io.MultiReader(strings.NewReader("x"), iotest.ErrReader(io.ErrUnexpectedEOF)), 499},
	} {
		t.Run(c.name, func(t *testing.T) {
			hn := newHarness(t)
			hn.put("a", "x")
			hn.logs.Reset()
			r := httptest.NewRequest(c.method, c.target, c.body)
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Authorization", hn.bearer())
			rec := serveReq(hn.h, r)
			// A client that closed only its sending side still reads the answer.
			if rec.Code != 400 || !strings.Contains(rec.Body.String(), `"code":"invalid_request"`) {
				t.Errorf("got %d %s", rec.Code, rec.Body)
			}
			if l := hn.logLines("request"); len(l) != 1 || l[0]["status"] != c.logged {
				t.Errorf("access log = %v, want status %v", l, c.logged)
			}
			if _, _, ok := hn.mem.Object("a"); !ok {
				t.Error("the key was deleted")
			}
		})
	}
}

// endsEarly is a backend whose Get body ends cleanly before its size.
type endsEarly struct{ *memfake.Fake }

func (f endsEarly) Get(ctx context.Context, k key.Key, o backend.GetOptions) (*backend.Object, error) {
	obj, err := f.Fake.Get(ctx, k, o)
	if err != nil {
		return nil, err
	}
	obj.Body = io.NopCloser(io.LimitReader(obj.Body, 4))
	return obj, nil
}

// TestBrokenDownloadIsLogged: the status is out before the backend fails, so
// the log line and the audit record are all that tell the operator.
func TestBrokenDownloadIsLogged(t *testing.T) {
	for name, wrap := range map[string]func(*memfake.Fake) backend.Backend{
		"read fails": func(f *memfake.Fake) backend.Backend { return failingGet{f} },
		"ends early": func(f *memfake.Fake) backend.Backend { return endsEarly{f} },
	} {
		for _, route := range []string{"api key", "signed"} {
			t.Run(name+" "+route, func(t *testing.T) {
				hn := newHarness(t)
				hn.put("f", "0123456789")
				target, event := objBase+"f", audit.EventObjectRead
				if route == "signed" {
					target, event = hn.signedURL("f"), audit.EventURLRedeem
				}
				hn.store(wrap(hn.mem))
				hn.obj(http.MethodGet, target, nil)
				if l := hn.onlyAudit(1)[0]; l["event"] != event || l["outcome"] != "error" || l["reason"] != "backend_unavailable" {
					t.Errorf("audit = %v", l)
				}
				if l := hn.errLines(); len(l) != 1 || l[0]["code"] != "backend_unavailable" || l[0]["request_id"] == "" {
					t.Errorf("log = %v", l)
				}
			})
		}
	}
}

// signedURL mints a download URL for k.
func (hn *harness) signedURL(k string) string {
	hn.t.Helper()
	b, err := json.Marshal(map[string]string{"key": k})
	if err != nil {
		hn.t.Fatal(err)
	}
	r := hn.obj(http.MethodPost, "/v1/stores/files/download-urls", b, "Content-Type", "application/json")
	var out struct{ URL string }
	if err := json.Unmarshal(r.Body, &out); err != nil || out.URL == "" {
		hn.t.Fatalf("mint = %d %s", r.Status, r.Body)
	}
	return out.URL
}

// TestEmptySuffixRange: "bytes=-0" can never be served, but the preconditions
// and a stale If-Range come before the 416 (RFC 9110 13.2.2 and 13.1.5).
func TestEmptySuffixRange(t *testing.T) {
	hn := newHarness(t)
	etag := hn.put("r", "0123456789").etag(t)
	for _, c := range []struct {
		name string
		hdr  []string
		want int
	}{
		{"plain", nil, 416},
		{"matching If-Range", []string{"If-Range", etag}, 416},
		{"stale If-Range", []string{"If-Range", `"stale"`}, 200},
		{"not modified", []string{"If-None-Match", etag}, 304},
		{"changed", []string{"If-Match", `"stale"`}, 412},
	} {
		r := hn.obj(http.MethodGet, objBase+"r", nil, append(c.hdr, "Range", "bytes=-0")...)
		if r.Status != c.want || (c.want == 200 && string(r.Body) != "0123456789") {
			t.Errorf("%s: %d %s, want %d", c.name, r.Status, r.Body, c.want)
		}
	}
	hn.wantProblem(hn.obj(http.MethodGet, objBase+"none", nil, "Range", "bytes=-0", "If-Range", `"stale"`), 404, "not_found")
}

func (r resp) etag(t *testing.T) string {
	t.Helper()
	var b struct {
		ETag string `json:"etag"`
	}
	if err := json.Unmarshal(r.Body, &b); err != nil || b.ETag == "" {
		t.Fatalf("no etag in %d %s", r.Status, r.Body)
	}
	return b.ETag
}

func TestCreateRepeatedPrefix(t *testing.T) {
	hn := newHarness(t)
	hn.wantProblem(hn.obj(http.MethodPost, "/v1/stores/files/objects?prefix=a/&prefix=b/", []byte("x")), 400, "invalid_request")
	for _, c := range hn.mem.Calls() {
		t.Errorf("backend call %s", c)
	}
}

// TestListCursorTooLong: a page whose cursor could not be sent back is refused
// with a reason, not a 500.
func TestListCursorTooLong(t *testing.T) {
	hn := newHarness(t)
	hn.seed("a", "b")
	hn.mem.SetListHook(func(_ backend.ListOptions, p backend.ListPage) backend.ListPage {
		p.Truncated, p.NextToken = true, strings.Repeat("t", 5000)
		return p
	})
	hn.wantProblem(hn.list("limit=1"), 400, "invalid_request")
}

// TestListSortedPages walks a sorted folder over HTTP: folders first, then the
// files by size, each entry once.
func TestListSortedPages(t *testing.T) {
	hn := newHarness(t)
	for k, size := range map[string]int{"big": 30, "mid": 20, "small": 10, "d1/x": 1, "d2/x": 1} {
		hn.mem.PutRaw(k, make([]byte, size), nil)
	}
	for order, want := range map[string]string{"asc": "d1/ d2/ small mid big", "desc": "d2/ d1/ big mid small"} {
		var got []string
		cursor := ""
		for page := 0; page == 0 || cursor != ""; page++ {
			if page == 5 {
				t.Fatal("the listing does not end")
			}
			p, _ := hn.listOK("delimiter=/&sort=size&order=" + order + "&limit=2" + cursor)
			for _, e := range p.Entries {
				got = append(got, e["key"].(string))
			}
			if cursor = ""; p.NextCursor != "" {
				cursor = "&cursor=" + url.QueryEscape(p.NextCursor)
			}
		}
		if s := strings.Join(got, " "); s != want {
			t.Errorf("%s: %s, want %s", order, s, want)
		}
	}
}

// TestCheckOrderOfTwoFaults sends requests with two faults. The first check decides, so
// that a caller learns nothing about what a later one would have said.
func TestCheckOrderOfTwoFaults(t *testing.T) {
	hn := newHarness(t)
	reader := hn.addKey([]auth.Scope{auth.ObjectsRead})
	docs := hn.addKey([]auth.Scope{auth.ObjectsRead, auth.ObjectsWrite, auth.ObjectsDelete}, "docs/")
	hn.mem.Fail("Head", &backend.Error{Op: "Head", Kind: backend.ErrUnavailable})
	const v1 = "/v1/stores/files/"
	for _, c := range []struct {
		name, method, target, body, authz string
		status                            int
		code                              string
	}{
		{"credential, store", http.MethodGet, "/v1/stores/none/objects/a", "", "Bearer x", 401, "unauthenticated"},
		{"scope, store", http.MethodPut, "/v1/stores/none/objects/a", "x", reader, 403, "scope_missing"},
		{"scope, key", http.MethodPut, v1 + "objects/a%00", "x", reader, 403, "scope_missing"},
		{"scope, body", http.MethodPost, v1 + "copy", "{", reader, 403, "scope_missing"},
		{"store, key", http.MethodGet, "/v1/stores/none/objects/a%00", "", docs, 404, "not_found"},
		{"store, body", http.MethodPost, "/v1/stores/none/copy", "{", docs, 404, "not_found"},
		{"body, prefix", http.MethodPost, v1 + "copy", `{"source_key":"kyc/a","destination_key":"kyc/b"`, docs, 400, "invalid_request"},
		{"key, prefix", http.MethodGet, v1 + "objects/kyc/%00", "", docs, 400, "invalid_key"},
		{"reserved, prefix", http.MethodGet, v1 + "objects/.rumbufs/a", "", docs, 403, "reserved_prefix"},
		{"prefix, store down", http.MethodGet, v1 + "objects/kyc/a", "", docs, 403, "prefix_not_allowed"},
		{"prefix, parameter", http.MethodGet, v1 + "objects?prefix=kyc/&limit=0", "", docs, 403, "prefix_not_allowed"},
		{"parameter, cursor", http.MethodGet, v1 + "objects?prefix=docs/&limit=0&cursor=x", "", docs, 400, "invalid_request"},
	} {
		var body []byte
		if c.body != "" {
			body = []byte(c.body)
		}
		r := hn.obj(c.method, c.target, body, "Authorization", c.authz, "Content-Type", "application/json")
		if r.Status != c.status || r.problemCode(t) != c.code {
			t.Errorf("%s: %d %s, want %d %s", c.name, r.Status, r.Body, c.status, c.code)
		}
	}
	if calls := hn.mem.Calls(); len(calls) != 0 {
		t.Errorf("backend calls = %v", calls)
	}
}

// lateTimer is a request context whose deadline has passed but whose timer has
// not fired yet.
type lateTimer struct{ context.Context }

func (lateTimer) Deadline() (time.Time, bool) { return time.Now(), true }

func TestRouteTimedOut(t *testing.T) {
	left, cancel := context.WithDeadline(context.Background(), time.Now().Add(time.Hour))
	if routeTimedOut(left) {
		t.Error("a request with time left has timed out")
	}
	cancel()
	for name, c := range map[string]struct {
		ctx  context.Context
		want bool
	}{
		"no limit": {context.Background(), false}, "client left": {left, false}, "late timer": {lateTimer{context.Background()}, true},
	} {
		if got := routeTimedOut(c.ctx); got != c.want {
			t.Errorf("%s: %t, want %t", name, got, c.want)
		}
	}
}

// TestCopyRouteTimeout: a copy that takes too long is a 503 with an audit line,
// and a move then keeps its source.
func TestCopyRouteTimeout(t *testing.T) {
	for op, event := range map[string]string{"copy": audit.EventObjectCopy, "move": audit.EventObjectMove} {
		t.Run(op, func(t *testing.T) {
			hn := newHarness(t)
			hn.timeouts.Copy = 50 * time.Millisecond
			hn.rebuild()
			hn.put("a", "x")
			release := hn.mem.Block("Copy")
			defer release()
			hn.audit.Reset()
			hn.wantProblem(hn.copyReq(op, "a", "b"), 503, "backend_unavailable")
			if l := hn.onlyAudit(1)[0]; l["event"] != event || l["outcome"] != "error" {
				t.Errorf("audit = %v", l)
			}
			_, mb := hn.serve(http.MethodGet, "/metrics", "", "192.0.2.10:4000")
			if !strings.Contains(string(mb), `rumbufs_route_timeouts_total{route="`+op+`Object"} 1`) {
				t.Errorf("metric missing: %s", grepLines(string(mb), "route_timeouts"))
			}
			if _, _, ok := hn.mem.Object("a"); !ok {
				t.Error("the source is gone")
			}
		})
	}
}
