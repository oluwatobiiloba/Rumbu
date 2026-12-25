package httpapi

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/oluwatobiiloba/rumbufs/internal/key"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/oluwatobiiloba/rumbufs/internal/audit"
	"github.com/oluwatobiiloba/rumbufs/internal/auth"
	"github.com/oluwatobiiloba/rumbufs/internal/backend"
	"github.com/oluwatobiiloba/rumbufs/internal/backend/memfake"
)

const listBase = "/v1/stores/files/objects"

type listPageBody struct {
	Entries    []map[string]any `json:"entries"`
	NextCursor string           `json:"next_cursor"`
}

func (hn *harness) list(query string, hdr ...string) resp {
	hn.t.Helper()
	target := listBase
	if query != "" {
		target += "?" + query
	}
	return hn.obj(http.MethodGet, target, nil, hdr...)
}

func (hn *harness) listOK(query string, hdr ...string) (listPageBody, resp) {
	hn.t.Helper()
	r := hn.list(query, hdr...)
	if r.Status != 200 {
		hn.t.Fatalf("GET list ?%s = %d %s", query, r.Status, r.Body)
	}
	var p listPageBody
	if err := json.Unmarshal(r.Body, &p); err != nil {
		hn.t.Fatal(err)
	}
	return p, r
}

func (hn *harness) seed(keys ...string) {
	for _, k := range keys {
		hn.mem.PutRaw(k, []byte("data"), nil)
	}
}

func TestListFolderView(t *testing.T) {
	hn := newHarness(t)
	hn.seed("docs/a", "docs/b", "x.txt", "z/1", "z/2")
	hn.audit.Reset()

	p1, r := hn.listOK("delimiter=/&limit=2")
	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("Content-Type = %q", ct)
	}
	if len(p1.Entries) != 2 || p1.NextCursor == "" {
		t.Fatalf("page 1 = %s", r.Body)
	}
	if e := p1.Entries[0]; len(e) != 2 || e["kind"] != "folder" || e["key"] != "docs/" {
		t.Errorf("entry 0 = %v", e)
	}
	e := p1.Entries[1]
	if e["kind"] != "file" || e["key"] != "x.txt" || e["size"] != float64(4) || e["etag"] == "" || len(e) != 5 {
		t.Errorf("entry 1 = %v", e)
	}
	if _, err := time.Parse(time.RFC3339, e["last_modified"].(string)); err != nil {
		t.Errorf("last_modified: %v", err)
	}

	p2, r2 := hn.listOK("delimiter=/&limit=2&cursor=" + url.QueryEscape(p1.NextCursor))
	if len(p2.Entries) != 1 || p2.Entries[0]["kind"] != "folder" || p2.Entries[0]["key"] != "z/" {
		t.Fatalf("page 2 = %s", r2.Body)
	}
	if strings.Contains(string(r2.Body), "next_cursor") {
		t.Errorf("the last page has a cursor: %s", r2.Body)
	}
	hn.onlyAudit(0)

	empty, re := hn.listOK("prefix=nothing/")
	if len(empty.Entries) != 0 || !strings.Contains(string(re.Body), `"entries":[]`) {
		t.Errorf("empty page = %s", re.Body)
	}
}

func TestListParams(t *testing.T) {
	hn := newHarness(t)
	hn.seed("a", "docs/a")
	for i := 0; i < 1001; i++ {
		hn.mem.PutRaw(fmt.Sprintf("many/%04d", i), []byte("x"), nil)
	}
	tests := []struct {
		query  string
		status int
		code   string
	}{
		{"limit=0", 400, "invalid_request"},
		{"limit=-3", 400, "invalid_request"},
		{"limit=abc", 400, "invalid_request"},
		{"limit=", 400, "invalid_request"},
		{"delimiter=ab", 400, "invalid_request"},
		{"delimiter=%01", 400, "invalid_request"},
		{"delimiter=", 400, "invalid_request"},
		{"sort=bogus", 400, "invalid_request"},
		{"sort=name&order=sideways", 400, "invalid_request"},
		{"q=x", 400, "requires_index"},
		{"visibility=public", 400, "requires_index"},
		{"include=foo", 400, "invalid_request"},
		{"include=", 400, "invalid_request"},
		{"include=access&include=access", 400, "invalid_request"},
		{"include=access", 200, ""},
		{"prefix=a/../", 400, "invalid_key"},
		{"limit=1&limit=2", 400, "invalid_request"},
		{"prefix=a&prefix=b", 400, "invalid_request"},
		{"delimiter=%2F&delimiter=%2F", 400, "invalid_request"},
		{"order=desc", 200, ""},
		{"unknown=1&unknown=2", 200, ""},
		{"delimiter=%C3%A9", 200, ""},
		{"sort=size&order=desc&limit=1", 200, ""},
	}
	for _, tc := range tests {
		t.Run(tc.query, func(t *testing.T) {
			r := hn.list(tc.query)
			if tc.code == "" {
				if r.Status != tc.status {
					t.Fatalf("got %d %s", r.Status, r.Body)
				}
				return
			}
			hn.wantProblem(r, tc.status, tc.code)
		})
	}

	p, _ := hn.listOK("prefix=many/&limit=5000")
	if len(p.Entries) != 1000 || p.NextCursor == "" {
		t.Errorf("limit=5000 gave %d entries, cursor %q", len(p.Entries), p.NextCursor)
	}
	// An integer too large for int is still an integer: it is capped.
	if p, _ := hn.listOK("prefix=many/&limit=99999999999999999999"); len(p.Entries) != 1000 {
		t.Errorf("huge limit gave %d entries", len(p.Entries))
	}
	// order is ignored without sort: the same page either way.
	a, _ := hn.listOK("prefix=docs/&order=desc")
	b, _ := hn.listOK("prefix=docs/")
	if fmt.Sprint(a) != fmt.Sprint(b) {
		t.Errorf("order changed an unsorted listing: %v vs %v", a, b)
	}

	hn.audit.Reset()
	hn.wantProblem(hn.list("prefix=.rumbufs/x"), 403, "reserved_prefix")
	l := hn.onlyAudit(1)[0]
	if l["event"] != audit.EventPolicyDeny || l["outcome"] != "deny" || l["reason"] != "reserved_prefix" {
		t.Errorf("audit = %v", l)
	}
	if strings.Contains(hn.audit.String(), ".rumbufs") {
		t.Errorf("audit carries the prefix: %s", hn.audit.String())
	}
}

func TestListNoBackendCallBeforeValidation(t *testing.T) {
	hn := newHarness(t)
	for _, q := range []string{"limit=0", "sort=bogus", "q=x", "prefix=a/../", "prefix=.rumbufs/", "limit=1&limit=2"} {
		hn.list(q)
	}
	if containsCall(hn.mem.Calls(), "List") {
		t.Errorf("a refused request reached the backend: %v", hn.mem.Calls())
	}
}

func TestListPrefixNotAllowed(t *testing.T) {
	hn := newHarness(t)
	hn.seed("docs/a", "img/b")
	authz := hn.addKey([]auth.Scope{auth.ObjectsRead}, "docs/")
	hn.audit.Reset()
	hn.wantProblem(hn.list("", "Authorization", authz), 403, "prefix_not_allowed")
	hn.wantProblem(hn.list("prefix=img/", "Authorization", authz), 403, "prefix_not_allowed")
	l := hn.onlyAudit(2)[0]
	if l["event"] != audit.EventPolicyDeny || l["reason"] != "prefix_not_allowed" {
		t.Errorf("audit = %v", l)
	}
	hn.audit.Reset()
	for _, q := range []string{"prefix=docs/", "prefix=docs/a"} {
		if r := hn.list(q, "Authorization", authz); r.Status != 200 {
			t.Errorf("?%s = %d %s", q, r.Status, r.Body)
		}
	}
	hn.onlyAudit(0)
}

func (hn *harness) firstCursor(query string, hdr ...string) string {
	hn.t.Helper()
	p, _ := hn.listOK(query, hdr...)
	if p.NextCursor == "" {
		hn.t.Fatalf("?%s gave no cursor", query)
	}
	return p.NextCursor
}

func TestListCursorInvalidIdentical(t *testing.T) {
	hn := newHarness(t)
	hn.seed("docs/a", "docs/b", "docs/c", "other/a")
	hn.other.PutRaw("docs/a", []byte("x"), nil)
	good := hn.firstCursor("prefix=docs/&limit=1")
	tampered := good[:len(good)-2] + "AA"
	if tampered == good {
		tampered = good[:len(good)-2] + "BB"
	}
	hn.mem.PutRaw("other/b", []byte("x"), nil)
	otherPrefixCursor := hn.firstCursor("prefix=other/&limit=1")

	cases := []struct{ name, target, cursor string }{
		{"tampered", listBase + "?prefix=docs/", tampered},
		{"other prefix", listBase + "?prefix=docs/", otherPrefixCursor},
		{"other store", "/v1/stores/other/objects?prefix=docs/", good},
		{"too long", listBase + "?prefix=docs/", strings.Repeat("a", 4097)},
		{"garbage", listBase + "?prefix=docs/", "!!"},
	}
	hn.logs.Reset()
	hn.audit.Reset()
	var first string
	for i, tc := range cases {
		r := hn.obj(http.MethodGet, tc.target+"&cursor="+url.QueryEscape(tc.cursor), nil)
		hn.wantProblem(r, 400, "cursor_invalid")
		var m map[string]any
		if err := json.Unmarshal(r.Body, &m); err != nil {
			t.Fatal(err)
		}
		if m["detail"] != "The cursor is not valid." {
			t.Errorf("%s: detail = %v", tc.name, m["detail"])
		}
		body := stripRequestID(t, r.Body)
		if i == 0 {
			first = body
		} else if body != first {
			t.Errorf("%s: body differs:\n%s\n%s", tc.name, body, first)
		}
		if strings.Contains(hn.logs.String(), tc.cursor) {
			t.Errorf("%s: the log carries the cursor", tc.name)
		}
	}
	lines := hn.logLines("list cursor refused")
	if len(lines) != len(cases) {
		t.Fatalf("cursor log lines = %d, want %d: %s", len(lines), len(cases), hn.logs.String())
	}
	want := []string{"mac", "binding", "binding", "length", "split"}
	for i, l := range lines {
		if l["level"] != "INFO" || l["reason"] != want[i] {
			t.Errorf("line %d = %v, want reason %s", i, l, want[i])
		}
	}
	hn.onlyAudit(0)
}

func TestListCursorRecheckedPerPage(t *testing.T) {
	hn := newHarness(t)
	hn.seed("docs/a", "docs/b", "img/a")
	a := hn.addKey([]auth.Scope{auth.ObjectsRead}, "docs/")
	b := hn.addKey([]auth.Scope{auth.ObjectsRead}, "img/")
	cur := hn.firstCursor("prefix=docs/&limit=1", "Authorization", a)
	hn.audit.Reset()
	hn.wantProblem(hn.list("prefix=docs/&limit=1&cursor="+url.QueryEscape(cur), "Authorization", b), 403, "prefix_not_allowed")
	hn.onlyAudit(1)
	if r := hn.list("prefix=docs/&limit=1&cursor="+url.QueryEscape(cur), "Authorization", a); r.Status != 200 {
		t.Errorf("key A on its own cursor = %d %s", r.Status, r.Body)
	}
}

func TestListCapability501(t *testing.T) {
	hn := newHarness(t)
	hn.other = memfake.NewWithCaps(backend.Capabilities{})
	hn.rebuild()
	hn.audit.Reset()
	r := hn.obj(http.MethodGet, "/v1/stores/other/objects", nil)
	hn.wantProblem(r, 501, "capability_not_supported")
	hn.onlyAudit(0)
	if len(hn.other.Calls()) != 0 {
		t.Errorf("backend called: %v", hn.other.Calls())
	}
}

func TestListGuard503(t *testing.T) {
	hn := newHarness(t)
	hn.seed("secret-prefix/a")
	n := 0
	hn.mem.SetListHook(func(_ backend.ListOptions, _ backend.ListPage) backend.ListPage {
		n++
		return backend.ListPage{Truncated: true, NextToken: base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf("!%03d", n)))}
	})
	hn.audit.Reset()
	hn.logs.Reset()
	r := hn.list("prefix=secret-prefix/")
	hn.wantProblem(r, 503, "backend_unavailable")
	_, mb := hn.serve(http.MethodGet, "/metrics", "", "192.0.2.10:4000")
	if !strings.Contains(string(mb), `rumbufs_list_guard_trips_total{guard="hop_limit",store="files"} 1`) {
		t.Errorf("metric missing:\n%s", grepLines(string(mb), "guard_trips"))
	}
	lines := hn.logLines("list guard tripped")
	if len(lines) != 1 || lines[0]["level"] != "WARN" || lines[0]["guard"] != "hop_limit" || lines[0]["store"] != "files" {
		t.Fatalf("guard lines = %v", lines)
	}
	var prob struct {
		RequestID string `json:"request_id"`
	}
	if err := json.Unmarshal(r.Body, &prob); err != nil {
		t.Fatal(err)
	}
	if prob.RequestID == "" || lines[0]["request_id"] != prob.RequestID {
		t.Errorf("WARN request_id = %v, the 503 carries %q", lines[0]["request_id"], prob.RequestID)
	}
	if strings.Contains(hn.logs.String(), "secret-prefix") {
		t.Errorf("a log line carries the prefix: %s", hn.logs.String())
	}
	hn.onlyAudit(0)
}

func TestListThrottled503(t *testing.T) {
	hn := newHarness(t)
	hn.mem.Fail("List", backend.ErrThrottled)
	r := hn.list("")
	hn.wantProblem(r, 503, "backend_unavailable")
	if r.Header.Get("Retry-After") != "1" {
		t.Errorf("Retry-After = %q", r.Header.Get("Retry-After"))
	}
	hn.onlyAudit(0)
}

func TestListRouteTimeout503(t *testing.T) {
	hn := newHarness(t)
	hn.timeouts.List = 50 * time.Millisecond
	hn.rebuild()
	release := hn.mem.Block("List")
	defer release()
	hn.audit.Reset()
	hn.logs.Reset()
	hn.wantProblem(hn.list(""), 503, "backend_unavailable")
	_, mb := hn.serve(http.MethodGet, "/metrics", "", "192.0.2.10:4000")
	if !strings.Contains(string(mb), `rumbufs_route_timeouts_total{route="listObjects"} 1`) {
		t.Errorf("metric missing:\n%s", grepLines(string(mb), "route_timeouts"))
	}
	hn.onlyAudit(0)
}

func TestListNoAudit(t *testing.T) {
	hn := newHarness(t)
	hn.seed("a", "b")
	hn.audit.Reset()
	hn.listOK("")
	hn.listOK("sort=name&limit=1")
	hn.list("limit=0")
	hn.list("cursor=zzz")
	hn.onlyAudit(0)
}

func TestListScopeAndStore(t *testing.T) {
	hn := newHarness(t)
	w := hn.addKey([]auth.Scope{auth.ObjectsWrite})
	hn.audit.Reset()
	hn.wantProblem(hn.list("", "Authorization", w), 403, "scope_missing")
	hn.onlyAudit(1)
	hn.wantProblem(hn.obj(http.MethodGet, "/v1/stores/nope/objects", nil), 404, "not_found")
}

func TestListSortRequiresIndex(t *testing.T) {
	hn := newHarness(t)
	for i := 0; i < 10001; i++ {
		hn.mem.PutRaw(fmt.Sprintf("k/%05d", i), []byte("x"), nil)
	}
	hn.wantProblem(hn.list("prefix=k/&sort=name"), 400, "sort_requires_index")
	hn.audit.Reset()
	hn.onlyAudit(0)
}

// headCounter counts concurrent and failing Heads.
type headCounter struct {
	backend.Backend
	mu       sync.Mutex
	inflight int
	max      int
	failKey  string
	failErr  error
	failAll  bool
	calls    int
	delay    time.Duration
	onHead   func()
}

func (h *headCounter) Head(ctx context.Context, k key.Key, c backend.Conditions) (backend.ObjectInfo, error) {
	h.mu.Lock()
	h.inflight++
	h.calls++
	h.max = max(h.max, h.inflight)
	h.mu.Unlock()
	defer func() {
		h.mu.Lock()
		h.inflight--
		h.mu.Unlock()
	}()
	if h.onHead != nil {
		h.onHead()
	}
	time.Sleep(h.delay)
	if h.failErr != nil && (h.failAll || k.Raw() == h.failKey) {
		return backend.ObjectInfo{}, h.failErr
	}
	return h.Backend.Head(ctx, k, c)
}

func (hn *harness) withHeads(h *headCounter) {
	hn.t.Helper()
	h.Backend = hn.mem
	hn.deps.Stores["files"] = h
	hn.h = New(hn.deps)
}

func TestListIncludeAccess(t *testing.T) {
	hn := newHarness(t)
	hn.seedAccess("d/plain", nil)
	hn.seedAccess("d/pub", &backend.Meta{Class: backend.ClassNone, Visibility: backend.Public, ID: accID})
	hn.seedAccess("d/pii", &backend.Meta{Class: backend.ClassPII, ID: accID})
	hn.seedAccess("d/sub/x", nil)
	p, r := hn.listOK("prefix=d/&delimiter=/&include=access")
	if len(p.Entries) != 4 {
		t.Fatalf("page = %s", r.Body)
	}
	folders := 0
	for _, e := range p.Entries {
		if e["kind"] == "folder" {
			folders++
			if _, has := e["access"]; has || len(e) != 2 {
				t.Errorf("folder = %v", e)
			}
		}
	}
	if folders != 1 {
		t.Errorf("folders = %d", folders)
	}
	want := map[string]string{
		"d/pii":   `{"classification":"pii","classification_source":"object","visibility":"private"}`,
		"d/plain": `{"classification":"pii","classification_source":"default","visibility":"private"}`,
		"d/pub":   `{"classification":"none","classification_source":"object","visibility":"public"}`,
	}
	for _, e := range p.Entries {
		if e["kind"] == "folder" {
			continue
		}
		b, _ := json.Marshal(e["access"])
		if string(b) != want[e["key"].(string)] {
			t.Errorf("%v access = %s", e["key"], b)
		}
	}
}

func TestListIncludeAccessLimit(t *testing.T) {
	hn := newHarness(t)
	for i := range 120 {
		hn.mem.PutRaw(fmt.Sprintf("k/%03d", i), []byte("x"), nil)
	}
	for _, q := range []string{"include=access&limit=500", "include=access"} {
		p, _ := hn.listOK(q)
		if len(p.Entries) != 100 || p.NextCursor == "" {
			t.Errorf("%s: %d entries, cursor %q", q, len(p.Entries), p.NextCursor)
		}
	}
	p, _ := hn.listOK("include=access&limit=7")
	if len(p.Entries) != 7 {
		t.Errorf("limit=7 gave %d", len(p.Entries))
	}
	if p, _ := hn.listOK("limit=500"); len(p.Entries) != 120 {
		t.Errorf("no include: %d entries", len(p.Entries))
	}
}

func TestListIncludeAccessDropsVanished(t *testing.T) {
	hn := newHarness(t)
	hn.seed("a", "b", "c")
	hn.withHeads(&headCounter{failKey: "b", failErr: backend.ErrNotFound})
	p, r := hn.listOK("include=access")
	if len(p.Entries) != 2 || p.Entries[0]["key"] != "a" || p.Entries[1]["key"] != "c" {
		t.Errorf("page = %s", r.Body)
	}
}

func TestListIncludeAccessHeadFails(t *testing.T) {
	hn := newHarness(t)
	hn.seed("secret-name", "b")
	hn.withHeads(&headCounter{failKey: "secret-name", failErr: errors.New("boom")})
	hn.wantProblem(hn.list("include=access"), 503, "backend_unavailable")
	if strings.Contains(hn.logs.String(), "secret-name") {
		t.Errorf("a log line carries the key: %s", hn.logs.String())
	}
}

// TestListIncludeAccessThrottled: a throttled HEAD ends the page as a throttled
// listing does, and a client that leaves during the HEADs is no failure.
func TestListIncludeAccessThrottled(t *testing.T) {
	hn := newHarness(t)
	hn.seed("a", "b")
	hn.withHeads(&headCounter{failKey: "a", failErr: &backend.Error{Op: "Head", Kind: backend.ErrThrottled}})
	r := hn.list("include=access")
	hn.wantProblem(r, 503, "backend_unavailable")
	if r.Header.Get("Retry-After") != "1" {
		t.Errorf("Retry-After = %q", r.Header.Get("Retry-After"))
	}

	hn = newHarness(t)
	hn.seed("a", "b")
	ctx, cancel := context.WithCancel(context.Background())
	hn.withHeads(&headCounter{onHead: cancel, failAll: true, failErr: context.Canceled})
	hn.logs.Reset()
	hn.objCtx(ctx, http.MethodGet, "/v1/stores/files/objects?include=access", nil)
	hn.wantGone499()
	if l := hn.errLines(); len(l) != 0 {
		t.Errorf("logged %v", l)
	}
}

func TestListIncludeAccessConcurrency(t *testing.T) {
	hn := newHarness(t)
	for i := range 30 {
		hn.mem.PutRaw(fmt.Sprintf("c/%02d", i), []byte("x"), nil)
	}
	h := &headCounter{delay: 5 * time.Millisecond}
	hn.withHeads(h)
	p, _ := hn.listOK("include=access")
	if len(p.Entries) != 30 {
		t.Fatalf("%d entries", len(p.Entries))
	}
	if h.max < 2 || h.max > 8 {
		t.Errorf("max in flight = %d, want 2..8", h.max)
	}
}

func TestListIncludeAccessStopsAfterFailure(t *testing.T) {
	hn := newHarness(t)
	for i := range 100 {
		hn.mem.PutRaw(fmt.Sprintf("s/%03d", i), []byte("x"), nil)
	}
	h := &headCounter{failAll: true, failErr: &backend.Error{Op: "Head", Kind: backend.ErrBackend, Cause: "access denied"}}
	hn.withHeads(h)
	hn.wantProblem(hn.list("include=access"), 503, "backend_unavailable")
	h.mu.Lock()
	calls := h.calls
	h.mu.Unlock()
	if calls > headWorkers {
		t.Errorf("%d HEADs started, want at most %d", calls, headWorkers)
	}
	if out := hn.logs.String(); !strings.Contains(out, `"cause":"access denied"`) || !strings.Contains(out, `"request_id"`) {
		t.Errorf("the cause was lost: %s", out)
	}
}
