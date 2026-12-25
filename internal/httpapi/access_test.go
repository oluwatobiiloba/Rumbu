package httpapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/oluwatobiiloba/rumbufs/internal/access"
	"github.com/oluwatobiiloba/rumbufs/internal/audit"
	"github.com/oluwatobiiloba/rumbufs/internal/auth"
	"github.com/oluwatobiiloba/rumbufs/internal/backend"
	"github.com/oluwatobiiloba/rumbufs/internal/backend/memfake"
	"github.com/oluwatobiiloba/rumbufs/internal/key"
)

const accessBase = "/v1/stores/files/access/"

const accID = "01a26acc-5f60-7000-be11-21e9f5053d8d"

// accessKey returns a credential with the access scopes and rebuilds the server.
func (hn *harness) accessKey(scopes ...auth.Scope) string {
	hn.t.Helper()
	return hn.addKey(scopes)
}

func (hn *harness) accGet(k string, hdr ...string) resp {
	hn.t.Helper()
	return hn.obj(http.MethodGet, accessBase+k, nil, hdr...)
}

func (hn *harness) accPatch(k, body string, hdr ...string) resp {
	hn.t.Helper()
	return hn.obj(http.MethodPatch, accessBase+k, []byte(body), append([]string{"Content-Type", "application/json"}, hdr...)...)
}

// seedAccess stores an object with foreign metadata, the six headers and the
// given RumbuFS names (nil for an unstamped one).
func (hn *harness) seedAccess(k string, m *backend.Meta) {
	hn.t.Helper()
	md := map[string]string{"x-team": "a"}
	if m != nil {
		for n, v := range m.Encode() {
			md[n] = v
		}
	}
	hn.mem.PutRaw(k, []byte("hello"), md)
	var h backend.ContentHeaders
	h.ContentType, h.CacheControl, h.ContentDisposition = "text/plain", "max-age=60", "attachment; filename=x"
	h.ContentEncoding, h.ContentLanguage, h.Expires = "gzip", "en", "Wed, 21 Oct 2026 07:28:00 GMT"
	if _, err := hn.mem.Copy(context.Background(), mustKey(hn.t, k), mustKey(hn.t, k), backend.CopyOptions{Headers: h, Metadata: md}); err != nil {
		hn.t.Fatal(err)
	}
}

func (hn *harness) wantAccessLine(outcome, reason, vis, class string) map[string]any {
	hn.t.Helper()
	l := hn.onlyAudit(1)[0]
	if l["event"] != audit.EventAccessChange || l["outcome"] != outcome || l["reason"] != reason && reason != "" || l["visibility"] != vis && vis != "" || l["class"] != class && class != "" {
		hn.t.Fatalf("audit = %v, want access.change %s %s %s %s", l, outcome, reason, vis, class)
	}
	return l
}

func TestAccessGet(t *testing.T) {
	hn := newHarness(t)
	hn.seedAccess("docs/plain", nil)
	hn.seedAccess("docs/stamped", &backend.Meta{Class: backend.ClassInternal, ID: accID})
	hn.audit.Reset()
	r := hn.accGet("docs/plain")
	if r.Status != 200 || string(r.Body) != `{"visibility":"private","classification":"pii","classification_source":"default"}` {
		t.Fatalf("GET = %d %s", r.Status, r.Body)
	}
	if r.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("Cache-Control = %q", r.Header.Get("Cache-Control"))
	}
	if r := hn.accGet("docs/stamped"); !strings.Contains(string(r.Body), `"classification":"internal","classification_source":"object"`) {
		t.Errorf("stamped = %s", r.Body)
	}
	hn.setRules(accessRule("docs/**", backend.ClassSensitive))
	if r := hn.accGet("docs/plain"); !strings.Contains(string(r.Body), `"classification":"sensitive","classification_source":"rule"`) {
		t.Errorf("rule = %s", r.Body)
	}
	hn.onlyAudit(0)

	hn.wantProblem(hn.accGet("docs/none"), 404, "not_found")
	hn.wantProblem(hn.accGet("docs/"), 400, "invalid_key")
	hn.wantProblem(hn.accGet("docs/plain", "Authorization", hn.accessKey(auth.ObjectsWrite)), 403, "scope_missing")
	if l := hn.auditLines(); len(l) != 1 || l[0]["event"] != audit.EventPolicyDeny {
		t.Errorf("audit = %v, want only the scope denial", l)
	}
}

func TestAccessPatchFlip(t *testing.T) {
	hn := newHarness(t)
	authz := hn.accessKey(auth.AccessWrite)
	hn.seedAccess("docs/a", &backend.Meta{Class: backend.ClassNone, KeyGenerated: true, ID: accID})
	_, before, _ := hn.mem.Object("docs/a")
	hn.audit.Reset()

	r := hn.accPatch("docs/a", `{"visibility":"public"}`, "Authorization", authz)
	if r.Status != 200 || string(r.Body) != `{"visibility":"public","classification":"none","classification_source":"object"}` {
		t.Fatalf("PATCH = %d %s", r.Status, r.Body)
	}
	_, after, _ := hn.mem.Object("docs/a")
	if after["rumbufs-visibility"] != "public" || after["x-team"] != "a" {
		t.Errorf("metadata = %v", after)
	}
	for _, n := range []string{"rumbufs-id", "rumbufs-key", "rumbufs-v"} {
		if after[n] != before[n] || after[n] == "" {
			t.Errorf("%s = %q, was %q", n, after[n], before[n])
		}
	}
	h := hn.headers("docs/a")
	if h.ContentType != "text/plain" || h.CacheControl != "max-age=60" || h.ContentEncoding != "gzip" || h.ContentLanguage != "en" ||
		h.ContentDisposition != "attachment; filename=x" || h.Expires != "Wed, 21 Oct 2026 07:28:00 GMT" {
		t.Errorf("headers = %+v", h)
	}
	l := hn.wantAccessLine("allow", "", "public", "none")
	if l["object_id"] != accID || l["key_hmac"] != hmacOf(t, "docs/a") {
		t.Errorf("audit = %v", l)
	}
}

func TestAccessPatchScope(t *testing.T) {
	hn := newHarness(t)
	hn.seedAccess("a", nil)
	hn.audit.Reset()
	before := len(hn.mem.Calls())
	hn.wantProblem(hn.accPatch("a", `{"visibility":"public"}`), 403, "scope_missing") // the default key has objects:* only.
	hn.wantNoCalls(before)
	hn.wantDeny("scope_missing")
}

func TestAccessPatch409s(t *testing.T) {
	cases := []struct {
		name, code, body string
		meta             *backend.Meta
		rules            bool
	}{
		{"pii under a caller key", "public_pii_needs_opaque_key", `{"visibility":"public"}`, &backend.Meta{Class: backend.ClassPII, ID: accID}, false},
		{"sensitive", "sensitive_cannot_be_public", `{"visibility":"public"}`, &backend.Meta{Class: backend.ClassSensitive, ID: accID}, false},
		{"lowering", "class_cannot_be_lowered", `{"classification":"none"}`, &backend.Meta{Class: backend.ClassPII, ID: accID}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hn := newHarness(t)
			authz := hn.accessKey(auth.AccessWrite)
			hn.seedAccess("a", tc.meta)
			_, before, _ := hn.mem.Object("a")
			hn.audit.Reset()
			hn.wantProblem(hn.accPatch("a", tc.body, "Authorization", authz), 409, tc.code)
			hn.wantDeny(tc.code)
			if _, after, _ := hn.mem.Object("a"); len(after) != len(before) || after["rumbufs-visibility"] != before["rumbufs-visibility"] {
				t.Errorf("metadata changed: %v", after)
			}
		})
	}
	t.Run("ceiling", func(t *testing.T) {
		hn := newHarness(t)
		hn.seedAccess("a", &backend.Meta{Class: backend.ClassNone, ID: accID})
		hn.setRules(maxPrivateRule())
		authz := hn.accessKey(auth.AccessWrite)
		hn.audit.Reset()
		before := len(hn.mem.Calls())
		hn.wantProblem(hn.accPatch("a", `{"visibility":"public"}`, "Authorization", authz), 409, "visibility_above_ceiling")
		hn.wantNoCalls(before)
		hn.wantDeny("visibility_above_ceiling")
	})
}

func TestAccessPatchNoop(t *testing.T) {
	hn := newHarness(t)
	authz := hn.accessKey(auth.AccessWrite)
	hn.seedAccess("a", &backend.Meta{Class: backend.ClassNone, ID: accID})
	hn.audit.Reset()
	copies := count(hn.mem.Calls(), "Copy")
	r := hn.accPatch("a", `{"visibility":"private","classification":"none"}`, "Authorization", authz)
	if r.Status != 200 || count(hn.mem.Calls(), "Copy") != copies {
		t.Fatalf("PATCH = %d %s, copies %d -> %d", r.Status, r.Body, copies, count(hn.mem.Calls(), "Copy"))
	}
	hn.wantAccessLine("allow", "", "private", "none")
}

func TestAccessPatchPreexistingGetsID(t *testing.T) {
	hn := newHarness(t)
	authz := hn.accessKey(auth.AccessWrite)
	hn.seedAccess("a", nil)
	hn.audit.Reset()
	if r := hn.accPatch("a", `{"classification":"internal"}`, "Authorization", authz); r.Status != 200 {
		t.Fatalf("PATCH = %d %s", r.Status, r.Body)
	}
	id := hn.idOf("a")
	if id == "" {
		t.Fatal("no id stamped")
	}
	if l := hn.wantAccessLine("allow", "", "private", "internal"); l["object_id"] != id {
		t.Errorf("audit = %v", l)
	}
}

func TestAccessPatchCaps(t *testing.T) {
	hn := newHarness(t)
	authz := hn.accessKey(auth.AccessWrite)
	hn.deps.Stores["files"] = memfake.NewWithCaps(backend.Capabilities{ServerSideCopy: true})
	hn.h = New(hn.deps)
	hn.audit.Reset()
	hn.wantProblem(hn.accPatch("a", `{"visibility":"public"}`, "Authorization", authz), 501, "capability_not_supported")
	hn.wantAccessLine("error", "capability_not_supported", "", "")
}

func TestAccessPatchTooLarge(t *testing.T) {
	hn := newHarness(t)
	hn.limits.MaxSingleCopy = 3
	hn.rebuild()
	authz := hn.accessKey(auth.AccessWrite)
	hn.seedAccess("a", &backend.Meta{Class: backend.ClassNone, ID: accID})
	hn.audit.Reset()
	hn.wantProblem(hn.accPatch("a", `{"visibility":"public"}`, "Authorization", authz), 501, "requires_index")
	hn.wantAccessLine("error", "requires_index", "", "")
}

func TestAccessPatchConflict(t *testing.T) {
	hn := newHarness(t)
	authz := hn.accessKey(auth.AccessWrite)
	hn.seedAccess("a", &backend.Meta{Class: backend.ClassNone, ID: accID})
	hn.mem.IgnoreCopyIfMatch(true)
	hn.deps.Stores["files"] = changingSource{hn.mem}
	hn.h = New(hn.deps)
	hn.audit.Reset()
	hn.wantProblem(hn.accPatch("a", `{"visibility":"public"}`, "Authorization", authz), 409, "copy_conflict")
	hn.wantAccessLine("error", "copy_conflict", "", "")
}

func TestAccessPatchBody(t *testing.T) {
	hn := newHarness(t)
	authz := hn.accessKey(auth.AccessWrite)
	hn.seedAccess("a", &backend.Meta{Class: backend.ClassNone, ID: accID})
	hn.audit.Reset()
	cases := []struct {
		name, ctype, body string
		status            int
		code              string
	}{
		{"empty object", "application/json", `{}`, 400, "invalid_request"},
		{"malformed", "application/json", `{`, 400, "invalid_request"},
		{"enum case", "application/json", `{"visibility":"Public"}`, 400, "invalid_request"},
		{"bad class", "application/json", `{"classification":"secret"}`, 400, "invalid_request"},
		{"unknown member", "application/json", `{"visibility":"public","x":1}`, 400, "invalid_request"},
		{"text", "text/plain", `{"visibility":"public"}`, 415, "unsupported_media_type"},
		{"charset", "application/json; charset=utf-8", `{"visibility":"private"}`, 200, ""},
		{"17 KiB", "application/json", `{"visibility":"` + strings.Repeat("a", 17<<10) + `"}`, 413, "payload_too_large"},
	}
	for _, tc := range cases {
		hn.audit.Reset()
		r := hn.accPatch("a", tc.body, "Authorization", authz, "Content-Type", tc.ctype)
		if tc.status == 200 {
			if r.Status != 200 {
				t.Fatalf("%s: got %d %s", tc.name, r.Status, r.Body)
			}
			continue
		}
		if r.Status != tc.status || r.problemCode(t) != tc.code {
			t.Fatalf("%s: got %d %s, want %d %s", tc.name, r.Status, r.Body, tc.status, tc.code)
		}
		hn.onlyAudit(0)
	}
	hn.wantProblem(hn.accPatch("docs/", `{"visibility":"public"}`, "Authorization", authz), 400, "invalid_key")
}

func TestAccessPatchMissing404(t *testing.T) {
	hn := newHarness(t)
	authz := hn.accessKey(auth.AccessWrite)
	hn.audit.Reset()
	hn.wantProblem(hn.accPatch("none", `{"visibility":"public"}`, "Authorization", authz), 404, "not_found")
	hn.onlyAudit(0)
}

// goneOnCopy cancels the request's context as a Copy starts, then delegates:
// the client has left while the server-side work runs.
type goneOnCopy struct {
	backend.Backend
	mu     sync.Mutex
	cancel context.CancelFunc
}

func (g *goneOnCopy) Copy(ctx context.Context, src, dst key.Key, o backend.CopyOptions) (backend.ObjectInfo, error) {
	g.mu.Lock()
	c := g.cancel
	g.mu.Unlock()
	if c != nil {
		c()
	}
	if err := ctx.Err(); err != nil { // a real store gives up on a cancelled call.
		return backend.ObjectInfo{}, err
	}
	return g.Backend.Copy(ctx, src, dst, o)
}

func (g *goneOnCopy) Head(ctx context.Context, k key.Key, c backend.Conditions) (backend.ObjectInfo, error) {
	if err := ctx.Err(); err != nil {
		return backend.ObjectInfo{}, err
	}
	return g.Backend.Head(ctx, k, c)
}

func (g *goneOnCopy) Delete(ctx context.Context, k key.Key) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return g.Backend.Delete(ctx, k)
}

func (hn *harness) goneRequest(method, target, body string, authz string) *httptest.ResponseRecorder {
	hn.t.Helper()
	g := &goneOnCopy{Backend: hn.mem}
	hn.deps.Stores["files"] = g
	hn.h = New(hn.deps)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	g.cancel = cancel
	r := httptest.NewRequest(method, target, strings.NewReader(body)).WithContext(ctx)
	r.RemoteAddr = "192.0.2.10:4000"
	r.Header.Set("Authorization", authz)
	r.Header.Set("Content-Type", "application/json")
	return serveReq(hn.h, r)
}

func TestFlipFinishesAfterClientGone(t *testing.T) {
	hn := newHarness(t)
	authz := hn.accessKey(auth.AccessWrite)
	hn.seedAccess("a", &backend.Meta{Class: backend.ClassNone, ID: accID})
	hn.audit.Reset()
	hn.goneRequest(http.MethodPatch, accessBase+"a", `{"visibility":"public"}`, authz)
	if _, meta, _ := hn.mem.Object("a"); meta["rumbufs-visibility"] != "public" {
		t.Errorf("metadata = %v, want the flip to finish", meta)
	}
	hn.wantAccessLine("allow", "", "public", "none")
}

func TestMoveFinishesAfterClientGone(t *testing.T) {
	hn := newHarness(t)
	hn.seedAccess("s", &backend.Meta{ID: accID})
	hn.audit.Reset()
	hn.goneRequest(http.MethodPost, "/v1/stores/files/move", `{"source_key":"s","destination_key":"d"}`, hn.bearer())
	if _, _, ok := hn.mem.Object("s"); ok {
		t.Error("the source was not deleted")
	}
	if _, _, ok := hn.mem.Object("d"); !ok {
		t.Error("the destination is missing")
	}
	var events []any
	for _, l := range hn.auditLines() {
		events = append(events, l["event"])
	}
	if len(events) != 2 || events[1] != audit.EventObjectMove {
		t.Errorf("audit events = %v, want object.read then object.move", events)
	}
}

func accessRule(match string, c backend.Class) access.Rule {
	return access.Rule{Match: match, Class: c}
}

func maxPrivateRule() access.Rule {
	return access.Rule{Match: "**", MaxVisibility: visPtr(backend.Private)}
}

func count(calls []string, op string) int {
	n := 0
	for _, c := range calls {
		if c == op {
			n++
		}
	}
	return n
}

// errLines returns the ERROR "request failed" lines of the log.
func (hn *harness) errLines() []map[string]any {
	hn.t.Helper()
	var out []map[string]any
	for _, l := range hn.logLines("request failed") {
		if l["level"] == "ERROR" {
			out = append(out, l)
		}
	}
	return out
}

// wantGone499 checks that the request line of the last request is 499.
func (hn *harness) wantGone499() {
	hn.t.Helper()
	lines := hn.logLines("request")
	if len(lines) == 0 || lines[len(lines)-1]["status"] != float64(499) {
		hn.t.Errorf("request lines = %v, want status 499", lines)
	}
}

// TestMoveFailureAfterClientGoneIsAudited: the client leaves, the copy lands,
// and then the source delete fails. Both objects exist, so the failure is
// audited and logged exactly as with the client present (F2, C10).
func TestMoveFailureAfterClientGoneIsAudited(t *testing.T) {
	hn := newHarness(t)
	hn.seedAccess("s", &backend.Meta{ID: accID})
	hn.mem.Fail("Delete", &backend.Error{Op: "Delete", Kind: backend.ErrUnavailable})
	hn.audit.Reset()
	hn.logs.Reset()
	hn.goneRequest(http.MethodPost, "/v1/stores/files/move", `{"source_key":"s","destination_key":"d"}`, hn.bearer())
	if _, _, ok := hn.mem.Object("d"); !ok {
		t.Fatal("the copy did not land")
	}
	var move map[string]any
	for _, l := range hn.auditLines() {
		if l["event"] == audit.EventObjectMove {
			move = l
		}
	}
	if move == nil || move["outcome"] != "error" || move["reason"] != "backend_unavailable" {
		t.Errorf("audit = %v, want an object.move error record", hn.auditLines())
	}
	errs := hn.errLines()
	if len(errs) != 1 || errs[0]["request_id"] == nil || errs[0]["request_id"] == "" {
		t.Errorf("ERROR lines = %v, want one with a request_id", errs)
	}
	hn.wantGone499()
}

// TestAccessPatchFailureAfterClientGoneIsAudited: the same for a flip whose
// backend is unavailable.
func TestAccessPatchFailureAfterClientGoneIsAudited(t *testing.T) {
	hn := newHarness(t)
	authz := hn.accessKey(auth.AccessWrite)
	hn.seedAccess("a", &backend.Meta{Class: backend.ClassNone, ID: accID})
	hn.mem.Fail("Copy", &backend.Error{Op: "Copy", Kind: backend.ErrUnavailable})
	hn.audit.Reset()
	hn.logs.Reset()
	hn.goneRequest(http.MethodPatch, accessBase+"a", `{"visibility":"public"}`, authz)
	hn.wantAccessLine("error", "backend_unavailable", "", "")
	errs := hn.errLines()
	if len(errs) != 1 || errs[0]["request_id"] == nil || errs[0]["request_id"] == "" {
		t.Errorf("ERROR lines = %v, want one with a request_id", errs)
	}
	hn.wantGone499()
}

// TestCopyFinishesAfterClientGone: a plain copy runs to the end and is audited.
func TestCopyFinishesAfterClientGone(t *testing.T) {
	hn := newHarness(t)
	hn.seedAccess("s", &backend.Meta{ID: accID})
	hn.audit.Reset()
	hn.goneRequest(http.MethodPost, "/v1/stores/files/copy", `{"source_key":"s","destination_key":"d"}`, hn.bearer())
	if _, _, ok := hn.mem.Object("d"); !ok {
		t.Error("the destination is missing")
	}
	if _, _, ok := hn.mem.Object("s"); !ok {
		t.Error("the source was removed by a copy")
	}
	var events []any
	for _, l := range hn.auditLines() {
		events = append(events, l["event"])
	}
	if len(events) != 2 || events[1] != audit.EventObjectCopy {
		t.Errorf("audit events = %v, want object.read then object.copy", events)
	}
}

// TestPatchMetadataFinishesAfterClientGone: a metadata PATCH runs to the end
// and is audited.
func TestPatchMetadataFinishesAfterClientGone(t *testing.T) {
	hn := newHarness(t)
	hn.put("docs/a", "x")
	hn.audit.Reset()
	hn.goneRequest(http.MethodPatch, objBase+"docs/a", `{"cache_control":"max-age=5"}`, hn.bearer())
	if got := hn.headers("docs/a").CacheControl; got != "max-age=5" {
		t.Errorf("cache_control = %q, want the patch to finish", got)
	}
	if lines := hn.auditLines(); len(lines) != 1 || lines[0]["event"] != audit.EventObjectWrite || lines[0]["outcome"] != "allow" {
		t.Errorf("audit = %v, want one object.write allow", lines)
	}
}
