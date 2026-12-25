package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/oluwatobiiloba/rumbufs/internal/audit"
	"github.com/oluwatobiiloba/rumbufs/internal/auth"
	"github.com/oluwatobiiloba/rumbufs/internal/backend"
	"github.com/oluwatobiiloba/rumbufs/internal/backend/memfake"
	"github.com/oluwatobiiloba/rumbufs/internal/key"
)

func (hn *harness) post(path, body string, hdr ...string) resp {
	hn.t.Helper()
	return hn.obj(http.MethodPost, "/v1/stores/files/"+path, []byte(body), append([]string{"Content-Type", "application/json"}, hdr...)...)
}

func (hn *harness) copyReq(op, src, dst string, hdr ...string) resp {
	hn.t.Helper()
	b, _ := json.Marshal(map[string]string{"source_key": src, "destination_key": dst})
	return hn.post(op, string(b), hdr...)
}

func hmacOf(t *testing.T, k string) string {
	t.Helper()
	return key.Ref{Store: "files", Key: mustKey(t, k)}.HMAC()
}

func TestCopyCreatesDestination(t *testing.T) {
	hn := newHarness(t)
	hn.put("docs/a", "hello")
	_, srcMeta, _ := hn.mem.Object("docs/a")
	hn.audit.Reset()

	r := hn.copyReq("copy", "docs/a", "docs/b")
	if r.Status != 201 {
		t.Fatalf("copy = %d %s", r.Status, r.Body)
	}
	var info struct {
		Key      string `json:"key"`
		Size     int64  `json:"size"`
		ObjectID string `json:"object_id"`
	}
	if err := json.Unmarshal(r.Body, &info); err != nil {
		t.Fatal(err)
	}
	if info.Key != "docs/b" || info.Size != 5 || info.ObjectID == "" {
		t.Errorf("ObjectInfo = %s", r.Body)
	}
	if srcID := backend.DecodeMeta(srcMeta).ID; info.ObjectID == srcID {
		t.Error("the copy kept the source's object id")
	}
	if data, _, ok := hn.mem.Object("docs/b"); !ok || string(data) != "hello" {
		t.Errorf("destination = %q %v", data, ok)
	}
	lines := hn.onlyAudit(2)
	read, cp := lines[0], lines[1]
	if read["event"] != audit.EventObjectRead || read["outcome"] != "allow" || read["key_hmac"] != hmacOf(t, "docs/a") ||
		read["class"] != "pii" || read["visibility"] != "private" {
		t.Errorf("read line = %v", read)
	}
	if cp["event"] != audit.EventObjectCopy || cp["outcome"] != "allow" || cp["key_hmac"] != hmacOf(t, "docs/b") || cp["object_id"] != info.ObjectID {
		t.Errorf("copy line = %v", cp)
	}
	if read["request_id"] == "" || read["request_id"] != cp["request_id"] {
		t.Errorf("request ids: %v %v", read["request_id"], cp["request_id"])
	}
}

func TestCopyNeedsReadOnSource(t *testing.T) {
	hn := newHarness(t)
	hn.put("docs/a", "x")
	writeOnly := hn.addKey([]auth.Scope{auth.ObjectsWrite})
	hn.audit.Reset()
	before := len(hn.mem.Calls())
	r := hn.copyReq("copy", "docs/a", "docs/b", "Authorization", writeOnly)
	hn.wantProblem(r, 403, "scope_missing")
	if n := len(hn.mem.Calls()); n != before {
		t.Errorf("backend calls = %v", hn.mem.Calls()[before:])
	}
}

func TestMoveNeedsDeleteOnSource(t *testing.T) {
	hn := newHarness(t)
	hn.put("docs/a", "x")
	rw := hn.addKey([]auth.Scope{auth.ObjectsRead, auth.ObjectsWrite})
	before := len(hn.mem.Calls())
	hn.wantProblem(hn.copyReq("move", "docs/a", "docs/b", "Authorization", rw), 403, "scope_missing")
	if n := len(hn.mem.Calls()); n != before {
		t.Errorf("backend calls = %v", hn.mem.Calls()[before:])
	}
}

func TestCopyPrefixBothKeys(t *testing.T) {
	hn := newHarness(t)
	hn.put("docs/a", "x")
	hn.put("other/a", "x")
	docs := hn.addKey([]auth.Scope{auth.ObjectsRead, auth.ObjectsWrite}, "docs/")
	before := len(hn.mem.Calls())
	hn.audit.Reset()
	hn.wantProblem(hn.copyReq("copy", "other/a", "docs/b", "Authorization", docs), 403, "prefix_not_allowed")
	hn.wantProblem(hn.copyReq("copy", "docs/a", "other/b", "Authorization", docs), 403, "prefix_not_allowed")
	for _, l := range hn.onlyAudit(2) {
		if l["event"] != audit.EventPolicyDeny || l["reason"] != "prefix_not_allowed" {
			t.Errorf("audit = %v", l)
		}
	}
	if n := len(hn.mem.Calls()); n != before {
		t.Errorf("backend calls = %v", hn.mem.Calls()[before:])
	}
	if r := hn.copyReq("copy", "docs/a", "docs/b", "Authorization", docs); r.Status != 201 {
		t.Errorf("an allowed copy = %d %s", r.Status, r.Body)
	}
}

func TestCopySameKey400(t *testing.T) {
	hn := newHarness(t)
	hn.put("docs/a", "x")
	before := len(hn.mem.Calls())
	hn.wantProblem(hn.copyReq("copy", "docs/a", "docs/a"), 400, "invalid_request")
	hn.wantProblem(hn.copyReq("move", "docs/a", "docs/a"), 400, "invalid_request")
	if n := len(hn.mem.Calls()); n != before {
		t.Errorf("backend calls = %v", hn.mem.Calls()[before:])
	}
}

func TestCopyBadKeys(t *testing.T) {
	hn := newHarness(t)
	hn.put("docs/a", "x")
	before := len(hn.mem.Calls())
	for _, c := range [][2]string{{"docs/", "docs/b"}, {"docs/a", "docs/"}, {"docs/a", "a/../b"}, {"", "docs/b"}, {"docs/a", ""}} {
		hn.wantProblem(hn.copyReq("copy", c[0], c[1]), 400, "invalid_key")
	}
	if n := len(hn.mem.Calls()); n != before {
		t.Errorf("backend calls = %v", hn.mem.Calls()[before:])
	}
}

func TestCopyFolderMarker400(t *testing.T) {
	hn := newHarness(t)
	hn.wantProblem(hn.copyReq("copy", "a", "folder/"), 400, "invalid_key")
	hn.wantProblem(hn.copyReq("move", "folder/", "b"), 400, "invalid_key")
}

func TestCopyReservedDestination403(t *testing.T) {
	hn := newHarness(t)
	hn.put("docs/a", "x")
	hn.audit.Reset()
	before := len(hn.mem.Calls())
	hn.wantProblem(hn.copyReq("copy", "docs/a", ".rumbufs/x"), 403, "reserved_prefix")
	hn.wantProblem(hn.copyReq("copy", ".rumbufs/x", "docs/b"), 403, "reserved_prefix")
	for _, l := range hn.onlyAudit(2) {
		if l["event"] != audit.EventPolicyDeny || l["reason"] != "reserved_prefix" {
			t.Errorf("audit = %v", l)
		}
	}
	if n := len(hn.mem.Calls()); n != before {
		t.Errorf("backend calls = %v", hn.mem.Calls()[before:])
	}
}

func TestCopyBodyRules(t *testing.T) {
	hn := newHarness(t)
	hn.wantProblem(hn.post("copy", `{"source_key":"a"}`), 400, "invalid_key")
	hn.wantProblem(hn.post("copy", `{"source_key":"a","destination_key":"b","x":1}`), 400, "invalid_request")
	hn.wantProblem(hn.post("copy", `{"source_key":"`+strings.Repeat("a", 20<<10)+`","destination_key":"b"}`), 413, "payload_too_large")
	hn.wantProblem(hn.obj(http.MethodPost, "/v1/stores/files/copy", []byte(`{}`), "Content-Type", "text/plain"), 415, "unsupported_media_type")
}

func TestCopyOverLimit501RequiresIndex(t *testing.T) {
	hn := newHarness(t)
	hn.limits.MaxSingleCopy = 3
	hn.rebuild()
	hn.put("docs/a", "hello")
	hn.audit.Reset()
	r := hn.copyReq("copy", "docs/a", "docs/b")
	hn.wantProblem(r, 501, "requires_index")
	l := hn.onlyAudit(1)[0]
	if l["event"] != audit.EventObjectCopy || l["outcome"] != "error" || l["reason"] != "requires_index" || l["key_hmac"] != hmacOf(t, "docs/b") {
		t.Errorf("audit = %v", l)
	}
	if _, _, ok := hn.mem.Object("docs/b"); ok {
		t.Error("destination exists")
	}
}

func TestCopyConflict409(t *testing.T) {
	hn := newHarness(t)
	hn.put("docs/a", "x")
	hn.mem.IgnoreCopyIfMatch(true) // the store never answers 412, so the ETag check after the copy decides.
	hn.deps.Stores["files"] = changingSource{hn.mem}
	hn.h = New(hn.deps)
	hn.audit.Reset()
	hn.wantProblem(hn.copyReq("copy", "docs/a", "docs/b"), 409, "copy_conflict")
	l := hn.onlyAudit(1)[0]
	if l["event"] != audit.EventObjectCopy || l["outcome"] != "error" || l["reason"] != "copy_conflict" {
		t.Errorf("audit = %v", l)
	}
}

// changingSource rewrites the source after every copy, so the copy is stale.
type changingSource struct{ *memfake.Fake }

func (c changingSource) Capabilities() backend.Capabilities {
	return backend.Capabilities{ListContinuation: true, ServerSideCopy: true, CopyReplaceMetadata: true}
}

func (c changingSource) Copy(ctx context.Context, src, dst key.Key, o backend.CopyOptions) (backend.ObjectInfo, error) {
	info, err := c.Fake.Copy(ctx, src, dst, o)
	c.PutRaw(src.Raw(), []byte("changed"+info.ETag), nil)
	return info, err
}

func TestCopyMetadataTooLarge413(t *testing.T) {
	hn := newHarness(t)
	hn.mem.PutRaw("docs/a", []byte("x"), map[string]string{"x-big": strings.Repeat("v", 3000)})
	hn.audit.Reset()
	hn.wantProblem(hn.copyReq("copy", "docs/a", "docs/b"), 413, "payload_too_large")
	l := hn.onlyAudit(1)[0]
	if l["event"] != audit.EventObjectCopy || l["outcome"] != "error" {
		t.Errorf("audit = %v", l)
	}
}

func TestCopyMissingSource404(t *testing.T) {
	hn := newHarness(t)
	hn.audit.Reset()
	hn.wantProblem(hn.copyReq("copy", "docs/a", "docs/b"), 404, "not_found")
	hn.onlyAudit(0)
}

func TestCopyCapability501(t *testing.T) {
	hn := newHarness(t)
	hn.deps.Stores["files"] = memfake.NewWithCaps(backend.Capabilities{})
	hn.h = New(hn.deps)
	hn.audit.Reset()
	hn.wantProblem(hn.copyReq("copy", "docs/a", "docs/b"), 501, "capability_not_supported")
	l := hn.onlyAudit(1)[0]
	if l["event"] != audit.EventObjectCopy || l["outcome"] != "error" || l["reason"] != "capability_not_supported" {
		t.Errorf("audit = %v", l)
	}
	hn.audit.Reset()
	hn.wantProblem(hn.copyReq("move", "docs/a", "docs/b"), 501, "capability_not_supported")
	if l := hn.onlyAudit(1)[0]; l["event"] != audit.EventObjectMove {
		t.Errorf("audit = %v", l)
	}
}

func TestMoveDeletesSource(t *testing.T) {
	hn := newHarness(t)
	hn.put("docs/a", "hello")
	_, srcMeta, _ := hn.mem.Object("docs/a")
	hn.audit.Reset()
	r := hn.copyReq("move", "docs/a", "docs/b")
	if r.Status != 200 {
		t.Fatalf("move = %d %s", r.Status, r.Body)
	}
	var info struct {
		Key      string `json:"key"`
		ObjectID string `json:"object_id"`
	}
	if err := json.Unmarshal(r.Body, &info); err != nil {
		t.Fatal(err)
	}
	if info.Key != "docs/b" || info.ObjectID != backend.DecodeMeta(srcMeta).ID {
		t.Errorf("ObjectInfo = %s, source id %q", r.Body, backend.DecodeMeta(srcMeta).ID)
	}
	lines := hn.onlyAudit(2)
	if lines[0]["event"] != audit.EventObjectRead || lines[0]["key_hmac"] != hmacOf(t, "docs/a") ||
		lines[1]["event"] != audit.EventObjectMove || lines[1]["key_hmac"] != hmacOf(t, "docs/b") {
		t.Errorf("audit = %v", lines)
	}
	hn.wantProblem(hn.obj(http.MethodGet, objBase+"docs/a", nil), 404, "not_found")
	if r := hn.obj(http.MethodGet, objBase+"docs/b", nil); r.Status != 200 || string(r.Body) != "hello" {
		t.Errorf("GET destination = %d %q", r.Status, r.Body)
	}
}

func TestMoveDeleteFailure503(t *testing.T) {
	hn := newHarness(t)
	hn.put("docs/a", "hello")
	hn.mem.Fail("Delete", &backend.Error{Op: "Delete", Kind: backend.ErrUnavailable})
	hn.audit.Reset()
	hn.wantProblem(hn.copyReq("move", "docs/a", "docs/b"), 503, "backend_unavailable")
	if _, _, ok := hn.mem.Object("docs/b"); !ok {
		t.Error("the destination is missing")
	}
	if _, _, ok := hn.mem.Object("docs/a"); !ok {
		t.Error("the source is missing")
	}
	l := hn.onlyAudit(1)[0]
	if l["event"] != audit.EventObjectMove || l["outcome"] != "error" || l["reason"] != "backend_unavailable" || l["key_hmac"] != hmacOf(t, "docs/b") {
		t.Errorf("audit = %v", l)
	}
}

func TestCopyIdempotencyKeyIgnored(t *testing.T) {
	hn := newHarness(t)
	hn.put("docs/a", "x")
	for _, op := range []string{"copy", "move"} {
		src, dst := "docs/a", "docs/b"
		if op == "move" {
			src, dst = "docs/b", "docs/c"
		}
		if r := hn.copyReq(op, src, dst, "Idempotency-Key", "k-1"); r.Status >= 300 {
			t.Errorf("%s with Idempotency-Key = %d %s", op, r.Status, r.Body)
		}
	}
}

func TestCopyLogsCarryNoKey(t *testing.T) {
	hn := newHarness(t)
	hn.put("secret/name", "x")
	hn.mem.Fail("Delete", &backend.Error{Op: "Delete", Kind: backend.ErrUnavailable})
	hn.logs.Reset()
	hn.copyReq("move", "secret/name", "secret/other")
	if strings.Contains(hn.logs.String(), "secret/") || strings.Contains(hn.audit.String(), "secret/") {
		t.Errorf("a raw key leaked:\n%s\n%s", hn.logs.String(), hn.audit.String())
	}
}
