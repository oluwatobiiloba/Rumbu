package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/oluwatobiiloba/rumbufs/internal/audit"
	"github.com/oluwatobiiloba/rumbufs/internal/backend"
	"github.com/oluwatobiiloba/rumbufs/internal/backend/memfake"
)

func (hn *harness) patch(k, body string, hdr ...string) resp {
	hn.t.Helper()
	return hn.obj(http.MethodPatch, objBase+k, []byte(body), append([]string{"Content-Type", "application/json"}, hdr...)...)
}

func (hn *harness) headers(k string) backend.ContentHeaders {
	hn.t.Helper()
	info, err := hn.mem.Head(context.Background(), mustKey(hn.t, k), backend.Conditions{})
	if err != nil {
		hn.t.Fatal(err)
	}
	return info.Headers()
}

func TestPatchMetadata(t *testing.T) {
	hn := newHarness(t)
	hn.put("docs/a", "hello", "Content-Type", "text/plain")
	hn.mem.PutRaw("docs/b", []byte("x"), nil) // keep the store non-trivial
	// give docs/a a language to clear.
	if r := hn.patch("docs/a", `{"content_language":"en"}`); r.Status != 200 {
		t.Fatalf("setup patch = %d %s", r.Status, r.Body)
	}
	_, meta, _ := hn.mem.Object("docs/a")
	id := backend.DecodeMeta(meta).ID
	hn.audit.Reset()

	r := hn.patch("docs/a", `{"cache_control":"max-age=60","content_language":null}`)
	if r.Status != 200 {
		t.Fatalf("patch = %d %s", r.Status, r.Body)
	}
	var info struct {
		Key      string `json:"key"`
		Size     int64  `json:"size"`
		ObjectID string `json:"object_id"`
	}
	if err := json.Unmarshal(r.Body, &info); err != nil {
		t.Fatal(err)
	}
	if info.Key != "docs/a" || info.Size != 5 || info.ObjectID != id {
		t.Errorf("ObjectInfo = %s, want object_id %s", r.Body, id)
	}
	h := hn.headers("docs/a")
	if h.CacheControl != "max-age=60" || h.ContentLanguage != "" || h.ContentType != "text/plain" {
		t.Errorf("headers = %+v", h)
	}
	l := hn.onlyAudit(1)[0]
	if l["event"] != audit.EventObjectWrite || l["outcome"] != "allow" || l["object_id"] != id || l["key_hmac"] != hmacOf(t, "docs/a") {
		t.Errorf("audit = %v", l)
	}
}

func TestPatchExpiresIsHTTPDate(t *testing.T) {
	hn := newHarness(t)
	hn.put("docs/a", "x")
	if r := hn.patch("docs/a", `{"expires":"2030-01-02T03:04:05+01:00"}`); r.Status != 200 {
		t.Fatalf("patch = %d %s", r.Status, r.Body)
	}
	if got := hn.headers("docs/a").Expires; got != "Wed, 02 Jan 2030 02:04:05 GMT" {
		t.Errorf("Expires = %q", got)
	}
}

func TestPatchPreservesRumbuFSNames(t *testing.T) {
	hn := newHarness(t)
	hn.mem.PutRaw("docs/a", []byte("x"), map[string]string{
		"rumbufs-id": "id-1", "rumbufs-key": "generated", "rumbufs-v": "1", "rumbufs-filename": "a.txt", "x-foreign": "keep",
	})
	_, before, _ := hn.mem.Object("docs/a")
	if r := hn.patch("docs/a", `{"cache_control":"no-cache"}`); r.Status != 200 {
		t.Fatalf("patch = %d %s", r.Status, r.Body)
	}
	_, after, _ := hn.mem.Object("docs/a")
	if len(after) != len(before) {
		t.Errorf("metadata = %v, was %v", after, before)
	}
	for k, v := range before {
		if after[k] != v {
			t.Errorf("metadata %s = %q, was %q", k, after[k], v)
		}
	}
}

func TestPatchValidation(t *testing.T) {
	hn := newHarness(t)
	hn.put("docs/a", "x")
	cases := []struct {
		name, ctype, body string
		status            int
		code              string
	}{
		{"empty object", "application/json", `{}`, 400, "invalid_request"},
		{"bad content type", "application/json", `{"content_type":"not a type"}`, 400, "invalid_request"},
		{"control character", "application/json", `{"cache_control":"a\nb"}`, 400, "invalid_request"},
		{"bad expires", "application/json", `{"expires":"tomorrow"}`, 400, "invalid_request"},
		{"unknown member", "application/json", `{"x":1}`, 400, "invalid_request"},
		{"wrong type", "application/json", `{"cache_control":1}`, 400, "invalid_request"},
		{"too long value", "application/json", `{"cache_control":"` + strings.Repeat("a", 1025) + `"}`, 400, "invalid_request"},
		{"text body", "text/plain", `{"cache_control":"x"}`, 415, "unsupported_media_type"},
		{"over 16 KiB", "application/json", `{"cache_control":"` + strings.Repeat("a", 16<<10) + `"}`, 413, "payload_too_large"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hn.audit.Reset()
			before := hn.headers("docs/a")
			hn.wantProblem(hn.patch("docs/a", tc.body, "Content-Type", tc.ctype), tc.status, tc.code)
			if hn.headers("docs/a") != before {
				t.Error("a refused patch changed the object")
			}
			hn.onlyAudit(0)
		})
	}
}

func TestPatchMissing404(t *testing.T) {
	hn := newHarness(t)
	hn.audit.Reset()
	hn.wantProblem(hn.patch("docs/none", `{"cache_control":"x"}`), 404, "not_found")
	hn.onlyAudit(0)
}

// idOf returns the rumbufs-id of a stored object.
func (hn *harness) idOf(k string) string {
	hn.t.Helper()
	_, meta, _ := hn.mem.Object(k)
	return backend.DecodeMeta(meta).ID
}

// wantPatchErrorLine checks the one audit line of a refused PATCH: an error
// of object.write that names the object by its rumbufs-id.
func (hn *harness) wantPatchErrorLine(id, reason string) {
	hn.t.Helper()
	l := hn.onlyAudit(1)[0]
	if id == "" || l["event"] != audit.EventObjectWrite || l["outcome"] != "error" || l["reason"] != reason || l["object_id"] != id {
		hn.t.Errorf("audit = %v, want object_id %q", l, id)
	}
}

func TestPatchBackendFailure503(t *testing.T) {
	hn := newHarness(t)
	hn.put("docs/a", "x")
	hn.mem.Fail("Copy", &backend.Error{Op: "Copy", Kind: backend.ErrUnavailable})
	id := hn.idOf("docs/a")
	hn.audit.Reset()
	hn.wantProblem(hn.patch("docs/a", `{"cache_control":"x"}`), 503, "backend_unavailable")
	hn.wantPatchErrorLine(id, "backend_unavailable")
}

func TestPatchConflict409(t *testing.T) {
	hn := newHarness(t)
	hn.put("docs/a", "x")
	id := hn.idOf("docs/a")
	hn.mem.IgnoreCopyIfMatch(true)
	hn.deps.Stores["files"] = changingSource{hn.mem}
	hn.h = New(hn.deps)
	hn.audit.Reset()
	hn.wantProblem(hn.patch("docs/a", `{"cache_control":"x"}`), 409, "copy_conflict")
	hn.wantPatchErrorLine(id, "copy_conflict")
}

func TestPatchCapability501(t *testing.T) {
	for name, caps := range map[string]backend.Capabilities{
		"no copy":                      {},
		"a copy that keeps the header": {ServerSideCopy: true},
	} {
		t.Run(name, func(t *testing.T) {
			hn := newHarness(t)
			hn.deps.Stores["files"] = memfake.NewWithCaps(caps)
			hn.h = New(hn.deps)
			hn.audit.Reset()
			hn.wantProblem(hn.patch("docs/a", `{"cache_control":"x"}`), 501, "capability_not_supported")
			l := hn.onlyAudit(1)[0]
			if l["event"] != audit.EventObjectWrite || l["outcome"] != "error" || l["reason"] != "capability_not_supported" {
				t.Errorf("audit = %v", l)
			}
		})
	}
}

func TestPatchOverLimit501(t *testing.T) {
	hn := newHarness(t)
	hn.limits.MaxSingleCopy = 3
	hn.rebuild()
	hn.put("docs/a", "hello")
	id := hn.idOf("docs/a")
	hn.audit.Reset()
	hn.wantProblem(hn.patch("docs/a", `{"cache_control":"x"}`), 501, "requires_index")
	hn.wantPatchErrorLine(id, "requires_index")
}
