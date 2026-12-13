package httpapi

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/oluwatobiiloba/rumbu/internal/access"
	"github.com/oluwatobiiloba/rumbu/internal/audit"
	"github.com/oluwatobiiloba/rumbu/internal/auth"
	"github.com/oluwatobiiloba/rumbu/internal/backend"
	"github.com/oluwatobiiloba/rumbu/internal/backend/memfake"
)

// setRules gives the "files" store a policy with rules and rebuilds the server.
func (hn *harness) setRules(rules ...access.Rule) {
	hn.t.Helper()
	p, _, err := access.NewPolicy(access.DefaultAuto, rules)
	if err != nil {
		hn.t.Fatal(err)
	}
	hn.policies = map[string]*access.Policy{"files": p}
	hn.rebuild()
}

func visPtr(v backend.Visibility) *backend.Visibility { return &v }

func (hn *harness) writeKey(extra ...auth.Scope) string {
	hn.t.Helper()
	return hn.addKey(append([]auth.Scope{auth.ObjectsWrite}, extra...))
}

// wantDeny checks that the only audit line is a policy.deny with reason.
func (hn *harness) wantDeny(reason string) map[string]any {
	hn.t.Helper()
	l := hn.onlyAudit(1)[0]
	if l["event"] != audit.EventPolicyDeny || l["outcome"] != "deny" || l["reason"] != reason {
		hn.t.Fatalf("audit = %v, want policy.deny %s", l, reason)
	}
	return l
}

func (hn *harness) wantNoCalls(before int) {
	hn.t.Helper()
	if got := hn.mem.Calls()[before:]; len(got) != 0 {
		hn.t.Errorf("backend calls = %v", got)
	}
}

func TestPutPublicNeedsAccessWrite(t *testing.T) {
	hn := newHarness(t)
	authz := hn.writeKey()
	hn.audit.Reset()
	before := len(hn.mem.Calls())
	r := hn.put("a", "x", "Authorization", authz, "Rumbu-Visibility", "public")
	hn.wantProblem(r, 403, "scope_missing")
	if !strings.Contains(string(r.Body), "The API key lacks the access:write scope.") {
		t.Errorf("body = %s", r.Body)
	}
	hn.wantNoCalls(before)
	l := hn.wantDeny("scope_missing")
	if _, has := l["class"]; has {
		t.Errorf("deny line has a class: %v", l)
	}
}

func TestPutPublicWithRuleDefault(t *testing.T) {
	hn := newHarness(t)
	hn.setRules(access.Rule{Match: "public/**", Visibility: visPtr(backend.Public)})
	authz := hn.writeKey()
	for _, hdr := range [][]string{nil, {"Rumbu-Visibility", "public"}} {
		k := "public/a"
		if hdr != nil {
			k = "public/b"
		}
		r := hn.put(k, "x", append([]string{"Authorization", authz}, hdr...)...)
		if r.Status != 201 {
			t.Fatalf("PUT %s = %d %s", k, r.Status, r.Body)
		}
		if _, meta, _ := hn.mem.Object(k); meta["rumbu-visibility"] != "public" {
			t.Errorf("%s meta = %v", k, meta)
		}
	}
}

func TestPutPublicAccessWrite(t *testing.T) {
	hn := newHarness(t)
	authz := hn.writeKey(auth.AccessWrite)
	r := hn.put("a", "x", "Authorization", authz, "Rumbu-Visibility", "public")
	if r.Status != 201 {
		t.Fatalf("PUT = %d %s", r.Status, r.Body)
	}
	_, meta, _ := hn.mem.Object("a")
	if meta["rumbu-visibility"] != "public" || meta["rumbu-classification"] != "" {
		t.Errorf("meta = %v", meta)
	}
}

func TestPutPublicPIICallerKey(t *testing.T) {
	hn := newHarness(t)
	authz := hn.writeKey(auth.AccessWrite)
	hn.audit.Reset()
	r := hn.put("a", "x", "Authorization", authz, "Rumbu-Visibility", "public", "Rumbu-Classification", "pii")
	hn.wantProblem(r, 409, "public_pii_needs_opaque_key")
	hn.wantDeny("public_pii_needs_opaque_key")
	if _, _, ok := hn.mem.Object("a"); ok {
		t.Error("an object was stored")
	}
}

func TestCreatePublicPIIGenerated(t *testing.T) {
	hn := newHarness(t)
	authz := hn.writeKey(auth.AccessWrite)
	r := hn.create("", "x", "Authorization", authz, "Rumbu-Visibility", "public", "Rumbu-Classification", "pii")
	if r.Status != 201 {
		t.Fatalf("POST = %d %s", r.Status, r.Body)
	}
	var info struct {
		Key string `json:"key"`
	}
	if err := json.Unmarshal(r.Body, &info); err != nil {
		t.Fatal(err)
	}
	_, meta, ok := hn.mem.Object(info.Key)
	if !ok || meta["rumbu-visibility"] != "public" || meta["rumbu-classification"] != "pii" || meta["rumbu-key"] != "generated" {
		t.Errorf("meta = %v (stored %v)", meta, ok)
	}
}

func TestCreateRuleLimitsBeforeBackend(t *testing.T) {
	hn := newHarness(t)
	hn.setRules(access.Rule{Match: "**", AllowedTypes: []string{"image/png"}})
	hn.audit.Reset()
	before := len(hn.mem.Calls())
	body, ct := formBody(t, formPart{name: "file", filename: "a.txt", ctype: "text/plain", value: "x"})
	hn.wantProblem(hn.create("", body, "Content-Type", ct), 415, "unsupported_media_type")
	hn.wantNoCalls(before)
	hn.wantDeny("unsupported_media_type")
}

func TestPutSensitivePublic(t *testing.T) {
	hn := newHarness(t)
	authz := hn.writeKey(auth.AccessWrite)
	hn.audit.Reset()
	r := hn.put("a", "x", "Authorization", authz, "Rumbu-Visibility", "public", "Rumbu-Classification", "sensitive")
	hn.wantProblem(r, 409, "sensitive_cannot_be_public")
	hn.wantDeny("sensitive_cannot_be_public")
}

func TestPutAboveCeiling(t *testing.T) {
	hn := newHarness(t)
	hn.setRules(access.Rule{Match: "**", MaxVisibility: visPtr(backend.Private)})
	authz := hn.writeKey(auth.AccessWrite)
	hn.audit.Reset()
	before := len(hn.mem.Calls())
	hn.wantProblem(hn.put("a", "x", "Authorization", authz, "Rumbu-Visibility", "public"), 409, "visibility_above_ceiling")
	hn.wantNoCalls(before)
	hn.wantDeny("visibility_above_ceiling")
}

// chunkedPut sends a PUT whose length is unknown to the server.
func (hn *harness) chunkedPut(k string, body []byte, hdr ...string) resp {
	hn.t.Helper()
	r := httptest.NewRequest(http.MethodPut, objBase+k, struct{ io.Reader }{bytes.NewReader(body)})
	r.RemoteAddr = "192.0.2.10:4000"
	r.Header.Set("Authorization", hn.bearer())
	for i := 0; i+1 < len(hdr); i += 2 {
		r.Header.Set(hdr[i], hdr[i+1])
	}
	if r.ContentLength != -1 {
		hn.t.Fatalf("ContentLength = %d", r.ContentLength)
	}
	rec := serveReq(hn.h, r)
	out := resp{rec.Code, rec.Header(), rec.Body.Bytes()}
	checkContract(hn.t, httptest.NewRequest(http.MethodPut, objBase+k, nil), &http.Response{StatusCode: out.Status, Header: out.Header, Body: http.NoBody}, out.Body) //nolint:bodyclose // http.NoBody.
	return out
}

func TestPutRuleMaxBytes(t *testing.T) {
	hn := newHarness(t)
	hn.setRules(access.Rule{Match: "**", MaxBytes: 6 << 20})
	hn.audit.Reset()
	before := len(hn.mem.Calls())
	hn.wantProblem(hn.put("a", string(bytes.Repeat([]byte("a"), 6<<20+1))), 413, "payload_too_large")
	hn.wantNoCalls(before)
	hn.wantDeny("payload_too_large")

	hn.audit.Reset()
	hn.wantProblem(hn.chunkedPut("b", bytes.Repeat([]byte("a"), 12<<20)), 413, "payload_too_large")
	if _, _, ok := hn.mem.Object("b"); ok {
		t.Error("an object was stored")
	}
	if n := hn.mem.OpenUploads(); n != 0 {
		t.Errorf("open uploads = %d", n)
	}
	hn.wantDeny("payload_too_large")
}

func TestPutRuleAllowedTypes(t *testing.T) {
	hn := newHarness(t)
	hn.setRules(access.Rule{Match: "**", AllowedTypes: []string{"image/png"}})
	hn.audit.Reset()
	before := len(hn.mem.Calls())
	hn.wantProblem(hn.put("a", "x", "Content-Type", "text/plain"), 415, "unsupported_media_type")
	hn.wantNoCalls(before)
	hn.wantDeny("unsupported_media_type")
	if r := hn.put("a", "x", "Content-Type", "image/png"); r.Status != 201 {
		t.Errorf("an allowed type answered %d %s", r.Status, r.Body)
	}
}

func TestPutClientMetaIgnored(t *testing.T) {
	hn := newHarness(t)
	r := hn.put("a", "x", "X-Amz-Meta-Rumbu-Visibility", "public", "X-Amz-Meta-Rumbu-Classification", "none")
	if r.Status != 201 {
		t.Fatalf("PUT = %d %s", r.Status, r.Body)
	}
	_, meta, _ := hn.mem.Object("a")
	if meta["rumbu-visibility"] != "private" || meta["rumbu-classification"] != "" {
		t.Errorf("meta = %v", meta)
	}
}

func TestGetHeadersUseRules(t *testing.T) {
	hn := newHarness(t)
	if r := hn.put("kyc/a", "x", "Content-Type", "image/png", "Rumbu-Classification", "none"); r.Status != 201 {
		t.Fatalf("PUT = %d %s", r.Status, r.Body)
	}
	if d := hn.obj(http.MethodGet, objBase+"kyc/a", nil).Header.Get("Content-Disposition"); !strings.HasPrefix(d, "inline") {
		t.Fatalf("before the rule: disposition = %q", d)
	}
	hn.setRules(access.Rule{Match: "kyc/**", Class: backend.ClassSensitive})
	hn.audit.Reset()
	r := hn.obj(http.MethodGet, objBase+"kyc/a", nil)
	if d := r.Header.Get("Content-Disposition"); !strings.HasPrefix(d, "attachment") {
		t.Errorf("disposition = %q", d)
	}
	l := hn.onlyAudit(1)[0]
	if l["event"] != audit.EventObjectRead || l["class"] != "sensitive" {
		t.Errorf("audit = %v", l)
	}
}

func TestCopyNeedsReplaceMetadata(t *testing.T) {
	hn := newHarness(t)
	hn.put("docs/a", "x")
	hn.deps.Stores["files"] = memfake.NewWithCaps(backend.Capabilities{ServerSideCopy: true})
	hn.h = New(hn.deps)
	hn.wantProblem(hn.copyReq("copy", "docs/a", "docs/b"), 501, "capability_not_supported")
	hn.wantProblem(hn.copyReq("move", "docs/a", "docs/b"), 501, "capability_not_supported")
}

func TestCopyCarriesRuleClass(t *testing.T) {
	hn := newHarness(t)
	hn.mem.PutRaw("kyc/a", []byte("x"), nil)
	hn.setRules(access.Rule{Match: "kyc/**", Class: backend.ClassSensitive})
	if r := hn.copyReq("copy", "kyc/a", "public/a"); r.Status != 201 {
		t.Fatalf("copy = %d %s", r.Status, r.Body)
	}
	if _, meta, _ := hn.mem.Object("public/a"); meta["rumbu-classification"] != "sensitive" {
		t.Errorf("meta = %v", meta)
	}
}

func TestCopyRuleLimits(t *testing.T) {
	hn := newHarness(t)
	hn.put("a", "hello")
	hn.setRules(access.Rule{Match: "small/**", MaxBytes: 2})
	hn.audit.Reset()
	hn.wantProblem(hn.copyReq("copy", "a", "small/b"), 413, "payload_too_large")
	if _, _, ok := hn.mem.Object("small/b"); ok {
		t.Error("the destination was written")
	}
	var deny map[string]any
	for _, l := range hn.auditLines() {
		if l["event"] == audit.EventPolicyDeny {
			deny = l
		}
	}
	if deny == nil || deny["reason"] != "payload_too_large" {
		t.Errorf("audit = %s", hn.audit.String())
	}
}

func TestPatchContentTypeNotAllowed(t *testing.T) {
	hn := newHarness(t)
	hn.put("docs/a", "x", "Content-Type", "image/png")
	hn.setRules(access.Rule{Match: "docs/**", AllowedTypes: []string{"image/png"}})
	hn.audit.Reset()
	hn.wantProblem(hn.patch("docs/a", `{"content_type":"text/plain"}`), 415, "unsupported_media_type")
	hn.wantDeny("unsupported_media_type")
}

func TestPatchClearContentTypeChecked(t *testing.T) {
	hn := newHarness(t)
	hn.put("docs/a", "x", "Content-Type", "image/png")
	hn.setRules(access.Rule{Match: "docs/**", AllowedTypes: []string{"image/png"}})
	hn.audit.Reset()
	hn.wantProblem(hn.patch("docs/a", `{"content_type":null}`), 415, "unsupported_media_type")
	hn.wantDeny("unsupported_media_type")
	if got := hn.headers("docs/a").ContentType; got != "image/png" {
		t.Errorf("content type = %q, want it untouched", got)
	}
}

func TestPutRuleMaxBytesAbortsOpenMultipart(t *testing.T) {
	hn := newHarness(t)
	hn.setRules(access.Rule{Match: "**", MaxBytes: 10 << 20})
	hn.audit.Reset()
	before := len(hn.mem.Calls())
	hn.wantProblem(hn.chunkedPut("c", bytes.Repeat([]byte("a"), 14<<20)), 413, "payload_too_large")
	var created, aborted bool
	for _, c := range hn.mem.Calls()[before:] {
		created = created || c == "CreateMultipart"
		aborted = aborted || c == "AbortMultipart"
	}
	if !created || !aborted {
		t.Errorf("calls = %v, want a multipart opened and aborted", hn.mem.Calls()[before:])
	}
	if _, _, ok := hn.mem.Object("c"); ok {
		t.Error("an object was stored")
	}
	if n := hn.mem.OpenUploads(); n != 0 {
		t.Errorf("open uploads = %d", n)
	}
	hn.wantDeny("payload_too_large")
}
