package httpapi

import (
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/oluwatobiiloba/rumbufs/internal/access"
	"github.com/oluwatobiiloba/rumbufs/internal/audit"
	"github.com/oluwatobiiloba/rumbufs/internal/auth"
	"github.com/oluwatobiiloba/rumbufs/internal/backend"
	"github.com/oluwatobiiloba/rumbufs/internal/key"
)

func (hn *harness) onlyAudit(want int) []map[string]any {
	hn.t.Helper()
	l := hn.auditLines()
	if len(l) != want {
		hn.t.Fatalf("audit lines = %d, want %d: %s", len(l), want, hn.audit.String())
	}
	return l
}

func TestAudit(t *testing.T) {
	hn := newHarness(t)
	k := mustKey(t, "docs/a.txt")
	wantHMAC := key.Ref{Store: "files", Key: k}.HMAC()

	hn.audit.Reset()
	hn.put("docs/a.txt", "x")
	w := hn.onlyAudit(1)[0]
	if w["event"] != audit.EventObjectWrite || w["outcome"] != "allow" || w["class"] != "pii" || w["visibility"] != "private" ||
		w["key_hmac"] != wantHMAC || w["store"] != "files" {
		t.Errorf("write record = %v", w)
	}
	if id, err := uuid.Parse(w["object_id"].(string)); err != nil || id.Version() != 7 {
		t.Errorf("object_id = %v", w["object_id"])
	}
	actor := w["actor"].(map[string]any)
	if actor["type"] != "api_key" || actor["id"] == "" || actor["id"] == nil {
		t.Errorf("actor = %v", actor)
	}
	if w["request_id"] == "" || w["client_ip"] == "" {
		t.Errorf("record = %v", w)
	}

	hn.audit.Reset()
	hn.obj(http.MethodGet, objBase+"docs/a.txt", nil)
	r := hn.onlyAudit(1)[0]
	if r["event"] != audit.EventObjectRead || r["outcome"] != "allow" || r["class"] != "pii" || r["object_id"] != w["object_id"] {
		t.Errorf("read record = %v", r)
	}

	hn.audit.Reset()
	hn.obj(http.MethodHead, objBase+"docs/a.txt", nil)
	hn.obj(http.MethodGet, objBase+"missing", nil)
	hn.obj(http.MethodGet, objBase+"..", nil)
	hn.put("docs/a.txt", "x", "Rumbufs-Visibility", "pubic")
	hn.onlyAudit(0)

	hn.obj(http.MethodDelete, objBase+"docs/a.txt", nil)
	d := hn.onlyAudit(1)[0]
	if d["event"] != audit.EventObjectDelete || d["outcome"] != "allow" || d["key_hmac"] != wantHMAC || d["object_id"] != w["object_id"] {
		t.Errorf("delete record = %v", d)
	}

	hn.audit.Reset()
	hn.obj(http.MethodGet, objBase+"a", nil, "Authorization", "Bearer garbage")
	f := hn.onlyAudit(1)[0]
	if f["event"] != audit.EventAuthFail || f["outcome"] != "deny" || f["reason"] != "unauthenticated" {
		t.Errorf("auth.fail = %v", f)
	}
	if a := f["actor"].(map[string]any); a["id"] != nil {
		t.Errorf("malformed key carries an actor id: %v", a)
	}
	hn.audit.Reset()
	hn.obj(http.MethodGet, objBase+"a", nil, "Authorization", "Bearer rmb_"+strings.Repeat("a", 12)+"_"+strings.Repeat("b", 52))
	f = hn.onlyAudit(1)[0]
	if a := f["actor"].(map[string]any); a["id"] != strings.Repeat("a", 12) {
		t.Errorf("unknown id actor = %v", a)
	}
}

func TestAuditPolicyDeny(t *testing.T) {
	hn := newHarness(t)
	readOnly := hn.addKey([]auth.Scope{auth.ObjectsRead})
	docs := hn.addKey([]auth.Scope{auth.ObjectsRead, auth.ObjectsWrite}, "docs/")
	cases := []struct {
		name, reason string
		do           func()
	}{
		{"scope", "scope_missing", func() { hn.put("a", "x", "Authorization", readOnly) }},
		{"reserved", "reserved_prefix", func() { hn.put(".rumbufs/x", "x") }},
		{"prefix", "prefix_not_allowed", func() { hn.put("other", "x", "Authorization", docs) }},
		{"access scope", "scope_missing", func() { hn.put("a", "x", "Rumbufs-Visibility", "public") }},
		{"ceiling", "visibility_above_ceiling", func() {
			hn.setRules(access.Rule{Match: "**", MaxVisibility: visPtr(backend.Private)})
			hn.put("a", "x", "Authorization", hn.writeKey(auth.AccessWrite), "Rumbufs-Visibility", "public")
		}},
		{"lowered", "class_cannot_be_lowered", func() {
			hn.put("c", "x", "Rumbufs-Classification", "sensitive")
			hn.audit.Reset()
			hn.put("c", "x", "Rumbufs-Classification", "none")
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			hn.audit.Reset()
			c.do()
			l := hn.onlyAudit(1)[0]
			if l["event"] != audit.EventPolicyDeny || l["outcome"] != "deny" || l["reason"] != c.reason {
				t.Errorf("record = %v", l)
			}
		})
	}
}

func TestAuditBackendErrors(t *testing.T) {
	hn := newHarness(t)
	hn.put("a", "x")
	hn.mem.Fail("Get", &backend.Error{Op: "Get", Kind: backend.ErrUnavailable})
	hn.audit.Reset()
	hn.obj(http.MethodGet, objBase+"a", nil)
	l := hn.onlyAudit(1)[0]
	if l["event"] != audit.EventObjectRead || l["outcome"] != "error" || l["reason"] != "backend_unavailable" {
		t.Errorf("record = %v", l)
	}
	hn.mem.Fail("Get", nil)
	hn.mem.Fail("Head", &backend.Error{Op: "Head", Kind: backend.ErrBackend})
	hn.audit.Reset()
	hn.put("b", "x")
	l = hn.onlyAudit(1)[0]
	if l["event"] != audit.EventObjectWrite || l["outcome"] != "error" || l["reason"] != "internal" {
		t.Errorf("record = %v", l)
	}
}

func TestAccessLogLine(t *testing.T) {
	hn := newHarness(t)
	hn.logs.Reset()
	hn.put("kyc/canary-7f3a9c2e.pdf", "x")
	lines := strings.Split(strings.TrimSpace(hn.logs.String()), "\n")
	var reqLines int
	for _, ln := range lines {
		if strings.Contains(ln, `"msg":"request"`) {
			reqLines++
			if !strings.Contains(ln, `"route":"/v1/stores/{store}/objects/*"`) || !strings.Contains(ln, `"key":"hmac:`) {
				t.Errorf("line = %s", ln)
			}
		}
	}
	if reqLines != 1 || len(lines) != 1 {
		t.Errorf("%d request lines in %d: %s", reqLines, len(lines), hn.logs.String())
	}
	if strings.Contains(hn.logs.String(), "canary") {
		t.Error("the log carries the key")
	}
}

func TestHeadBackendFailureNotAudited(t *testing.T) {
	hn := newHarness(t)
	hn.put("docs/a.txt", "x")
	hn.mem.Fail("Head", &backend.Error{Op: "Head", Kind: backend.ErrUnavailable, Cause: "timeout"})
	hn.audit.Reset()
	if r := hn.obj(http.MethodHead, objBase+"docs/a.txt", nil); r.Status != 503 {
		t.Fatalf("HEAD = %d", r.Status)
	}
	hn.onlyAudit(0)
}

func TestPutWriteConflict409(t *testing.T) {
	hn := newHarness(t)
	hn.put("a", "first")
	// The store refuses the conditional write; the HEAD that follows shows an
	// object this write did not stamp.
	hn.mem.Fail("Put", &backend.Error{Op: "Put", Kind: backend.ErrPreconditionFailed})
	hn.audit.Reset()
	hn.wantProblem(hn.put("a", "second"), 409, "write_conflict")
	l := hn.onlyAudit(1)[0]
	if l["event"] != audit.EventObjectWrite || l["outcome"] != "error" || l["reason"] != "write_conflict" {
		t.Errorf("record = %v", l)
	}
	if got, _, _ := hn.mem.Object("a"); string(got) != "first" {
		t.Errorf("object = %q, want the first", got)
	}
}
