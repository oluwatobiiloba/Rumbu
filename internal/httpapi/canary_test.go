package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/oluwatobiiloba/rumbufs/internal/access"
	"github.com/oluwatobiiloba/rumbufs/internal/auth"
	"github.com/oluwatobiiloba/rumbufs/internal/backend"
	"github.com/oluwatobiiloba/rumbufs/internal/key"
)

const canary = "canary-7f3a9c2e"

// canaryMail is the key of the brief: a file name that holds an address.
const (
	canaryMailKey = "kyc/canary-7f3a@example.com.pdf"
	canaryMail    = "canary-7f3a"
)

func mustKey(t testing.TB, s string) key.Key {
	t.Helper()
	k, err := key.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// TestCanaryNeverEscapes sends a key that carries a canary through every
// handler path and fails if the canary appears in a log or audit line, a
// response header, a response body (apart from the PUT 201 key member) or
// the metrics.
func TestCanaryNeverEscapes(t *testing.T) {
	hn := newHarness(t)
	docs := hn.addKey([]auth.Scope{auth.ObjectsRead, auth.ObjectsWrite}, "docs/")
	var seen []resp
	do := func(method, target string, body []byte, hdr ...string) resp {
		r := hn.obj(method, target, body, hdr...)
		seen = append(seen, r)
		return r
	}
	for _, k := range []string{"kyc/" + canary + ".pdf", "kyc%2F" + canary + ".pdf"} {
		target := objBase + k
		do(http.MethodGet, target, nil) // 404
		put := do(http.MethodPut, target, []byte("x"))
		if put.Status != 201 {
			t.Fatalf("PUT = %d %s", put.Status, put.Body)
		}
		seen = seen[:len(seen)-1] // the 201 body carries the key by design
		for _, h := range put.Header {
			if strings.Contains(strings.Join(h, ","), canary) {
				t.Errorf("PUT header carries the canary: %v", put.Header)
			}
		}
		do(http.MethodGet, target, nil)
		do(http.MethodHead, target, nil)
		do(http.MethodGet, target, nil, "If-Match", `"nope"`)                                   // 412
		do(http.MethodPut, target, []byte("x"), "Authorization", docs)                          // 403 prefix
		do(http.MethodPut, target, []byte("x"), "Rumbufs-Visibility", "public")                 // 409
		do(http.MethodGet, "/v1/stores/nostore/objects/kyc/"+canary, nil)                       // 404 store
		hn.mem.Fail("Get", &backend.Error{Op: "Get", Kind: backend.ErrUnavailable, Cause: "x"}) // 503
		do(http.MethodGet, target, nil)
		hn.mem.Fail("Get", nil)
		do(http.MethodDelete, target, nil)
	}
	for i, r := range seen {
		if strings.Contains(string(r.Body), canary) {
			t.Errorf("response %d body carries the canary: %s", i, r.Body)
		}
		for n, v := range r.Header {
			if strings.Contains(strings.Join(v, ","), canary) {
				t.Errorf("response %d header %s carries the canary", i, n)
			}
		}
	}
	for name, s := range map[string]string{"log": hn.logs.String(), "audit": hn.audit.String()} {
		if strings.Contains(s, canary) {
			t.Errorf("%s carries the canary", name)
		}
		if s == "" {
			t.Errorf("%s is empty: the test saw nothing", name)
		}
	}
	_, mb := hn.serve(http.MethodGet, "/metrics", "", "192.0.2.10:4000")
	if strings.Contains(string(mb), canary) {
		t.Error("metrics carry the canary")
	}
}

// TestCanaryMailKeyNeverEscapes sends kyc/canary-7f3a@example.com.pdf through
// the write, read, access, listing and public routes.
func TestCanaryMailKeyNeverEscapes(t *testing.T) {
	hn := newHarness(t)
	hn.public.NegativeTTL = 0 // every public 404 must reach the backend path
	hn.setRules(access.Rule{Match: "kyc/**", Class: backend.ClassPII})
	authz := hn.publicKey()
	var seen []resp
	do := func(method, target string, body []byte, hdr ...string) resp {
		before := len(hn.mem.Calls())
		r := hn.obj(method, target, body, hdr...)
		seen = append(seen, r)
		if strings.HasPrefix(target, pubBase) && r.Status == 404 && len(hn.mem.Calls()) == before {
			t.Errorf("public %s %v answered 404 without reaching the backend", method, hdr)
		}
		return r
	}
	target := objBase + canaryMailKey
	do(http.MethodGet, pubBase+canaryMailKey, nil, "Authorization", "-") // public 404, missing
	if r := hn.obj(http.MethodPut, target, []byte("x"), "Authorization", authz, "Rumbufs-Visibility", "public"); r.Status != 409 {
		t.Fatalf("public PUT = %d %s", r.Status, r.Body) // refused: a pii name needs an opaque key.
	} else {
		seen = append(seen, r)
	}
	if r := hn.obj(http.MethodPut, target, []byte("0123456789"), "Authorization", authz); r.Status != 201 {
		t.Fatalf("PUT = %d %s", r.Status, r.Body)
	}
	do(http.MethodGet, target, nil, "Range", "bytes=0-3")
	do(http.MethodGet, pubBase+canaryMailKey, nil, "Authorization", "-")                                      // private: 404
	do(http.MethodGet, pubBase+canaryMailKey, nil, "Authorization", "-", "Range", "bytes=0-3")                // 404
	do(http.MethodGet, pubBase+canaryMailKey, nil, "Authorization", "-", "If-None-Match", `"a"`)              // 404
	do(http.MethodGet, accessBase+canaryMailKey, nil, "Authorization", authz)                                 // access GET
	do(http.MethodPatch, accessBase+canaryMailKey, []byte(`{"visibility":"public"}`), "Authorization", authz, // 409
		"Content-Type", "application/json")
	do(http.MethodPatch, accessBase+canaryMailKey, []byte(`{"classification":"internal"}`), "Authorization", authz,
		"Content-Type", "application/json")
	do(http.MethodGet, "/v1/stores/files/objects?prefix=kyc/&include=access", nil, "Authorization", authz)
	seen = seen[:len(seen)-1] // a listing names its keys by design.

	// A flip under a generated key serves publicly.
	cr := do(http.MethodPost, "/v1/stores/files/objects?prefix=kyc/", []byte("hello"), "Authorization", authz,
		"Rumbufs-Visibility", "public", "Content-Type", "text/plain")
	if cr.Status != 201 {
		t.Fatalf("create = %d %s", cr.Status, cr.Body)
	}
	seen = seen[:len(seen)-1] // the 201 body names the generated key by design.
	var made struct {
		Key string `json:"key"`
	}
	if err := json.Unmarshal(cr.Body, &made); err != nil || made.Key == "" {
		t.Fatalf("create body %s", cr.Body)
	}
	if r := hn.obj(http.MethodGet, pubBase+made.Key, nil, "Authorization", "-"); r.Status != 200 || string(r.Body) != "hello" {
		t.Fatalf("public GET of the generated key = %d %s", r.Status, r.Body)
	}

	for i, r := range seen {
		if strings.Contains(string(r.Body), canaryMail) {
			t.Errorf("response %d body carries the canary: %s", i, r.Body)
		}
		for n, v := range r.Header {
			if strings.Contains(strings.Join(v, ","), canaryMail) {
				t.Errorf("response %d header %s carries the canary", i, n)
			}
		}
	}
	for name, s := range map[string]string{"log": hn.logs.String(), "audit": hn.audit.String()} {
		if strings.Contains(s, canaryMail) || strings.Contains(s, "example.com") {
			t.Errorf("%s carries the canary", name)
		}
		if s == "" {
			t.Errorf("%s is empty: the test saw nothing", name)
		}
	}
	_, mb := hn.serve(http.MethodGet, "/metrics", "", "192.0.2.10:4000")
	if strings.Contains(string(mb), canaryMail) {
		t.Error("metrics carry the canary")
	}
}

type panicBackend struct{ backend.Backend }

func (panicBackend) Get(context.Context, key.Key, backend.GetOptions) (*backend.Object, error) {
	panic("value with " + canary)
}

// TestRecovererLogsOnlyPanicType: a panic value or stack can carry a key or a
// body fragment, so the log gets the type of the value and nothing else.
func TestRecovererLogsOnlyPanicType(t *testing.T) {
	hn := newHarness(t)
	hn.deps.Stores = map[string]backend.Backend{"files": panicBackend{hn.mem}}
	hn.h = New(hn.deps)
	hn.logs.Reset()
	rep, body := hn.serve(http.MethodGet, objBase+"kyc/"+canary, hn.bearer(), "192.0.2.10:4000")
	if rep.StatusCode != 500 || !strings.Contains(string(body), `"code":"internal"`) {
		t.Fatalf("got %d %s", rep.StatusCode, body)
	}
	logs := hn.logs.String()
	if strings.Contains(logs, canary) || strings.Contains(logs, "goroutine") || strings.Contains(logs, `"stack"`) {
		t.Errorf("panic log carries the value or the stack: %s", logs)
	}
	if !strings.Contains(logs, `"panic_type":"string"`) {
		t.Errorf("panic log lacks the type: %s", logs)
	}
}
