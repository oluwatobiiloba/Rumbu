package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/google/uuid"

	"github.com/oluwatobiiloba/rumbufs/internal/access"
	"github.com/oluwatobiiloba/rumbufs/internal/audit"
	"github.com/oluwatobiiloba/rumbufs/internal/auth"
	"github.com/oluwatobiiloba/rumbufs/internal/backend"
	"github.com/oluwatobiiloba/rumbufs/internal/key"
	"github.com/oluwatobiiloba/rumbufs/internal/ratelimit"
	"github.com/oluwatobiiloba/rumbufs/internal/token"
)

const (
	mintUploadPath = "/v1/stores/files/upload-tokens"
	pngBytes       = "\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR and the rest"
)

func (hn *harness) mintUpload(body string, hdr ...string) resp {
	hn.t.Helper()
	return hn.obj(http.MethodPost, mintUploadPath, []byte(body), append([]string{"Content-Type", "application/json"}, hdr...)...)
}

// intakeURL mints an intake token for prefix and returns its upload path.
// members are extra JSON members, such as `"max_bytes":10`.
func (hn *harness) intakeURL(prefix string, members ...string) string {
	hn.t.Helper()
	r := hn.mintUpload("{" + strings.Join(append([]string{fmt.Sprintf(`"prefix":%q`, prefix)}, members...), ",") + "}")
	if r.Status != 200 {
		hn.t.Fatalf("mint = %d %s", r.Status, r.Body)
	}
	var out struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(r.Body, &out); err != nil {
		hn.t.Fatal(err)
	}
	return "/v1/u/" + out.Token
}

func (hn *harness) claims(u string) token.Upload {
	hn.t.Helper()
	c, err := hn.tokens.Ring.VerifyUpload(strings.TrimPrefix(u, "/v1/u/"))
	if err != nil {
		hn.t.Fatal(err)
	}
	return c
}

// intake uploads with no API key.
func (hn *harness) intake(u, body string, hdr ...string) resp {
	hn.t.Helper()
	return hn.obj(http.MethodPost, u, []byte(body), append([]string{"Authorization", "-"}, hdr...)...)
}

// keysUnder lists the stored keys under a prefix.
func (hn *harness) keysUnder(prefix string) []string {
	hn.t.Helper()
	l, err := hn.mem.List(context.Background(), backend.ListOptions{Prefix: mustPrefix(hn.t, prefix)})
	if err != nil {
		hn.t.Fatal(err)
	}
	var out []string
	for _, o := range l.Objects {
		out = append(out, o.Key)
	}
	return out
}

func (hn *harness) wantNothingStored(prefix string) {
	hn.t.Helper()
	if ks := hn.keysUnder(prefix); len(ks) != 0 || hn.mem.OpenUploads() != 0 {
		hn.t.Errorf("stored %d objects, %d open uploads", len(ks), hn.mem.OpenUploads())
	}
}

func actorOf(l map[string]any) (typ, id any) {
	a, _ := l["actor"].(map[string]any)
	return a["type"], a["id"]
}

func TestMintUploadToken(t *testing.T) {
	hn := newHarness(t)
	hn.fixClock()
	before := len(hn.mem.Calls())
	hn.audit.Reset()
	r := hn.mintUpload(`{"prefix":"kyc/","classification":"sensitive","max_bytes":1000,"types":["image/png","application/*"],"ttl_seconds":60,"bound_meta":"case 7"}`)
	if r.Status != 200 || r.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("mint = %d %v %s", r.Status, r.Header, r.Body)
	}
	hn.wantNoCalls(before)
	var out map[string]string
	if err := json.Unmarshal(r.Body, &out); err != nil || len(out) != 2 || out["expires_at"] != "2026-12-22T10:01:00Z" {
		t.Fatalf("body = %s (%v)", r.Body, err)
	}
	c := hn.claims(out["token"])
	id, err := uuid.Parse(c.ID)
	if err != nil || id.Version() != 7 || c.Mode != token.Intake || c.Store != "files" || c.Prefix.Raw() != "kyc/" || c.Class != backend.ClassSensitive ||
		c.MaxBytes != 1000 || !slices.Equal(c.Types, []string{"image/png", "application/*"}) || c.BoundMeta != "case 7" || c.Lifetime() != time.Minute {
		t.Errorf("claims = %+v (%v)", c, err)
	}
	l := hn.onlyAudit(1)[0]
	if typ, _ := actorOf(l); l["event"] != audit.EventTokenMint || l["outcome"] != "allow" || typ != "api_key" || l["store"] != "files" ||
		l["class"] != "sensitive" || l["visibility"] != "private" || l["key_hmac"] != key.Sum("files:kyc/") || l["object_id"] != nil {
		t.Errorf("audit = %v", l)
	}

	// With nothing but a prefix, nothing is claimed that was not asked for.
	c = hn.claims(hn.intakeURL(""))
	if !c.Prefix.IsEmpty() || c.Class != backend.ClassUnset || c.MaxBytes != 0 || c.Types != nil || c.BoundMeta != "" || c.Lifetime() != 15*time.Minute {
		t.Errorf("bare claims = %+v", c)
	}
	if a, b := hn.claims(hn.intakeURL("a/")), hn.claims(hn.intakeURL("a/")); a.ID == b.ID {
		t.Error("two tokens share an ID")
	}
}

func TestMintUploadTokenRefusals(t *testing.T) {
	hn := newHarness(t)
	hn.setRules(
		access.Rule{Match: "kyc/**", Class: backend.ClassPII, MaxBytes: 1000, AllowedTypes: []string{"image/png", "application/*"}},
		access.Rule{Match: "none/**", Class: backend.ClassNone},
	)
	readOnly := hn.addKey([]auth.Scope{auth.ObjectsRead})
	docs := hn.addKey([]auth.Scope{auth.ObjectsWrite}, "docs/")
	// Every generated id starts with 0 today, so the first key would pass.
	narrow := hn.addKey([]auth.Scope{auth.ObjectsWrite}, "docs/0")
	meta := func(n int) string {
		return `{"prefix":"a/","bound_meta":"` + strings.Repeat("é", n/2) + strings.Repeat("x", n%2) + `"}`
	}
	for _, tc := range []struct {
		name, body, authz string
		status            int
		code              string
		deny              bool
	}{
		{"scope", `{"prefix":"a/"}`, readOnly, 403, "scope_missing", true},
		{"outside the key's prefix", `{"prefix":"other/"}`, docs, 403, "prefix_not_allowed", true},
		{"wider than the key's prefix", `{"prefix":""}`, docs, 403, "prefix_not_allowed", true},
		{"start of the key's prefix", `{"prefix":"do"}`, docs, 403, "prefix_not_allowed", true},
		{"wider, though the next key fits", `{"prefix":"docs/"}`, narrow, 403, "prefix_not_allowed", true},
		{"reserved", `{"prefix":".rumbufs/"}`, "", 403, "reserved_prefix", true},
		{"reserved, deeper", `{"prefix":".rumbufs/x/"}`, "", 403, "reserved_prefix", true},
		{"no prefix", `{}`, "", 400, "invalid_request", false},
		{"null prefix", `{"prefix":null}`, "", 400, "invalid_request", false},
		{"bad prefix", `{"prefix":"a/../b/"}`, "", 400, "invalid_key", false},
		{"no room for the id", `{"prefix":"` + strings.Repeat("a", 989) + `"}`, "", 400, "invalid_key", false},
		{"max_uses", `{"prefix":"a/","max_uses":1}`, "", 400, "requires_index", false},
		{"class unknown", `{"prefix":"a/","classification":"secret"}`, "", 400, "invalid_request", false},
		{"class empty", `{"prefix":"a/","classification":""}`, "", 400, "invalid_request", false},
		{"max_bytes zero", `{"prefix":"a/","max_bytes":0}`, "", 400, "invalid_request", false},
		{"ttl zero", `{"prefix":"a/","ttl_seconds":0}`, "", 400, "invalid_request", false},
		{"types empty", `{"prefix":"a/","types":[]}`, "", 400, "invalid_request", false},
		{"type malformed", `{"prefix":"a/","types":["image/png","png"]}`, "", 400, "invalid_request", false},
		{"type upper case", `{"prefix":"a/","types":["Image/PNG"]}`, "", 400, "invalid_request", false},
		{"any type", `{"prefix":"a/","types":["*/*"]}`, "", 400, "invalid_request", false},
		{"bound_meta over", meta(1025), "", 400, "bound_meta_too_large", false},
		{"mode", `{"prefix":"a/","mode":"direct"}`, "", 400, "invalid_request", false},
		{"visibility", `{"prefix":"a/","visibility":"public"}`, "", 400, "invalid_request", false},
		{"key", `{"prefix":"a/","key":"a/b"}`, "", 400, "invalid_request", false},
		{"too large", `{"prefix":"` + strings.Repeat("a", 17<<10) + `"}`, "", 413, "payload_too_large", false},
		{"class below the rules", `{"prefix":"kyc/","classification":"internal"}`, "", 409, "class_cannot_be_lowered", true},
		{"max_bytes above the rules", `{"prefix":"kyc/","max_bytes":1001}`, "", 413, "payload_too_large", true},
		{"type outside the rules", `{"prefix":"kyc/","types":["image/png","image/gif"]}`, "", 415, "unsupported_media_type", true},
		{"wildcard wider than the rules", `{"prefix":"kyc/","types":["image/*"]}`, "", 415, "unsupported_media_type", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hn.t = t
			hn.audit.Reset()
			before := len(hn.mem.Calls())
			var hdr []string
			if tc.authz != "" {
				hdr = []string{"Authorization", tc.authz}
			}
			hn.wantProblem(hn.mintUpload(tc.body, hdr...), tc.status, tc.code)
			hn.wantNoCalls(before)
			if !tc.deny {
				hn.onlyAudit(0)
				return
			}
			var req struct {
				Prefix string `json:"prefix"`
			}
			_ = json.Unmarshal([]byte(tc.body), &req)
			if l := hn.wantDeny(tc.code); tc.code != "scope_missing" && l["key_hmac"] != key.Sum("files:"+req.Prefix) {
				t.Errorf("audit does not name the prefix: %v", l)
			}
		})
	}
	hn.t = t
	for name, body := range map[string]string{
		"bound_meta at the limit":  meta(1024),
		"at the rules' limits":     `{"prefix":"kyc/","classification":"pii","max_bytes":1000,"types":["image/png","application/*","application/pdf"]}`,
		"class above the rules":    `{"prefix":"kyc/","classification":"sensitive"}`,
		"the longest prefix":       `{"prefix":"` + strings.Repeat("a", 988) + `"}`,
		"lowest class, same as it": `{"prefix":"none/","classification":"none"}`,
	} {
		if r := hn.mintUpload(body); r.Status != 200 {
			t.Errorf("%s = %d %s", name, r.Status, r.Body)
		}
	}
	if r := hn.mintUpload(`{"prefix":"docs/in/"}`, "Authorization", docs); r.Status != 200 {
		t.Errorf("inside the key's prefix = %d %s", r.Status, r.Body)
	}
	// Claims that fit one by one but not together are a clear 400.
	types := `"application/x-` + strings.Repeat("a", 7000) + `"`
	hn.wantProblem(hn.mintUpload(`{"prefix":"a/","types":[`+types+`]}`), 400, "invalid_request")
	hn.wantProblem(hn.obj(http.MethodPost, mintUploadPath, []byte(`{"prefix":"a/"}`), "Content-Type", "text/plain"), 415, "unsupported_media_type")
	hn.wantProblem(hn.obj(http.MethodPost, "/v1/stores/nope/upload-tokens", []byte(`{"prefix":"a/"}`), "Content-Type", "application/json"), 404, "not_found")
}

// TestMintUploadTokenLifetime: 15 minutes by default, never above the class
// cap or a rule, and the class is the one the upload will have.
func TestMintUploadTokenLifetime(t *testing.T) {
	hn := newHarness(t)
	hn.setRules(
		access.Rule{Match: "short/**", SignedURLMaxTTL: 2 * time.Minute},
		access.Rule{Match: "s/**", Class: backend.ClassSensitive},
	)
	for _, tc := range []struct {
		prefix, class string
		ttl           int
		want          time.Duration
	}{
		{"a/", "", 0, 15 * time.Minute},
		{"a/", "", 7200, 15 * time.Minute}, // private with no class reads as pii.
		{"a/", "none", 0, 15 * time.Minute},
		{"a/", "none", 7200, 2 * time.Hour},
		{"a/", "sensitive", 0, 5 * time.Minute},
		{"s/", "", 0, 5 * time.Minute},
		{"short/", "none", 7200, 2 * time.Minute},
	} {
		var m []string
		if tc.class != "" {
			m = append(m, fmt.Sprintf(`"classification":%q`, tc.class))
		}
		if tc.ttl != 0 {
			m = append(m, fmt.Sprintf(`"ttl_seconds":%d`, tc.ttl))
		}
		if got := hn.claims(hn.intakeURL(tc.prefix, m...)).Lifetime(); got != tc.want {
			t.Errorf("%s %q %d: lifetime %v, want %v", tc.prefix, tc.class, tc.ttl, got, tc.want)
		}
	}
	// The rules' class is claimed, so a rule loosened later does not lower it.
	if got := hn.claims(hn.intakeURL("s/")).Class; got != backend.ClassSensitive {
		t.Errorf("claimed class = %v, want the rules'", got)
	}
	hn.tokens.IntakeTTL = 3 * time.Minute
	hn.rebuild()
	if got := hn.claims(hn.intakeURL("a/")).Lifetime(); got != 3*time.Minute {
		t.Errorf("configured default: %v", got)
	}
}

// wantReceipt checks a 201 and its four members, and returns the object's key.
func (hn *harness) wantReceipt(r resp, prefix, body, class string) string {
	hn.t.Helper()
	var out map[string]any
	if err := json.Unmarshal(r.Body, &out); r.Status != 201 || err != nil {
		hn.t.Fatalf("upload = %d %s", r.Status, r.Body)
	}
	sum := sha256.Sum256([]byte(body))
	if len(out) != 4 || out["sha256"] != hex.EncodeToString(sum[:]) || out["size_bytes"] != float64(len(body)) || out["classification"] != class {
		hn.t.Errorf("receipt = %s", r.Body)
	}
	for _, h := range []string{"Location", "ETag", "Content-Location"} {
		if r.Header.Get(h) != "" {
			hn.t.Errorf("the receipt has %s", h)
		}
	}
	ks := hn.keysUnder(prefix)
	if len(ks) != 1 || !generatedKeyRE.MatchString(strings.TrimPrefix(ks[0], prefix)) {
		hn.t.Fatalf("keys = %q", ks)
	}
	data, meta, _ := hn.mem.Object(ks[0])
	if string(data) != body || meta["rumbufs-key"] != "generated" || meta["rumbufs-visibility"] == "public" || meta["rumbufs-filename"] != "" ||
		meta["rumbufs-id"] != out["object_id"] {
		hn.t.Errorf("stored %q with %v", data, meta)
	}
	if strings.Contains(string(r.Body), strings.TrimPrefix(ks[0], prefix)) {
		hn.t.Error("the receipt carries the key")
	}
	return ks[0]
}

func TestIntakeRaw(t *testing.T) {
	hn := newHarness(t)
	hn.setRules(access.Rule{Match: "kyc/**", Visibility: visPtr(backend.Public)})
	u := hn.intakeURL("kyc/", `"classification":"internal"`, `"bound_meta":"case <7>"`)
	hn.audit.Reset()
	hn.logs.Reset()
	r := hn.intake(u, pngBytes, "Content-Type", "image/png; name=passport.png",
		"Rumbufs-Visibility", "public", "Rumbufs-Classification", "none", "Content-Disposition", `attachment; filename="passport.png"`)
	k := hn.wantReceipt(r, "kyc/", pngBytes, "internal")
	if ct := hn.headers(k).ContentType; ct != "image/png" {
		t.Errorf("stored type = %q", ct)
	}
	if _, meta, _ := hn.mem.Object(k); meta["rumbufs-classification"] != "internal" {
		t.Errorf("meta = %v", meta)
	}

	ref := key.Ref{Store: "files", Key: mustKey(t, k)}.HMAC()
	l := hn.onlyAudit(1)[0]
	typ, id := actorOf(l)
	if l["event"] != audit.EventIntakeUpload || l["outcome"] != "allow" || typ != "intake_token" || id != hn.claims(u).ID || l["key_hmac"] != ref ||
		l["store"] != "files" || l["object_id"] == nil || l["class"] != "internal" || l["visibility"] != "private" || l["client_ip"] == nil {
		t.Errorf("audit = %v", l)
	}
	ev := hn.logLines("object.created")
	if len(ev) != 1 {
		t.Fatalf("object.created lines = %v", ev)
	}
	if e := ev[0]; e["intake"] != true || e["bound_meta"] != "case <7>" || e["key"] != ref || e["object_id"] != l["object_id"] || e["store"] != "files" ||
		e["class"] != "internal" || e["visibility"] != "private" || e["size_bytes"] != float64(len(pngBytes)) || e["request_id"] != l["request_id"] {
		t.Errorf("object.created = %v", e)
	}
	if strings.Contains(hn.logs.String()+hn.audit.String(), "kyc/") || strings.Contains(hn.logs.String()+hn.audit.String(), "passport") {
		t.Error("a raw prefix or file name was logged")
	}
}

func TestIntakeForm(t *testing.T) {
	hn := newHarness(t)
	u := hn.intakeURL("cv/", `"classification":"none"`)
	body, ct := formBody(t,
		formPart{name: "visibility", value: "public"},
		formPart{name: "classification", value: "sensitive"},
		formPart{name: "key", value: "../../etc/passwd"},
		formPart{name: "file", filename: "../../résumé.pdf", ctype: "application/pdf", value: "%PDF-1.7 hello"})
	k := hn.wantReceipt(hn.intake(u, body, "Content-Type", ct), "cv/", "%PDF-1.7 hello", "none")
	if ct := hn.headers(k).ContentType; ct != "application/pdf" {
		t.Errorf("stored type = %q", ct)
	}
	hn.audit.Reset()
	two, twoCT := formBody(t, formPart{name: "file", filename: "a", value: "a"}, formPart{name: "file", filename: "b", value: "b"})
	hn.wantProblem(hn.intake(u, two, "Content-Type", twoCT), 400, "multiple_files")
	none, noneCT := formBody(t, formPart{name: "note", value: "x"})
	hn.wantProblem(hn.intake(u, none, "Content-Type", noneCT), 400, "invalid_request")
	hn.onlyAudit(0)
	if n := len(hn.keysUnder("cv/")); n != 1 {
		t.Errorf("%d objects after refused forms", n)
	}
}

// TestIntakeClass: the class stamped is the higher of the token's and the
// rules' as they are now (I-11).
func TestIntakeClass(t *testing.T) {
	hn := newHarness(t)
	for i, tc := range []struct {
		token string
		rule  backend.Class
		want  string
	}{
		{"", backend.ClassUnset, "pii"},
		{"none", backend.ClassUnset, "none"},
		{"none", backend.ClassInternal, "internal"},
		{"", backend.ClassInternal, "internal"},
		{"pii", backend.ClassInternal, "pii"},
	} {
		prefix := fmt.Sprintf("c%d/", i)
		var m []string
		if tc.token != "" {
			m = append(m, fmt.Sprintf(`"classification":%q`, tc.token))
		}
		hn.policies = nil
		hn.rebuild()
		u := hn.intakeURL(prefix, m...)
		if tc.rule != backend.ClassUnset {
			hn.setRules(access.Rule{Match: prefix + "**", Class: tc.rule})
		}
		hn.wantReceipt(hn.intake(u, "hello", "Content-Type", "text/plain"), prefix, "hello", tc.want)
	}
}

func TestIntakeContentChecks(t *testing.T) {
	hn := newHarness(t)
	hn.setRules(access.Rule{Match: "r/**", MaxBytes: 20, AllowedTypes: []string{"image/*", "text/plain"}})
	pngOnly := hn.intakeURL("a/", `"types":["image/png"]`, `"max_bytes":100`)
	open := hn.intakeURL("b/")
	ruled := hn.intakeURL("r/")
	pngForm := func(ctype, value string) (string, string) {
		return formBody(t, formPart{name: "file", filename: "x.png", ctype: ctype, value: value})
	}
	htmlForm, htmlFormCT := pngForm("image/png", "<html><script>")
	bigForm, bigFormCT := pngForm("image/png", pngBytes+strings.Repeat("x", 100))
	untyped, untypedCT := pngForm("", pngBytes)
	for _, tc := range []struct {
		name, url, body string
		hdr             []string
		status          int
		code            string
	}{
		{"html named png", pngOnly, "<html><script>", []string{"Content-Type", "image/png"}, 415, "unsupported_media_type"},
		{"html named png, in a form", pngOnly, htmlForm, []string{"Content-Type", htmlFormCT}, 415, "unsupported_media_type"},
		{"html named png, no types set", open, "<html><script>", []string{"Content-Type", "image/png"}, 415, "unsupported_media_type"},
		{"empty png", open, "", []string{"Content-Type", "image/png"}, 415, "unsupported_media_type"},
		{"type outside the token", pngOnly, "GIF89a", []string{"Content-Type", "image/gif"}, 415, "unsupported_media_type"},
		{"no type", pngOnly, pngBytes, nil, 415, "unsupported_media_type"},
		{"no type, in a form", pngOnly, untyped, []string{"Content-Type", untypedCT}, 415, "unsupported_media_type"},
		{"malformed type", open, pngBytes, []string{"Content-Type", "image/png,text/html"}, 415, "unsupported_media_type"},
		{"type without a subtype", open, pngBytes, []string{"Content-Type", "image"}, 415, "unsupported_media_type"},
		{"wildcard type", open, "\x00\x01", []string{"Content-Type", "image/*"}, 415, "unsupported_media_type"},
		{"type outside the rules", ruled, "%PDF-", []string{"Content-Type", "application/pdf"}, 415, "unsupported_media_type"},
		{"over max_bytes", pngOnly, pngBytes + strings.Repeat("x", 100), []string{"Content-Type", "image/png"}, 413, "payload_too_large"},
		{"over max_bytes, in a form", pngOnly, bigForm, []string{"Content-Type", bigFormCT}, 413, "payload_too_large"},
		{"over the rules", ruled, strings.Repeat("x", 21), []string{"Content-Type", "text/plain"}, 413, "payload_too_large"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hn.t = t
			hn.audit.Reset()
			hn.logs.Reset()
			before := len(hn.mem.Calls())
			hn.wantProblem(hn.intake(tc.url, tc.body, tc.hdr...), tc.status, tc.code)
			hn.wantNoCalls(before)
			if typ, id := actorOf(hn.wantDeny(tc.code)); typ != "intake_token" || id != hn.claims(tc.url).ID {
				t.Errorf("actor = %v %v", typ, id)
			}
			if len(hn.logLines("object.created")) != 0 {
				t.Error("a refused upload was announced")
			}
		})
	}
	hn.t = t
	if r := hn.intake(ruled, strings.Repeat("x", 20), "Content-Type", "text/plain;charset=windows-1252; x=y"); r.Status != 201 {
		t.Errorf("at the rules' limit = %d %s", r.Status, r.Body)
	} else if ct := hn.headers(hn.keysUnder("r/")[0]).ContentType; ct != "text/plain; charset=windows-1252" {
		t.Errorf("stored type = %q", ct)
	}
	if r := hn.intake(open, "anything"); r.Status != 201 {
		t.Errorf("no type and no limit = %d %s", r.Status, r.Body)
	}
}

// TestIntakeMultipartAborts: an upload that fails after parts went out leaves
// neither an object nor parts.
func TestIntakeMultipartAborts(t *testing.T) {
	hn := newHarness(t)
	u := hn.intakeURL("m/", fmt.Sprintf(`"max_bytes":%d`, 12<<20))
	send := func(body io.Reader) resp {
		r := httptest.NewRequest(http.MethodPost, u, struct{ io.Reader }{body})
		r.RemoteAddr = "192.0.2.10:4000"
		rec := serveReq(hn.h, r)
		return resp{rec.Code, rec.Header(), rec.Body.Bytes()}
	}
	big := bytes.Repeat([]byte("a"), 14<<20)
	for _, tc := range []struct {
		name   string
		body   io.Reader
		status int
		lines  int
	}{
		{"too large", bytes.NewReader(big), 413, 1},
		{"client gone", io.MultiReader(bytes.NewReader(big[:10<<20]), iotest.ErrReader(io.ErrUnexpectedEOF)), 400, 0},
	} {
		hn.audit.Reset()
		before := len(hn.mem.Calls())
		if r := send(tc.body); r.Status != tc.status {
			t.Errorf("%s = %d %s", tc.name, r.Status, r.Body)
		}
		if calls := hn.mem.Calls()[before:]; !slices.Contains(calls, "CreateMultipart") || !slices.Contains(calls, "AbortMultipart") {
			t.Errorf("%s: calls = %v", tc.name, calls)
		}
		hn.wantNothingStored("m/")
		hn.onlyAudit(tc.lines)
	}
	if r := send(bytes.NewReader(big[:12<<20])); r.Status != 201 {
		t.Fatalf("a multipart upload at the limit = %d %s", r.Status, r.Body)
	}
	sum := sha256.Sum256(big[:12<<20])
	if !strings.Contains(hn.audit.String(), audit.EventIntakeUpload) || len(hn.keysUnder("m/")) != 1 {
		t.Error("the upload was not stored and audited")
	}
	r := send(bytes.NewReader(big[:12<<20]))
	if !strings.Contains(string(r.Body), hex.EncodeToString(sum[:])) {
		t.Errorf("receipt = %s", r.Body)
	}
}

// TestIntakeDisconnect: a client that drops the connection leaves no parts.
func TestIntakeDisconnect(t *testing.T) {
	hn := newHarness(t)
	u := hn.intakeURL("m/")
	addr, done := signalServer(t, hn)
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	if _, err := fmt.Fprintf(c, "POST %s HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\n", u, 30<<20); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write(bytes.Repeat([]byte("a"), 20<<20)); err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	waitDone(t, done, 20*time.Second)
	hn.wantNothingStored("m/")
	if !slices.Contains(hn.mem.Calls(), "AbortMultipart") {
		t.Errorf("calls = %v", hn.mem.Calls())
	}
}

// TestIntakeSlowClient408: a body that stops arriving is a 408, audited as a
// failed upload (I-9).
func TestIntakeSlowClient408(t *testing.T) {
	hn := newHarness(t)
	hn.limits.PartReadTimeout = 200 * time.Millisecond
	hn.rebuild()
	u := hn.intakeURL("m/")
	hn.audit.Reset()
	srv := liveServer(t, hn)
	c, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := fmt.Fprintf(c, "POST %s HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\nabc", u); err != nil {
		t.Fatal(err)
	}
	rs, body := readRaw(t, c, http.MethodPost)
	if rs.StatusCode != 408 || !strings.Contains(string(body), `"code":"client_timeout"`) {
		t.Fatalf("got %d %s", rs.StatusCode, body)
	}
	hn.wantNothingStored("m/")
	if l := hn.onlyAudit(1)[0]; l["event"] != audit.EventIntakeUpload || l["outcome"] != "error" || l["reason"] != "client_timeout" {
		t.Errorf("audit = %v", l)
	}
}

func TestIntakeBackendFailure(t *testing.T) {
	hn := newHarness(t)
	u := hn.intakeURL("a/")
	hn.audit.Reset()
	hn.logs.Reset()
	hn.mem.Fail("Put", &backend.Error{Op: "Put", Kind: backend.ErrUnavailable, Cause: "x"})
	hn.wantProblem(hn.intake(u, "x"), 503, "backend_unavailable")
	if l := hn.onlyAudit(1)[0]; l["event"] != audit.EventIntakeUpload || l["outcome"] != "error" || l["reason"] != "backend_unavailable" {
		t.Errorf("audit = %v", l)
	}
	if len(hn.logLines("object.created")) != 0 {
		t.Error("a failed upload was announced")
	}
}

// TestIntakeTokenErrors: each bad token gets its code before the body is read
// or the store called.
func TestIntakeTokenErrors(t *testing.T) {
	hn := newHarness(t)
	move := hn.fixClock()
	up := func(r *token.Ring, u token.Upload) string {
		if u.ID == "" {
			u.ID = accID
		}
		s, _, err := r.MintUpload(u, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		return "/v1/u/" + s
	}
	in := token.Upload{Store: "files", Mode: token.Intake, Prefix: mustPrefix(t, "a/")}
	at := func(f func(*token.Upload)) token.Upload { u := in; f(&u); return u }
	good := up(hn.tokens.Ring, in)
	direct := up(hn.tokens.Ring, token.Upload{Store: "files", Mode: token.Direct, Key: mustKey(t, "a/b"), ObjectID: accID})
	forged := up(hn.ring(token.Key{ID: "k1", Secret: []byte("another-secret-0123456789abcdefg")}), in)
	removed := up(hn.ring(token.Key{ID: "gone", Secret: hn.signing[0].Secret}), in)
	hn.put("a/x", "x")
	dl, _ := hn.mintOK("a/x")
	for _, tc := range []struct {
		name, url, code string
		actor, id       any
		after           time.Duration
	}{
		{"garbage", "/v1/u/garbage", "token_invalid", "intake_token", nil, 0},
		{"truncated", good[:len(good)-1], "token_invalid", "intake_token", nil, 0},
		{"download token", "/v1/u/" + strings.TrimPrefix(dl, "/v1/d/"), "token_invalid", "intake_token", nil, 0},
		{"forged", forged, "token_invalid", "intake_token", nil, 0},
		{"removed key", removed, "token_revoked", "intake_token", nil, 0},
		{"direct token", direct, "token_invalid", "upload_token", accID, 0},
		{"store gone", up(hn.tokens.Ring, at(func(u *token.Upload) { u.Store = "closed" })), "token_invalid", "intake_token", accID, 0},
		{"reserved prefix", up(hn.tokens.Ring, at(func(u *token.Upload) { u.Prefix = mustPrefix(t, ".rumbufs/") })), "token_invalid", "intake_token", accID, 0},
		{"prefix with no room", up(hn.tokens.Ring, at(func(u *token.Upload) { u.Prefix = mustPrefix(t, strings.Repeat("a", 1000)) })), "token_invalid", "intake_token", accID, 0},
		{"expired", good, "token_expired", "intake_token", accID, time.Minute},
		{"direct and expired", direct, "token_expired", "upload_token", accID, 0},
		{"forged and expired", forged, "token_invalid", "intake_token", nil, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hn.t = t
			move(tc.after)
			hn.audit.Reset()
			before := len(hn.mem.Calls())
			hn.wantProblem(hn.intake(tc.url, "x"), 401, tc.code)
			hn.wantNoCalls(before)
			l := hn.onlyAudit(1)[0]
			if typ, id := actorOf(l); l["event"] != audit.EventAuthFail || l["reason"] != tc.code || typ != tc.actor || id != tc.id {
				t.Errorf("audit = %v", l)
			}
		})
	}
}

// TestIntakeAfterRuleTightened: a token over a limit that came later is
// refused, not trimmed. One inside it still works.
func TestIntakeAfterRuleTightened(t *testing.T) {
	hn := newHarness(t)
	u := hn.intakeURL("a/", `"classification":"none"`, `"ttl_seconds":3600`, `"max_bytes":100`, `"types":["text/plain","image/*"]`)
	bare := hn.intakeURL("a/")
	for _, tc := range []struct {
		name     string
		rule     access.Rule
		ok, bare bool
	}{
		{"ttl equal", access.Rule{SignedURLMaxTTL: time.Hour}, true, true},
		{"ttl lower", access.Rule{SignedURLMaxTTL: time.Hour - time.Second}, false, true},
		{"class with a lower cap", access.Rule{Class: backend.ClassPII}, false, true},
		{"class with a cap below both", access.Rule{Class: backend.ClassSensitive}, false, false},
		{"class with the same cap", access.Rule{Class: backend.ClassInternal}, true, true},
		{"size equal", access.Rule{MaxBytes: 100}, true, true},
		{"size lower", access.Rule{MaxBytes: 99}, false, true},
		{"types equal", access.Rule{AllowedTypes: []string{"text/plain", "image/*"}}, true, true},
		{"types narrower", access.Rule{AllowedTypes: []string{"text/plain", "image/png"}}, false, true},
	} {
		tc.rule.Match = "a/**"
		hn.setRules(tc.rule)
		for name, c := range map[string]struct {
			url string
			ok  bool
		}{"limited": {u, tc.ok}, "bare": {bare, tc.bare}} {
			hn.audit.Reset()
			before := len(hn.mem.Calls())
			r := hn.intake(c.url, "hi", "Content-Type", "text/plain")
			if c.ok {
				if r.Status != 201 {
					t.Errorf("%s, %s token = %d %s", tc.name, name, r.Status, r.Body)
				}
				continue
			}
			hn.wantProblem(r, 401, "token_invalid")
			hn.wantNoCalls(before)
			if l := hn.onlyAudit(1)[0]; l["event"] != audit.EventAuthFail || l["key_hmac"] != key.Sum("files:a/") {
				t.Errorf("%s: audit = %v", tc.name, l)
			}
		}
	}
	// A cap lowered in the configuration counts too.
	hn.policies = nil
	hn.tokens.Caps.None = time.Minute
	hn.rebuild()
	hn.wantProblem(hn.intake(u, "hi", "Content-Type", "text/plain"), 401, "token_invalid")
}

func TestIntakeRemovedKey(t *testing.T) {
	hn := newHarness(t)
	u := hn.intakeURL("a/")
	next := token.Key{ID: "k2", Secret: []byte("signing-key-two-0123456789abcdef")}
	hn.signing = []token.Key{next, hn.signing[0]}
	hn.rebuild()
	if r := hn.intake(u, "x"); r.Status != 201 {
		t.Fatalf("after rotation = %d %s", r.Status, r.Body)
	}
	hn.signing = []token.Key{next}
	hn.rebuild()
	hn.wantProblem(hn.intake(u, "x"), 401, "token_revoked")
}

func TestIntakeRateLimits(t *testing.T) {
	hn := newHarness(t)
	a, b := hn.intakeURL("a/"), hn.intakeURL("a/")
	from := func(u, addr string) int {
		r := httptest.NewRequest(http.MethodPost, u, strings.NewReader("x"))
		r.RemoteAddr = addr
		return serveReq(hn.h, r).Code
	}
	// Per token, whatever the address. Another token is not held back.
	hn.tokens.UploadRateLimit = ratelimit.Config{PerSecond: 0.001, Burst: 2, Clients: 10}
	hn.rebuild()
	for i, want := range []int{201, 201, 429} {
		if got := from(a, fmt.Sprintf("192.0.2.%d:1", i+1)); got != want {
			t.Errorf("use %d of one token = %d, want %d", i+1, got, want)
		}
	}
	hn.audit.Reset()
	before := len(hn.mem.Calls())
	r := hn.intake(a, "x")
	hn.wantProblem(r, 429, "rate_limited")
	hn.wantNoCalls(before)
	hn.onlyAudit(0)
	if r.Header.Get("Retry-After") != "1" {
		t.Errorf("Retry-After = %q", r.Header.Get("Retry-After"))
	}
	if got := from(b, "192.0.2.1:1"); got != 201 {
		t.Errorf("another token = %d", got)
	}

	// Per address, before the token is looked at, and shared with downloads.
	hn.tokens.UploadRateLimit.Burst = 100
	hn.tokens.RateLimit = ratelimit.Config{PerSecond: 0.001, Burst: 2, Clients: 10}
	hn.rebuild()
	hn.redeem("/v1/d/garbage")
	hn.wantProblem(hn.intake("/v1/u/garbage", "x"), 401, "token_invalid")
	hn.wantProblem(hn.intake("/v1/u/garbage", "x"), 429, "rate_limited")
	if got := from(a, "192.0.2.77:1"); got != 201 {
		t.Errorf("another address = %d", got)
	}
}

// TestReceiptGrantsNothing: neither the token nor anything in the receipt
// reads, lists, changes or deletes a file (I-5, I-10).
func TestReceiptGrantsNothing(t *testing.T) {
	hn := newHarness(t)
	u := hn.intakeURL("in/")
	tok := strings.TrimPrefix(u, "/v1/u/")
	r := hn.intake(u, "secret-body", "Content-Type", "text/plain")
	k := hn.wantReceipt(r, "in/", "secret-body", "pii")
	var receipt struct {
		ObjectID string `json:"object_id"`
		SHA256   string `json:"sha256"`
	}
	if err := json.Unmarshal(r.Body, &receipt); err != nil {
		t.Fatal(err)
	}
	hn.wantProblem(hn.redeem("/v1/d/"+tok), 401, "token_invalid")
	before := len(hn.mem.Calls())
	for _, authz := range []string{"Bearer " + tok, "Bearer " + receipt.ObjectID, "Bearer " + receipt.SHA256} {
		for _, q := range [][2]string{
			{http.MethodGet, objBase + k},
			{http.MethodPut, objBase + k},
			{http.MethodDelete, objBase + k},
			{http.MethodGet, "/v1/stores/files/objects"},
			{http.MethodGet, "/v1/stores/files/access/" + k},
			{http.MethodPost, mintPath},
			{http.MethodPost, mintUploadPath},
			{http.MethodPost, createPath},
		} {
			if r := hn.obj(q[0], q[1], []byte(`{"key":"`+k+`"}`), "Authorization", authz, "Content-Type", "application/json"); r.Status != 401 {
				t.Errorf("%s %s = %d", q[0], q[1], r.Status)
			}
		}
	}
	hn.wantNoCalls(before)
	for _, guess := range []string{receipt.ObjectID, receipt.SHA256, "in/" + receipt.ObjectID, k} {
		if rec := hn.raw(http.MethodGet, pubBase+guess); rec.Code != 404 {
			t.Errorf("public GET = %d", rec.Code)
		}
	}
	for _, m := range []string{http.MethodGet, http.MethodHead, http.MethodPut} {
		if rec := hn.raw(m, u); rec.Code != 404 {
			t.Errorf("%s on the upload path = %d", m, rec.Code)
		}
	}
	// A second use makes a second object and leaves the first alone.
	if r := hn.intake(u, "other", "Content-Type", "text/plain"); r.Status != 201 {
		t.Fatalf("second use = %d %s", r.Status, r.Body)
	}
	if data, _, _ := hn.mem.Object(k); string(data) != "secret-body" || len(hn.keysUnder("in/")) != 2 {
		t.Error("the first object changed")
	}
}

// TestIntakeTokenNeverLogged: neither the token nor the prefix it carries
// reaches a log, audit line, metric or response.
func TestIntakeTokenNeverLogged(t *testing.T) {
	hn := newHarness(t)
	move := hn.fixClock()
	u := hn.intakeURL("kyc/"+canary+"/", `"max_bytes":20`)
	secret := strings.Split(strings.TrimPrefix(u, "/v1/u/v4.local."), ".")[0]
	var seen []resp
	do := func(status int, target, body string, hdr ...string) {
		r := hn.intake(target, body, hdr...)
		if r.Status != status {
			t.Errorf("status %d, want %d: %s", r.Status, status, r.Body)
		}
		seen = append(seen, r)
	}
	do(201, u, "hello")
	do(413, u, strings.Repeat("x", 21))
	do(415, u, "<html>", "Content-Type", "image/png")
	do(401, u+"A", "x")
	hn.mem.Fail("Put", &backend.Error{Op: "Put", Kind: backend.ErrUnavailable, Cause: "x"})
	do(503, u, "x")
	hn.mem.Fail("Put", nil)
	move(time.Hour)
	do(401, u, "x")
	hn.serve(http.MethodPut, u, "", "192.0.2.10:4000") // 404: not a route
	for i, r := range seen {
		all := string(r.Body) + fmt.Sprint(r.Header)
		if strings.Contains(all, secret) || strings.Contains(all, canary) {
			t.Errorf("response %d carries the token or the prefix", i)
		}
	}
	_, mb := hn.serve(http.MethodGet, "/metrics", "", "192.0.2.10:4000")
	for name, s := range map[string]string{"log": hn.logs.String(), "audit": hn.audit.String(), "metrics": string(mb)} {
		if strings.Contains(s, secret) || strings.Contains(s, canary) || s == "" {
			t.Errorf("%s carries the token or the prefix, or is empty", name)
		}
	}
}

func TestIntakeCORS(t *testing.T) {
	hn := newHarness(t)
	u := hn.intakeURL("a/")
	const app = "https://app.example.com"
	if rec := hn.raw(http.MethodOptions, u, "Origin", app); rec.Code != 404 {
		t.Errorf("off: OPTIONS = %d", rec.Code)
	}
	hn.tokens.CORSOrigins = []string{app}
	hn.rebuild()
	h := hn.raw(http.MethodOptions, u, "Origin", app, "Access-Control-Request-Method", "POST").Header()
	if h.Get("Access-Control-Allow-Origin") != app || h.Get("Access-Control-Allow-Methods") != "POST, DELETE" || h.Get("Access-Control-Allow-Headers") != "Content-Type" {
		t.Errorf("preflight = %v", h)
	}
	if r := hn.intake(u, "x", "Origin", app); r.Status != 201 || r.Header.Get("Access-Control-Allow-Origin") != app {
		t.Errorf("upload = %d %v", r.Status, r.Header)
	}
	if rec := hn.raw(http.MethodOptions, mintUploadPath, "Origin", app); rec.Code != 404 {
		t.Errorf("the mint has CORS: %d", rec.Code)
	}
}
