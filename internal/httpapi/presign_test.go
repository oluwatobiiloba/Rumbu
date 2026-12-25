package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/oluwatobiiloba/rumbufs/internal/access"
	"github.com/oluwatobiiloba/rumbufs/internal/audit"
	"github.com/oluwatobiiloba/rumbufs/internal/auth"
	"github.com/oluwatobiiloba/rumbufs/internal/backend"
	"github.com/oluwatobiiloba/rumbufs/internal/backend/memfake"
	"github.com/oluwatobiiloba/rumbufs/internal/token"
	"github.com/oluwatobiiloba/rumbufs/internal/transfer"
)

// presigned is the answer of presignPut.
type presigned struct {
	URL       string            `json:"url"`
	Method    string            `json:"method"`
	Headers   map[string]string `json:"headers"`
	Token     string            `json:"upload_token"`
	ExpiresAt time.Time         `json:"expires_at"`
}

// direct mints a presigned PUT for k. members are extra JSON members, such as
// `"size":5`.
func (hn *harness) direct(k string, members ...string) presigned {
	hn.t.Helper()
	r := hn.post("presign/put", directBody(k, members...))
	var p presigned
	if err := json.Unmarshal(r.Body, &p); r.Status != 200 || err != nil {
		hn.t.Fatalf("presign put = %d %s", r.Status, r.Body)
	}
	return p
}

func directBody(k string, members ...string) string {
	return "{" + strings.Join(append([]string{fmt.Sprintf(`"key":%q`, k)}, members...), ",") + "}"
}

// send does the client's PUT to the store and returns the status. hdr replaces
// signed headers.
func (hn *harness) send(p presigned, body string, hdr ...string) int {
	hn.t.Helper()
	h := http.Header{}
	for n, v := range p.Headers {
		h.Set(n, v)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		h.Set(hdr[i], hdr[i+1])
	}
	return toStore(hn.t, p.Method, p.URL, h, body).Status
}

// toStore sends a request straight to the fake store.
func toStore(t *testing.T, method, url string, h http.Header, body string) resp {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), method, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header = h
	r, err := http.DefaultClient.Do(req) //nolint:gosec // the URL is the fake's own, on this machine.
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Body.Close() }()
	b, err := io.ReadAll(r.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp{r.StatusCode, r.Header, b}
}

func (hn *harness) directClaims(p presigned) token.Upload {
	hn.t.Helper()
	return hn.claims("/v1/u/" + p.Token)
}

// useCaps replaces the "files" store by an empty one with other capabilities.
func (hn *harness) useCaps(change func(*backend.Capabilities)) {
	hn.t.Helper()
	c := memfake.New().Capabilities()
	change(&c)
	hn.mem = memfake.NewWithCaps(c).Serve(hn.t)
	hn.rebuild()
}

func TestPresignPut(t *testing.T) {
	hn := newHarness(t)
	hn.mem.Serve(t)
	authz := hn.writeKey(auth.AccessWrite)
	hn.audit.Reset()
	before := time.Now().Truncate(time.Second)
	r := hn.post("presign/put", `{"key":"img/a.png","content_type":"image/PNG","size":5,"visibility":"public","classification":"internal","ttl_seconds":60,"bound_meta":"case 7"}`, "Authorization", authz)
	if r.Status != 200 || r.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("mint = %d %v %s", r.Status, r.Header, r.Body)
	}
	var p presigned
	if err := json.Unmarshal(r.Body, &p); err != nil {
		t.Fatal(err)
	}
	c := hn.directClaims(p)
	want := map[string]string{
		"content-type": "image/png", "if-none-match": "*",
		"x-amz-meta-rumbufs-v": "1", "x-amz-meta-rumbufs-visibility": "private", "x-amz-meta-rumbufs-classification": "internal",
		"x-amz-meta-rumbufs-id": c.ObjectID,
	}
	if p.Method != "PUT" || fmt.Sprint(p.Headers) != fmt.Sprint(want) {
		t.Errorf("method %s, headers %v, want %v", p.Method, p.Headers, want)
	}
	if left := p.ExpiresAt.Sub(before); left < time.Minute || left > time.Minute+5*time.Second {
		t.Errorf("expires after %v", left)
	}
	if c.Mode != token.Direct || c.Store != "files" || c.Key != mustKey(t, "img/a.png") || c.Class != backend.ClassInternal || c.Visibility != backend.Public ||
		!c.SizeSet || c.Size != 5 || c.MaxBytes != transfer.MaxDirectPut || c.Types != nil || c.BoundMeta != "case 7" || c.UploadID != "" ||
		c.ObjectID == "" || c.ObjectID == c.ID || c.Lifetime() != time.Minute {
		t.Errorf("claims = %+v", c)
	}
	l := hn.onlyAudit(1)[0]
	if typ, _ := actorOf(l); l["event"] != audit.EventTokenMint || l["outcome"] != "allow" || typ != "api_key" || l["object_id"] != c.ObjectID ||
		l["key_hmac"] != hmacOf(t, "img/a.png") || l["class"] != "internal" || l["visibility"] != "public" {
		t.Errorf("audit = %v", l)
	}
	if status := hn.send(p, "hello"); status != 200 {
		t.Fatalf("the signed PUT = %d", status)
	}
	if _, meta, _ := hn.mem.Object("img/a.png"); meta["rumbufs-visibility"] != "private" || meta["rumbufs-classification"] != "internal" {
		t.Errorf("stored metadata = %v", meta)
	}
}

// TestPresignPutBare: what was not asked for is neither stamped nor claimed,
// and Content-Type is signed anyway.
func TestPresignPutBare(t *testing.T) {
	hn := newHarness(t)
	hn.mem.Serve(t)
	p := hn.direct("a")
	c := hn.directClaims(p)
	if p.Headers["content-type"] != "application/octet-stream" || p.Headers["x-amz-meta-rumbufs-classification"] != "" {
		t.Errorf("headers = %v", p.Headers)
	}
	if c.Class != backend.ClassUnset || c.Visibility != backend.Private || c.SizeSet || c.Types != nil || c.BoundMeta != "" || c.Lifetime() != 15*time.Minute {
		t.Errorf("claims = %+v", c)
	}
	if status := hn.send(p, "x", "Content-Type", "text/html"); status != 403 {
		t.Errorf("a PUT with another type = %d", status)
	}
	if c := hn.directClaims(hn.direct("b", `"size":0`)); !c.SizeSet || c.Size != 0 {
		t.Errorf("a declared size of 0 is lost: %+v", c)
	}
}

func TestPresignPutContentType(t *testing.T) {
	hn := newHarness(t)
	for in, want := range map[string]string{
		"":                               "application/octet-stream",
		"Text/Plain;Charset=UTF-8":       "text/plain; charset=UTF-8",
		`video/mp4; codecs="avc1, mp4a"`: `video/mp4; codecs="avc1, mp4a"`,
		"image/svg+xml":                  "image/svg+xml",
	} {
		q, _ := json.Marshal(in)
		if got := hn.direct("a", `"content_type":`+string(q)).Headers["content-type"]; got != want {
			t.Errorf("%q signs %q, want %q", in, got, want)
		}
	}
	for _, bad := range []string{"image", "image/*", "*/*", "image/png,text/html", "image/png; x", "a b/c", "image/png\nx-amz-acl: public-read", "/png"} {
		q, _ := json.Marshal(bad)
		hn.wantProblem(hn.post("presign/put", directBody("a", `"content_type":`+string(q))), 400, "invalid_request")
	}
}

func TestPresignPutRefusals(t *testing.T) {
	hn := newHarness(t)
	no := false
	yes := true
	hn.setRules(
		access.Rule{Match: "nodirect/**", PresignDirect: &no},
		access.Rule{Match: "yes/**", PresignDirect: &yes, Class: backend.ClassSensitive},
		access.Rule{Match: "secret/**", Class: backend.ClassSensitive},
		access.Rule{Match: "small/**", MaxBytes: 10, AllowedTypes: []string{"image/png"}},
		access.Rule{Match: "inside/**", MaxVisibility: visPtr(backend.Private)},
		access.Rule{Match: "kyc/**", Class: backend.ClassPII},
	)
	readOnly := hn.addKey([]auth.Scope{auth.ObjectsRead})
	docs := hn.addKey([]auth.Scope{auth.ObjectsWrite}, "docs/")
	full := hn.writeKey(auth.AccessWrite)
	for _, tc := range []struct {
		name, body, authz string
		status            int
		code              string
		event             string // "" for no audit line
	}{
		{"scope", `{"key":"a"}`, readOnly, 403, "scope_missing", "policy.deny"},
		{"outside the prefix", `{"key":"other/a"}`, docs, 403, "prefix_not_allowed", "policy.deny"},
		{"reserved", `{"key":".rumbufs/x"}`, "", 403, "reserved_prefix", "policy.deny"},
		{"no key", `{}`, "", 400, "invalid_key", ""},
		{"folder", `{"key":"docs/"}`, "", 400, "invalid_key", ""},
		{"bad visibility", `{"key":"a","visibility":"Public"}`, "", 400, "invalid_request", ""},
		{"bad class", `{"key":"a","classification":""}`, "", 400, "invalid_request", ""},
		{"negative size", `{"key":"a","size":-1}`, "", 400, "invalid_request", ""},
		{"ttl zero", `{"key":"a","ttl_seconds":0}`, "", 400, "invalid_request", ""},
		{"bound_meta", `{"key":"a","bound_meta":"` + strings.Repeat("x", 1025) + `"}`, "", 400, "bound_meta_too_large", ""},
		{"max_bytes is not a member", `{"key":"a","max_bytes":5}`, "", 400, "invalid_request", ""},
		{"body too large", `{"key":"` + strings.Repeat("a", 17<<10) + `"}`, "", 413, "payload_too_large", ""},
		{"public without access:write", `{"key":"a","visibility":"public"}`, "", 403, "scope_missing", "policy.deny"},
		{"public under a ceiling", `{"key":"inside/a","visibility":"public"}`, full, 409, "visibility_above_ceiling", "policy.deny"},
		{"public pii", `{"key":"a","visibility":"public","classification":"pii"}`, full, 409, "public_pii_needs_opaque_key", "policy.deny"},
		{"public pii by rule", `{"key":"kyc/a","visibility":"public"}`, full, 409, "public_pii_needs_opaque_key", "policy.deny"},
		{"public sensitive", `{"key":"a","visibility":"public","classification":"sensitive"}`, full, 409, "sensitive_cannot_be_public", "policy.deny"},
		{"class below the rule", `{"key":"kyc/a","classification":"none"}`, "", 409, "class_cannot_be_lowered", "policy.deny"},
		{"sensitive", `{"key":"a","classification":"sensitive"}`, "", 409, "presign_not_allowed", "policy.deny"},
		{"sensitive by rule", `{"key":"secret/a"}`, "", 409, "presign_not_allowed", "policy.deny"},
		{"sensitive, presign_direct true", `{"key":"yes/a"}`, "", 409, "presign_not_allowed", "policy.deny"},
		{"presign_direct false", `{"key":"nodirect/a","classification":"none"}`, "", 409, "presign_not_allowed", "policy.deny"},
		{"over the rule's max_bytes", `{"key":"small/a","size":11,"content_type":"image/png"}`, "", 413, "payload_too_large", "policy.deny"},
		{"type outside the rule", `{"key":"small/a","content_type":"image/gif"}`, "", 415, "unsupported_media_type", "policy.deny"},
		{"no type where the rule limits them", `{"key":"small/a"}`, "", 415, "unsupported_media_type", "policy.deny"},
		{"over 5 GiB", fmt.Sprintf(`{"key":"a","size":%d}`, transfer.MaxDirectPut+1), "", 413, "payload_too_large", "token.mint"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hn.t = t
			hn.audit.Reset()
			before := len(hn.mem.Calls())
			var hdr []string
			if tc.authz != "" {
				hdr = []string{"Authorization", tc.authz}
			}
			hn.wantProblem(hn.post("presign/put", tc.body, hdr...), tc.status, tc.code)
			hn.wantNoCalls(before)
			if tc.event == "" {
				hn.onlyAudit(0)
				return
			}
			if l := hn.onlyAudit(1)[0]; l["event"] != tc.event || l["reason"] != tc.code || l["outcome"] == "allow" {
				t.Errorf("audit = %v", l)
			}
		})
	}
	hn.t = t
	hn.wantProblem(hn.obj(http.MethodPost, "/v1/stores/files/presign/put", []byte(`{"key":"a"}`), "Content-Type", "text/plain"), 415, "unsupported_media_type")
	hn.wantProblem(hn.obj(http.MethodPost, "/v1/stores/nope/presign/put", []byte(`{"key":"a"}`), "Content-Type", "application/json"), 404, "not_found")
	hn.direct("kyc/a") // pii may be uploaded directly.
	hn.direct("a", fmt.Sprintf(`"size":%d`, transfer.MaxDirectPut))
	if c := hn.directClaims(hn.direct("small/a", `"size":10`, `"content_type":"image/png; x=y"`)); c.MaxBytes != 10 || fmt.Sprint(c.Types) != "[image/png]" {
		t.Errorf("the rules' limits are not in the token: %+v", c)
	}
}

// TestPresignPutDefaultVisibility: with no visibility the token carries the
// rule's default, clamped where it is illegal, as a proxy PUT would store it.
func TestPresignPutDefaultVisibility(t *testing.T) {
	hn := newHarness(t)
	hn.setRules(
		access.Rule{Match: "pub/**", Visibility: visPtr(backend.Public)},
		access.Rule{Match: "pub/kyc/**", Class: backend.ClassPII},
	)
	for k, want := range map[string]backend.Visibility{"pub/a": backend.Public, "pub/kyc/a": backend.Private, "a": backend.Private} {
		p := hn.direct(k)
		if got := hn.directClaims(p).Visibility; got != want || p.Headers["x-amz-meta-rumbufs-visibility"] != "private" {
			t.Errorf("%s: token says %v, want %v; stamp %q", k, got, want, p.Headers["x-amz-meta-rumbufs-visibility"])
		}
	}
	if got := hn.directClaims(hn.direct("pub/a", `"visibility":"private"`)).Visibility; got != backend.Private {
		t.Errorf("an explicit private gives %v", got)
	}
}

func TestPresignPutExistingKey(t *testing.T) {
	hn := newHarness(t)
	hn.put("a", "old")
	hn.audit.Reset()
	hn.wantProblem(hn.post("presign/put", `{"key":"a"}`), 409, "object_exists")
	if l := hn.onlyAudit(1)[0]; l["event"] != audit.EventTokenMint || l["outcome"] != "error" || l["reason"] != "object_exists" {
		t.Errorf("audit = %v", l)
	}
	if n := count(hn.mem.Calls(), "PresignPut"); n != 0 {
		t.Errorf("signed %d URLs", n)
	}
}

func TestPresignPutCapabilities(t *testing.T) {
	hn := newHarness(t)
	pub := []string{`"visibility":"public"`, `"classification":"none"`}
	for name, tc := range map[string]struct {
		change          func(*backend.Capabilities)
		private, public bool
	}{
		"no presign":           {func(c *backend.Capabilities) { c.Presign = false }, false, false},
		"no copy":              {func(c *backend.Capabilities) { c.ServerSideCopy = false }, true, false},
		"no metadata replace":  {func(c *backend.Capabilities) { c.CopyReplaceMetadata = false }, true, false},
		"no conditional copy":  {func(c *backend.Capabilities) { c.ConditionalCopy = false }, true, false},
		"no conditional write": {func(c *backend.Capabilities) { c.ConditionalPut = false }, false, false},
	} {
		hn.useCaps(tc.change)
		authz := hn.writeKey(auth.AccessWrite)
		for body, ok := range map[string]bool{directBody("a"): tc.private, directBody("a", pub...): tc.public} {
			hn.audit.Reset()
			before := len(hn.mem.Calls())
			r := hn.post("presign/put", body, "Authorization", authz)
			if ok {
				var p presigned
				if _ = json.Unmarshal(r.Body, &p); r.Status != 200 || (p.Headers["if-none-match"] == "*") != hn.mem.Capabilities().ConditionalPut {
					t.Errorf("%s: %d %s", name, r.Status, r.Body)
				}
				continue
			}
			hn.wantProblem(r, 501, "capability_not_supported")
			hn.wantNoCalls(before)
			if l := hn.onlyAudit(1)[0]; l["event"] != audit.EventTokenMint || l["outcome"] != "error" {
				t.Errorf("%s: audit = %v", name, l)
			}
		}
	}
}

// TestReusableUploadURLs: without conditional writes one presigned PUT URL
// works more than once, so the store has to opt in. The ways that end with the
// upload, or only read, stay open.
func TestReusableUploadURLs(t *testing.T) {
	noConditions := func(c *backend.Capabilities) { c.ConditionalPut = false }
	hn := newHarness(t)
	hn.useCaps(noConditions)
	r := hn.post("presign/put", directBody("a"))
	hn.wantProblem(r, 501, "capability_not_supported")
	if !strings.Contains(string(r.Body), "multipart") {
		t.Errorf("the refusal names no other way: %s", r.Body)
	}

	m := hn.start("a", 5, `"classification":"none"`)
	part := hn.partURL(m, 1)
	etag := hn.sendPart(m, 1, "hello")
	if r := hn.join(m, etag); r.Status != 200 {
		t.Fatalf("complete = %d %s", r.Status, r.Body)
	}
	if r := toStore(t, http.MethodPut, part.URL, nil, "again"); r.Status != 404 {
		t.Errorf("a part URL after complete = %d, want 404", r.Status)
	}
	hn.wantStored("a", "hello", "private")
	if r := hn.post("presign/get", `{"key":"a"}`); r.Status != 200 {
		t.Errorf("presign get = %d %s", r.Status, r.Body)
	}

	hn = newHarness(t)
	hn.reusable = true
	hn.useCaps(noConditions)
	p := hn.uploaded("a", "first")
	if p.Headers["if-none-match"] != "" {
		t.Errorf("headers = %v", p.Headers)
	}
	if status := hn.send(p, "again"); status != 200 { // what the setting accepts.
		t.Errorf("a second PUT = %d", status)
	}
	hn.useCaps(func(c *backend.Capabilities) { noConditions(c); c.Presign = false })
	hn.wantProblem(hn.post("presign/put", directBody("a")), 501, "capability_not_supported")
}

// TestMintNamesItsToken: the audit line of a mint holds the actor id of every
// use, so a file can be traced to the API key that allowed it.
func TestMintNamesItsToken(t *testing.T) {
	hn := directHarness(t)
	if r := hn.put("dl", "x", "Rumbufs-Classification", "none"); r.Status != 201 {
		t.Fatal(r.Status)
	}
	for name, run := range map[string]func() resp{
		"download link": func() resp { u, _ := hn.mintOK("dl"); return hn.redeem(u) },
		"intake": func() resp {
			return hn.intake(hn.intakeURL("in/"), "x", "Content-Type", "text/plain")
		},
		"presigned PUT": func() resp { return hn.finish(hn.uploaded("put", "x")) },
		"multipart":     func() resp { m, etags := hn.sent("parts", "x"); return hn.join(m, etags...) },
	} {
		hn.setRules(access.Rule{Match: "none/**", Class: backend.ClassNone})
		hn.audit.Reset()
		if r := run(); r.Status/100 != 2 {
			t.Errorf("%s = %d %s", name, r.Status, r.Body)
			continue
		}
		l := hn.onlyAudit(2)
		minter, _ := actorOf(l[0])
		_, used := actorOf(l[1])
		if id, _ := l[0]["token_id"].(string); minter != "api_key" || id == "" || id != used || l[1]["token_id"] != nil {
			t.Errorf("%s: mint %v, use %v", name, l[0], l[1])
		}
	}

	// A provider URL has no token, and neither has a mint that failed.
	hn.audit.Reset()
	if r := hn.post("presign/get", `{"key":"dl"}`); r.Status != 200 {
		t.Fatal(r.Status)
	}
	hn.wantProblem(hn.post("presign/put", directBody("dl")), 409, "object_exists")
	for _, l := range hn.onlyAudit(2) {
		if _, ok := l["token_id"]; ok {
			t.Errorf("audit = %v", l)
		}
	}
}

// TestPresignPutLifetime: the class that caps the lifetime is the one the
// object has while it is private, also when it will be public.
func TestPresignPutLifetime(t *testing.T) {
	hn := newHarness(t)
	hn.setRules(access.Rule{Match: "short/**", SignedURLMaxTTL: 2 * time.Minute})
	hn.entries[0].Scopes = append(hn.entries[0].Scopes, auth.AccessWrite)
	hn.rebuild()
	for _, tc := range []struct {
		key     string
		members []string
		want    time.Duration
	}{
		{"a", []string{`"classification":"none"`}, 15 * time.Minute},
		{"a", []string{`"classification":"none"`, `"ttl_seconds":7200`}, 2 * time.Hour},
		{"a", []string{`"classification":"none"`, `"ttl_seconds":99999999`}, 24 * time.Hour},
		{"a", []string{`"ttl_seconds":7200`}, 15 * time.Minute},
		{"a", []string{`"visibility":"public"`, `"ttl_seconds":7200`}, 15 * time.Minute},
		{"short/a", []string{`"classification":"none"`, `"ttl_seconds":7200`}, 2 * time.Minute},
	} {
		p := hn.direct(tc.key, tc.members...)
		if got := hn.directClaims(p).Lifetime(); got != tc.want {
			t.Errorf("%s %v: token lives %v, want %v", tc.key, tc.members, got, tc.want)
		}
		if !strings.Contains(p.URL, fmt.Sprintf("X-Amz-Expires=%d&", int(tc.want/time.Second))) {
			t.Errorf("%s %v: the URL has another lifetime", tc.key, tc.members)
		}
	}
}

func TestPresignBackendFailures(t *testing.T) {
	hn := newHarness(t)
	hn.put("pub", "x", "Rumbufs-Classification", "none")
	for _, tc := range []struct{ op, route, body, event string }{
		{"Head", "presign/put", `{"key":"a"}`, audit.EventTokenMint},
		{"PresignPut", "presign/put", `{"key":"a"}`, audit.EventTokenMint},
		{"Head", "presign/get", `{"key":"pub"}`, audit.EventURLMint},
		{"PresignGet", "presign/get", `{"key":"pub"}`, audit.EventURLMint},
	} {
		hn.audit.Reset()
		hn.mem.Fail(tc.op, &backend.Error{Op: tc.op, Kind: backend.ErrUnavailable, Cause: "x"})
		hn.wantProblem(hn.post(tc.route, tc.body), 503, "backend_unavailable")
		if l := hn.onlyAudit(1)[0]; l["event"] != tc.event || l["outcome"] != "error" || l["reason"] != "backend_unavailable" {
			t.Errorf("%s %s: audit = %v", tc.route, tc.op, l)
		}
		hn.mem.Fail(tc.op, nil)
	}
	// Claims that fit one by one but not together are a clear 400.
	hn.wantProblem(hn.post("presign/put", directBody(strings.Repeat("<", 1000), `"bound_meta":"`+strings.Repeat("<", 1024)+`"`)), 400, "invalid_request")
}

func TestPresignGet(t *testing.T) {
	hn := newHarness(t)
	hn.mem.Serve(t)
	hn.put("img/a.png", "0123456789", "Rumbufs-Classification", "none", "Content-Type", "image/png")
	hn.put("a.html", "<html>", "Rumbufs-Classification", "none", "Content-Type", "text/html")
	hn.audit.Reset()
	before := time.Now()
	r := hn.post("presign/get", `{"key":"img/a.png","ttl_seconds":60}`)
	var out struct {
		URL       string    `json:"url"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	if err := json.Unmarshal(r.Body, &out); r.Status != 200 || err != nil || r.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("mint = %d %s", r.Status, r.Body)
	}
	if left := out.ExpiresAt.Sub(before); left < 58*time.Second || left > 65*time.Second || !strings.Contains(out.URL, "X-Amz-Expires=60&") {
		t.Errorf("expires after %v", left)
	}
	l := hn.onlyAudit(1)[0]
	if l["event"] != audit.EventURLMint || l["outcome"] != "allow" || l["class"] != "none" || l["visibility"] != "private" || l["object_id"] == nil || l["key_hmac"] != hmacOf(t, "img/a.png") {
		t.Errorf("audit = %v", l)
	}
	fetch := func(u string) resp { return toStore(t, http.MethodGet, u, http.Header{}, "") }
	if g := fetch(out.URL); g.Status != 200 || string(g.Body) != "0123456789" || g.Header.Get("Content-Disposition") != "inline" || g.Header.Get("Cache-Control") != "private, no-store" {
		t.Errorf("GET = %d %v %q", g.Status, g.Header, g.Body)
	}
	_ = json.Unmarshal(hn.post("presign/get", `{"key":"a.html"}`).Body, &out)
	if g := fetch(out.URL); g.Header.Get("Content-Disposition") != "attachment" {
		t.Errorf("HTML is served %q", g.Header.Get("Content-Disposition"))
	}
	if g := fetch(strings.Replace(out.URL, "attachment", "inline", 1)); g.Status != 403 {
		t.Errorf("a changed disposition = %d", g.Status)
	}
}

func TestPresignGetRefusals(t *testing.T) {
	hn := newHarness(t)
	no := false
	hn.setRules(
		access.Rule{Match: "nodirect/**", PresignDirect: &no},
		access.Rule{Match: "kyc/**", Class: backend.ClassPII},
		access.Rule{Match: "team/**", Class: backend.ClassInternal},
	)
	for _, c := range []string{"none", "internal", "pii", "sensitive"} {
		hn.put("c/"+c, "x", "Rumbufs-Classification", c)
	}
	hn.put("derived", "x")
	writeOnly := hn.addKey([]auth.Scope{auth.ObjectsWrite})
	docs := hn.addKey([]auth.Scope{auth.ObjectsRead}, "docs/")
	for _, tc := range []struct {
		name, body, authz string
		status            int
		code              string
		calls             int
		deny              bool
	}{
		{"scope", `{"key":"c/none"}`, writeOnly, 403, "scope_missing", 0, true},
		{"outside the prefix", `{"key":"c/none"}`, docs, 403, "prefix_not_allowed", 0, true},
		{"reserved", `{"key":".rumbufs/x"}`, "", 403, "reserved_prefix", 0, true},
		{"ttl zero", `{"key":"c/none","ttl_seconds":0}`, "", 400, "invalid_request", 0, false},
		{"no disposition member", `{"key":"c/none","disposition":"inline"}`, "", 400, "invalid_request", 0, false},
		{"presign_direct false", `{"key":"nodirect/a"}`, "", 409, "presign_not_allowed", 0, true},
		{"pii by rule", `{"key":"kyc/a"}`, "", 409, "presign_not_allowed", 0, true},
		{"internal by rule", `{"key":"team/a"}`, "", 409, "presign_not_allowed", 0, true},
		{"internal", `{"key":"c/internal"}`, "", 409, "presign_not_allowed", 1, true},
		{"pii", `{"key":"c/pii"}`, "", 409, "presign_not_allowed", 1, true},
		{"sensitive", `{"key":"c/sensitive"}`, "", 409, "presign_not_allowed", 1, true},
		{"derived pii", `{"key":"derived"}`, "", 409, "presign_not_allowed", 1, true},
		{"missing", `{"key":"nothing"}`, "", 404, "not_found", 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hn.t = t
			hn.audit.Reset()
			before := len(hn.mem.Calls())
			var hdr []string
			if tc.authz != "" {
				hdr = []string{"Authorization", tc.authz}
			}
			hn.wantProblem(hn.post("presign/get", tc.body, hdr...), tc.status, tc.code)
			if got := hn.mem.Calls()[before:]; len(got) != tc.calls || count(got, "PresignGet") != 0 {
				t.Errorf("backend calls = %v", got)
			}
			if tc.deny {
				if l := hn.wantDeny(tc.code); (l["object_id"] != nil) != (tc.calls > 0) {
					t.Errorf("audit = %v", l)
				}
			} else {
				hn.onlyAudit(0)
			}
		})
	}
	hn.t = t
	hn.wantProblem(hn.obj(http.MethodPost, "/v1/stores/files/presign/get", []byte(`{"key":"a"}`), "Content-Type", "text/plain"), 415, "unsupported_media_type")
	hn.wantProblem(hn.post("presign/get", `{"key":"`+strings.Repeat("a", 17<<10)+`"}`), 413, "payload_too_large")
	hn.useCaps(func(c *backend.Capabilities) { c.Presign = false })
	hn.put("c/none", "x", "Rumbufs-Classification", "none")
	hn.audit.Reset()
	hn.wantProblem(hn.post("presign/get", `{"key":"c/none"}`), 501, "capability_not_supported")
	if l := hn.onlyAudit(1)[0]; l["event"] != audit.EventURLMint || l["outcome"] != "error" {
		t.Errorf("audit = %v", l)
	}
}
