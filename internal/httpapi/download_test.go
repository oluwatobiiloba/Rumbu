package httpapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/oluwatobiiloba/rumbufs/internal/access"
	"github.com/oluwatobiiloba/rumbufs/internal/audit"
	"github.com/oluwatobiiloba/rumbufs/internal/backend"
	"github.com/oluwatobiiloba/rumbufs/internal/backend/memfake"
	"github.com/oluwatobiiloba/rumbufs/internal/key"
	"github.com/oluwatobiiloba/rumbufs/internal/ratelimit"
	"github.com/oluwatobiiloba/rumbufs/internal/token"
)

// redeem fetches a signed URL with no API key.
func (hn *harness) redeem(u string, hdr ...string) resp {
	hn.t.Helper()
	return hn.obj(http.MethodGet, u, nil, append([]string{"Authorization", "-"}, hdr...)...)
}

// wantAuthFail checks that the only audit line is auth.fail with reason, and
// that the actor has an ID only when the token was RumbuFS's own.
func (hn *harness) wantAuthFail(reason string, named bool) map[string]any {
	hn.t.Helper()
	l := hn.onlyAudit(1)[0]
	actor, _ := l["actor"].(map[string]any)
	if l["event"] != audit.EventAuthFail || l["outcome"] != "deny" || l["reason"] != reason || actor["type"] != "signed_url" {
		hn.t.Fatalf("audit = %v, want auth.fail %s", l, reason)
	}
	if _, has := actor["id"]; has != named {
		hn.t.Errorf("actor = %v, want an id: %v", actor, named)
	}
	return l
}

func TestRedeemDownload(t *testing.T) {
	hn := newHarness(t)
	hn.put("docs/a.txt", "0123456789", "Content-Type", "text/plain")
	u, _ := hn.mintOK("docs/a.txt")
	hn.audit.Reset()
	r := hn.redeem(u)
	if r.Status != 200 || string(r.Body) != "0123456789" {
		t.Fatalf("got %d %q", r.Status, r.Body)
	}
	for n, want := range map[string]string{
		"Content-Type": "text/plain", "Content-Length": "10", "Accept-Ranges": "bytes",
		"Cache-Control": "private, no-store", "X-Content-Type-Options": "nosniff", "Content-Security-Policy": "sandbox",
		"Content-Disposition": `attachment; filename="download"`,
	} {
		if got := r.Header.Get(n); got != want {
			t.Errorf("%s = %q, want %q", n, got, want)
		}
	}
	if r.Header.Get("ETag") == "" || r.Header.Get("Last-Modified") == "" {
		t.Errorf("headers = %v", r.Header)
	}
	l := hn.onlyAudit(1)[0]
	actor, _ := l["actor"].(map[string]any)
	if l["event"] != audit.EventURLRedeem || l["outcome"] != "allow" || l["class"] != "pii" || l["visibility"] != "private" ||
		l["store"] != "files" || l["object_id"] == nil || l["client_ip"] == nil ||
		l["key_hmac"] != (key.Ref{Store: "files", Key: mustKey(t, "docs/a.txt")}).HMAC() ||
		actor["type"] != "signed_url" || actor["id"] != key.Sum("tok|"+strings.TrimPrefix(u, "/v1/d/")) {
		t.Errorf("audit = %v", l)
	}
}

func TestRedeemRanges(t *testing.T) {
	hn := newHarness(t)
	hn.put("r", "0123456789", "Rumbufs-Classification", "none")
	u, _ := hn.mintOK("r")
	etag := hn.redeem(u).Header.Get("ETag")
	for _, tc := range []struct {
		name         string
		hdr          []string
		status       int
		body, crange string
	}{
		{"range", []string{"Range", "bytes=2-4"}, 206, "234", "bytes 2-4/10"},
		{"open end", []string{"Range", "bytes=7-"}, 206, "789", "bytes 7-9/10"},
		{"suffix", []string{"Range", "bytes=-3"}, 206, "789", "bytes 7-9/10"},
		{"past the end", []string{"Range", "bytes=8-99"}, 206, "89", "bytes 8-9/10"},
		{"unknown unit", []string{"Range", "lines=1-2"}, 200, "0123456789", ""},
		{"if-range match", []string{"Range", "bytes=2-4", "If-Range", etag}, 206, "234", "bytes 2-4/10"},
		{"if-range stale", []string{"Range", "bytes=2-4", "If-Range", `"old"`}, 200, "0123456789", ""},
		{"if-range stale, unsatisfiable", []string{"Range", "bytes=50-", "If-Range", `"old"`}, 200, "0123456789", ""},
	} {
		r := hn.redeem(u, tc.hdr...)
		if r.Status != tc.status || string(r.Body) != tc.body || r.Header.Get("Content-Range") != tc.crange {
			t.Errorf("%s: %d %q %q", tc.name, r.Status, r.Body, r.Header.Get("Content-Range"))
		}
	}
	hn.audit.Reset()
	for _, h := range []string{"bytes=50-", "bytes=-0"} {
		r := hn.redeem(u, "Range", h)
		hn.wantProblem(r, 416, "range_not_satisfiable")
		if r.Header.Get("Content-Range") != "bytes */10" || r.Header.Get("ETag") != "" {
			t.Errorf("%s: headers = %v", h, r.Header)
		}
	}
	hn.onlyAudit(0)
}

// TestRedeemDisposition: inline needs the token to ask for it, class none and
// a raster image. SVG and HTML are always attachments.
func TestRedeemDisposition(t *testing.T) {
	hn := newHarness(t)
	for _, tc := range []struct{ name, ct, class, disp, want string }{
		{"a", "image/png", "none", "inline", `inline; filename="download"`},
		{"b", "image/png", "none", "attachment", `attachment; filename="download"`},
		{"c", "image/png", "none", "", `attachment; filename="download"`},
		{"d", "image/png", "pii", "inline", `attachment; filename="download"`},
		{"e", "image/svg+xml", "none", "inline", `attachment; filename="download"`},
		{"f", "text/html", "none", "inline", `attachment; filename="download"`},
		{"g", "application/pdf", "none", "inline", `attachment; filename="download"`},
	} {
		hn.put(tc.name, "x", "Content-Type", tc.ct, "Rumbufs-Classification", tc.class)
		var m []string
		if tc.disp != "" {
			m = append(m, `"disposition":"`+tc.disp+`"`)
		}
		u, _ := hn.mintOK(tc.name, m...)
		if got := hn.redeem(u).Header.Get("Content-Disposition"); got != tc.want {
			t.Errorf("%s %s %s: %q, want %q", tc.ct, tc.class, tc.disp, got, tc.want)
		}
	}
	for _, tc := range []struct{ class, want string }{
		{"none", "attachment; filename*=UTF-8''q4.pdf"},
		{"internal", "attachment; filename*=UTF-8''q4.pdf"},
		{"pii", `attachment; filename="download"`},
	} {
		m := backend.Meta{ID: accID, Visibility: backend.Private, Filename: "q4.pdf"}
		m.Class, _ = backend.LookupClass(tc.class)
		k := "named/" + tc.class
		hn.mem.PutRaw(k, []byte("x"), m.Encode())
		u, _ := hn.mintOK(k)
		if got := hn.redeem(u).Header.Get("Content-Disposition"); got != tc.want {
			t.Errorf("filename, class %s: %q, want %q", tc.class, got, tc.want)
		}
	}
}

// TestRedeemEmptyObject: a zero-byte file is a 200, and any range of it a 416.
func TestRedeemEmptyObject(t *testing.T) {
	hn := newHarness(t)
	hn.mem.PutRaw("empty", nil, nil)
	u, _ := hn.mintOK("empty")
	if r := hn.redeem(u); r.Status != 200 || len(r.Body) != 0 || r.Header.Get("Content-Length") != "0" {
		t.Errorf("got %d %v", r.Status, r.Header)
	}
	r := hn.redeem(u, "Range", "bytes=0-")
	hn.wantProblem(r, 416, "range_not_satisfiable")
}

func TestRedeemAfterClassRaised(t *testing.T) {
	hn := newHarness(t)
	authz := hn.publicKey()
	hn.put("a", "secret-body", "Rumbufs-Classification", "none")
	long, _ := hn.mintOK("a", `"ttl_seconds":3600`)
	short, _ := hn.mintOK("a", `"ttl_seconds":60`)
	if r := hn.accPatch("a", `{"classification":"pii"}`, "Authorization", authz); r.Status != 200 {
		t.Fatalf("PATCH = %d %s", r.Status, r.Body)
	}
	for _, hdr := range [][]string{nil, {"Range", "bytes=0-1"}, {"Range", "bytes=99-"}} {
		hn.audit.Reset()
		r := hn.redeem(long, hdr...)
		hn.wantProblem(r, 401, "token_invalid")
		if r.Header.Get("Content-Range") != "" || r.Header.Get("ETag") != "" {
			t.Errorf("a refusal describes the object: %v", r.Header)
		}
		if l := hn.wantAuthFail("token_invalid", true); l["class"] != "pii" || l["object_id"] == nil || l["key_hmac"] == nil {
			t.Errorf("audit = %v", l)
		}
	}
	if r := hn.redeem(short); r.Status != 200 {
		t.Errorf("a token inside the new cap = %d %s", r.Status, r.Body)
	}
}

func TestRedeemAfterRuleTightened(t *testing.T) {
	hn := newHarness(t)
	hn.put("a", "x", "Rumbufs-Classification", "none")
	u, _ := hn.mintOK("a", `"ttl_seconds":3600`)
	hn.setRules(access.Rule{Match: "a", SignedURLMaxTTL: time.Hour})
	if r := hn.redeem(u); r.Status != 200 {
		t.Fatalf("a rule equal to the lifetime refused: %d %s", r.Status, r.Body)
	}
	hn.setRules(access.Rule{Match: "a", SignedURLMaxTTL: time.Hour - time.Second})
	before := len(hn.mem.Calls())
	hn.audit.Reset()
	hn.wantProblem(hn.redeem(u), 401, "token_invalid")
	hn.wantAuthFail("token_invalid", true)
	hn.wantNoCalls(before)

	// A rule that raises the class needs no metadata change to take effect.
	hn.setRules(access.Rule{Match: "a", Class: backend.ClassSensitive})
	hn.wantProblem(hn.redeem(u), 401, "token_invalid")

	// So does a lowered class cap.
	hn.policies = nil
	hn.tokens.Caps.None = time.Minute
	hn.rebuild()
	hn.wantProblem(hn.redeem(u), 401, "token_invalid")
}

// swapOnGet runs swap just before each Get, so the object a Head described is
// not the one the Get returns.
type swapOnGet struct {
	*memfake.Fake
	swap func()
}

func (s swapOnGet) Get(ctx context.Context, k key.Key, o backend.GetOptions) (*backend.Object, error) {
	s.swap()
	return s.Fake.Get(ctx, k, o)
}

// TestRedeemObjectChangesMidway: raising a class rewrites only metadata, so
// the ETag stays the same and only the served object's own metadata shows it.
func TestRedeemObjectChangesMidway(t *testing.T) {
	meta := func(cls backend.Class) map[string]string {
		return backend.Meta{ID: accID, Visibility: backend.Private, Class: cls}.Encode()
	}
	for _, tc := range []struct {
		name   string
		swap   func(*memfake.Fake)
		hdr    []string
		status int
		code   string
		body   string
	}{
		{"class raised", func(m *memfake.Fake) { m.PutRaw("a", []byte("0123456789"), meta(backend.ClassPII)) }, nil, 401, "token_invalid", ""},
		{"class raised, ranged", func(m *memfake.Fake) { m.PutRaw("a", []byte("0123456789"), meta(backend.ClassPII)) }, []string{"Range", "bytes=0-3"}, 401, "token_invalid", ""},
		{"replaced", func(m *memfake.Fake) { m.PutRaw("a", []byte("new"), meta(backend.ClassNone)) }, nil, 200, "", "new"},
		{"replaced, ranged", func(m *memfake.Fake) { m.PutRaw("a", []byte("abcdefghij"), meta(backend.ClassNone)) }, []string{"Range", "bytes=0-3"}, 503, "backend_unavailable", ""},
		{"shrunk, ranged", func(m *memfake.Fake) { m.PutRaw("a", []byte("n"), meta(backend.ClassNone)) }, []string{"Range", "bytes=4-6"}, 503, "backend_unavailable", ""},
		{"deleted", func(m *memfake.Fake) { _ = m.Delete(context.Background(), mustKey(t, "a")) }, nil, 404, "not_found", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hn := newHarness(t)
			hn.mem.PutRaw("a", []byte("0123456789"), meta(backend.ClassNone))
			u, _ := hn.mintOK("a", `"ttl_seconds":3600`)
			hn.deps.Stores["files"] = swapOnGet{hn.mem, func() { tc.swap(hn.mem) }}
			hn.h = New(hn.deps)
			r := hn.redeem(u, tc.hdr...)
			if tc.code != "" {
				hn.wantProblem(r, tc.status, tc.code)
				return
			}
			if r.Status != tc.status || string(r.Body) != tc.body {
				t.Errorf("got %d %q", r.Status, r.Body)
			}
		})
	}
}

func TestRedeemMissingObject(t *testing.T) {
	hn := newHarness(t)
	hn.put("a", "x")
	u, _ := hn.mintOK("a")
	hn.obj(http.MethodDelete, objBase+"a", nil)
	hn.audit.Reset()
	hn.wantProblem(hn.redeem(u), 404, "not_found")
	hn.onlyAudit(0)
}

func TestRedeemBackendFailures(t *testing.T) {
	hn := newHarness(t)
	hn.put("a", "0123456789")
	u, _ := hn.mintOK("a")
	for _, op := range []string{"Head", "Get"} {
		hn.audit.Reset()
		hn.mem.Fail(op, &backend.Error{Op: op, Kind: backend.ErrThrottled, Cause: "x"})
		r := hn.redeem(u)
		hn.wantProblem(r, 503, "backend_unavailable")
		if r.Header.Get("Retry-After") != "1" {
			t.Errorf("%s: Retry-After = %q", op, r.Header.Get("Retry-After"))
		}
		if l := hn.onlyAudit(1)[0]; l["event"] != audit.EventURLRedeem || l["outcome"] != "error" || l["reason"] != "backend_unavailable" {
			t.Errorf("%s: audit = %v", op, l)
		}
		hn.mem.Fail(op, nil)
	}
	// The store fails after the headers are out.
	hn.deps.Stores["files"] = failingGet{hn.mem}
	hn.h = New(hn.deps)
	hn.audit.Reset()
	hn.redeem(u)
	if l := hn.onlyAudit(1)[0]; l["event"] != audit.EventURLRedeem || l["outcome"] != "error" || l["reason"] != "backend_unavailable" {
		t.Errorf("audit = %v", l)
	}
}

// TestTokenErrorsHTTP: each bad token gets its code before any backend call,
// and a token RumbuFS did not make is never told more than token_invalid or, for
// an unknown key ID, token_revoked.
func TestTokenErrorsHTTP(t *testing.T) {
	hn := newHarness(t)
	move := hn.fixClock()
	hn.put("a", "x", "Rumbufs-Classification", "none")
	good, _ := hn.mintOK("a", `"ttl_seconds":60`)
	dl := func(r *token.Ring, store, k string) string {
		s, _, err := r.MintDownload(token.Download{Store: store, Key: mustKey(t, k), Class: backend.ClassNone}, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		return "/v1/d/" + s
	}
	otherSecret := hn.ring(token.Key{ID: "k1", Secret: []byte("another-secret-0123456789abcdefg")})
	otherID := hn.ring(token.Key{ID: "gone", Secret: hn.signing[0].Secret})
	up, _, err := hn.tokens.Ring.MintUpload(token.Upload{ID: accID, Store: "files", Mode: token.Intake}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	reserved, folder, unknown := dl(hn.tokens.Ring, "files", ".rumbufs/x"), dl(hn.tokens.Ring, "files", "docs/"), dl(hn.tokens.Ring, "closed", "a")
	forged, removed := dl(otherSecret, "files", "a"), dl(otherID, "files", "a")
	body := strings.TrimPrefix(good, "/v1/d/v4.local.")
	for _, tc := range []struct {
		name, url, code string
		named           bool
		after           time.Duration
	}{
		{"garbage", "/v1/d/garbage", "token_invalid", false, 0},
		{"no footer", "/v1/d/v4.local." + strings.Split(body, ".")[0], "token_invalid", false, 0},
		{"truncated", good[:len(good)-1], "token_invalid", false, 0},
		{"percent-encoded", "/v1/d/v4%2Elocal." + body, "token_invalid", false, 0},
		{"too long", "/v1/d/v4.local." + strings.Repeat("A", 9000) + ".azE", "token_invalid", false, 0},
		{"wrong purpose", "/v1/d/" + up, "token_invalid", false, 0},
		{"forged", forged, "token_invalid", false, 0},
		{"removed key", removed, "token_revoked", false, 0},
		{"reserved key", reserved, "token_invalid", true, 0},
		{"folder key", folder, "token_invalid", true, 0},
		{"store gone", unknown, "token_invalid", true, 0},
		{"expired", good, "token_expired", true, time.Minute},
		{"forged and expired", forged, "token_invalid", false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hn.t = t
			move(tc.after)
			hn.audit.Reset()
			before := len(hn.mem.Calls())
			r := hn.redeem(tc.url)
			hn.wantProblem(r, 401, tc.code)
			hn.wantAuthFail(tc.code, tc.named)
			hn.wantNoCalls(before)
		})
	}
}

// TestTokenInvalidIsOneAnswer: a forged token and a real one that the rules now
// refuse get the same body.
func TestTokenInvalidIsOneAnswer(t *testing.T) {
	hn := newHarness(t)
	hn.put("a", "x", "Rumbufs-Classification", "none")
	u, _ := hn.mintOK("a", `"ttl_seconds":3600`)
	hn.setRules(access.Rule{Match: "a", Class: backend.ClassSensitive})
	refused, forged := hn.redeem(u), hn.redeem("/v1/d/garbage")
	if a, b := stripRequestID(t, refused.Body), stripRequestID(t, forged.Body); a != b || !headersEqual(refused.Header, forged.Header) {
		t.Errorf("answers differ:\n%s %v\n%s %v", a, refused.Header, b, forged.Header)
	}
}

func TestRotatedKeyStillRedeems(t *testing.T) {
	hn := newHarness(t)
	hn.put("a", "x")
	u, _ := hn.mintOK("a")
	next := token.Key{ID: "k2", Secret: []byte("signing-key-two-0123456789abcdef")}
	hn.signing = []token.Key{next, hn.signing[0]}
	hn.rebuild()
	if r := hn.redeem(u); r.Status != 200 {
		t.Fatalf("after rotation = %d %s", r.Status, r.Body)
	}
	hn.signing = []token.Key{next}
	hn.rebuild()
	hn.wantProblem(hn.redeem(u), 401, "token_revoked")
}

// TestTokenNeverLogged sends a token whose key carries a canary through every
// answer the route gives. Neither may reach a log, audit line, metric or
// response.
func TestTokenNeverLogged(t *testing.T) {
	hn := newHarness(t)
	move := hn.fixClock()
	k := "kyc/" + canary + ".pdf"
	hn.put(k, "0123456789", "Rumbufs-Classification", "none")
	u, _ := hn.mintOK(k, `"ttl_seconds":3600`)
	secret := strings.Split(strings.TrimPrefix(u, "/v1/d/v4.local."), ".")[0]
	var seen []resp
	do := func(status int, target string, hdr ...string) {
		r := hn.redeem(target, hdr...)
		if r.Status != status {
			t.Errorf("status %d, want %d: %s", r.Status, status, r.Body)
		}
		seen = append(seen, r)
	}
	do(200, u)
	do(206, u, "Range", "bytes=0-1")
	do(416, u, "Range", "bytes=99-")
	do(401, u+"A")
	do(401, u[:len(u)-6]+"%2Ea")
	hn.mem.Fail("Get", &backend.Error{Op: "Get", Kind: backend.ErrUnavailable, Cause: "x"})
	do(503, u)
	hn.mem.Fail("Get", nil)
	hn.deps.Stores["files"] = panicBackend{hn.mem}
	hn.h = New(hn.deps)
	do(500, u)
	hn.rebuild()
	hn.obj(http.MethodDelete, objBase+k, nil)
	do(404, u)
	move(2 * time.Hour)
	do(401, u)
	hn.tokens.RateLimit = ratelimit.Config{PerSecond: 0.001, Burst: 1, Clients: 1}
	hn.rebuild()
	do(401, u)
	do(429, u)
	hn.serve(http.MethodPost, u, "", "192.0.2.10:4000") // 404: not a route
	for i, r := range seen {
		all := string(r.Body)
		for n, v := range r.Header {
			all += n + strings.Join(v, ",")
		}
		if strings.Contains(all, secret) || strings.Contains(all, canary) {
			t.Errorf("response %d carries the token or the key", i)
		}
	}
	_, mb := hn.serve(http.MethodGet, "/metrics", "", "192.0.2.10:4000")
	for name, s := range map[string]string{"log": hn.logs.String(), "audit": hn.audit.String(), "metrics": string(mb)} {
		if strings.Contains(s, secret) || strings.Contains(s, canary) {
			t.Errorf("%s carries the token or the key", name)
		}
		if s == "" {
			t.Errorf("%s is empty: the test saw nothing", name)
		}
	}
	if !strings.Contains(hn.logs.String(), `"route":"/v1/d/{token}"`) {
		t.Error("the access log has no route pattern for the download")
	}
}

func TestTokenRateLimit(t *testing.T) {
	hn := newHarness(t)
	hn.put("a", "x")
	u, _ := hn.mintOK("a")
	hn.tokens.RateLimit = ratelimit.Config{PerSecond: 0.001, Burst: 2, Clients: 10}
	hn.rebuild()
	for range 2 {
		if r := hn.redeem(u); r.Status != 200 {
			t.Fatalf("inside the burst = %d", r.Status)
		}
	}
	hn.audit.Reset()
	before := len(hn.mem.Calls())
	r := hn.redeem(u)
	hn.wantProblem(r, 429, "rate_limited")
	if r.Header.Get("Retry-After") != "1" {
		t.Errorf("Retry-After = %q", r.Header.Get("Retry-After"))
	}
	hn.onlyAudit(0)
	hn.wantNoCalls(before)
	if rep, _ := hn.serve(http.MethodGet, u, "", "192.0.2.99:1"); rep.StatusCode != 200 {
		t.Errorf("another client = %d", rep.StatusCode)
	}
	if r := hn.obj(http.MethodGet, objBase+"a", nil); r.Status != 200 {
		t.Errorf("the API route shares the limit: %d", r.Status)
	}
}

// raw sends a request the contract does not describe, such as a preflight.
func (hn *harness) raw(method, target string, hdr ...string) *httptest.ResponseRecorder {
	r := newReq(method, target, "192.0.2.10:4000")
	for i := 0; i+1 < len(hdr); i += 2 {
		r.Header.Set(hdr[i], hdr[i+1])
	}
	return serveReq(hn.h, r)
}

func TestCORS(t *testing.T) {
	hn := newHarness(t)
	hn.put("a", "x")
	u, _ := hn.mintOK("a")
	const app, evil = "https://app.example.com", "https://evil.example.com"
	corsHeaders := func(h http.Header) (out []string) {
		for n := range h {
			if strings.HasPrefix(n, "Access-Control-") {
				out = append(out, n)
			}
		}
		return out
	}
	preflight := []string{"Origin", app, "Access-Control-Request-Method", "GET"}

	// Off by default.
	if rec := hn.raw(http.MethodOptions, u, preflight...); rec.Code != 404 || len(corsHeaders(rec.Header())) != 0 {
		t.Errorf("off: OPTIONS = %d %v", rec.Code, rec.Header())
	}
	if rec := hn.raw(http.MethodGet, u, "Origin", app); rec.Code != 200 || len(corsHeaders(rec.Header())) != 0 || rec.Header().Get("Vary") != "" {
		t.Errorf("off: GET = %d %v", rec.Code, rec.Header())
	}

	hn.tokens.CORSOrigins = []string{"https://one.example.com", app}
	hn.tokens.RateLimit = ratelimit.Config{PerSecond: 0.001, Burst: 3, Clients: 10}
	hn.rebuild()
	before := len(hn.mem.Calls())
	rec := hn.raw(http.MethodOptions, u, preflight...)
	h := rec.Header()
	if rec.Code != 204 || rec.Body.Len() != 0 || h.Get("Access-Control-Allow-Origin") != app || h.Get("Vary") != "Origin" ||
		h.Get("Access-Control-Allow-Methods") != "GET" || !strings.Contains(h.Get("Access-Control-Allow-Headers"), "If-Range") {
		t.Errorf("preflight = %d %v", rec.Code, h)
	}
	hn.wantNoCalls(before)
	for _, origin := range []string{evil, "null", "https://app.example.com.evil.com", "http://app.example.com", ""} {
		for _, m := range []string{http.MethodOptions, http.MethodGet} {
			hn.rebuild()
			var hdr []string
			if origin != "" {
				hdr = []string{"Origin", origin}
			}
			if rec := hn.raw(m, u, hdr...); len(corsHeaders(rec.Header())) != 0 || rec.Header().Get("Vary") != "Origin" {
				t.Errorf("%s from %q: %v", m, origin, rec.Header())
			}
		}
	}
	// A page must be able to read a success, a refusal and a 429.
	hn.rebuild()
	for i, want := range []int{200, 200, 401, 429} {
		target := u
		if want == 401 {
			target = "/v1/d/garbage"
		}
		rec := hn.raw(http.MethodGet, target, "Origin", app)
		if h := rec.Header(); rec.Code != want || h.Get("Access-Control-Allow-Origin") != app || h.Get("Access-Control-Allow-Credentials") != "" ||
			!strings.Contains(h.Get("Access-Control-Expose-Headers"), "Content-Disposition") {
			t.Errorf("request %d = %d, want %d: %v", i, rec.Code, want, h)
		}
	}
	// Only the token routes have CORS.
	for _, target := range []string{objBase + "a", pubBase + "a", mintPath} {
		if rec := hn.raw(http.MethodOptions, target, preflight...); rec.Code != 404 || len(corsHeaders(rec.Header())) != 0 {
			t.Errorf("OPTIONS %s = %d %v", target, rec.Code, rec.Header())
		}
	}

	hn.tokens.CORSOrigins = []string{"*"}
	hn.rebuild()
	if rec := hn.raw(http.MethodGet, u, "Origin", evil); rec.Header().Get("Access-Control-Allow-Origin") != "*" {
		t.Errorf("star = %v", rec.Header())
	}
}
