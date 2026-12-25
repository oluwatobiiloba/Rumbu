package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/oluwatobiiloba/rumbufs/internal/access"
	"github.com/oluwatobiiloba/rumbufs/internal/audit"
	"github.com/oluwatobiiloba/rumbufs/internal/auth"
	"github.com/oluwatobiiloba/rumbufs/internal/backend"
	"github.com/oluwatobiiloba/rumbufs/internal/key"
	"github.com/oluwatobiiloba/rumbufs/internal/ratelimit"
	"github.com/oluwatobiiloba/rumbufs/internal/token"
)

// directHarness is a harness whose store takes presigned requests and whose
// default key may publish.
func directHarness(t *testing.T) *harness {
	t.Helper()
	hn := newHarness(t)
	hn.mem.Serve(t)
	hn.entries[0].Scopes = append(hn.entries[0].Scopes, auth.AccessWrite)
	hn.rebuild()
	return hn
}

// finish calls complete with no API key.
func (hn *harness) finish(p presigned) resp {
	hn.t.Helper()
	return hn.obj(http.MethodPost, "/v1/u/"+p.Token+"/complete", nil, "Authorization", "-")
}

// uploaded mints a presigned PUT for k and sends body to it.
func (hn *harness) uploaded(k, body string, members ...string) presigned {
	hn.t.Helper()
	p := hn.direct(k, members...)
	if status := hn.send(p, body); status != 200 {
		hn.t.Fatalf("the signed PUT = %d", status)
	}
	return p
}

func (hn *harness) wantStored(k, body, visibility string) {
	hn.t.Helper()
	data, meta, ok := hn.mem.Object(k)
	if !ok || string(data) != body || meta["rumbufs-visibility"] != visibility {
		hn.t.Errorf("stored %v %q with %v, want %q, %s", ok, data, meta, body, visibility)
	}
}

func (hn *harness) wantGone(k string) {
	hn.t.Helper()
	if _, _, ok := hn.mem.Object(k); ok {
		hn.t.Errorf("%s is still stored", k)
	}
}

func TestComplete(t *testing.T) {
	for _, tc := range []struct{ visibility, class, want string }{
		{"private", "pii", "pii"},
		{"public", "", "none"},
		{"public", "internal", "internal"},
	} {
		t.Run(tc.visibility+" "+tc.want, func(t *testing.T) {
			hn := directHarness(t)
			members := []string{`"content_type":"text/plain"`, `"size":5`, `"bound_meta":"case <7>"`, fmt.Sprintf(`"visibility":%q`, tc.visibility)}
			if tc.class != "" {
				members = append(members, fmt.Sprintf(`"classification":%q`, tc.class))
			}
			p := hn.uploaded("docs/a.txt", "hello", members...)
			hn.wantStored("docs/a.txt", "hello", "private")
			hn.audit.Reset()
			hn.logs.Reset()
			r := hn.finish(p)
			var out map[string]any
			if err := json.Unmarshal(r.Body, &out); r.Status != 200 || err != nil {
				t.Fatalf("complete = %d %s", r.Status, r.Body)
			}
			c := hn.directClaims(p)
			if out["key"] != "docs/a.txt" || out["size"] != 5.0 || out["content_type"] != "text/plain" || out["object_id"] != c.ObjectID || out["etag"] == "" ||
				strings.HasPrefix(fmt.Sprint(out["last_modified"]), "0001") {
				t.Errorf("answer = %s", r.Body)
			}
			hn.wantStored("docs/a.txt", "hello", tc.visibility)

			l := hn.onlyAudit(1)[0]
			typ, id := actorOf(l)
			if l["event"] != audit.EventObjectWrite || l["outcome"] != "allow" || typ != "upload_token" || id != c.ID || l["object_id"] != c.ObjectID ||
				l["store"] != "files" || l["key_hmac"] != hmacOf(t, "docs/a.txt") || l["class"] != tc.want || l["visibility"] != tc.visibility {
				t.Errorf("audit = %v", l)
			}
			ev := hn.logLines("object.created")
			if len(ev) != 1 || ev[0]["bound_meta"] != "case <7>" || ev[0]["object_id"] != c.ObjectID || ev[0]["class"] != tc.want ||
				ev[0]["visibility"] != tc.visibility || ev[0]["size_bytes"] != 5.0 || ev[0]["intake"] != nil || ev[0]["key"] != hmacOf(t, "docs/a.txt") {
				t.Errorf("object.created = %v", ev)
			}
		})
	}
}

// TestCompletePublishesAtOnce: a visitor who asked too early is not answered
// from the cache of missing objects.
func TestCompletePublishesAtOnce(t *testing.T) {
	hn := directHarness(t)
	p := hn.uploaded("a", "hello", `"visibility":"public"`)
	get := func() int {
		r, _ := hn.serve(http.MethodGet, "/p/files/a", "", "192.0.2.10:4000")
		return r.StatusCode
	}
	if s := get(); s != 404 {
		t.Fatalf("before complete = %d", s)
	}
	if r := hn.finish(p); r.Status != 200 {
		t.Fatalf("complete = %d %s", r.Status, r.Body)
	}
	if s := get(); s != 200 {
		t.Errorf("after complete = %d", s)
	}
}

// TestCompleteTwice: the first answer may be lost, so a repeat succeeds, and
// each call that finishes is recorded.
func TestCompleteTwice(t *testing.T) {
	hn := directHarness(t)
	p := hn.uploaded("a", "hello", `"visibility":"public"`)
	hn.audit.Reset()
	first := hn.finish(p)
	copies := count(hn.mem.Calls(), "Copy")
	second := hn.finish(p)
	if first.Status != 200 || second.Status != 200 {
		t.Fatalf("complete = %d, then %d %s", first.Status, second.Status, second.Body)
	}
	if n := count(hn.mem.Calls(), "Copy"); n != copies || copies != 1 {
		t.Errorf("%d copies, then %d", copies, n)
	}
	hn.wantStored("a", "hello", "public")
	hn.onlyAudit(2)
	if n := len(hn.logLines("object.created")); n != 2 {
		t.Errorf("%d object.created lines", n)
	}
	// The visibility is applied again, in both directions.
	hn.accPatch("a", `{"visibility":"private"}`)
	if r := hn.finish(p); r.Status != 200 {
		t.Fatalf("third complete = %d %s", r.Status, r.Body)
	}
	hn.wantStored("a", "hello", "public")
	q := hn.uploaded("b", "hello")
	hn.finish(q)
	hn.accPatch("b", `{"visibility":"public"}`)
	hn.finish(q)
	hn.wantStored("b", "hello", "private")
}

func TestCompleteChecks(t *testing.T) {
	hn := directHarness(t)
	hn.setRules(access.Rule{Match: "small/**", MaxBytes: 20, AllowedTypes: []string{"image/png", "text/plain"}})
	png := `"content_type":"image/png"`
	for _, tc := range []struct {
		name, key, body string
		members         []string
		status          int
		code, event     string
	}{
		{"over max_bytes", "small/a", pngBytes, []string{png}, 413, "payload_too_large", "policy.deny"},
		{"larger than declared", "a", "123456", []string{`"size":5`}, 422, "upload_mismatch", "object.write"},
		{"smaller than declared", "a", "1234", []string{`"size":5`, `"visibility":"public"`}, 422, "upload_mismatch", "object.write"},
		{"not empty, declared empty", "a", "1", []string{`"size":0`}, 422, "upload_mismatch", "object.write"},
		{"over both", "small/a", strings.Repeat("x", 21), []string{`"size":5`, png}, 413, "payload_too_large", "policy.deny"},
		{"HTML signed as PNG", "small/a", "<html><script>", []string{png}, 415, "unsupported_media_type", "policy.deny"},
		{"empty PNG", "small/a", "", []string{png}, 415, "unsupported_media_type", "policy.deny"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hn.t = t
			p := hn.uploaded(tc.key, tc.body, tc.members...)
			hn.audit.Reset()
			hn.logs.Reset()
			hn.wantProblem(hn.finish(p), tc.status, tc.code)
			hn.wantGone(tc.key)
			l := hn.onlyAudit(1)[0]
			if typ, id := actorOf(l); l["event"] != tc.event || l["reason"] != tc.code || l["outcome"] == "allow" || typ != "upload_token" ||
				id != hn.directClaims(p).ID || l["object_id"] != hn.directClaims(p).ObjectID {
				t.Errorf("audit = %v", l)
			}
			if len(hn.logLines("object.created")) != 0 {
				t.Error("a refused upload was announced")
			}
			hn.audit.Reset()
			hn.wantProblem(hn.finish(p), 404, "not_found")
			hn.onlyAudit(0)
		})
	}
	hn.t = t
	for k, body := range map[string]string{"small/at": pngBytes[:20], "small/short": pngBytes[:8]} {
		if r := hn.finish(hn.uploaded(k, body, png)); r.Status != 200 {
			t.Errorf("%s = %d %s", k, r.Status, r.Body)
		}
	}
	// Without a rule on types the bytes are not read, as for a proxy PUT.
	p := hn.uploaded("free", "<html>", png)
	before := count(hn.mem.Calls(), "Get")
	if r := hn.finish(p); r.Status != 200 || count(hn.mem.Calls(), "Get") != before {
		t.Errorf("no rule on types = %d, %d reads", r.Status, count(hn.mem.Calls(), "Get")-before)
	}
}

// TestCompleteForeignObjectUntouched: on a store without conditional writes
// another writer can take the key between the mint and complete. Its object is
// neither deleted, published nor described.
func TestCompleteForeignObjectUntouched(t *testing.T) {
	hn := directHarness(t)
	hn.reusable = true
	hn.useCaps(func(c *backend.Capabilities) { c.ConditionalPut = false })
	hn.setRules(access.Rule{Match: "r/**", MaxBytes: 3})
	for name, k := range map[string]string{"fits": "a", "over the token's limits": "r/a"} {
		p := hn.uploaded(k, "abc", `"visibility":"public"`, `"size":3`)
		hn.mem.PutRaw(k, []byte("somebody else's"), (backend.Meta{ID: accID, Class: backend.ClassPII}).Encode())
		hn.audit.Reset()
		r := hn.finish(p)
		hn.wantProblem(r, 422, "upload_mismatch")
		if strings.Contains(string(r.Body), accID) || strings.Contains(string(r.Body), "pii") {
			t.Errorf("%s: the answer describes the object: %s", name, r.Body)
		}
		hn.wantStored(k, "somebody else's", "private")
		if l := hn.onlyAudit(1)[0]; l["event"] != audit.EventObjectWrite || l["outcome"] != "error" || l["object_id"] != hn.directClaims(p).ObjectID {
			t.Errorf("%s: audit = %v", name, l)
		}
	}
	// An object with no RumbuFS metadata is foreign too.
	p := hn.uploaded("b", "abc")
	hn.mem.PutRaw("b", []byte("raw"), nil)
	hn.wantProblem(hn.finish(p), 422, "upload_mismatch")
	if _, _, ok := hn.mem.Object("b"); !ok {
		t.Error("an unstamped object was deleted")
	}
	hn.wantProblem(hn.finish(hn.direct("never-sent")), 404, "not_found")
}

// TestCompleteTamperedStore: a store that ignores the signature lets a client
// change the access names. Complete does not build on them.
func TestCompleteTamperedStore(t *testing.T) {
	hn := directHarness(t)
	hn.mem.AcceptTampered(true)
	send := func(k string, members []string, hdr ...string) presigned {
		p := hn.direct(k, members...)
		if s := hn.send(p, "x", hdr...); s != 200 {
			t.Fatalf("PUT = %d", s)
		}
		return p
	}
	p := send("lowered", []string{`"classification":"pii"`}, "x-amz-meta-rumbufs-classification", "none")
	hn.wantProblem(hn.finish(p), 422, "upload_mismatch")
	hn.wantGone("lowered")
	p = send("generated", []string{`"classification":"pii"`}, "x-amz-meta-rumbufs-key", "generated")
	hn.wantProblem(hn.finish(p), 422, "upload_mismatch")
	hn.wantGone("generated")
	p = send("public", nil, "x-amz-meta-rumbufs-visibility", "public")
	if r := hn.finish(p); r.Status != 200 {
		t.Fatalf("complete = %d %s", r.Status, r.Body)
	}
	hn.wantStored("public", "x", "private")
	hn.setRules(access.Rule{Match: "img/**", AllowedTypes: []string{"image/png"}})
	p = send("img/a", []string{`"content_type":"image/png"`}, "Content-Type", "text/html")
	hn.wantProblem(hn.finish(p), 422, "upload_mismatch")
	hn.wantStored("img/a", "x", "private") // another type looks like a later change (R209).
	// Bytes that agree with the changed type do not help.
	p = send("img/b", []string{`"content_type":"image/png"`}, "Content-Type", "text/plain")
	hn.wantProblem(hn.finish(p), 422, "upload_mismatch")
	hn.wantStored("img/b", "x", "private")
}

// TestCompleteVisibilityNowIllegal: the file is good, so it stays, private.
func TestCompleteVisibilityNowIllegal(t *testing.T) {
	for _, tc := range []struct {
		name string
		rule access.Rule
		code string
	}{
		{"ceiling", access.Rule{MaxVisibility: visPtr(backend.Private)}, "visibility_above_ceiling"},
		{"sensitive", access.Rule{Class: backend.ClassSensitive}, "sensitive_cannot_be_public"},
		{"pii", access.Rule{Class: backend.ClassPII}, "public_pii_needs_opaque_key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hn := directHarness(t)
			p := hn.uploaded("a/b", "hello", `"visibility":"public"`, `"ttl_seconds":60`)
			tc.rule.Match = "a/**"
			hn.setRules(tc.rule)
			hn.audit.Reset()
			hn.logs.Reset()
			r := hn.finish(p)
			hn.wantProblem(r, 409, tc.code)
			if !strings.Contains(string(r.Body), "kept private") {
				t.Errorf("the answer does not say what became of the file: %s", r.Body)
			}
			hn.wantStored("a/b", "hello", "private")
			if typ, id := actorOf(hn.wantDeny(tc.code)); typ != "upload_token" || id != hn.directClaims(p).ID {
				t.Errorf("actor = %v %v", typ, id)
			}
			if len(hn.logLines("object.created")) != 0 {
				t.Error("an upload that did not finish was announced")
			}
		})
	}
}

// TestCompleteAfterRuleTightened: a token over a limit that came later is
// refused before any store call, and the file stays where it is, private.
func TestCompleteAfterRuleTightened(t *testing.T) {
	hn := directHarness(t)
	hn.setRules(access.Rule{Match: "a/**", MaxBytes: 100, AllowedTypes: []string{"text/*", "image/png"}})
	limited := hn.uploaded("a/limited", "hello", `"classification":"none"`, `"ttl_seconds":3600`, `"content_type":"text/plain"`)
	hn.policies = nil
	hn.rebuild()
	bare := hn.uploaded("a/bare", "hello", `"content_type":"text/plain"`)
	for _, tc := range []struct {
		name          string
		rule          access.Rule
		limited, bare bool
	}{
		{"nothing new", access.Rule{Visibility: visPtr(backend.Private)}, true, true},
		{"ttl equal", access.Rule{SignedURLMaxTTL: time.Hour}, true, true},
		{"ttl lower", access.Rule{SignedURLMaxTTL: time.Hour - time.Second}, false, true},
		{"class with a lower cap", access.Rule{Class: backend.ClassPII}, false, true},
		{"class with a cap below both", access.Rule{Class: backend.ClassSensitive}, false, false},
		{"size equal", access.Rule{MaxBytes: 100}, true, false},
		{"size lower", access.Rule{MaxBytes: 99}, false, false},
		{"types with it", access.Rule{AllowedTypes: []string{"text/plain"}}, true, false},
		{"types without it", access.Rule{AllowedTypes: []string{"image/png"}}, false, false},
	} {
		tc.rule.Match = "a/**"
		hn.setRules(tc.rule)
		for name, c := range map[string]struct {
			p  presigned
			ok bool
		}{"limited": {limited, tc.limited}, "bare": {bare, tc.bare}} {
			hn.audit.Reset()
			before := len(hn.mem.Calls())
			r := hn.finish(c.p)
			if c.ok {
				if r.Status != 200 {
					t.Errorf("%s, %s = %d %s", tc.name, name, r.Status, r.Body)
				}
				continue
			}
			if r.Status != 401 || r.problemCode(t) != "token_invalid" {
				t.Errorf("%s, %s = %d %s", tc.name, name, r.Status, r.Body)
				continue
			}
			hn.wantNoCalls(before)
			if l := hn.onlyAudit(1)[0]; l["event"] != audit.EventAuthFail || l["key_hmac"] != hmacOf(t, "a/"+name) {
				t.Errorf("%s: audit = %v", tc.name, l)
			}
			hn.wantStored("a/"+name, "hello", "private")
		}
	}
}

// TestCompleteTokenWithoutLimit: a token that names no size limit is wider
// than any rule that has one.
func TestCompleteTokenWithoutLimit(t *testing.T) {
	hn := directHarness(t)
	s, _, err := hn.tokens.Ring.MintUpload(token.Upload{ID: accID, Store: "files", Mode: token.Direct, Key: mustKey(t, "a"), ObjectID: accID}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	hn.mem.PutRaw("a", []byte("x"), (backend.Meta{ID: accID}).Encode())
	if r := hn.finish(presigned{Token: s}); r.Status != 200 {
		t.Fatalf("no rule = %d %s", r.Status, r.Body)
	}
	hn.setRules(access.Rule{Match: "**", MaxBytes: 100})
	hn.wantProblem(hn.finish(presigned{Token: s}), 401, "token_invalid")
}

// TestCompleteAfterClassRaised: the object's own class counts as well.
func TestCompleteAfterClassRaised(t *testing.T) {
	hn := directHarness(t)
	p := hn.uploaded("a", "hello", `"classification":"none"`, `"ttl_seconds":3600`)
	if r := hn.finish(p); r.Status != 200 {
		t.Fatalf("complete = %d %s", r.Status, r.Body)
	}
	hn.accPatch("a", `{"classification":"pii"}`)
	hn.audit.Reset()
	hn.wantProblem(hn.finish(p), 401, "token_invalid")
	if l := hn.onlyAudit(1)[0]; l["event"] != audit.EventAuthFail || l["reason"] != "token_invalid" || l["class"] != "pii" || l["visibility"] != "private" {
		t.Errorf("audit = %v", l)
	}
	hn.wantStored("a", "hello", "private")
}

func TestCompleteTokenErrors(t *testing.T) {
	hn := directHarness(t)
	move := hn.fixClock()
	at := func(f func(*token.Upload)) presigned {
		u := token.Upload{ID: accID, Store: "files", Mode: token.Direct, Key: mustKey(t, "a"), ObjectID: accID, MaxBytes: 5}
		f(&u)
		s, _, err := hn.tokens.Ring.MintUpload(u, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		return presigned{Token: s}
	}
	good := at(func(*token.Upload) {})
	intake := presigned{Token: strings.TrimPrefix(hn.intakeURL("a/", `"ttl_seconds":60`), "/v1/u/")}
	hn.put("a/x", "x")
	dl, _ := hn.mintOK("a/x")
	for _, tc := range []struct {
		name  string
		p     presigned
		code  string
		actor string
		named bool
		after time.Duration
	}{
		{"garbage", presigned{Token: "garbage"}, "token_invalid", "upload_token", false, 0},
		{"truncated", presigned{Token: good.Token[:len(good.Token)-1]}, "token_invalid", "upload_token", false, 0},
		{"download token", presigned{Token: strings.TrimPrefix(dl, "/v1/d/")}, "token_invalid", "upload_token", false, 0},
		{"intake token", intake, "token_invalid", "intake_token", true, 0},
		{"store gone", at(func(u *token.Upload) { u.Store = "closed" }), "token_invalid", "upload_token", true, 0},
		{"reserved key", at(func(u *token.Upload) { u.Key = mustKey(t, ".rumbufs/x") }), "token_invalid", "upload_token", true, 0},
		{"folder key", at(func(u *token.Upload) { u.Key = mustKey(t, "a/") }), "token_invalid", "upload_token", true, 0},
		{"multipart token", at(func(u *token.Upload) { u.UploadID = "u1" }), "token_invalid", "upload_token", true, 0},
		{"expired", good, "token_expired", "upload_token", true, time.Minute},
		{"intake token, expired", intake, "token_expired", "intake_token", true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hn.t = t
			move(tc.after)
			hn.audit.Reset()
			before := len(hn.mem.Calls())
			hn.wantProblem(hn.finish(tc.p), 401, tc.code)
			hn.wantNoCalls(before)
			l := hn.onlyAudit(1)[0]
			if typ, id := actorOf(l); l["event"] != audit.EventAuthFail || l["reason"] != tc.code || typ != tc.actor || (id != nil) != tc.named {
				t.Errorf("audit = %v", l)
			}
		})
	}
}

func TestCompleteRateLimits(t *testing.T) {
	hn := directHarness(t)
	hn.tokens.UploadRateLimit = ratelimit.Config{PerSecond: 0.001, Burst: 2, Clients: 10}
	hn.rebuild()
	a, b := hn.uploaded("a", "x"), hn.uploaded("b", "x")
	for i, want := range []int{200, 200, 429} {
		if r := hn.finish(a); r.Status != want {
			t.Errorf("call %d = %d, want %d", i, r.Status, want)
		}
	}
	if r := hn.finish(b); r.Status != 200 {
		t.Errorf("another token = %d", r.Status)
	}
	hn.tokens.RateLimit = ratelimit.Config{PerSecond: 0.001, Burst: 1, Clients: 10}
	hn.rebuild()
	hn.finish(b)
	hn.wantProblem(hn.finish(b), 429, "rate_limited")
}

func TestCompleteBackendFailures(t *testing.T) {
	hn := directHarness(t)
	hn.setRules(access.Rule{Match: "t/**", AllowedTypes: []string{"text/plain"}})
	text := `"content_type":"text/plain"`
	for _, tc := range []struct{ name, op, key, body, member string }{
		{"head", "Head", "a", "hello", text},
		{"first bytes", "Get", "t/b", "hello", text},
		{"publish", "Copy", "c", "hello", text},
		{"delete", "Delete", "d", "hello", `"size":1`},
	} {
		p := hn.uploaded(tc.key, tc.body, tc.member, `"visibility":"public"`)
		hn.audit.Reset()
		hn.mem.Fail(tc.op, &backend.Error{Op: tc.op, Kind: backend.ErrUnavailable, Cause: "x"})
		hn.wantProblem(hn.finish(p), 503, "backend_unavailable")
		if l := hn.onlyAudit(1)[0]; l["event"] != audit.EventObjectWrite || l["outcome"] != "error" || l["reason"] != "backend_unavailable" {
			t.Errorf("%s: audit = %v", tc.name, l)
		}
		hn.wantStored(tc.key, tc.body, "private")
		hn.mem.Fail(tc.op, nil)
		want := 200
		if tc.op == "Delete" {
			want = 422
		}
		if r := hn.finish(p); r.Status != want {
			t.Errorf("%s: a repeat = %d %s, want %d", tc.name, r.Status, r.Body, want)
		}
	}
}

// TestCompleteFinishesAfterClientGone: the publish is not left half done.
func TestCompleteFinishesAfterClientGone(t *testing.T) {
	hn := directHarness(t)
	p := hn.uploaded("a", "hello", `"visibility":"public"`)
	hn.audit.Reset()
	hn.goneRequest(http.MethodPost, "/v1/u/"+p.Token+"/complete", "", "")
	hn.wantStored("a", "hello", "public")
	if l := hn.onlyAudit(1)[0]; l["event"] != audit.EventObjectWrite || l["outcome"] != "allow" {
		t.Errorf("audit = %v", l)
	}
}

// TestCompleteFailureAfterClientGone: nobody reads the answer, so the audit
// line is the only trace that the file was not published.
func TestCompleteFailureAfterClientGone(t *testing.T) {
	hn := directHarness(t)
	p := hn.uploaded("a", "hello", `"visibility":"public"`)
	hn.mem.Fail("Copy", &backend.Error{Op: "Copy", Kind: backend.ErrUnavailable, Cause: "x"})
	hn.audit.Reset()
	hn.logs.Reset()
	hn.goneRequest(http.MethodPost, "/v1/u/"+p.Token+"/complete", "", "")
	hn.wantStored("a", "hello", "private")
	if l := hn.onlyAudit(1)[0]; l["event"] != audit.EventObjectWrite || l["outcome"] != "error" || l["reason"] != "backend_unavailable" {
		t.Errorf("audit = %v", l)
	}
	hn.wantGone499()
}

func TestCompleteIgnoresBody(t *testing.T) {
	hn := directHarness(t)
	p := hn.uploaded("a", "hello")
	if r := hn.obj(http.MethodPost, "/v1/u/"+p.Token+"/complete", []byte(`{"parts":[]}`), "Authorization", "-", "Content-Type", "application/json"); r.Status != 200 {
		t.Errorf("with a body = %d %s", r.Status, r.Body)
	}
}

func TestCompleteCORS(t *testing.T) {
	hn := directHarness(t)
	const app = "https://app.example.com"
	u := "/v1/u/" + hn.uploaded("a", "x").Token + "/complete"
	if rec := hn.raw(http.MethodOptions, u, "Origin", app); rec.Code != 404 {
		t.Errorf("off: OPTIONS = %d", rec.Code)
	}
	hn.tokens.CORSOrigins = []string{app}
	hn.rebuild()
	rec := hn.raw(http.MethodOptions, u, "Origin", app, "Access-Control-Request-Method", "POST")
	if rec.Code != 204 || rec.Header().Get("Access-Control-Allow-Origin") != app || rec.Header().Get("Access-Control-Allow-Methods") != "POST" {
		t.Errorf("preflight = %d %v", rec.Code, rec.Header())
	}
	if rec := hn.raw(http.MethodPost, u, "Origin", app); rec.Code != 200 || rec.Header().Get("Access-Control-Allow-Origin") != app {
		t.Errorf("POST = %d %v", rec.Code, rec.Header())
	}
}

// TestDirectNeverLogged: neither the provider URL, its signature, the token
// nor the key reaches a log, an audit line, a metric or an error answer.
func TestDirectNeverLogged(t *testing.T) {
	hn := directHarness(t)
	k := "kyc/" + canary + ".txt"
	p := hn.uploaded(k, "hello", `"size":4`, `"classification":"none"`)
	var get struct{ URL string }
	if err := json.Unmarshal(hn.post("presign/get", directBody(k)).Body, &get); err != nil || get.URL == "" {
		t.Fatal("no presigned GET")
	}
	var answers []resp
	hn.mem.Fail("Head", &backend.Error{Op: "Head", Kind: backend.ErrUnavailable, Cause: "x"})
	answers = append(answers, hn.finish(p))
	hn.mem.Fail("Head", nil)
	hn.mem.Fail("PresignGet", &backend.Error{Op: "PresignGet", Kind: backend.ErrUnavailable, Cause: "x"})
	answers = append(answers, hn.post("presign/get", directBody(k)), hn.post("presign/put", directBody(k)))
	answers = append(answers, hn.finish(p), hn.finish(p))
	var got []int
	for _, r := range answers {
		got = append(got, r.Status)
	}
	if !slices.Equal(got, []int{503, 503, 409, 422, 404}) {
		t.Fatalf("statuses = %v", got)
	}
	signature := func(u string) string {
		_, s, _ := strings.Cut(u, "X-Amz-Signature=")
		s, _, _ = strings.Cut(s, "&")
		return s
	}
	secrets := []string{canary, strings.TrimPrefix(p.Token, "v4.local.")[:40], signature(p.URL), signature(get.URL)}
	_, mb := hn.serve(http.MethodGet, "/metrics", "", "192.0.2.10:4000")
	places := map[string]string{"log": hn.logs.String(), "audit": hn.audit.String(), "metrics": string(mb)}
	for i, r := range answers {
		places[fmt.Sprint("answer ", i)] = string(r.Body)
	}
	for name, s := range places {
		for i, secret := range secrets {
			if len(secret) < 8 {
				t.Fatalf("secret %d is empty: the test would see nothing", i)
			}
			if strings.Contains(s, secret) {
				t.Errorf("%s carries secret %d", name, i)
			}
		}
	}
	if !strings.Contains(hn.logs.String(), `"route":"/v1/u/{token}/complete"`) {
		t.Error("the access log has no route pattern for complete")
	}
}

// swapOnHead runs swap right after each of the first n HEADs.
type swapOnHead struct {
	backend.Backend
	n    int
	swap func(left int)
}

func (s *swapOnHead) Head(ctx context.Context, k key.Key, c backend.Conditions) (backend.ObjectInfo, error) {
	info, err := s.Backend.Head(ctx, k, c)
	if s.n > 0 {
		s.n--
		s.swap(s.n)
	}
	return info, err
}

// swapping returns a harness whose store replaces "a" during complete. It has
// no conditional writes, so one presigned URL can be used again.
func swapping(t *testing.T, rule access.Rule) (*harness, func(n int, swap func(left int))) {
	hn := directHarness(t)
	hn.reusable = true
	hn.useCaps(func(c *backend.Capabilities) { c.ConditionalPut = false })
	rule.Match = "**"
	hn.setRules(rule)
	return hn, func(n int, swap func(left int)) {
		hn.deps.Stores["files"] = &swapOnHead{Backend: hn.mem, n: n, swap: swap}
		hn.h = New(hn.deps)
	}
}

// TestCompleteSwappedFile: the holder of a URL sends a good file, calls
// complete and swaps the file while it runs. Whatever becomes public was
// checked.
func TestCompleteSwappedFile(t *testing.T) {
	png := access.Rule{AllowedTypes: []string{"image/png"}}
	none := access.Rule{Visibility: visPtr(backend.Private)}
	html := "<html><script>" + strings.Repeat("x", len(pngBytes))
	for _, tc := range []struct {
		name, swapped string
		rule          access.Rule
		status        int
		code          string
	}{
		{"another type, same size", html[:len(pngBytes)], png, 415, "unsupported_media_type"},
		{"another size, bytes read", html, png, 422, "upload_mismatch"},
		{"another size, bytes not read", html, none, 422, "upload_mismatch"},
		{"another good file", pngBytes[:len(pngBytes)-1] + "!", png, 200, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hn, swap := swapping(t, tc.rule)
			p := hn.uploaded("a", pngBytes, `"content_type":"image/png"`, `"visibility":"public"`, fmt.Sprintf(`"size":%d`, len(pngBytes)))
			swap(1, func(int) { hn.send(p, tc.swapped) })
			r := hn.finish(p)
			if tc.code == "" {
				if r.Status != 200 {
					t.Fatalf("complete = %d %s", r.Status, r.Body)
				}
				hn.wantStored("a", tc.swapped, "public")
				return
			}
			hn.wantProblem(r, tc.status, tc.code)
			hn.wantGone("a")
		})
	}
}

// TestCompleteKeepsChanging: a file that changes at every look is never
// published.
func TestCompleteKeepsChanging(t *testing.T) {
	hn, swap := swapping(t, access.Rule{Visibility: visPtr(backend.Private)})
	p := hn.uploaded("a", "0", `"visibility":"public"`)
	swap(10, func(left int) { hn.send(p, fmt.Sprint(left)) })
	hn.audit.Reset()
	hn.wantProblem(hn.finish(p), 409, "copy_conflict")
	if _, meta, ok := hn.mem.Object("a"); !ok || meta["rumbufs-visibility"] != "private" {
		t.Errorf("stored %v %v", ok, meta)
	}
	if l := hn.onlyAudit(1)[0]; l["event"] != audit.EventObjectWrite || l["outcome"] != "error" || l["reason"] != "copy_conflict" {
		t.Errorf("audit = %v", l)
	}
}

// TestCompleteUnreadableStart: bytes that could not be read are not judged, so
// the file is not deleted for them.
func TestCompleteUnreadableStart(t *testing.T) {
	hn := directHarness(t)
	hn.setRules(access.Rule{Match: "**", AllowedTypes: []string{"image/png"}})
	p := hn.uploaded("a", pngBytes, `"content_type":"image/png"`)
	hn.deps.Stores["files"] = failingGet{hn.mem}
	hn.h = New(hn.deps)
	hn.wantProblem(hn.finish(p), 503, "backend_unavailable")
	hn.wantStored("a", pngBytes, "private")
}

// TestCompleteAfterTypeChanged: a finished file whose type its owner corrects
// survives a repeated complete, whatever the new type is.
func TestCompleteAfterTypeChanged(t *testing.T) {
	jpeg := "\xff\xd8\xff\xe0 a photo sent as png"
	for name, tc := range map[string]struct {
		visibility, body, sent, corrected string
		multipart                         bool
	}{
		"single, public":     {"public", "a,b", "text/plain", "text/csv", false},
		"single, private":    {"private", "a,b", "text/plain", "text/csv", false},
		"multipart":          {"public", "a,b", "text/plain", "text/csv", true},
		"unknown type first": {"public", jpeg, "application/octet-stream", "image/jpeg", false},
	} {
		t.Run(name, func(t *testing.T) {
			hn := directHarness(t)
			hn.setRules(access.Rule{Match: "**", AllowedTypes: []string{"text/*", "image/*", "application/octet-stream"}})
			members := []string{`"classification":"none"`, `"visibility":"` + tc.visibility + `"`, `"content_type":"` + tc.sent + `"`}
			var finish func() resp
			if tc.multipart {
				m, etags := hn.sent("a", tc.body, append(members, `"types":["text/*"]`)...)
				finish = func() resp { return hn.join(m, etags...) }
			} else {
				p := hn.uploaded("a", tc.body, members...)
				finish = func() resp { return hn.finish(p) }
			}
			if r := finish(); r.Status != 200 {
				t.Fatalf("complete = %d %s", r.Status, r.Body)
			}
			if r := hn.patch("a", `{"content_type":"`+tc.corrected+`"}`); r.Status != 200 {
				t.Fatalf("PATCH = %d %s", r.Status, r.Body)
			}
			hn.wantProblem(finish(), 422, "upload_mismatch")
			hn.wantStored("a", tc.body, tc.visibility)
		})
	}
}

// TestCompleteSeesChangeDuringRead: what happens to the key while complete
// reads the first bytes is not undone by what complete does next.
func TestCompleteSeesChangeDuringRead(t *testing.T) {
	during := func(t *testing.T, body string, act func(hn *harness)) (*harness, resp) {
		hn := directHarness(t)
		hn.setRules(access.Rule{Match: "**", AllowedTypes: []string{"image/png"}})
		p := hn.uploaded("a", body, `"content_type":"image/png"`, `"visibility":"public"`)
		h := &storeHook{}
		hn.hookStore(h)
		h.afterGet = func() { act(hn) }
		return hn, hn.finish(p)
	}
	t.Run("class raised", func(t *testing.T) {
		hn, r := during(t, pngBytes, func(hn *harness) {
			if r := hn.accPatch("a", `{"classification":"sensitive"}`); r.Status != 200 {
				t.Errorf("raise = %d %s", r.Status, r.Body)
			}
		})
		if r.Status == 200 {
			t.Errorf("complete = %d %s", r.Status, r.Body)
		}
		hn.wantStored("a", pngBytes, "private")
		if _, m, _ := hn.mem.Object("a"); m["rumbufs-classification"] != "sensitive" {
			t.Errorf("the raised class is gone: %v", m)
		}
	})
	t.Run("type corrected", func(t *testing.T) {
		hn, r := during(t, pngBytes, func(hn *harness) {
			hn.setRules()
			if r := hn.patch("a", `{"content_type":"image/apng"}`); r.Status != 200 {
				t.Errorf("PATCH = %d %s", r.Status, r.Body)
			}
		})
		hn.wantProblem(r, 422, "upload_mismatch")
		hn.wantStored("a", pngBytes, "private")
	})
	t.Run("a good file sent again", func(t *testing.T) {
		hn := directHarness(t)
		hn.reusable = true
		hn.useCaps(func(c *backend.Capabilities) { c.ConditionalPut = false })
		hn.setRules(access.Rule{Match: "**", AllowedTypes: []string{"image/png"}})
		p := hn.uploaded("a", "<html><script>", `"content_type":"image/png"`)
		h := &storeHook{}
		hn.hookStore(h)
		h.afterGet = func() { hn.send(p, pngBytes) }
		if r := hn.finish(p); r.Status != 200 {
			t.Errorf("complete = %d %s", r.Status, r.Body)
		}
		hn.wantStored("a", pngBytes, "private")
	})
	t.Run("another writer's file", func(t *testing.T) {
		hn, r := during(t, "<html><script>", func(hn *harness) {
			if r := hn.put("a", pngBytes, "Content-Type", "image/png"); r.Status != 201 {
				t.Errorf("PUT = %d %s", r.Status, r.Body)
			}
		})
		hn.wantProblem(r, 422, "upload_mismatch")
		hn.wantStored("a", pngBytes, "private")
	})
}
