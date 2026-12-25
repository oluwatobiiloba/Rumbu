package httpapi

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/oluwatobiiloba/rumbufs/internal/access"
	"github.com/oluwatobiiloba/rumbufs/internal/audit"
	"github.com/oluwatobiiloba/rumbufs/internal/auth"
	"github.com/oluwatobiiloba/rumbufs/internal/backend"
	"github.com/oluwatobiiloba/rumbufs/internal/key"
)

const mintPath = "/v1/stores/files/download-urls"

func (hn *harness) mint(body string, hdr ...string) resp {
	hn.t.Helper()
	return hn.obj(http.MethodPost, mintPath, []byte(body), append([]string{"Content-Type", "application/json"}, hdr...)...)
}

// mintOK mints a URL for k and returns it with its lifetime. members are extra
// JSON members, such as `"ttl_seconds":60`.
func (hn *harness) mintOK(k string, members ...string) (string, time.Duration) {
	hn.t.Helper()
	q, err := json.Marshal(k)
	if err != nil {
		hn.t.Fatal(err)
	}
	before := hn.clock()
	r := hn.mint("{" + strings.Join(append([]string{`"key":` + string(q)}, members...), ",") + "}")
	if r.Status != 200 {
		hn.t.Fatalf("mint = %d %s", r.Status, r.Body)
	}
	var out struct {
		URL       string    `json:"url"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	if err := json.Unmarshal(r.Body, &out); err != nil {
		hn.t.Fatal(err)
	}
	if !strings.HasPrefix(out.URL, "/v1/d/v4.local.") {
		hn.t.Fatalf("url = %q", out.URL)
	}
	return out.URL, out.ExpiresAt.Sub(before.Truncate(time.Second)).Round(time.Second)
}

// fixClock pins the token clock and returns a function that moves it.
func (hn *harness) fixClock() func(time.Duration) {
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	hn.clock = func() time.Time { return now }
	return func(d time.Duration) { now = now.Add(d) }
}

func TestMintDownloadURL(t *testing.T) {
	hn := newHarness(t)
	hn.fixClock()
	hn.put("docs/a.txt", "hello", "Rumbufs-Classification", "internal")
	hn.audit.Reset()
	r := hn.mint(`{"key":"docs/a.txt","ttl_seconds":60,"disposition":"attachment"}`)
	if r.Status != 200 || r.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("mint = %d %v %s", r.Status, r.Header, r.Body)
	}
	var out map[string]string
	if err := json.Unmarshal(r.Body, &out); err != nil || len(out) != 2 || out["expires_at"] != "2026-12-22T10:01:00Z" {
		t.Fatalf("body = %s (%v)", r.Body, err)
	}
	d, err := hn.tokens.Ring.VerifyDownload(strings.TrimPrefix(out["url"], "/v1/d/"))
	if err != nil || d.Store != "files" || d.Key != mustKey(t, "docs/a.txt") || d.Class != backend.ClassInternal || d.Inline || d.Lifetime() != time.Minute {
		t.Errorf("claims = %+v (%v)", d, err)
	}
	l := hn.onlyAudit(1)[0]
	actor, _ := l["actor"].(map[string]any)
	if l["event"] != audit.EventURLMint || l["outcome"] != "allow" || l["class"] != "internal" || l["visibility"] != "private" ||
		l["store"] != "files" || l["object_id"] == nil || actor["type"] != "api_key" ||
		l["key_hmac"] != (key.Ref{Store: "files", Key: mustKey(t, "docs/a.txt")}).HMAC() {
		t.Errorf("audit = %v", l)
	}
}

func TestMintRefusals(t *testing.T) {
	hn := newHarness(t)
	hn.put("docs/a.txt", "hello")
	writeOnly := hn.addKey([]auth.Scope{auth.ObjectsWrite})
	docs := hn.addKey([]auth.Scope{auth.ObjectsRead}, "docs/")
	for _, tc := range []struct {
		name, body, authz string
		status            int
		code              string
		deny              bool
	}{
		{"scope", `{"key":"docs/a.txt"}`, writeOnly, 403, "scope_missing", true},
		{"prefix", `{"key":"other/a.txt"}`, docs, 403, "prefix_not_allowed", true},
		{"reserved", `{"key":".rumbufs/x"}`, "", 403, "reserved_prefix", true},
		{"no key", `{}`, "", 400, "invalid_key", false},
		{"bad key", `{"key":"a/../b"}`, "", 400, "invalid_key", false},
		{"folder", `{"key":"docs/"}`, "", 400, "invalid_key", false},
		{"max_downloads", `{"key":"docs/a.txt","max_downloads":1}`, "", 400, "requires_index", false},
		{"ttl zero", `{"key":"docs/a.txt","ttl_seconds":0}`, "", 400, "invalid_request", false},
		{"ttl negative", `{"key":"docs/a.txt","ttl_seconds":-5}`, "", 400, "invalid_request", false},
		{"ttl fraction", `{"key":"docs/a.txt","ttl_seconds":1.5}`, "", 400, "invalid_request", false},
		{"disposition", `{"key":"docs/a.txt","disposition":"render"}`, "", 400, "invalid_request", false},
		{"unknown member", `{"key":"docs/a.txt","class":"none"}`, "", 400, "invalid_request", false},
		{"too large", `{"key":"` + strings.Repeat("a", 17<<10) + `"}`, "", 413, "payload_too_large", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hn.t = t
			hn.audit.Reset()
			before := len(hn.mem.Calls())
			var hdr []string
			if tc.authz != "" {
				hdr = []string{"Authorization", tc.authz}
			}
			hn.wantProblem(hn.mint(tc.body, hdr...), tc.status, tc.code)
			hn.wantNoCalls(before)
			if tc.deny {
				hn.wantDeny(tc.code)
			} else {
				hn.onlyAudit(0)
			}
		})
	}
	hn.t = t
	hn.wantProblem(hn.obj(http.MethodPost, mintPath, []byte(`{"key":"docs/a.txt"}`), "Content-Type", "text/plain"), 415, "unsupported_media_type")
	hn.audit.Reset()
	hn.wantProblem(hn.mint(`{"key":"docs/none.txt"}`), 404, "not_found")
	hn.onlyAudit(0)
	hn.wantProblem(hn.obj(http.MethodPost, "/v1/stores/nope/download-urls", []byte(`{"key":"a"}`), "Content-Type", "application/json"), 404, "not_found")
}

func TestMintBackendFailureAudited(t *testing.T) {
	hn := newHarness(t)
	hn.put("a", "x")
	hn.audit.Reset()
	hn.mem.Fail("Head", &backend.Error{Op: "Head", Kind: backend.ErrUnavailable, Cause: "x"})
	hn.wantProblem(hn.mint(`{"key":"a"}`), 503, "backend_unavailable")
	l := hn.onlyAudit(1)[0]
	if l["event"] != audit.EventURLMint || l["outcome"] != "error" || l["reason"] != "backend_unavailable" {
		t.Errorf("audit = %v", l)
	}
}

// TestMintLifetime: the lifetime is the lowest of the request, the class cap
// and the rules' signed_url_max_ttl.
func TestMintLifetime(t *testing.T) {
	hn := newHarness(t)
	hn.fixClock()
	hn.setRules(
		access.Rule{Match: "short/**", SignedURLMaxTTL: 2 * time.Minute},
		access.Rule{Match: "long/**", SignedURLMaxTTL: 48 * time.Hour},
	)
	for _, tc := range []struct {
		key, class string
		ttl        int64
		want       time.Duration
	}{
		{"n", "none", 0, 15 * time.Minute},
		{"n", "none", 7200, 2 * time.Hour},
		{"n", "none", 1 << 62, 24 * time.Hour},
		{"i", "internal", 90000, 24 * time.Hour},
		{"p", "pii", 7200, 15 * time.Minute},
		{"p", "pii", 30, 30 * time.Second},
		{"s", "sensitive", 0, 5 * time.Minute},
		{"s", "sensitive", 600, 5 * time.Minute},
		{"derived", "", 7200, 15 * time.Minute}, // private with no class reads as pii.
		{"short/n", "none", 0, 2 * time.Minute},
		{"short/n", "none", 7200, 2 * time.Minute},
		{"long/p", "pii", 7200, 15 * time.Minute},
	} {
		var hdr []string
		if tc.class != "" {
			hdr = []string{"Rumbufs-Classification", tc.class}
		}
		if r := hn.put(tc.key, "x", hdr...); r.Status != 201 {
			t.Fatalf("PUT %s = %d %s", tc.key, r.Status, r.Body)
		}
		var members []string
		if tc.ttl != 0 {
			members = append(members, `"ttl_seconds":`+strconv.FormatInt(tc.ttl, 10))
		}
		if _, got := hn.mintOK(tc.key, members...); got != tc.want {
			t.Errorf("%s (%s) ttl %d: lifetime %v, want %v", tc.key, tc.class, tc.ttl, got, tc.want)
		}
	}
}

// TestMintLongKey: a key at the grammar's limit still fits in a token. JSON
// writes <, > and & as six bytes, so a key made of about a thousand of them
// does not fit, which is a clear 400.
func TestMintLongKey(t *testing.T) {
	hn := newHarness(t)
	long := strings.Repeat("a", 200) + "/" + strings.Repeat("b", 200) + "/" + strings.Repeat("c", 200) + "/" + strings.Repeat("d", 200)
	hn.mem.PutRaw(long, []byte("x"), nil)
	u, _ := hn.mintOK(long)
	if r := hn.redeem(u); r.Status != 200 {
		t.Errorf("redeem = %d %s", r.Status, r.Body)
	}
	wide := strings.TrimSuffix(strings.Repeat(strings.Repeat("<", 199)+"/", 5), "/")
	hn.mem.PutRaw(wide, []byte("x"), nil)
	b, _ := json.Marshal(map[string]string{"key": wide})
	hn.audit.Reset()
	hn.wantProblem(hn.mint(string(b)), 400, "invalid_request")
	hn.onlyAudit(0)
}
