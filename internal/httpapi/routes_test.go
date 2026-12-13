package httpapi

import (
	"encoding/json"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/oluwatobiiloba/rumbu/internal/clientip"
	"github.com/oluwatobiiloba/rumbu/internal/key"
)

// stripRequestID removes the request_id member so two bodies can be compared.
func stripRequestID(t *testing.T, body []byte) string {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		t.Fatalf("not JSON: %s", body)
	}
	if id, _ := m["request_id"].(string); id == "" {
		t.Fatal("no request_id")
	}
	delete(m, "request_id")
	b, _ := json.Marshal(m)
	return string(b)
}

func TestUnauthenticatedIdentical(t *testing.T) {
	hn := newHarness(t)
	valid := hn.apiKey // rmb_<id>_<secret>
	id := strings.Split(valid, "_")[1]
	wrongSecret := "Bearer rmb_" + id + "_" + strings.Repeat("a", 52)
	unknownID := "Bearer rmb_" + strings.Repeat("b", 12) + "_" + strings.Repeat("a", 52)
	cases := map[string]string{
		"no header":    "",
		"basic":        "Basic dXNlcjpwYXNz",
		"malformed":    "Bearer not-a-key",
		"unknown id":   unknownID,
		"wrong secret": wrongSecret,
	}
	var first *struct {
		status  int
		headers http.Header
		body    string
	}
	for name, authz := range cases {
		resp, body := hn.do(http.MethodGet, "/v1/stores/files/objects/a", authz)
		if resp.StatusCode != 401 {
			t.Fatalf("%s: status %d", name, resp.StatusCode)
		}
		if resp.Header.Get("WWW-Authenticate") != "Bearer" {
			t.Errorf("%s: WWW-Authenticate = %q", name, resp.Header.Get("WWW-Authenticate"))
		}
		var p struct{ Code, Detail string }
		_ = json.Unmarshal(body, &p)
		if p.Code != "unauthenticated" || p.Detail != "A valid API key is required." {
			t.Errorf("%s: %+v", name, p)
		}
		got := struct {
			status  int
			headers http.Header
			body    string
		}{resp.StatusCode, resp.Header, stripRequestID(t, body)}
		if first == nil {
			first = &got
			continue
		}
		if got.body != first.body || !headersEqual(got.headers, first.headers) {
			t.Errorf("%s differs: %v %s vs %v %s", name, got.headers, got.body, first.headers, first.body)
		}
	}
	if n := len(hn.mem.Calls()); n != 0 {
		t.Errorf("backend called %d times before authentication", n)
	}
}

func headersEqual(a, b http.Header) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if !slices.Equal(v, b[k]) {
			return false
		}
	}
	return true
}

func TestAuthFailAudit(t *testing.T) {
	hn := newHarness(t)
	id := strings.Split(hn.apiKey, "_")[1]
	type line struct {
		Event, Outcome, Reason string
		Actor                  struct{ Type, ID string }
		RequestID              string `json:"request_id"`
		ClientIP               string `json:"client_ip"`
		Replica                string
	}
	run := func(authz string) (line, string) {
		hn.audit.Reset()
		_, body := hn.do(http.MethodGet, "/v1/stores/files/objects/a", authz)
		var l line
		if err := json.Unmarshal([]byte(strings.TrimSpace(hn.audit.String())), &l); err != nil {
			t.Fatalf("audit line %q: %v", hn.audit.String(), err)
		}
		var p struct {
			RequestID string `json:"request_id"`
		}
		_ = json.Unmarshal(body, &p)
		return l, p.RequestID
	}
	l, rid := run("Bearer rmb_" + id + "_" + strings.Repeat("a", 52))
	if l.Event != "auth.fail" || l.Outcome != "deny" || l.Reason != "unauthenticated" || l.Actor.Type != "api_key" || l.Actor.ID != id {
		t.Errorf("shaped key: %+v", l)
	}
	if l.RequestID != rid || l.RequestID == "" || !strings.HasPrefix(l.ClientIP, "hmac:") {
		t.Errorf("request_id/client_ip: %+v (response %q)", l, rid)
	}
	l, _ = run("Bearer junk")
	if l.Actor.Type != "api_key" || l.Actor.ID != "" {
		t.Errorf("unshaped key: %+v", l)
	}
	if strings.Contains(hn.audit.String(), hn.apiKey) || strings.Contains(hn.logs.String(), hn.apiKey) {
		t.Error("secret leaked")
	}
}

func TestClientIPUnmapsAndIgnoresForwarded(t *testing.T) {
	hn := newHarness(t)
	ipOf := func(remote string) string {
		hn.audit.Reset()
		hn.serve(http.MethodGet, "/v1/stores/files/objects/a", "", remote)
		var l struct {
			ClientIP string `json:"client_ip"`
		}
		if err := json.Unmarshal([]byte(strings.TrimSpace(hn.audit.String())), &l); err != nil {
			t.Fatal(err)
		}
		return l.ClientIP
	}
	plain := ipOf("192.0.2.7:1000")
	mapped := ipOf("[::ffff:192.0.2.7]:1000")
	if plain != mapped || plain != key.Sum("ip|192.0.2.7") {
		t.Errorf("plain %q mapped %q want %q", plain, mapped, key.Sum("ip|192.0.2.7"))
	}
}

func TestForwardedHeadersNotTrusted(t *testing.T) {
	hn := newHarness(t)
	r := newReq(http.MethodGet, "/v1/stores/files/objects/a", "198.51.100.1:1")
	r.Header.Set("X-Forwarded-For", "203.0.113.9")
	r.Header.Set("Forwarded", "for=203.0.113.9")
	serveReq(hn.h, r)
	if !strings.Contains(hn.audit.String(), key.Sum("ip|198.51.100.1")) {
		t.Errorf("audit line does not use RemoteAddr: %s", hn.audit.String())
	}
}

func TestUnknownRoutes404(t *testing.T) {
	hn := newHarness(t)
	cases := []struct {
		method, path string
		inSpec       bool
	}{
		{http.MethodGet, "/nope", false},
		{http.MethodPost, "/v1/stores/files/objects/a", false},
		{http.MethodPost, "/v1/stores/files/presign/put", true},
		{http.MethodPost, "/health", false},
		{http.MethodGet, "/health/", false},
		{http.MethodGet, "//v1//stores", false},
	}
	for _, c := range cases {
		var resp reply
		var body []byte
		if c.inSpec {
			resp, body = hn.do(c.method, c.path, hn.bearer())
		} else {
			resp, body = hn.serve(c.method, c.path, hn.bearer(), "192.0.2.10:1")
			checkProblemResponse(t, resp, body)
		}
		switch resp.StatusCode {
		case 301, 302, 307, 308, 405:
			t.Errorf("%s %s: status %d", c.method, c.path, resp.StatusCode)
		}
		var p struct{ Code string }
		_ = json.Unmarshal(body, &p)
		if resp.StatusCode != 404 || p.Code != "not_found" {
			t.Errorf("%s %s: %d %s", c.method, c.path, resp.StatusCode, body)
		}
		if resp.Header.Get("Location") != "" {
			t.Errorf("%s %s: Location set", c.method, c.path)
		}
	}
}

func TestAuthenticatedObjectRouteReachesHandler(t *testing.T) {
	hn := newHarness(t)
	for _, m := range []string{"GET", "HEAD", "PUT", "DELETE"} {
		resp, _ := hn.do(m, "/v1/stores/files/objects/a/b", hn.bearer())
		if resp.StatusCode == 401 {
			t.Errorf("%s: valid key refused", m)
		}
	}
}

// notYetImplemented lists the spec operations the alpha.1 core does not
// register, each with its target release.
//
//nolint:gosec // operation ids and release names, not credentials.
var notYetImplemented = map[string]string{
	"presignPut":           "0.1.0-beta.1",
	"presignGet":           "0.1.0-beta.1",
	"createMultipart":      "0.1.0-beta.1",
	"mintUploadToken":      "0.1.0-beta.1",
	"mintDownloadUrl":      "0.1.0-beta.1",
	"intakeUpload":         "0.1.0-beta.1",
	"abortMultipart":       "0.1.0-beta.1",
	"getMultipartPartUrls": "0.1.0-beta.1",
	"completeUpload":       "0.1.0-beta.1",
	"getSignedDownload":    "0.1.0-beta.1",
}

func TestRoutesMatchSpec(t *testing.T) {
	_, doc := loadSpec(t)
	specOps := map[string]string{} // "METHOD path" -> operationId
	for path, item := range doc.Paths.PathItems.FromOldest() {
		for method, o := range item.GetOperations().FromOldest() {
			specOps[strings.ToUpper(method)+" "+path] = o.OperationId
		}
	}
	if len(specOps) != 27 {
		t.Fatalf("spec has %d operations, want 27", len(specOps))
	}
	hn := newHarness(t)
	registered := map[string]bool{}
	err := chi.Walk(hn.h.(chi.Routes), func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		if route == "/p/*" {
			// One handler takes every method and answers all but GET with the
			// fixed 404 itself, so only GET is a spec operation.
			if method != http.MethodGet {
				return nil
			}
			route = "/p/{store}/{key}"
		}
		route = strings.Replace(route, "/*", "/{key}", 1)
		id, ok := specOps[method+" "+route]
		if !ok {
			t.Errorf("route %s %s has no spec operation", method, route)
			return nil
		}
		registered[id] = true
		if _, nyi := notYetImplemented[id]; nyi {
			t.Errorf("%s is registered but listed as not yet implemented", id)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !registered["headObject"] {
		t.Error("HEAD is not matched to headObject")
	}
	if len(notYetImplemented) != 10 {
		t.Fatalf("notYetImplemented has %d entries, want 10", len(notYetImplemented))
	}
	specIDs := map[string]bool{}
	for _, id := range specOps {
		specIDs[id] = true
	}
	for id := range notYetImplemented {
		if !specIDs[id] {
			t.Errorf("notYetImplemented lists %s, which is not a spec operationId", id)
		}
	}
	for _, id := range specOps {
		if _, nyi := notYetImplemented[id]; !registered[id] && !nyi {
			t.Errorf("spec operation %s is neither registered nor listed as not yet implemented", id)
		}
	}
}

func TestAccessLog(t *testing.T) {
	hn := newHarness(t)
	hn.logs.Reset()
	hn.serve(http.MethodGet, "/v1/stores/files/objects/secret/name.txt?token=abc", hn.bearer(), "192.0.2.10:1")
	hn.serve(http.MethodGet, "/nope/secret", "", "192.0.2.10:1")
	lines := strings.Split(strings.TrimSpace(hn.logs.String()), "\n")
	var found, unmatchedSeen bool
	for _, ln := range lines {
		var m map[string]any
		if err := json.Unmarshal([]byte(ln), &m); err != nil {
			t.Fatalf("log line %q: %v", ln, err)
		}
		if m["msg"] != "request" {
			continue
		}
		if _, ok := m["event"]; ok {
			t.Error("application log line has a top-level event")
		}
		_, hasStore := m["store"]
		k, hasKey := m["key"].(string)
		if isObj := m["route"] == "/v1/stores/{store}/objects/*"; isObj {
			if !hasStore || !strings.HasPrefix(k, "hmac:") {
				t.Errorf("object line lacks store or key HMAC: %s", ln)
			}
		} else if hasStore || hasKey {
			t.Errorf("store or key set off the object route: %s", ln)
		}
		for _, f := range []string{"request_id", "method", "route", "status", "bytes_out", "duration_ms", "client_ip"} {
			if _, ok := m[f]; !ok {
				t.Errorf("missing %s in %s", f, ln)
			}
		}
		switch m["route"] {
		case "/v1/stores/{store}/objects/*":
			found = true
		case "unmatched":
			unmatchedSeen = true
		}
	}
	if !found || !unmatchedSeen {
		t.Errorf("routes not logged (found %v, unmatched %v):\n%s", found, unmatchedSeen, hn.logs.String())
	}
	for _, leak := range []string{"secret", "name.txt", "token=abc", "Authorization", "rmb_"} {
		if strings.Contains(hn.logs.String(), leak) {
			t.Errorf("log contains %q", leak)
		}
	}
}

func TestAccessLogObjectFields(t *testing.T) {
	hn := newHarness(t)
	s := newServer(hn.deps)
	k, err := key.Parse("reports/2026.csv")
	if err != nil {
		t.Fatal(err)
	}
	h := s.requestID(s.accessLog(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		setObject(r, "files", k)
		w.WriteHeader(http.StatusNoContent)
	})))
	r := newReq(http.MethodDelete, "/v1/stores/files/objects/reports/2026.csv", "192.0.2.10:1")
	serveReq(h, r)
	var m map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(hn.logs.String())), &m); err != nil {
		t.Fatalf("%v: %s", err, hn.logs.String())
	}
	want := key.Ref{Store: "files", Key: k}.HMAC()
	if m["key"] != want || m["store"] != "files" || m["status"] != float64(204) {
		t.Errorf("got %v, want key %s", m, want)
	}
	if strings.Contains(hn.logs.String(), "reports") {
		t.Error("raw key in log")
	}
	if m["route"] != "unmatched" {
		t.Errorf("route = %v (no chi context in this test)", m["route"])
	}
	if _, err := uuid.Parse(m["request_id"].(string)); err != nil {
		t.Error(err)
	}
}

func TestRecovererGives500(t *testing.T) {
	hn := newHarness(t)
	s := newServer(hn.deps)
	h := s.requestID(s.recoverer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic("boom with secret detail")
	})))
	rec := serveReq(h, newReq(http.MethodGet, "/x", "192.0.2.10:1"))
	resp, body := reply{rec.Code, rec.Header()}, rec.Body.Bytes()
	checkProblemResponse(t, resp, body)
	var p struct{ Code, Detail string }
	_ = json.Unmarshal(body, &p)
	if resp.StatusCode != 500 || p.Code != "internal" || strings.Contains(p.Detail, "boom") {
		t.Errorf("%d %s", resp.StatusCode, body)
	}
}

func TestAuditClientIPBehindProxy(t *testing.T) {
	hn := newHarness(t)
	hn.deps.ClientIP = clientip.New([]netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}, "X-Forwarded-For")
	hn.h = New(hn.deps)
	ipOf := func(remote, xff string) string {
		hn.audit.Reset()
		hn.logs.Reset()
		r := newReq(http.MethodGet, "/v1/stores/files/objects/a", remote)
		r.Header.Set("X-Forwarded-For", xff)
		serveReq(hn.h, r)
		var l struct {
			ClientIP string `json:"client_ip"`
		}
		if err := json.Unmarshal([]byte(strings.TrimSpace(hn.audit.String())), &l); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(hn.audit.String()+hn.logs.String(), "203.0.113.9") {
			t.Error("a raw client address was logged")
		}
		return l.ClientIP
	}
	if got, want := ipOf("10.0.0.2:1", "203.0.113.9, 10.0.0.7"), key.Sum("ip|203.0.113.9"); got != want {
		t.Errorf("trusted peer: got %q want %q", got, want)
	}
	if got, want := ipOf("198.51.100.1:1", "203.0.113.9"), key.Sum("ip|198.51.100.1"); got != want {
		t.Errorf("untrusted peer: got %q want %q", got, want)
	}
}
