package httpapi

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// rawReq sends one request with the path exactly as given.
func rawReq(t *testing.T, hn *harness, addr, method, path, body string) (rawRes, []byte) {
	t.Helper()
	req := fmt.Sprintf("%s %s HTTP/1.1\r\nHost: x\r\nAuthorization: %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		method, path, hn.bearer(), len(body), body)
	rs, b := rawExchange(t, addr, method, []byte(req))
	if rs.StatusCode >= 300 && rs.StatusCode < 400 && rs.StatusCode != 304 {
		t.Errorf("%s %s answered %d", method, path, rs.StatusCode)
	}
	if loc := rs.Header.Get("Location"); loc != "" {
		t.Errorf("%s %s sent Location", method, path)
	}
	if method != http.MethodHead {
		checkContract(t, httptest.NewRequest(method, "/v1/stores/files/objects/k", nil), rs.http(), b) //nolint:bodyclose // http.NoBody; nothing to close.
	}
	return rs, b
}

// TestRawWire is ADR 0007's Phase 1 table, sent as raw request lines so that
// no client library normalises the path.
func TestRawWire(t *testing.T) {
	hn := newHarness(t)
	addr := liveServer(t, hn).Listener.Addr().String()

	for _, enc := range []string{"%2E", "%2e", "%2E%2E", ".", "..", ""} {
		for _, m := range []string{"PUT", "GET", "HEAD"} {
			rs, b := rawReq(t, hn, addr, m, objBase+enc, "x")
			if rs.StatusCode != 400 {
				t.Errorf("%s %s = %d, want 400", m, enc, rs.StatusCode)
			}
			if m != "HEAD" && !strings.Contains(string(b), `"code":"invalid_key"`) {
				t.Errorf("%s %q body %s", m, enc, b)
			}
		}
	}

	if rs, _ := rawReq(t, hn, addr, "PUT", objBase+"%252E", "dot"); rs.StatusCode != 201 {
		t.Fatalf("PUT %%252E = %d", rs.StatusCode)
	}
	if rs, b := rawReq(t, hn, addr, "GET", objBase+"%252E", ""); rs.StatusCode != 200 || string(b) != "dot" {
		t.Errorf("GET %%252E = %d %q", rs.StatusCode, b)
	}
	if _, _, ok := hn.mem.Object("%2E"); !ok {
		t.Error(`stored key is not the literal "%2E"`)
	}

	rawReq(t, hn, addr, "PUT", objBase+"a%2Fb", "slash")
	rawReq(t, hn, addr, "PUT", objBase+"a%252Fb", "escaped")
	if d, _, ok := hn.mem.Object("a/b"); !ok || string(d) != "slash" {
		t.Errorf(`key "a/b" = %q %v`, d, ok)
	}
	if d, _, ok := hn.mem.Object("a%2Fb"); !ok || string(d) != "escaped" {
		t.Errorf(`key "a%%2Fb" = %q %v`, d, ok)
	}

	rawReq(t, hn, addr, "PUT", objBase+"a//b", "dbl")
	rawReq(t, hn, addr, "PUT", objBase+"/a", "lead")
	if d, _, ok := hn.mem.Object("a//b"); !ok || string(d) != "dbl" {
		t.Errorf(`key "a//b" = %q %v`, d, ok)
	}
	if d, _, ok := hn.mem.Object("/a"); !ok || string(d) != "lead" {
		t.Errorf(`key "/a" = %q %v`, d, ok)
	}
	if rs, b := rawReq(t, hn, addr, "GET", objBase+"a//b", ""); rs.StatusCode != 200 || string(b) != "dbl" {
		t.Errorf("GET a//b = %d %q", rs.StatusCode, b)
	}
}
