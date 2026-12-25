package httpapi

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/oluwatobiiloba/rumbufs/internal/backend"
)

func errorLines(t *testing.T, logs string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, l := range strings.Split(strings.TrimSpace(logs), "\n") {
		if l == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("log line %q: %v", l, err)
		}
		if m["level"] == "ERROR" {
			out = append(out, m)
		}
	}
	return out
}

func TestBackendFailureIsLogged(t *testing.T) {
	hn := newHarness(t)
	hn.put("docs/a.txt", "x")
	hn.mem.Fail("Get", &backend.Error{Op: "get", Kind: backend.ErrUnavailable, Cause: "timeout"})
	hn.logs.Reset()
	if r := hn.obj(http.MethodGet, objBase+"docs/a.txt", nil); r.Status != 503 {
		t.Fatalf("GET = %d", r.Status)
	}
	lines := errorLines(t, hn.logs.String())
	if len(lines) != 1 {
		t.Fatalf("want one ERROR line, got %d: %s", len(lines), hn.logs.String())
	}
	l := lines[0]
	if l["op"] != "get" || l["kind"] != "backend unavailable" || l["cause"] != "timeout" || l["code"] != "backend_unavailable" || l["request_id"] == "" || l["request_id"] == nil {
		t.Errorf("line = %v", l)
	}

	// A non-backend error logs its type only, never its text.
	hn.mem.Fail("Get", &weirdErr{})
	hn.logs.Reset()
	if r := hn.obj(http.MethodGet, objBase+"docs/a.txt", nil); r.Status != 500 {
		t.Fatalf("GET = %d", r.Status)
	}
	if strings.Contains(hn.logs.String(), "SENTINEL-SECRET-TEXT") {
		t.Fatal("log carries a non-backend error's text")
	}
	lines = errorLines(t, hn.logs.String())
	if len(lines) != 1 || !strings.Contains(lines[0]["err_type"].(string), "weirdErr") {
		t.Fatalf("lines = %v", lines)
	}
}

type weirdErr struct{}

func (*weirdErr) Error() string { return "SENTINEL-SECRET-TEXT" }
