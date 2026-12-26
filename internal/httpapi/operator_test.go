package httpapi

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestHealthNeverCallsBackend(t *testing.T) {
	hn := newHarness(t)
	for _, p := range []string{"/health", "/version", "/ready"} {
		hn.do(http.MethodGet, p, "")
	}
	if c := hn.mem.Calls(); len(c) != 0 {
		t.Errorf("backend calls: %v", c)
	}
}

func TestHealthAndVersionBodies(t *testing.T) {
	hn := newHarness(t)
	resp, body := hn.do(http.MethodGet, "/health", "")
	if resp.StatusCode != 200 || strings.TrimSpace(string(body)) != `{"status":"ok"}` {
		t.Errorf("/health: %d %s", resp.StatusCode, body)
	}
	resp, body = hn.do(http.MethodGet, "/version", "")
	var v struct{ Version string }
	if err := json.Unmarshal(body, &v); err != nil || resp.StatusCode != 200 || v.Version != "0.0.0-test" {
		t.Errorf("/version: %d %s", resp.StatusCode, body)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("Content-Type = %q", ct)
	}
}

func TestMetricsExposition(t *testing.T) {
	hn := newHarness(t)
	hn.do(http.MethodGet, "/health", "")
	resp, body := hn.do(http.MethodGet, "/metrics", "")
	if resp.StatusCode != 200 || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/plain") {
		t.Fatalf("/metrics: %d %q", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	if !strings.Contains(string(body), `rumbufs_http_requests_total{method="GET",route="/health",status="200"} 1`) {
		t.Errorf("rumbufs_http_requests_total for /health missing:\n%s", body)
	}
}

func TestMetricsBoundLabels(t *testing.T) {
	hn := newHarness(t)
	hn.serve("BREW", "/some/raw/path", "", "192.0.2.1:1")
	_, body := hn.serve(http.MethodGet, "/metrics", "", "192.0.2.1:1")
	if !strings.Contains(string(body), `method="OTHER",route="unmatched",status="404"`) {
		t.Errorf("unmatched request not bounded:\n%s", body)
	}
	if strings.Contains(string(body), "some/raw/path") || strings.Contains(string(body), "BREW") {
		t.Error("raw path or method in metrics")
	}
}
