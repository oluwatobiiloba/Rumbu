package httpapi

import (
	"encoding/json"
	"net/http"

	"github.com/prometheus/client_golang/prometheus/promhttp"
)

func writeJSON(w http.ResponseWriter, status int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		http.Error(w, "internal", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(append(b, '\n'))
}

// health is liveness: 200 whenever the process serves. It never calls a backend.
func (s *server) health(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, struct {
		Status string `json:"status"`
	}{"ok"})
}

// ready reports the cached readiness: 200 with the degraded stores, or 503
// while starting or draining.
func (s *server) ready(w http.ResponseWriter, _ *http.Request) {
	status, degraded := s.readiness.Status()
	if degraded == nil {
		degraded = []string{}
	}
	code := http.StatusOK
	if status != "ok" {
		code = http.StatusServiceUnavailable
	}
	writeJSON(w, code, struct {
		Status   string   `json:"status"`
		Degraded []string `json:"degraded"`
	}{status, degraded})
}

func (s *server) versionInfo(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, struct {
		Version string `json:"version"`
	}{s.version})
}

func (s *server) metricsHandler() http.Handler {
	return promhttp.HandlerFor(s.m.Registry, promhttp.HandlerOpts{})
}
