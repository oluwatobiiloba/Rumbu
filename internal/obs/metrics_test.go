package obs

import (
	"runtime"
	"testing"
)

func TestMetricsNames(t *testing.T) {
	t.Parallel()
	m := NewMetrics()
	m.HTTPRequests.WithLabelValues("r", "GET", "200").Inc()
	m.HTTPDuration.WithLabelValues("r", "GET").Observe(0.1)
	m.BackendRequests.WithLabelValues("s", "get", "ok").Inc()
	m.StoreDegraded.WithLabelValues("s").Set(1)
	m.BufferInUse.Set(1)
	m.BudgetExhausted.Inc()
	m.UploadsInFlight.Set(1)
	m.UploadsAborted.WithLabelValues("client").Inc()
	m.ListGuardTrips.WithLabelValues("s", "hop_limit").Inc()
	m.ListOmittedKeys.WithLabelValues("s", "reserved").Inc()
	mfs, err := m.Registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, mf := range mfs {
		got[mf.GetName()] = true
	}
	for _, n := range []string{
		"rumbufs_http_requests_total", "rumbufs_http_request_duration_seconds",
		"rumbufs_backend_requests_total", "rumbufs_store_degraded",
		"rumbufs_upload_buffer_bytes_in_use", "rumbufs_upload_budget_exhausted_total",
		"rumbufs_uploads_in_flight", "rumbufs_uploads_aborted_total",
		"rumbufs_list_guard_trips_total", "rumbufs_list_omitted_keys_total",
		"rumbufs_process_max_rss_bytes", "go_goroutines",
	} {
		if !got[n] {
			t.Errorf("missing metric %s", n)
		}
	}
}

func TestMaxRSS(t *testing.T) {
	t.Parallel()
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("unsupported platform")
	}
	if MaxRSSBytes() <= 0 {
		t.Fatal("MaxRSSBytes <= 0")
	}
}
