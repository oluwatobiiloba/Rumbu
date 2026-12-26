package obs

import (
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
)

// Metrics holds the service's Prometheus metrics on a private registry.
type Metrics struct {
	Registry *prometheus.Registry

	HTTPRequests    *prometheus.CounterVec
	HTTPDuration    *prometheus.HistogramVec
	BackendRequests *prometheus.CounterVec
	StoreDegraded   *prometheus.GaugeVec
	BufferInUse     prometheus.Gauge
	BudgetExhausted prometheus.Counter
	UploadsInFlight prometheus.Gauge
	UploadsAborted  *prometheus.CounterVec

	RouteTimeouts   *prometheus.CounterVec
	ListGuardTrips  *prometheus.CounterVec
	ListOmittedKeys *prometheus.CounterVec
	// PublicNegativeHits counts public requests answered from the negative cache.
	PublicNegativeHits prometheus.Counter
	// PublicRedirects counts public requests answered with a link to the store.
	PublicRedirects prometheus.Counter
	// SweptUploads counts the old multipart uploads the sweeper met.
	SweptUploads *prometheus.CounterVec
}

// NewMetrics builds a fresh registry with every metric registered.
func NewMetrics() *Metrics {
	m := &Metrics{
		Registry: prometheus.NewRegistry(),
		HTTPRequests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "rumbufs_http_requests_total", Help: "HTTP requests by route, method and status.",
		}, []string{"route", "method", "status"}),
		HTTPDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name: "rumbufs_http_request_duration_seconds", Help: "HTTP request duration by route and method.",
			Buckets: prometheus.DefBuckets,
		}, []string{"route", "method"}),
		BackendRequests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "rumbufs_backend_requests_total", Help: "Backend requests by store, operation and result.",
		}, []string{"store", "op", "result"}),
		StoreDegraded: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "rumbufs_store_degraded", Help: "1 when a store is degraded, else 0.",
		}, []string{"store"}),
		BufferInUse: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "rumbufs_upload_buffer_bytes_in_use", Help: "Upload buffer bytes currently in use.",
		}),
		BudgetExhausted: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "rumbufs_upload_budget_exhausted_total", Help: "Uploads refused because the buffer budget was exhausted.",
		}),
		UploadsInFlight: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "rumbufs_uploads_in_flight", Help: "Uploads currently in flight.",
		}),
		UploadsAborted: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "rumbufs_uploads_aborted_total", Help: "Uploads aborted, by reason.",
		}, []string{"reason"}),
		RouteTimeouts: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "rumbufs_route_timeouts_total", Help: "Requests ended by their route timeout, by OpenAPI operationId.",
		}, []string{"route"}),
		ListGuardTrips: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "rumbufs_list_guard_trips_total", Help: "Provider list walks stopped by a guard, by store and guard.",
		}, []string{"store", "guard"}),
		ListOmittedKeys: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "rumbufs_list_omitted_keys_total", Help: "Listed keys and folders left out, by store and reason.",
		}, []string{"store", "reason"}),
		PublicRedirects: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "rumbufs_public_redirects_total", Help: "Public requests answered with a redirect to the store.",
		}),
		PublicNegativeHits: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "rumbufs_public_negative_cache_hits_total", Help: "Public requests answered 404 from the negative cache.",
		}),
		SweptUploads: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "rumbufs_sweeper_uploads_total", Help: "Old multipart uploads the sweeper met, by store and result (aborted, failed, skipped).",
		}, []string{"store", "result"}),
	}
	m.Registry.MustRegister(
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
		m.HTTPRequests, m.HTTPDuration, m.BackendRequests, m.StoreDegraded,
		m.BufferInUse, m.BudgetExhausted, m.UploadsInFlight, m.UploadsAborted,
		m.RouteTimeouts, m.ListGuardTrips, m.ListOmittedKeys, m.PublicNegativeHits, m.PublicRedirects, m.SweptUploads,
		prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Name: "rumbufs_process_max_rss_bytes", Help: "Peak resident set size of the process in bytes.",
		}, func() float64 { return float64(MaxRSSBytes()) }),
	)
	return m
}
