package gateway

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// metrics are labelgate's own metrics, served on /metrics.
type metrics struct {
	registry *prometheus.Registry
	requests *prometheus.CounterVec
	duration *prometheus.HistogramVec
	denied   *prometheus.CounterVec
	limited  *prometheus.CounterVec
	waiting  prometheus.Gauge
}

func newMetrics() *metrics {
	m := &metrics{
		registry: prometheus.NewRegistry(),
		requests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "labelgate_requests_total",
			Help: "Requests by backend and HTTP status code.",
		}, []string{"backend", "code"}),
		duration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "labelgate_request_duration_seconds",
			Help:    "Request duration by backend, including the upstream.",
			Buckets: prometheus.ExponentialBuckets(0.005, 4, 8),
		}, []string{"backend"}),
		denied: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "labelgate_denied_total",
			Help: "Requests refused before reaching a backend, by reason.",
		}, []string{"reason"}),
		limited: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "labelgate_user_limited_total",
			Help: "Requests over a user's in-flight limit: waited, refused (too_many_waiting) or cancelled while waiting.",
		}, []string{"result"}),
		waiting: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "labelgate_user_requests_waiting",
			Help: "Requests waiting because their user has the maximum number of requests in flight.",
		}),
	}
	m.registry.MustRegister(m.requests, m.duration, m.denied, m.limited, m.waiting,
		collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	for _, r := range []string{reasonUnauthenticated, reasonNoGroup, reasonNoClientCert} {
		m.denied.WithLabelValues(r)
	}
	for _, r := range []string{reasonWaited, reasonTooManyWaiting, reasonCancelled} {
		m.limited.WithLabelValues(r)
	}
	return m
}

// Results for labelgate_user_limited_total.
const (
	reasonWaited         = "waited"
	reasonTooManyWaiting = "too_many_waiting"
	reasonCancelled      = "cancelled"
)

// Reasons for labelgate_denied_total.
const (
	reasonUnauthenticated = "unauthenticated"
	reasonNoGroup         = "no_group"
	reasonNoClientCert    = "no_client_certificate"
)

func (m *metrics) handler() http.Handler {
	return promhttp.HandlerFor(m.registry, promhttp.HandlerOpts{})
}

func (m *metrics) observe(path string, status int, d time.Duration) {
	b := backend(path)
	m.requests.WithLabelValues(b, strconv.Itoa(status)).Inc()
	m.duration.WithLabelValues(b).Observe(d.Seconds())
}

// backend maps a path to a small, fixed set of label values.
func backend(path string) string {
	switch {
	case strings.HasPrefix(path, "/loki/"):
		return "loki"
	case strings.HasPrefix(path, "/prometheus/"):
		return "prometheus"
	default:
		return "other"
	}
}
