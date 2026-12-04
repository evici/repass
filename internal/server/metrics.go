package server

import (
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"time"

	"repass/internal/events"
)

// latencyBuckets are the upper bounds, in seconds, of the latency histogram.
var latencyBuckets = []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10}

// eventNames are reported from the start, at 0, so every series exists.
var eventNames = []string{
	events.SecretCreated, events.SecretOpened, events.SecretBurned, events.SecretExpired,
	events.RequestCreated, events.RequestAnswered, events.RequestOpened, events.RequestBurned, events.RequestExpired,
	events.Login, events.Logout, events.AuthDenied,
}

// Metrics counts events and measures request latency, and serves them in the
// Prometheus text format.
type Metrics struct {
	mu      sync.Mutex
	events  map[string]uint64
	buckets []uint64 // per latencyBuckets bound, not cumulative
	sum     float64  // seconds
	count   uint64
}

func NewMetrics() *Metrics {
	m := &Metrics{events: map[string]uint64{}, buckets: make([]uint64, len(latencyBuckets))}
	for _, n := range eventNames {
		m.events[n] = 0
	}
	return m
}

// Emit counts e; it is an events sink.
func (m *Metrics) Emit(e events.Event) {
	m.mu.Lock()
	m.events[e.Event]++
	m.mu.Unlock()
}

func (m *Metrics) observe(d time.Duration) {
	s := d.Seconds()
	m.mu.Lock()
	defer m.mu.Unlock()
	if i, _ := slices.BinarySearch(latencyBuckets, s); i < len(latencyBuckets) {
		m.buckets[i]++
	}
	m.sum += s
	m.count++
}

// measure records how long next takes to answer each request.
func (m *Metrics) measure(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		defer func() { m.observe(time.Since(start)) }()
		next.ServeHTTP(w, r)
	})
}

// Handler serves the metrics.
func (m *Metrics) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		m.mu.Lock()
		defer m.mu.Unlock()
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		fmt.Fprintln(w, "# HELP repass_events_total Audit events by name (secret.created, secret.opened, ...).")
		fmt.Fprintln(w, "# TYPE repass_events_total counter")
		names := make([]string, 0, len(m.events))
		for n := range m.events {
			names = append(names, n)
		}
		slices.Sort(names)
		for _, n := range names {
			fmt.Fprintf(w, "repass_events_total{event=%q} %d\n", n, m.events[n])
		}
		fmt.Fprintln(w, "# HELP repass_http_request_duration_seconds Time to answer an HTTP request.")
		fmt.Fprintln(w, "# TYPE repass_http_request_duration_seconds histogram")
		var cum uint64
		for i, le := range latencyBuckets {
			cum += m.buckets[i]
			fmt.Fprintf(w, "repass_http_request_duration_seconds_bucket{le=%q} %d\n", strconv.FormatFloat(le, 'g', -1, 64), cum)
		}
		fmt.Fprintf(w, "repass_http_request_duration_seconds_bucket{le=\"+Inf\"} %d\n", m.count)
		fmt.Fprintf(w, "repass_http_request_duration_seconds_sum %g\n", m.sum)
		fmt.Fprintf(w, "repass_http_request_duration_seconds_count %d\n", m.count)
	})
}
