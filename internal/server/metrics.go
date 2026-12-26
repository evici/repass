package server

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"time"

	"repass/internal/events"
	"repass/internal/notify"
)

// latencyBuckets are the upper bounds, in seconds, of the latency histogram.
var latencyBuckets = []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10}

// eventNames are reported from the start, at 0, so every series exists.
var eventNames = []string{
	events.SecretCreated, events.SecretOpened, events.SecretBurned, events.SecretExpired,
	events.RequestCreated, events.RequestAnswered, events.RequestReady, events.RequestOpened, events.RequestBurned, events.RequestExpired,
	events.Login, events.Logout, events.AuthDenied,
}

// Operations counted by CleanupFailed.
const (
	OpSweep   = "sweep"
	OpCleanup = "cleanup" // the rest of a sweep's backlog
	opAge     = "age"     // reading CleanupAge
)

// Metrics counts events, measures request latency, and reads the state of the
// background work, and serves them in the Prometheus text format.
type Metrics struct {
	// CleanupAge, if set, returns how long the oldest file deletion is
	// overdue. Set it, and add queues, before serving.
	CleanupAge func(ctx context.Context) (time.Duration, error)
	ageTimeout time.Duration
	ageRead    chan struct{} // held during CleanupAge, so scrapes can't crowd the database
	queues     []queueStats

	mu            sync.Mutex
	events        map[string]uint64
	cleanupErrors map[string]uint64 // by operation
	buckets       []uint64          // per latencyBuckets bound, not cumulative
	sum           float64           // seconds
	count         uint64
}

type queueStats struct {
	name  string
	stats func() notify.Stats
}

func NewMetrics() *Metrics {
	m := &Metrics{
		ageTimeout:    time.Second,
		ageRead:       make(chan struct{}, 1),
		events:        map[string]uint64{},
		cleanupErrors: map[string]uint64{OpSweep: 0, OpCleanup: 0, opAge: 0},
		buckets:       make([]uint64, len(latencyBuckets)),
	}
	for _, n := range eventNames {
		m.events[n] = 0
	}
	return m
}

// AddQueue reports a notification queue's stats under a fixed name.
func (m *Metrics) AddQueue(name string, stats func() notify.Stats) {
	m.queues = append(m.queues, queueStats{name, stats})
}

// CleanupFailed counts a run of op (OpSweep or OpCleanup) that had an error.
func (m *Metrics) CleanupFailed(op string) {
	m.mu.Lock()
	m.cleanupErrors[op]++
	m.mu.Unlock()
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

// cleanupAge calls CleanupAge, one call at a time, and waits at most
// ageTimeout in all. A call that ignores its deadline is left behind and keeps
// ageRead until it ends, so there is never more than one. A failure is
// counted, unless the scraper left.
func (m *Metrics) cleanupAge(ctx context.Context) (age time.Duration, ok bool) {
	if m.CleanupAge == nil {
		return 0, false
	}
	tctx, cancel := context.WithTimeout(ctx, m.ageTimeout)
	defer cancel()
	type result struct {
		age time.Duration
		err error
	}
	read := make(chan result, 1) // buffered: a late result has no reader
	var res result
	select {
	case m.ageRead <- struct{}{}:
		go func() {
			defer func() { <-m.ageRead }()
			age, err := m.CleanupAge(tctx)
			read <- result{age, err}
		}()
		select {
		case res = <-read:
		case <-tctx.Done():
			res.err = tctx.Err()
		}
	case <-tctx.Done():
		res.err = tctx.Err()
	}
	if res.err != nil && ctx.Err() == nil {
		m.CleanupFailed(opAge)
	}
	return res.age, res.err == nil
}

// Handler serves the metrics. It writes only after copying everything, so a
// slow scraper holds no lock.
func (m *Metrics) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		age, hasAge := m.cleanupAge(r.Context())
		queues := make([]notify.Stats, len(m.queues))
		for i, q := range m.queues {
			queues[i] = q.stats()
		}
		m.mu.Lock()
		counts, cleanupErrors := maps.Clone(m.events), maps.Clone(m.cleanupErrors)
		buckets, sum, count := slices.Clone(m.buckets), m.sum, m.count
		m.mu.Unlock()

		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		family := func(name, kind, help string) {
			fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, kind)
		}
		family("repass_events_total", "counter", "Audit events by name (secret.created, secret.opened, ...).")
		for _, n := range slices.Sorted(maps.Keys(counts)) {
			fmt.Fprintf(w, "repass_events_total{event=%q} %d\n", n, counts[n])
		}
		if len(queues) > 0 {
			perQueue := func(name, kind, help string, value func(notify.Stats) any) {
				family(name, kind, help)
				for i, s := range queues {
					fmt.Fprintf(w, "%s{queue=%q} %v\n", name, m.queues[i].name, value(s))
				}
			}
			perQueue("repass_notify_dropped_total", "counter", "Notifications dropped because the queue was full.",
				func(s notify.Stats) any { return s.Dropped })
			perQueue("repass_notify_retries_total", "counter", "Delivery attempts after the first.",
				func(s notify.Stats) any { return s.Retries })
			perQueue("repass_notify_sent_total", "counter", "Notifications delivered.",
				func(s notify.Stats) any { return s.Sent })
			perQueue("repass_notify_failed_total", "counter", "Notifications given up.",
				func(s notify.Stats) any { return s.Failed })
			perQueue("repass_notify_oldest_pending_seconds", "gauge", "Age of the oldest undelivered notification, retries included; 0 without one.",
				func(s notify.Stats) any { return s.OldestPending.Seconds() })
		}
		if hasAge {
			family("repass_cleanup_oldest_overdue_seconds", "gauge", "Time since the oldest pending file deletion was first due; 0 without one.")
			fmt.Fprintf(w, "repass_cleanup_oldest_overdue_seconds %g\n", age.Seconds())
		}
		family("repass_cleanup_errors_total", "counter", "Failed runs of the sweep, its backlog cleanup, and the overdue age read.")
		for _, op := range slices.Sorted(maps.Keys(cleanupErrors)) {
			fmt.Fprintf(w, "repass_cleanup_errors_total{operation=%q} %d\n", op, cleanupErrors[op])
		}
		family("repass_http_request_duration_seconds", "histogram", "Time to answer an HTTP request.")
		var cum uint64
		for i, le := range latencyBuckets {
			cum += buckets[i]
			fmt.Fprintf(w, "repass_http_request_duration_seconds_bucket{le=%q} %d\n", strconv.FormatFloat(le, 'g', -1, 64), cum)
		}
		fmt.Fprintf(w, "repass_http_request_duration_seconds_bucket{le=\"+Inf\"} %d\n", count)
		fmt.Fprintf(w, "repass_http_request_duration_seconds_sum %g\n", sum)
		fmt.Fprintf(w, "repass_http_request_duration_seconds_count %d\n", count)
	})
}
