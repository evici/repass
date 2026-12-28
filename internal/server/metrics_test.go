package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"repass/internal/events"
	"repass/internal/notify"
)

func scrape(m *Metrics) string {
	rec := httptest.NewRecorder()
	m.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	return rec.Body.String()
}

func wantLines(t *testing.T, body string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(body, w+"\n") {
			t.Errorf("metrics lack %q", w)
		}
	}
}

// stuckWriter is a scraper that stops reading: Write blocks until release.
type stuckWriter struct {
	http.ResponseWriter
	writing chan struct{}
	release chan struct{}
}

func (w *stuckWriter) Write(p []byte) (int, error) {
	select {
	case w.writing <- struct{}{}:
	default:
	}
	<-w.release
	return len(p), nil
}

// A scraper that doesn't read its answer holds up neither events nor requests.
func TestStuckScrapeDoesNotBlock(t *testing.T) {
	m := NewMetrics()
	h := Wrap(echoAddr(), Options{Metrics: m})
	w := &stuckWriter{httptest.NewRecorder(), make(chan struct{}, 1), make(chan struct{})}
	scraped, worked := make(chan struct{}), make(chan struct{})
	go func() {
		m.Handler().ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
		close(scraped)
	}()
	defer func() { close(w.release); <-scraped }()
	<-w.writing
	go func() {
		m.Emit(events.Event{Event: events.SecretCreated})
		call(h, "GET", "/", "192.0.2.1:1")
		close(worked)
	}()
	select {
	case <-worked:
	case <-time.After(5 * time.Second):
		t.Error("an event or request waits for the stuck scrape")
	}
}

func TestQueueMetrics(t *testing.T) {
	m := NewMetrics()
	if strings.Contains(scrape(m), "repass_notify_") {
		t.Error("queue metrics without a queue")
	}
	m.AddQueue("webhook", func() notify.Stats {
		return notify.Stats{Dropped: 1, Retries: 2, Sent: 3, Failed: 4, OldestPending: 1500 * time.Millisecond}
	})
	m.AddQueue("email", func() notify.Stats { return notify.Stats{} })
	body := scrape(m)
	wantLines(t, body,
		"# TYPE repass_notify_dropped_total counter",
		`repass_notify_dropped_total{queue="webhook"} 1`,
		`repass_notify_retries_total{queue="webhook"} 2`,
		`repass_notify_sent_total{queue="webhook"} 3`,
		`repass_notify_failed_total{queue="webhook"} 4`,
		"# TYPE repass_notify_oldest_pending_seconds gauge",
		`repass_notify_oldest_pending_seconds{queue="webhook"} 1.5`,
		`repass_notify_sent_total{queue="email"} 0`,
	)
	if n := strings.Count(body, "# TYPE repass_notify_sent_total"); n != 1 {
		t.Errorf("%d TYPE lines for one metric", n)
	}
}

// A failed or stuck read of the cleanup age leaves the age out and is counted;
// the rest of the scrape still arrives.
func TestCleanupMetrics(t *testing.T) {
	const age = "repass_cleanup_oldest_overdue_seconds"
	m := NewMetrics()
	wantLines(t, scrape(m),
		`repass_cleanup_errors_total{operation="sweep"} 0`,
		`repass_cleanup_errors_total{operation="cleanup"} 0`,
		`repass_cleanup_errors_total{operation="age"} 0`)
	m.CleanupFailed(OpSweep)
	m.CleanupAge = func(context.Context) (time.Duration, error) { return 90 * time.Second, nil }
	wantLines(t, scrape(m), age+" 90", `repass_cleanup_errors_total{operation="sweep"} 1`)

	m.ageTimeout = 10 * time.Millisecond
	m.CleanupAge = func(ctx context.Context) (time.Duration, error) { <-ctx.Done(); return 0, errors.New("private-id") }
	body := scrape(m)
	wantLines(t, body, `repass_cleanup_errors_total{operation="age"} 1`, "repass_http_request_duration_seconds_count 0")
	if strings.Contains(body, "\n"+age+" ") || strings.Contains(body, "private-id") {
		t.Error("a failed read reports an age or its error")
	}
}

// A read of the age that ignores its deadline holds up no scrape, and later
// scrapes start no second one until it ends.
func TestUnresponsiveCleanupAge(t *testing.T) {
	m := NewMetrics()
	m.ageTimeout = 10 * time.Millisecond
	release := make(chan struct{})
	end := sync.OnceFunc(func() { close(release) })
	defer end()
	var calls atomic.Int32
	m.CleanupAge = func(context.Context) (time.Duration, error) {
		calls.Add(1)
		<-release
		return 90 * time.Second, nil
	}
	bounded := func() string {
		t.Helper()
		body := make(chan string, 1)
		go func() { body <- scrape(m) }()
		select {
		case b := <-body:
			return b
		case <-time.After(5 * time.Second):
			t.Fatal("the scrape waits for the stuck read")
			return ""
		}
	}
	for i := range 3 {
		body := bounded()
		wantLines(t, body, fmt.Sprintf(`repass_cleanup_errors_total{operation="age"} %d`, i+1))
		if strings.Contains(body, "\nrepass_cleanup_oldest_overdue_seconds ") {
			t.Error("a stuck read reports an age")
		}
	}
	if n := calls.Load(); n != 1 {
		t.Errorf("%d reads at once, want 1", n)
	}
	end()
	m.ageTimeout = 5 * time.Second
	wantLines(t, bounded(), "repass_cleanup_oldest_overdue_seconds 90")
	if n := calls.Load(); n != 2 {
		t.Errorf("%d reads, want a second one after the first ended", n)
	}
}

func TestMetricsReportRequestReadyFromZero(t *testing.T) {
	wantLines(t, scrape(NewMetrics()), `repass_events_total{event="request.ready"} 0`)
}
