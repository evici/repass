package notify

import (
	"context"
	"log"
	"net"
	"net/textproto"
	"os"
	"sync"
	"testing"
	"time"

	"repass/internal/events"
	"repass/internal/notify/smtptest"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time      { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *fakeClock) add(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }

func waitStats(t *testing.T, stats func() Stats, want Stats) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for stats() != want && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := stats(); got != want {
		t.Fatalf("stats = %+v, want %+v", got, want)
	}
}

// The age of the oldest item counts from when it was queued until it is done,
// through all its retries; then the next item's own age takes over.
func TestOldestPendingCoversRetries(t *testing.T) {
	srv, _ := receiver(t, 500, 500, 200, 500)
	w := NewWebhook(srv.URL, "whsec")
	clock := &fakeClock{t: time.Unix(1_800_000_000, 0)}
	w.queue.now = clock.now
	waiting, proceed := make(chan struct{}), make(chan struct{})
	w.sleep = func(ctx context.Context, _ time.Duration) bool {
		select {
		case waiting <- struct{}{}:
		case <-ctx.Done():
			return false
		}
		select {
		case <-proceed:
			return true
		case <-ctx.Done():
			return false
		}
	}
	w.Emit(events.Event{Event: events.Login})
	clock.add(time.Minute)
	w.Emit(events.Event{Event: events.Logout})
	if got := w.Stats(); got != (Stats{OldestPending: time.Minute}) {
		t.Fatalf("queued: %+v", got)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { w.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	for retries := range uint64(2) {
		<-waiting
		clock.add(time.Minute)
		if got, want := w.Stats(), (Stats{Retries: retries, OldestPending: time.Duration(retries+2) * time.Minute}); got != want {
			t.Fatalf("waiting for retry %d: %+v, want %+v", retries+1, got, want)
		}
		proceed <- struct{}{}
	}
	<-waiting // the first is sent; the second, queued a minute later, has failed once
	if got, want := w.Stats(), (Stats{Retries: 2, Sent: 1, OldestPending: 2 * time.Minute}); got != want {
		t.Fatalf("second item: %+v, want %+v", got, want)
	}
	proceed <- struct{}{}
	waitStats(t, w.Stats, Stats{Retries: 3, Sent: 2})
}

// stuckLog blocks the first line logged until release.
type stuckLog struct {
	once             sync.Once
	writing, release chan struct{}
}

func (l *stuckLog) Write(p []byte) (int, error) {
	l.once.Do(func() { close(l.writing); <-l.release })
	return len(p), nil
}

// Once an item is counted as failed it is no longer pending, even while the
// line about it is still being logged.
func TestFailureEndsItemBeforeLogging(t *testing.T) {
	addr := closedPort(t)
	w := NewWebhook("http://"+addr.String(), "whsec")
	w.sleep = noSleep
	m := NewMailer(MailConfig{Host: "127.0.0.1", Port: addr.Port, From: "repass@example.com"})
	m.sleep = noSleep
	bad := NewMailer(MailConfig{})
	for name, c := range map[string]struct {
		now     *func() time.Time
		add     func()
		run     func(context.Context)
		stats   func() Stats
		retries uint64 // per item
	}{
		"webhook":           {&w.queue.now, func() { w.Emit(opened) }, w.Run, w.Stats, 3},
		"email":             {&m.queue.now, func() { m.Notify("a@example.com", opened) }, m.Run, m.Stats, 3},
		"email bad address": {&bad.queue.now, func() { bad.Notify("not an address", opened) }, bad.Run, bad.Stats, 0},
	} {
		t.Run(name, func(t *testing.T) {
			clock := &fakeClock{t: time.Unix(1_800_000_000, 0)}
			*c.now = clock.now
			c.add()
			clock.add(time.Minute)
			c.add()
			clock.add(2 * time.Minute)

			l := &stuckLog{writing: make(chan struct{}), release: make(chan struct{})}
			log.SetOutput(l)
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			go func() { c.run(ctx); close(done) }()
			release := sync.OnceFunc(func() { close(l.release) })
			defer func() { release(); cancel(); <-done; log.SetOutput(os.Stderr) }()
			select {
			case <-l.writing:
			case <-time.After(5 * time.Second):
				t.Fatal("no failure logged")
			}
			if got, want := c.stats(), (Stats{Retries: c.retries, Failed: 1, OldestPending: 2 * time.Minute}); got != want {
				t.Errorf("while logging: %+v, want %+v", got, want)
			}
			release()
			waitStats(t, c.stats, Stats{Retries: 2 * c.retries, Failed: 2})
		})
	}
}

// An item cut off by a shutdown is no longer pending, and counts as neither
// sent nor failed; those behind it stay queued.
func TestShutdownDuringBackoff(t *testing.T) {
	w := NewWebhook("http://"+closedPort(t).String(), "whsec")
	clock := &fakeClock{t: time.Unix(1_800_000_000, 0)}
	w.queue.now = clock.now
	ctx, cancel := context.WithCancel(context.Background())
	w.sleep = func(context.Context, time.Duration) bool { cancel(); return false }
	w.Emit(opened)
	clock.add(time.Minute)
	w.deliver(ctx, <-w.queue.items)
	if got := w.Stats(); got != (Stats{}) {
		t.Fatalf("after the shutdown: %+v", got)
	}
	w.Emit(opened)
	clock.add(time.Minute)
	w.Run(ctx) // may still take the item, but returns
	if got := w.Stats(); got.Sent != 0 || got.Failed != 0 || (got.OldestPending == time.Minute) != (len(w.queue.items) == 1) {
		t.Fatalf("after running again: %+v", got)
	}
}

// Full queues drop new items without blocking and count them.
func TestFullQueueCountsDrops(t *testing.T) {
	w := NewWebhook("http://unused.invalid", "whsec")
	m := NewMailer(MailConfig{})
	captureLog(func() {
		for range queueSize + 3 {
			w.Emit(events.Event{Event: events.Login})
			m.Notify("a@example.com", opened)
		}
	})
	if w.Stats().Dropped != 3 || m.Stats().Dropped != 3 || len(w.queue.items) != queueSize {
		t.Fatalf("webhook %+v, email %+v; want 3 drops each", w.Stats(), m.Stats())
	}
}

// An item is one failure however often it was tried, and an item given up
// during a backoff at shutdown counts no retry it didn't get.
func TestFailuresAndRetriesAreCounted(t *testing.T) {
	m := NewMailer(MailConfig{Host: "127.0.0.1", Port: closedPort(t).Port, From: "repass@example.com"})
	m.sleep = noSleep
	captureLog(func() {
		m.deliver(context.Background(), mailItem{"a@example.com", opened})
		if got := m.Stats(); got != (Stats{Retries: 3, Failed: 1}) {
			t.Errorf("after giving up: %+v", got)
		}
		m.deliver(context.Background(), mailItem{"not an address", opened})
		if got := m.Stats(); got != (Stats{Retries: 3, Failed: 2}) {
			t.Errorf("after a bad address: %+v", got)
		}
		m.sleep = func(context.Context, time.Duration) bool { return false }
		m.deliver(context.Background(), mailItem{"a@example.com", opened})
		if got := m.Stats(); got != (Stats{Retries: 3, Failed: 2}) {
			t.Errorf("after a shutdown: %+v", got)
		}
	})
}

// A relay that accepts the message has it, even if it then drops the
// connection instead of answering QUIT: sending again would deliver it twice.
func TestAcceptedMailIsNotSentAgain(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	accepted := 0
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			tp := textproto.NewConn(c)
			tp.PrintfLine("220 ready")
			for {
				line, err := tp.ReadLine()
				if err != nil {
					break
				}
				if line != "DATA" {
					tp.PrintfLine("250 ok")
					continue
				}
				tp.PrintfLine("354 go ahead")
				if _, err := tp.ReadDotBytes(); err == nil {
					accepted++
					tp.PrintfLine("250 accepted")
				}
				break
			}
			tp.Close()
		}
	}()
	m := NewMailer(MailConfig{Host: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port, From: "repass@example.com"})
	m.sleep = noSleep
	logged := captureLog(func() { m.deliver(context.Background(), mailItem{"a@example.com", opened}) })
	ln.Close()
	<-done
	if got := m.Stats(); accepted != 1 || got != (Stats{Sent: 1}) || logged != "" {
		t.Fatalf("accepted %d times, stats %+v, logged %v; want one silent success", accepted, got, logged != "")
	}
}

func TestMailerCountsSent(t *testing.T) {
	srv := smtptest.New(t)
	m := testMailer(t, srv)
	m.Notify("a@example.com", opened)
	waitStats(t, m.Stats, Stats{Sent: 1})
}
