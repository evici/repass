package notify

import (
	"crypto/tls"
	"errors"
	"net"
	"net/textproto"
	"runtime"
	"strconv"
	"sync"
	"syscall"
	"time"
)

// Stats is what has become of a queue's items since the start.
type Stats struct {
	Dropped       uint64        // not queued, as the queue was full
	Retries       uint64        // attempts after the first
	Sent          uint64        // delivered, at whichever attempt
	Failed        uint64        // given up
	OldestPending time.Duration // since the oldest unfinished item was queued, retries included; 0 without one
}

// queue is a bounded in-memory FIFO for one worker, with its Stats.
type queue[T any] struct {
	items chan T
	now   func() time.Time

	mu      sync.Mutex
	stats   Stats       // without OldestPending
	pending []time.Time // when each unfinished item was queued: the one being delivered, then items
}

func newQueue[T any]() *queue[T] {
	return &queue[T]{items: make(chan T, queueSize), now: time.Now}
}

// add queues it without blocking and reports whether there was room.
func (q *queue[T]) add(it T) bool {
	q.mu.Lock() // also keeps pending in the order of items
	defer q.mu.Unlock()
	select {
	case q.items <- it:
		q.pending = append(q.pending, q.now())
		return true
	default:
		q.stats.Dropped++
		return false
	}
}

func (q *queue[T]) retried() { q.mu.Lock(); q.stats.Retries++; q.mu.Unlock() }

// unqueued counts an item that failed before it could be queued.
func (q *queue[T]) unqueued() { q.mu.Lock(); q.stats.Failed++; q.mu.Unlock() }

// The worker ends each item with one of these, before logging anything: a slow
// log must not make a finished item look pending.
func (q *queue[T]) sent()      { q.finish(&q.stats.Sent) }
func (q *queue[T]) failed()    { q.finish(&q.stats.Failed) }
func (q *queue[T]) abandoned() { q.finish(nil) } // by a shutdown

// finish adds to count, if any, and ends the item received longest ago, in one step.
func (q *queue[T]) finish(count *uint64) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if count != nil {
		*count++
	}
	if len(q.pending) > 0 { // empty when a test delivers an item it never queued
		q.pending = q.pending[1:]
	}
}

func (q *queue[T]) snapshot() Stats {
	q.mu.Lock()
	defer q.mu.Unlock()
	s := q.stats
	if len(q.pending) > 0 {
		s.OldestPending = max(q.now().Sub(q.pending[0]), 0)
	}
	return s
}

// reason describes a delivery error in fixed words and status codes. The
// error itself may repeat the webhook URL, the relay's answer, or an address,
// so it is never logged.
func reason(err error) string {
	var status statusError
	var reply *textproto.Error
	var dns *net.DNSError
	var cert *tls.CertificateVerificationError
	var netErr net.Error
	switch {
	case errors.As(err, &status):
		return status.Error()
	case errors.As(err, &reply):
		return "SMTP " + strconv.Itoa(reply.Code)
	case errors.As(err, &dns):
		return "DNS lookup failed"
	case errors.As(err, &cert):
		return "TLS certificate not trusted"
	case errors.Is(err, syscall.ECONNREFUSED),
		runtime.GOOS == "windows" && errors.Is(err, syscall.Errno(10061)): // WSAECONNREFUSED
		return "connection refused"
	case errors.As(err, &netErr) && netErr.Timeout():
		return "timeout"
	case errors.Is(err, errAuth):
		return "SMTP authentication not possible"
	}
	return "request or connection failed"
}
