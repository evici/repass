package server

import (
	"sync"
	"time"

	"repass/internal/events"
)

// limiter is a token bucket per key: perMinute requests in a burst, refilled
// at perMinute per minute.
type limiter struct {
	mu        sync.Mutex
	burst     float64
	perSecond float64
	now       func() time.Time
	buckets   map[string]*bucket
	swept     time.Time
}

type bucket struct {
	tokens float64
	last   time.Time
}

func newLimiter(perMinute int, now func() time.Time) *limiter {
	return &limiter{burst: float64(perMinute), perSecond: float64(perMinute) / 60, now: now, buckets: map[string]*bucket{}}
}

// allow takes a token for key. When none is left it returns false and how
// long until the next one.
func (l *limiter) allow(key string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	l.sweep(now)
	b := l.buckets[key]
	if b == nil {
		b = &bucket{tokens: l.burst, last: now}
		l.buckets[key] = b
	}
	b.tokens = min(l.burst, b.tokens+now.Sub(b.last).Seconds()*l.perSecond)
	b.last = now
	if b.tokens < 1 {
		return false, time.Duration((1 - b.tokens) / l.perSecond * float64(time.Second))
	}
	b.tokens--
	return true, 0
}

// sweep drops, at most once a minute, the buckets that have refilled
// completely, so the map holds only recently active clients.
func (l *limiter) sweep(now time.Time) {
	if now.Sub(l.swept) < time.Minute {
		return
	}
	l.swept = now
	full := time.Duration(l.burst / l.perSecond * float64(time.Second))
	for k, b := range l.buckets {
		if now.Sub(b.last) >= full {
			delete(l.buckets, k)
		}
	}
}

// LimitEvents passes events to emit, except that a client IP's events named
// name beyond perMinute are dropped. It keeps anonymous callers from flooding
// the audit log and webhook queue with auth.denied.
func LimitEvents(emit func(events.Event), name string, perMinute int, now func() time.Time) func(events.Event) {
	l := newLimiter(perMinute, now)
	return func(e events.Event) {
		if e.Event == name {
			if ok, _ := l.allow(clientKey(e.IP)); !ok {
				return
			}
		}
		emit(e)
	}
}
