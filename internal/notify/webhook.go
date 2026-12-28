// Package notify delivers events outside the server: the admin webhook and
// email notifications.
package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"strconv"
	"time"

	"repass/internal/events"
)

const queueSize = 1000

// Webhook POSTs every event, signed, to one URL. Events wait in an in-memory
// queue (lost on restart, dropped when full); a failed delivery is retried
// 3 times with backoff before it is given up.
type Webhook struct {
	url     string
	secret  []byte
	client  *http.Client
	queue   *queue[[]byte]
	backoff []time.Duration // wait before each retry
	sleep   func(ctx context.Context, d time.Duration) bool
}

func NewWebhook(url, secret string) *Webhook {
	return &Webhook{
		url:    url,
		secret: []byte(secret),
		client: &http.Client{
			Timeout: 10 * time.Second,
			// A redirect counts as a failure; following it would drop the POST body.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		queue:   newQueue[[]byte](),
		backoff: []time.Duration{time.Second, 10 * time.Second, time.Minute},
		sleep:   sleep,
	}
}

// Stats returns the delivery counts and the age of the oldest pending event.
func (w *Webhook) Stats() Stats { return w.queue.snapshot() }

// sleep waits for d; it returns false when ctx ends first.
func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}

// Emit queues e for delivery without blocking.
func (w *Webhook) Emit(e events.Event) {
	body, err := json.Marshal(e)
	if err != nil {
		w.queue.unqueued()
		log.Printf("webhook: could not encode a %s event", e.Event)
		return
	}
	if !w.queue.add(body) {
		log.Printf("webhook: queue full, dropped a %s event", e.Event)
	}
}

// Run delivers queued events one at a time until ctx is done.
func (w *Webhook) Run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case body := <-w.queue.items:
			w.deliver(ctx, body)
		}
	}
}

// deliver sends body, retrying after each backoff step until a 2xx answer.
func (w *Webhook) deliver(ctx context.Context, body []byte) {
	for i := 0; ; i++ {
		err := w.post(ctx, body)
		if err == nil {
			w.queue.sent()
			return
		}
		if i == len(w.backoff) {
			w.queue.failed()
			log.Printf("webhook: giving up after %d attempts: %s", i+1, reason(err))
			return
		}
		if !w.sleep(ctx, w.backoff[i]) {
			w.queue.abandoned()
			return
		}
		w.queue.retried()
	}
}

type statusError int

func (s statusError) Error() string { return "status " + strconv.Itoa(int(s)) }

// post makes one signed attempt; the signature is fresh on every attempt.
func (w *Webhook) post(ctx context.Context, body []byte) error {
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	mac := hmac.New(sha256.New, w.secret)
	mac.Write([]byte(ts + "."))
	mac.Write(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Repass-Signature", "t="+ts+",v1="+hex.EncodeToString(mac.Sum(nil)))
	resp, err := w.client.Do(req)
	if err != nil {
		return err
	}
	io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return statusError(resp.StatusCode)
	}
	return nil
}
