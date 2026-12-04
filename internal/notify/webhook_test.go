package notify

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"repass/internal/events"
)

type hit struct {
	sig  string
	body []byte
}

// receiver records each delivery and answers with codes[i] (200 after the list ends).
func receiver(t *testing.T, codes ...int) (*httptest.Server, func() []hit) {
	var mu sync.Mutex
	var hits []hit
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		n := len(hits)
		hits = append(hits, hit{r.Header.Get("Repass-Signature"), body})
		mu.Unlock()
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("got %s with Content-Type %q", r.Method, r.Header.Get("Content-Type"))
		}
		if n < len(codes) {
			w.WriteHeader(codes[n])
		}
	}))
	t.Cleanup(srv.Close)
	return srv, func() []hit {
		mu.Lock()
		defer mu.Unlock()
		return append([]hit(nil), hits...)
	}
}

func start(t *testing.T, url string) *Webhook {
	w := NewWebhook(url, "whsec")
	w.backoff = []time.Duration{time.Millisecond, 2 * time.Millisecond, 3 * time.Millisecond}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { w.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	return w
}

func waitFor(t *testing.T, hits func() []hit, n int) []hit {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for len(hits()) < n && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond) // catch extra deliveries
	return hits()
}

// verify checks the header as a receiver would (R12.3).
func verify(t *testing.T, h hit) {
	t.Helper()
	ts, mac, ok := strings.Cut(h.sig, ",")
	ts, tok := strings.CutPrefix(ts, "t=")
	mac, mok := strings.CutPrefix(mac, "v1=")
	if !ok || !tok || !mok {
		t.Fatalf("Repass-Signature = %q", h.sig)
	}
	unix, err := strconv.ParseInt(ts, 10, 64)
	if err != nil || time.Since(time.Unix(unix, 0)).Abs() > time.Minute {
		t.Fatalf("t = %q", ts)
	}
	m := hmac.New(sha256.New, []byte("whsec"))
	m.Write([]byte(ts + "." + string(h.body)))
	if want := hex.EncodeToString(m.Sum(nil)); mac != want {
		t.Fatalf("v1 = %s, want %s", mac, want)
	}
}

func TestWebhookPostsSignedEvent(t *testing.T) {
	srv, hits := receiver(t)
	w := start(t, srv.URL)
	w.Emit(events.Event{TS: time.Now(), Event: events.SecretOpened, IDHash: "0123456789abcdef"})
	got := waitFor(t, hits, 1)
	if len(got) != 1 {
		t.Fatalf("%d deliveries, want 1", len(got))
	}
	verify(t, got[0])
	var e map[string]any
	if err := json.Unmarshal(got[0].body, &e); err != nil || e["event"] != "secret.opened" || e["id_hash"] != "0123456789abcdef" {
		t.Fatalf("body %s (%v)", got[0].body, err)
	}
}

func TestWebhookTamperedBodyFailsVerification(t *testing.T) {
	srv, hits := receiver(t)
	start(t, srv.URL).Emit(events.Event{Event: events.Login})
	h := waitFor(t, hits, 1)[0]
	ts, _, _ := strings.Cut(strings.TrimPrefix(h.sig, "t="), ",")
	m := hmac.New(sha256.New, []byte("whsec"))
	m.Write([]byte(ts + "." + strings.Replace(string(h.body), "login", "logout", 1)))
	if strings.HasSuffix(h.sig, "v1="+hex.EncodeToString(m.Sum(nil))) {
		t.Fatal("signature still matches a changed body")
	}
}

func TestWebhookRetriesOn500(t *testing.T) {
	srv, hits := receiver(t, 500, 502)
	start(t, srv.URL).Emit(events.Event{Event: events.Login})
	got := waitFor(t, hits, 3)
	if len(got) != 3 {
		t.Fatalf("%d deliveries, want 3 (two failures, then success)", len(got))
	}
	for _, h := range got {
		verify(t, h)
		if string(h.body) != string(got[0].body) {
			t.Fatal("retry changed the body")
		}
	}
}

func TestWebhookGivesUpAfterThreeRetries(t *testing.T) {
	srv, hits := receiver(t, 500, 500, 500, 500, 500, 500)
	w := start(t, srv.URL)
	w.Emit(events.Event{Event: events.Login})
	if got := waitFor(t, hits, 4); len(got) != 4 {
		t.Fatalf("%d deliveries, want 4 (first try + 3 retries)", len(got))
	}
	// The queue moves on: the next event is delivered (and fails) on its own.
	w.Emit(events.Event{Event: events.Logout})
	if got := waitFor(t, hits, 5); len(got) < 5 || !strings.Contains(string(got[4].body), `"logout"`) {
		t.Fatalf("next event not delivered after giving up: %d deliveries", len(got))
	}
}

func TestWebhookRetriesUnreachableURL(t *testing.T) {
	srv, hits := receiver(t)
	url := srv.URL
	srv.Close() // connection refused
	w := NewWebhook(url, "whsec")
	var mu sync.Mutex
	var waits []time.Duration
	w.sleep = func(ctx context.Context, d time.Duration) bool {
		mu.Lock()
		waits = append(waits, d)
		mu.Unlock()
		return true
	}
	w.deliver(context.Background(), []byte(`{}`))
	if len(hits()) != 0 || len(waits) != 3 || waits[0] >= waits[1] || waits[1] >= waits[2] {
		t.Fatalf("waits %v, want 3 growing backoffs", waits)
	}
}

// A redirect is a failed delivery: following it would turn the POST into a
// body-less GET that could look like success.
func TestWebhookRedirectIsFailure(t *testing.T) {
	var followed atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ok" {
			followed.Store(true)
			return
		}
		http.Redirect(w, r, "/ok", http.StatusFound)
	}))
	t.Cleanup(srv.Close)
	w := NewWebhook(srv.URL+"/hook", "whsec")
	retries := 0
	w.sleep = func(context.Context, time.Duration) bool { retries++; return true }
	w.deliver(context.Background(), []byte(`{}`))
	if followed.Load() || retries != 3 {
		t.Fatalf("followed redirect %v, retries %d; want not followed, 3 retries", followed.Load(), retries)
	}
}
