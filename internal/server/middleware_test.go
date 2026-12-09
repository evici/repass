package server

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"repass/internal/events"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time      { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }
func newClock() *clock               { return &clock{t: time.Unix(1_800_000_000, 0)} }
func echoAddr() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, r.RemoteAddr) })
}
func mustPrefix(s string) netip.Prefix { return netip.MustParsePrefix(s) }
func call(h http.Handler, method, path, peer string, hdr ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, nil)
	r.RemoteAddr = peer
	for i := 0; i < len(hdr); i += 2 {
		r.Header.Add(hdr[i], hdr[i+1])
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec
}

// R14.1: the 31st create in a minute from one IP is 429; other IPs, other
// routes, and the next minute are not affected.
func TestCreateRateLimit(t *testing.T) {
	c := newClock()
	h := Wrap(echoAddr(), Options{CreatePerMinute: 30, OpenPerMinute: 60, Now: c.now})
	creates := []string{"/api/secrets", "/api/requests", "/api/requests/abc/response"}
	for i := range 30 {
		if rec := call(h, "POST", creates[i%3], "203.0.113.1:1000"); rec.Code != http.StatusOK {
			t.Fatalf("create %d = %d", i+1, rec.Code)
		}
	}
	rec := call(h, "POST", "/api/secrets", "203.0.113.1:2000")
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") != "2" ||
		!strings.Contains(rec.Body.String(), `"rate_limited"`) {
		t.Fatalf("31st create = %d, Retry-After %q, %s", rec.Code, rec.Header().Get("Retry-After"), rec.Body)
	}
	for _, other := range []struct{ method, path, peer string }{
		{"POST", "/api/secrets", "203.0.113.2:1000"},       // another IP
		{"POST", "/api/secrets/abc/open", "203.0.113.1:1"}, // open has its own budget
		{"GET", "/api/secrets/abc/status", "203.0.113.1:1"},
		{"PUT", "/api/secrets/abc/file/0", "203.0.113.1:1"},
	} {
		if rec := call(h, other.method, other.path, other.peer); rec.Code != http.StatusOK {
			t.Errorf("%s %s from %s = %d", other.method, other.path, other.peer, rec.Code)
		}
	}
	c.add(time.Minute)
	for i := range 30 {
		if rec := call(h, "POST", "/api/secrets", "203.0.113.1:1000"); rec.Code != http.StatusOK {
			t.Fatalf("next minute, create %d = %d", i+1, rec.Code)
		}
	}
}

func TestOpenRateLimit(t *testing.T) {
	h := Wrap(echoAddr(), Options{OpenPerMinute: 5, Now: newClock().now})
	for i := range 5 {
		path := []string{"/api/secrets/a/open", "/api/requests/b/open"}[i%2]
		if rec := call(h, "POST", path, "198.51.100.7:1"); rec.Code != http.StatusOK {
			t.Fatalf("open %d = %d", i+1, rec.Code)
		}
	}
	if rec := call(h, "POST", "/api/secrets/c/open", "198.51.100.7:1"); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("6th open = %d", rec.Code)
	}
}

// One IPv6 client usually holds a /64, so the limit covers the /64.
func TestRateLimitGroupsIPv6By64(t *testing.T) {
	h := Wrap(echoAddr(), Options{CreatePerMinute: 1, Now: newClock().now})
	call(h, "POST", "/api/secrets", "[2001:db8:1:2::1]:1")
	if rec := call(h, "POST", "/api/secrets", "[2001:db8:1:2::ffff]:1"); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("same /64 = %d", rec.Code)
	}
	if rec := call(h, "POST", "/api/secrets", "[2001:db8:1:3::1]:1"); rec.Code != http.StatusOK {
		t.Fatalf("other /64 = %d", rec.Code)
	}
}

func TestLimiterForgetsIdleClients(t *testing.T) {
	c := newClock()
	l := newLimiter(30, c.now)
	l.allow("a")
	c.add(2 * time.Minute)
	l.allow("b")
	if _, ok := l.buckets["a"]; ok || len(l.buckets) != 1 {
		t.Fatalf("buckets = %v", l.buckets)
	}
}

// R14.1: X-Forwarded-For is honoured only from a trusted proxy.
func TestClientIPFromTrustedProxiesOnly(t *testing.T) {
	h := Wrap(echoAddr(), Options{TrustedProxies: []netip.Prefix{mustPrefix("10.0.0.0/8"), mustPrefix("::1/128")}})
	for _, tc := range []struct{ peer, xff, want string }{
		{"203.0.113.9:5000", "198.51.100.1", "203.0.113.9:5000"},               // untrusted peer: XFF ignored
		{"10.1.2.3:5000", "198.51.100.1", "198.51.100.1:0"},                    // trusted proxy
		{"10.1.2.3:5000", "6.6.6.6, 198.51.100.1, 10.9.9.9", "198.51.100.1:0"}, // rightmost untrusted; the client can't spoof
		{"10.1.2.3:5000", "", "10.1.2.3:5000"},                                 // no header
		{"10.1.2.3:5000", "garbage", "10.1.2.3:5000"},                          // unparseable: stay with the proxy
		{"[::1]:5000", "2001:db8::5", "[2001:db8::5]:0"},
		{"10.1.2.3:5000", "198.51.100.1:4711", "198.51.100.1:0"}, // a hop with a port
	} {
		var hdr []string
		if tc.xff != "" {
			hdr = []string{"X-Forwarded-For", tc.xff}
		}
		if got := call(h, "GET", "/", tc.peer, hdr...).Body.String(); got != tc.want {
			t.Errorf("peer %s, XFF %q: RemoteAddr %q, want %q", tc.peer, tc.xff, got, tc.want)
		}
	}
	// The rate limit uses the forwarded client, not the proxy.
	h = Wrap(echoAddr(), Options{TrustedProxies: []netip.Prefix{mustPrefix("10.0.0.0/8")}, CreatePerMinute: 1, Now: newClock().now})
	call(h, "POST", "/api/secrets", "10.0.0.1:1", "X-Forwarded-For", "198.51.100.1")
	if rec := call(h, "POST", "/api/secrets", "10.0.0.1:1", "X-Forwarded-For", "198.51.100.2"); rec.Code != http.StatusOK {
		t.Fatalf("second client behind the proxy = %d", rec.Code)
	}
}

// R14.2: every response carries the security headers.
func TestSecurityHeaders(t *testing.T) {
	h := Wrap(New(assets, http.NotFoundHandler(), http.NotFoundHandler()), Options{})
	for _, path := range []string{"/", "/s/abc", "/assets/app.js", "/api/nope", "/healthz"} {
		hdr := call(h, "GET", path, "192.0.2.1:1").Header()
		csp := hdr.Get("Content-Security-Policy")
		for _, want := range []string{"default-src 'self'", "script-src 'self' 'wasm-unsafe-eval'", "frame-ancestors 'none'"} {
			if !strings.Contains(csp, want) {
				t.Errorf("%s: CSP %q lacks %q", path, csp, want)
			}
		}
		if hdr.Get("Referrer-Policy") != "no-referrer" || hdr.Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s: headers %v", path, hdr)
		}
		// Browsers ignore HSTS over plain HTTP, so it is safe on every response
		// and covers TLS terminated at a reverse proxy.
		for name, want := range map[string]string{
			"Strict-Transport-Security":    "max-age=31536000",
			"Cross-Origin-Resource-Policy": "same-origin",
			"Permissions-Policy":           "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
		} {
			if got := hdr.Get(name); got != want {
				t.Errorf("%s: %s = %q, want %q", path, name, got, want)
			}
		}
	}
}

// The SPA shell is never stored, so Back can't bring a revealed secret
// back from the cache; hashed build assets are cached for good.
func TestCacheControl(t *testing.T) {
	h := Wrap(New(assets, http.NotFoundHandler(), http.NotFoundHandler()), Options{})
	for path, want := range map[string]string{
		"/":              "no-store",
		"/s/abc":         "no-store",
		"/assets/app.js": "public, max-age=31536000, immutable",
	} {
		if got := call(h, "GET", path, "192.0.2.1:1").Header().Get("Cache-Control"); got != want {
			t.Errorf("%s: Cache-Control = %q, want %q", path, got, want)
		}
	}
}

// Anonymous callers can't flood the audit log and webhook queue with
// auth.denied: past the limit, a client's denials are dropped; other
// events and other clients still go through.
func TestLimitEvents(t *testing.T) {
	c := newClock()
	var got []string
	emit := LimitEvents(func(e events.Event) { got = append(got, e.Event+" "+e.IP) }, events.AuthDenied, 2, c.now)
	for range 3 {
		emit(events.Event{Event: events.AuthDenied, IP: "198.51.100.1"})
	}
	emit(events.Event{Event: events.SecretCreated, IP: "198.51.100.1"})
	emit(events.Event{Event: events.AuthDenied, IP: "198.51.100.2"})
	c.add(time.Minute)
	emit(events.Event{Event: events.AuthDenied, IP: "198.51.100.1"})
	want := []string{
		"auth.denied 198.51.100.1", "auth.denied 198.51.100.1",
		"secret.created 198.51.100.1", "auth.denied 198.51.100.2", "auth.denied 198.51.100.1",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("emitted %q, want %q", got, want)
	}
}

// R14.5: events are counted and request latency is measured.
func TestMetrics(t *testing.T) {
	m := NewMetrics()
	h := Wrap(echoAddr(), Options{Metrics: m})
	for _, e := range []string{events.SecretCreated, events.SecretCreated, events.SecretOpened, events.SecretBurned, events.SecretExpired} {
		m.Emit(events.Event{Event: e})
	}
	call(h, "GET", "/", "192.0.2.1:1")
	call(h, "GET", "/", "192.0.2.1:1")
	rec := httptest.NewRecorder()
	m.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	body := rec.Body.String()
	for _, want := range []string{
		`repass_events_total{event="secret.created"} 2`,
		`repass_events_total{event="secret.opened"} 1`,
		`repass_events_total{event="secret.burned"} 1`,
		`repass_events_total{event="secret.expired"} 1`,
		`repass_events_total{event="request.answered"} 0`,
		`repass_http_request_duration_seconds_bucket{le="+Inf"} 2`,
		`repass_http_request_duration_seconds_count 2`,
		"# TYPE repass_http_request_duration_seconds histogram",
	} {
		if !strings.Contains(body, want+"\n") {
			t.Errorf("metrics lack %q:\n%s", want, body)
		}
	}
}

// The middleware must not hide http.ResponseController features (the file
// part handler extends its read deadline).
func TestWrapKeepsResponseController(t *testing.T) {
	errc := make(chan error, 1)
	h := Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		errc <- http.NewResponseController(w).SetReadDeadline(time.Now().Add(time.Minute))
	}), Options{CreatePerMinute: 30, OpenPerMinute: 30, Metrics: NewMetrics(), TrustedProxies: []netip.Prefix{mustPrefix("127.0.0.0/8")}})
	srv := httptest.NewServer(h)
	defer srv.Close()
	resp, err := http.Post(srv.URL+"/api/secrets", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if err := <-errc; err != nil {
		t.Fatalf("SetReadDeadline through Wrap: %v", err)
	}
}
