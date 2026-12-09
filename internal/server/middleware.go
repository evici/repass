package server

import (
	"math"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// CSP is the Content-Security-Policy of every response. WebAssembly
// (Argon2) needs 'wasm-unsafe-eval'; nothing else is inline or remote.
const CSP = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data:; " +
	"connect-src 'self'; worker-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"

// Options configures Wrap.
type Options struct {
	// TrustedProxies are the peers whose X-Forwarded-For is believed.
	TrustedProxies []netip.Prefix
	// CreatePerMinute and OpenPerMinute are per-client-IP limits on creating
	// secrets, requests, and answers, and on opening secrets and answers. 0 disables a limit.
	CreatePerMinute int
	OpenPerMinute   int
	// Metrics, if set, records request latency.
	Metrics *Metrics
	// Now is the clock for rate limits; nil means time.Now.
	Now func() time.Time
}

// Wrap adds the operational middleware around h: the client IP from trusted
// proxies, latency metrics, security headers, and rate limits. None of it
// wraps the ResponseWriter, so http.ResponseController keeps working.
func Wrap(h http.Handler, o Options) http.Handler {
	if o.Now == nil {
		o.Now = time.Now
	}
	h = rateLimit(h, o)
	h = securityHeaders(h)
	if o.Metrics != nil {
		h = o.Metrics.measure(h)
	}
	return realIP(h, o.TrustedProxies)
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", CSP)
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		// Browsers ignore HSTS over plain HTTP, so it's safe to always send.
		h.Set("Strict-Transport-Security", "max-age=31536000")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
		next.ServeHTTP(w, r)
	})
}

// realIP replaces r.RemoteAddr with the client address from X-Forwarded-For
// when the peer is a trusted proxy: the rightmost address that is not itself
// a trusted proxy. Everything downstream (audit, rate limits) reads RemoteAddr.
func realIP(next http.Handler, trusted []netip.Prefix) http.Handler {
	if len(trusted) == 0 {
		return next
	}
	isTrusted := func(a netip.Addr) bool {
		a = a.Unmap()
		for _, p := range trusted {
			if p.Contains(a) {
				return true
			}
		}
		return false
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		peer, err := netip.ParseAddrPort(r.RemoteAddr)
		if err != nil || !isTrusted(peer.Addr()) {
			next.ServeHTTP(w, r)
			return
		}
		var hops []string
		for _, v := range r.Header.Values("X-Forwarded-For") {
			hops = append(hops, strings.Split(v, ",")...)
		}
		client := peer.Addr()
		for i := len(hops) - 1; i >= 0; i-- {
			a, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
			if err != nil { // some proxies append the client's port
				ap, perr := netip.ParseAddrPort(strings.TrimSpace(hops[i]))
				if perr != nil {
					break
				}
				a = ap.Addr()
			}
			client = a
			if !isTrusted(a) {
				break
			}
		}
		if client == peer.Addr() {
			next.ServeHTTP(w, r)
			return
		}
		r2 := *r
		r2.RemoteAddr = net.JoinHostPort(client.Unmap().String(), "0")
		next.ServeHTTP(w, &r2)
	})
}

// rateLimit answers 429 when a client IP goes over its create or open limit.
func rateLimit(next http.Handler, o Options) http.Handler {
	routes := http.NewServeMux()
	noop := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	limits := map[string]*limiter{}
	add := func(perMinute int, patterns ...string) {
		if perMinute <= 0 {
			return
		}
		l := newLimiter(perMinute, o.Now) // one budget shared by these routes
		for _, p := range patterns {
			routes.Handle(p, noop)
			limits[p] = l
		}
	}
	add(o.CreatePerMinute, "POST /api/secrets", "POST /api/requests", "POST /api/requests/{id}/response")
	add(o.OpenPerMinute, "POST /api/secrets/{id}/open", "POST /api/requests/{id}/open")
	if len(limits) == 0 {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, pattern := routes.Handler(r); limits[pattern] != nil {
			if ok, wait := limits[pattern].allow(clientKey(r.RemoteAddr)); !ok {
				w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(wait.Seconds()))))
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Cache-Control", "no-store")
				w.WriteHeader(http.StatusTooManyRequests)
				w.Write([]byte("{\"error\":\"rate_limited\"}\n"))
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// clientKey is the rate-limit key for a remote address: the IP, or its /64
// for IPv6, since one IPv6 client usually holds a whole /64.
func clientKey(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	if a = a.Unmap(); a.Is6() {
		p, _ := a.Prefix(64)
		return p.String()
	}
	return a.String()
}
