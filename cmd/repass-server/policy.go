package main

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
)

// hasTLS reports whether the server itself serves HTTPS.
func hasTLS(cfg config) bool { return cfg.tlsCert != "" || len(cfg.acmeDomains) > 0 }

func httpsURL(s string) bool { return strings.HasPrefix(s, "https://") }

// policy summarises the effective settings for the startup log, as switches
// and numbers only: names, addresses, URLs, and paths stay out of it.
func policy(cfg config) string {
	var b strings.Builder
	for _, s := range []struct {
		name  string
		value any
	}{
		{"tls", hasTLS(cfg)},
		{"https_public_url", httpsURL(cfg.auth.PublicURL)},
		{"trusted_proxies", len(cfg.server.TrustedProxies)},
		{"login", cfg.auth.Issuer != ""},
		{"allowed_domains", len(cfg.auth.AllowedDomains)},
		{"api_tokens", len(cfg.auth.APITokens)},
		{"require_auth", cfg.api.RequireAuth},
		{"custom_expiry", cfg.api.AllowCustomExpiry},
		{"max_expiry_seconds", int64(cfg.api.MaxExpiry.Seconds())},
		{"max_text_bytes", cfg.api.MaxTextBytes},
		{"max_file_bytes", cfg.api.MaxFileBytes},
		{"create_per_minute", cfg.server.CreatePerMinute},
		{"open_per_minute", cfg.server.OpenPerMinute},
		{"ready_events", cfg.api.ReadyEvents},
		{"audit_file", cfg.auditLog != ""},
		{"metrics", cfg.metricsAddr != ""},
		{"webhook", cfg.webhookURL != ""},
		{"email", cfg.mail.Host != ""},
	} {
		if b.Len() > 0 {
			b.WriteByte(' ')
		}
		fmt.Fprintf(&b, "%s=%v", s.name, s.value)
	}
	return b.String()
}

// warnings lists settings that are valid but probably not what the operator
// meant. Like policy, it shows no configured text.
func warnings(cfg config) []string {
	var w []string
	domains := len(cfg.auth.AllowedDomains) > 0
	switch {
	case cfg.auth.Issuer == "" && domains:
		w = append(w, "oidc-allowed-domains without oidc-issuer does nothing")
	case cfg.auth.Issuer != "" && cfg.api.RequireAuth && !domains:
		w = append(w, "require-auth without oidc-allowed-domains lets every account at the identity provider create secrets")
	case cfg.auth.Issuer != "" && !cfg.api.RequireAuth && domains:
		w = append(w, "oidc-allowed-domains limits logins but has no effect on anonymous users, who can create secrets without require-auth")
	}
	public := cfg.auth.PublicURL
	switch {
	case public != "" && !httpsURL(public) && !localURL(public):
		w = append(w, "public-url is not https: browsers may refuse to encrypt, and login cookies are not marked Secure")
	case public == "" && !hasTLS(cfg) && !localHost(cfg.address):
		w = append(w, "HTTPS is not configured: set tls-cert or acme-domain, or serve through an HTTPS proxy and set public-url")
	case httpsURL(public) && !hasTLS(cfg) && len(cfg.server.TrustedProxies) == 0:
		w = append(w, "public-url is https but the server has no TLS and trusted-proxies is empty: behind a proxy, all clients share one rate limit and audit IP")
	}
	broad := 0
	for _, p := range cfg.server.TrustedProxies {
		if tooBroad(p) {
			broad++
		}
	}
	if broad > 0 {
		w = append(w, fmt.Sprintf("trusted-proxies has %d very broad range(s): any client in them can forge its IP for rate limits and the audit log", broad))
	}
	if cfg.metricsAddr != "" && !privateListener(cfg.metricsAddr) {
		w = append(w, "metrics-address may be reachable from public networks, and /metrics has no login: bind it to a loopback or internal address")
	}
	return w
}

// uniqueLocal is IPv6's private range, broad but not public.
var uniqueLocal = netip.MustParsePrefix("fc00::/7")

// tooBroad reports whether p covers more than any one operator's proxies: the
// limits leave room for 10.0.0.0/8 and for the ranges CDNs publish.
func tooBroad(p netip.Prefix) bool {
	if p.Addr().Is4() {
		return p.Bits() < 8
	}
	return p.Bits() < 16 && p != uniqueLocal
}

// localHost reports whether host, a name or IP, is certainly this machine.
func localHost(host string) bool {
	a, err := netip.ParseAddr(host)
	return host == "localhost" || err == nil && a.Unmap().IsLoopback()
}

func localURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && localHost(u.Hostname())
}

// privateListener reports whether addr binds only to loopback or a private address.
func privateListener(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return true // can't be listened on either
	}
	if localHost(host) {
		return true
	}
	a, err := netip.ParseAddr(host)
	return err == nil && (a.Unmap().IsPrivate() || a.Unmap().IsLinkLocalUnicast())
}
