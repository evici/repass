package main

import (
	"strings"
	"testing"
)

func mustConfig(t *testing.T, flags ...string) config {
	t.Helper()
	cfg, err := parseConfig(flags, env(nil))
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

// quiet is a setup behind a TLS proxy that gives no warnings.
var quiet = []string{"--public-url", "https://s.example", "--trusted-proxies", "10.0.0.0/8"}

func TestWarnings(t *testing.T) {
	const (
		metrics   = "metrics-address"
		proxies   = "very broad"
		noProxies = "trusted-proxies is empty"
		noHTTPS   = "HTTPS is not configured"
		httpURL   = "public-url is not https"
		domains   = "has no effect on anonymous"
		unused    = "without oidc-issuer"
	)
	with := func(flags ...string) []string { return append(append([]string{}, quiet...), flags...) }
	oidc := []string{"--oidc-issuer", "https://idp.example", "--oidc-client-id", "repass"}
	for _, c := range []struct {
		flags []string
		want  string // in the only warning; "" for none
	}{
		{quiet, ""},
		{with("--metrics-address", "127.0.0.1:9090"), ""},
		{with("--metrics-address", "[::1]:9090"), ""},
		{with("--metrics-address", "localhost:9090"), ""},
		{with("--metrics-address", "10.0.0.5:9090"), ""},
		{with("--metrics-address", ":9090"), metrics},
		{with("--metrics-address", "0.0.0.0:9090"), metrics},
		{with("--metrics-address", "[::]:9090"), metrics},
		{with("--metrics-address", "203.0.113.5:9090"), metrics},
		{with("--metrics-address", "metrics.example:9090"), metrics},
		{with("--trusted-proxies", "0.0.0.0/0"), proxies},
		{with("--trusted-proxies", "0.0.0.0/1,128.0.0.0/1"), proxies},
		{with("--trusted-proxies", "::/0"), proxies},
		{with("--trusted-proxies", "104.16.0.0/13,2400:cb00::/32,fc00::/7"), ""},
		{[]string{"--public-url", "https://s.example"}, noProxies},
		{nil, noHTTPS},
		{[]string{"--address", "127.0.0.1"}, ""},
		{[]string{"--acme-domain", "s.example"}, ""},
		{[]string{"--public-url", "http://s.example"}, httpURL},
		{[]string{"--public-url", "http://localhost:8080"}, ""},
		{with(append(oidc, "--oidc-allowed-domains", "corp.example")...), domains},
		{with(append(oidc, "--oidc-allowed-domains", "corp.example", "--require-auth")...), ""},
		{with("--oidc-allowed-domains", "corp.example"), unused},
	} {
		got := warnings(mustConfig(t, c.flags...))
		if c.want == "" && len(got) != 0 || c.want != "" && (len(got) != 1 || !strings.Contains(got[0], c.want)) {
			t.Errorf("%v: warnings %q, want %q", c.flags, got, c.want)
		}
	}
}

// The startup summary and warnings show switches and numbers, no configured text.
func TestPolicySummaryIsRedacted(t *testing.T) {
	cfg := mustConfig(t, "--public-url", "http://private.example", "--require-auth",
		"--oidc-issuer", "https://private.example/idp", "--oidc-client-id", "private-client", "--oidc-client-secret", "private-secret",
		"--oidc-allowed-domains", "private.example,private.test", "--api-token", "private:private-0123456789abcdefghijklmnop",
		"--webhook-url", "https://private.example/hook", "--webhook-secret", "private-key",
		"--smtp-host", "private.example", "--smtp-from", "private@private.example", "--smtp-password", "private-pw",
		"--trusted-proxies", "0.0.0.0/0,192.0.2.7", "--metrics-address", "203.0.113.5:9090",
		"--audit-log", "/private/audit", "--data-dir", "/private/data", "--max-expiry", "7d")
	got := policy(cfg)
	for _, want := range []string{"https_public_url=false", "tls=false", "login=true", "require_auth=true", "allowed_domains=2",
		"api_tokens=1", "trusted_proxies=2", "metrics=true", "webhook=true", "email=true", "audit_file=true",
		"max_expiry_seconds=604800", "create_per_minute=30", "open_per_minute=60"} {
		if !strings.Contains(" "+got+" ", " "+want+" ") {
			t.Errorf("summary lacks %q: %s", want, got)
		}
	}
	all := got + strings.Join(warnings(cfg), "\n")
	for _, bad := range []string{"private", "example", "192.0.2.7", "0.0.0.0", "203.0.113.5"} {
		if strings.Contains(all, bad) {
			t.Errorf("summary or warnings show %q", bad)
		}
	}
}
