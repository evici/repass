package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"testing/fstest"
	"time"
)

// R14.1 through the real handler: the default create limit is 30 a minute.
func TestDefaultCreateLimit(t *testing.T) {
	s := newStack(t)
	for i := range 30 {
		if resp, out := s.do(t, "POST", "/api/secrets", secretBody()); resp.StatusCode != http.StatusCreated {
			t.Fatalf("create %d = %d %v", i+1, resp.StatusCode, out)
		}
	}
	if resp, out := s.do(t, "POST", "/api/secrets", secretBody()); resp.StatusCode != http.StatusTooManyRequests || out["error"] != "rate_limited" {
		t.Fatalf("31st create = %d %v", resp.StatusCode, out)
	}
	s.advance(time.Minute)
	if resp, _ := s.do(t, "POST", "/api/secrets", secretBody()); resp.StatusCode != http.StatusCreated {
		t.Fatalf("create a minute later = %d", resp.StatusCode)
	}
}

func TestOpsFlags(t *testing.T) {
	cfg, err := parseConfig(nil, env(map[string]string{"REPASS_TRUSTED_PROXIES": "10.0.0.0/8, 192.0.2.1,::1"}))
	want := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("192.0.2.1/32"), netip.MustParsePrefix("::1/128")}
	if err != nil || !slices.Equal(cfg.server.TrustedProxies, want) {
		t.Fatalf("trusted proxies = %v, %v", cfg.server.TrustedProxies, err)
	}
	if cfg.server.CreatePerMinute != 30 || cfg.server.OpenPerMinute != 60 {
		t.Fatalf("default limits = %d, %d", cfg.server.CreatePerMinute, cfg.server.OpenPerMinute)
	}
	for _, bad := range [][]string{
		{"--trusted-proxies", "proxy.example.com"},
		{"--tls-cert", "c.pem"},
		{"--tls-key", "k.pem"},
		{"--tls-cert", "c.pem", "--tls-key", "k.pem", "--acme-domain", "example.com"},
		{"--rate-limit-open", "-1"},
	} {
		if _, err := parseConfig(bad, env(nil)); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
}

// writeCert writes a self-signed certificate for 127.0.0.1 and returns the paths and the pool trusting it.
func writeCert(t *testing.T) (certFile, keyFile string, pool *x509.CertPool) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "repass test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	pool = x509.NewCertPool()
	pool.AddCert(cert)
	keyDER, _ := x509.MarshalPKCS8PrivateKey(key)
	dir := t.TempDir()
	certFile, keyFile = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600)
	return certFile, keyFile, pool
}

// R14.3: --tls-cert and --tls-key serve HTTPS.
func TestTLSFromCertFiles(t *testing.T) {
	certFile, keyFile, pool := writeCert(t)
	cfg, err := parseConfig([]string{"--tls-cert", certFile, "--tls-key", keyFile, "--data-dir", t.TempDir()}, env(nil))
	if err != nil {
		t.Fatal(err)
	}
	s := newStack(t) // only for its store
	h, err := newHandler(cfg, s.st, fstest.MapFS{"index.html": {Data: []byte("spa")}}, time.Now, s.emit)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := newServer(cfg, h)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	served := make(chan struct{})
	go func() {
		defer close(served)
		serve(t.Context(), srv, ln)
	}()
	// Wait for serve: it reads shutdownGrace, which a later test changes.
	t.Cleanup(func() {
		srv.Close()
		<-served
	})
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
	resp, err := client.Get("https://" + ln.Addr().String() + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "ok" || resp.TLS == nil {
		t.Fatalf("GET /healthz over TLS = %d %q", resp.StatusCode, body)
	}
}

func TestTLSBadCertFails(t *testing.T) {
	cfg, _ := parseConfig([]string{"--tls-cert", "/nonexistent.pem", "--tls-key", "/nonexistent.key"}, env(nil))
	if _, err := newServer(cfg, http.NotFoundHandler()); err == nil {
		t.Fatal("missing certificate accepted")
	}
}

// R14.3: ACME answers TLS-ALPN-01 challenges and caches in the data dir.
func TestACMEConfig(t *testing.T) {
	dir := t.TempDir()
	cfg, err := parseConfig([]string{"--acme-domain", "secrets.example.com", "--acme-email", "ops@example.com", "--data-dir", dir}, env(nil))
	if err != nil {
		t.Fatal(err)
	}
	srv, err := newServer(cfg, http.NotFoundHandler())
	if err != nil {
		t.Fatal(err)
	}
	if srv.TLSConfig == nil || srv.TLSConfig.GetCertificate == nil || !slices.Contains(srv.TLSConfig.NextProtos, "acme-tls/1") {
		t.Fatalf("TLS config = %+v", srv.TLSConfig)
	}
	// A host outside --acme-domain is refused before any ACME traffic.
	if _, err := srv.TLSConfig.GetCertificate(&tls.ClientHelloInfo{ServerName: "other.example.com"}); err == nil {
		t.Fatal("certificate for a domain not in acme-domain")
	}
}

// On shutdown (SIGTERM), serve stops accepting connections, lets in-flight
// requests finish, and returns nil.
func TestServeShutsDownGracefully(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-release
		io.WriteString(w, "done")
	})}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- serve(ctx, srv, ln) }()

	type result struct {
		body string
		err  error
	}
	got := make(chan result, 1)
	go func() {
		resp, err := http.Get("http://" + ln.Addr().String() + "/")
		if err != nil {
			got <- result{"", err}
			return
		}
		b, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		got <- result{string(b), err}
	}()
	<-started
	cancel()
	refused := false // Shutdown closes the listener first; poll rather than guess how long that takes
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		c, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
		if err != nil {
			refused = true
			break
		}
		c.Close()
	}
	if !refused {
		t.Error("new connections are still accepted during shutdown")
	}
	select {
	case err := <-served:
		t.Fatalf("serve returned before the in-flight request finished: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	if r := <-got; r.err != nil || r.body != "done" {
		t.Fatalf("in-flight request = %q, %v", r.body, r.err)
	}
	if err := <-served; err != nil {
		t.Fatalf("serve = %v, want nil after a clean shutdown", err)
	}
}

// A request still running when the grace period ends is cut off, and serve
// returns nil: an expected end, not a crash.
func TestServeCutsOffRequestsAfterGrace(t *testing.T) {
	defer func(d time.Duration) { shutdownGrace = d }(shutdownGrace)
	shutdownGrace = 100 * time.Millisecond
	started, release := make(chan struct{}), make(chan struct{})
	defer close(release)
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-release
	})}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- serve(ctx, srv, ln) }()
	got := make(chan error, 1)
	go func() {
		resp, err := http.Get("http://" + ln.Addr().String() + "/")
		if err == nil {
			_, err = io.ReadAll(resp.Body)
			resp.Body.Close()
		}
		got <- err
	}()
	<-started
	cancel()
	select {
	case err := <-served:
		if err != nil {
			t.Fatalf("serve = %v, want nil after the grace period", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serve did not return after the grace period")
	}
	select {
	case err := <-got:
		if err == nil {
			t.Fatal("the stuck request was not cut off")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the stuck request's connection was left open")
	}
}
