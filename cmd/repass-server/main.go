// Command repass-server runs the repass HTTP server.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"math"
	"net"
	"net/http"
	"net/mail"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/acme/autocert"

	"repass/internal/api"
	"repass/internal/auth"
	"repass/internal/events"
	"repass/internal/notify"
	"repass/internal/server"
	"repass/internal/store"
	"repass/web"
)

type config struct {
	address       string
	port          int
	dataDir       string
	auditLog      string
	webhookURL    string
	webhookSecret string
	mail          notify.MailConfig
	server        server.Options
	tlsCert       string
	tlsKey        string
	acmeDomains   []string
	acmeEmail     string
	metricsAddr   string
	api           api.Config
	auth          auth.Config
}

// duration is a flag.Value for a positive time.Duration that also accepts
// whole days, e.g. "30d".
type duration struct{ d *time.Duration }

func (v duration) String() string {
	if v.d == nil {
		return ""
	}
	if *v.d%(24*time.Hour) == 0 {
		return fmt.Sprintf("%dd", *v.d/(24*time.Hour))
	}
	return v.d.String()
}

func (v duration) Set(s string) error {
	var d time.Duration
	var err error
	if days, ok := strings.CutSuffix(s, "d"); ok {
		var n uint64
		n, err = strconv.ParseUint(days, 10, 63) // digits only, no sign
		if err == nil && n > uint64(math.MaxInt64/int64(24*time.Hour)) {
			err = errors.New("too long")
		}
		d = time.Duration(n) * 24 * time.Hour
	} else {
		d, err = time.ParseDuration(s)
	}
	if err == nil && d <= 0 {
		err = errors.New("must be positive")
	}
	if err != nil {
		return fmt.Errorf("invalid duration %q: %v", s, err)
	}
	*v.d = d
	return nil
}

// parseConfig reads flags, then fills every flag not given on the command line
// from REPASS_<FLAG_NAME> (upper case, dashes as underscores).
func parseConfig(args []string, getenv func(string) string) (config, error) {
	cfg := config{api: api.Config{MaxExpiry: 30 * 24 * time.Hour}}
	fset := flag.NewFlagSet("repass-server", flag.ContinueOnError)
	fset.StringVar(&cfg.address, "address", "", "listen address")
	fset.IntVar(&cfg.port, "port", 8080, "listen port")
	fset.StringVar(&cfg.auth.PublicURL, "public-url", "", "external base URL, e.g. https://secrets.example.com")
	fset.StringVar(&cfg.dataDir, "data-dir", "data", "directory for the database and encrypted files")
	fset.IntVar(&cfg.api.MaxTextBytes, "max-text-bytes", 65536, "largest accepted text envelope, in bytes")
	fset.Int64Var(&cfg.api.MaxFileBytes, "max-file-bytes", 100<<20, "largest accepted file, in bytes")
	fset.BoolVar(&cfg.api.AllowCustomExpiry, "allow-custom-expiry", true, "accept expiry values other than the presets")
	fset.Var(duration{&cfg.api.MaxExpiry}, "max-expiry", "longest custom expiry, e.g. 30d or 12h")
	fset.BoolVar(&cfg.api.RequireAuth, "require-auth", false, "creating secrets and requests needs a login or an API token")
	fset.StringVar(&cfg.auth.Issuer, "oidc-issuer", "", "OIDC issuer URL; enables login")
	fset.StringVar(&cfg.auth.ClientID, "oidc-client-id", "", "OIDC client ID")
	fset.StringVar(&cfg.auth.ClientSecret, "oidc-client-secret", "", "OIDC client secret")
	fset.Var(list{&cfg.auth.AllowedDomains}, "oidc-allowed-domains", "comma-separated email domains allowed to log in (default any)")
	fset.StringVar(&cfg.auth.EmailClaim, "oidc-email-claim", "email", "ID token claim holding the user's email, e.g. preferred_username for Entra ID; email_verified is checked only for \"email\", so use a claim users cannot edit")
	fset.Var(tokens{&cfg.auth.APITokens}, "api-token", "comma-separated API tokens as name:secret")
	fset.StringVar(&cfg.auditLog, "audit-log", "", "file to append the JSON audit log to (default stdout)")
	fset.BoolVar(&cfg.api.ReadyEvents, "request-ready-events", false, "also emit request.ready when a request's answer can be opened; request.answered only means it was submitted")
	fset.StringVar(&cfg.webhookURL, "webhook-url", "", "URL to POST every event to (auth.denied capped per client IP), signed with --webhook-secret")
	fset.StringVar(&cfg.webhookSecret, "webhook-secret", "", "HMAC-SHA256 key for the Repass-Signature header")
	fset.StringVar(&cfg.mail.Host, "smtp-host", "", "SMTP relay for notification emails; enables the notify option for logged-in users")
	fset.IntVar(&cfg.mail.Port, "smtp-port", 587, "SMTP relay port; STARTTLS is used when the relay offers it")
	fset.StringVar(&cfg.mail.Username, "smtp-username", "", "SMTP username (AUTH PLAIN, sent only over TLS or to localhost)")
	fset.StringVar(&cfg.mail.Password, "smtp-password", "", "SMTP password")
	fset.StringVar(&cfg.mail.From, "smtp-from", "", "sender address of notification emails, e.g. repass <repass@example.com>")
	fset.Var(prefixes{&cfg.server.TrustedProxies}, "trusted-proxies", "comma-separated proxy IPs or CIDRs whose X-Forwarded-For is trusted")
	fset.IntVar(&cfg.server.CreatePerMinute, "rate-limit-create", 30, "creates (secrets, requests, answers) per client IP per minute; 0 disables")
	fset.IntVar(&cfg.server.OpenPerMinute, "rate-limit-open", 60, "opens per client IP per minute; 0 disables")
	fset.StringVar(&cfg.tlsCert, "tls-cert", "", "TLS certificate file (PEM); serves HTTPS with --tls-key")
	fset.StringVar(&cfg.tlsKey, "tls-key", "", "TLS private key file (PEM)")
	fset.Var(list{&cfg.acmeDomains}, "acme-domain", "comma-separated domains to get Let's Encrypt certificates for (TLS-ALPN-01, so serve on port 443); cached in the data dir")
	fset.StringVar(&cfg.acmeEmail, "acme-email", "", "contact email for the ACME account")
	fset.StringVar(&cfg.metricsAddr, "metrics-address", "", "address to serve /metrics on, e.g. 127.0.0.1:9090 (default off)")
	if err := fset.Parse(args); err != nil {
		return cfg, err
	}
	given := map[string]bool{}
	fset.Visit(func(f *flag.Flag) { given[f.Name] = true })
	var err error
	fset.VisitAll(func(f *flag.Flag) {
		if err != nil || given[f.Name] {
			return
		}
		key := "REPASS_" + strings.ToUpper(strings.ReplaceAll(f.Name, "-", "_"))
		if v := getenv(key); v != "" {
			if e := f.Value.Set(v); e != nil {
				err = fmt.Errorf("%s: %w", key, e)
			}
		}
	})
	if err == nil && cfg.api.MaxTextBytes < minTextBytes {
		err = fmt.Errorf("max-text-bytes must be at least %d", minTextBytes)
	}
	if err == nil && cfg.api.MaxFileBytes < 0 {
		err = errors.New("max-file-bytes must not be negative")
	}
	if err == nil && cfg.api.RequireAuth && cfg.auth.Issuer == "" && len(cfg.auth.APITokens) == 0 {
		err = errors.New("require-auth needs oidc-issuer or api-token, or nobody could create secrets")
	}
	if err == nil && cfg.webhookURL != "" && cfg.webhookSecret == "" {
		err = errors.New("webhook-url needs webhook-secret")
	}
	if err == nil && (cfg.tlsCert == "") != (cfg.tlsKey == "") {
		err = errors.New("tls-cert and tls-key go together")
	}
	if err == nil && cfg.tlsCert != "" && len(cfg.acmeDomains) > 0 {
		err = errors.New("use either tls-cert or acme-domain, not both")
	}
	if err == nil && (cfg.server.CreatePerMinute < 0 || cfg.server.OpenPerMinute < 0) {
		err = errors.New("rate limits must not be negative")
	}
	if err == nil && cfg.mail.Host != "" {
		if _, e := mail.ParseAddress(cfg.mail.From); e != nil {
			err = fmt.Errorf("smtp-host needs a valid smtp-from: %v", e)
		}
	}
	return cfg, err
}

// list is a flag.Value for a comma-separated list.
type list struct{ s *[]string }

func (v list) String() string {
	if v.s == nil {
		return ""
	}
	return strings.Join(*v.s, ",")
}

func (v list) Set(s string) error {
	*v.s = nil
	for _, item := range strings.Split(s, ",") {
		if item = strings.TrimSpace(item); item != "" {
			*v.s = append(*v.s, item)
		}
	}
	return nil
}

// prefixes is a flag.Value for a comma-separated list of IPs and CIDRs.
type prefixes struct{ p *[]netip.Prefix }

func (v prefixes) String() string {
	if v.p == nil {
		return ""
	}
	var s []string
	for _, p := range *v.p {
		s = append(s, p.String())
	}
	return strings.Join(s, ",")
}

func (v prefixes) Set(s string) error {
	*v.p = nil
	for _, item := range strings.Split(s, ",") {
		if item = strings.TrimSpace(item); item == "" {
			continue
		}
		p, err := netip.ParsePrefix(item)
		if err != nil {
			a, aerr := netip.ParseAddr(item)
			if aerr != nil {
				return fmt.Errorf("%q is not an IP or CIDR", item)
			}
			p = netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen())
		}
		*v.p = append(*v.p, p.Masked())
	}
	return nil
}

// minTokenLen is the shortest API token secret accepted: wrong tokens aren't
// rate-limited, so a secret must be too long to guess.
const minTokenLen = 32

// tokens is a flag.Value for API tokens given as name:secret,… It never prints the secrets.
type tokens struct{ m *map[string]string }

func (tokens) String() string { return "" }

func (v tokens) Set(s string) error {
	m := map[string]string{}
	secrets := map[string]bool{}
	for _, item := range strings.Split(s, ",") {
		name, secret, _ := strings.Cut(strings.TrimSpace(item), ":")
		if name == "" || secret == "" {
			return errors.New("want name:secret")
		}
		if _, dup := m[name]; dup {
			return fmt.Errorf("token name %q given twice", name)
		}
		if len(secret) < minTokenLen {
			return fmt.Errorf("token %q: the secret must be at least %d characters, e.g. from openssl rand -hex 32", name, minTokenLen)
		}
		if secrets[secret] {
			return fmt.Errorf("token %q: another token has the same secret", name)
		}
		m[name], secrets[secret] = secret, true
	}
	*v.m = m
	return nil
}

// deniedPerMinute caps the auth.denied events logged per client IP: a burst
// of this many, then this many a minute.
const deniedPerMinute = 10

// newEmitter returns the event sink. logged (the audit log and webhook) gets
// at most deniedPerMinute auth.denied events per client IP, so anonymous
// callers can't flood it; counted (metrics) gets every event.
func newEmitter(now func() time.Time, logged, counted func(events.Event)) func(events.Event) {
	return events.Fanout(server.LimitEvents(logged, events.AuthDenied, deniedPerMinute, now), counted)
}

// newHandler builds the root handler: the SPA, the API behind auth, and the
// login routes. emit receives every audit event.
func newHandler(cfg config, st *store.SQLite, assets fs.FS, now func() time.Time, emit func(events.Event)) (http.Handler, error) {
	cfg.auth.Emit, cfg.api.Emit = emit, emit
	a, err := auth.New(cfg.auth, st, now)
	if err != nil {
		return nil, err
	}
	cfg.api.Login = a.LoginEnabled()
	cfg.server.Now = now
	return server.Wrap(server.New(assets, a.API(api.New(st, cfg.api, now)), a.Routes()), cfg.server), nil
}

// newServer returns the HTTP server for handler, with TLS configured when a
// certificate or ACME domains are given.
func newServer(cfg config, handler http.Handler) (*http.Server, error) {
	srv := &http.Server{
		Addr:              net.JoinHostPort(cfg.address, strconv.Itoa(cfg.port)),
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		// Bounds slow request bodies; file part uploads extend it per request.
		ReadTimeout: time.Minute,
		IdleTimeout: 2 * time.Minute,
	}
	switch {
	case cfg.tlsCert != "":
		cert, err := tls.LoadX509KeyPair(cfg.tlsCert, cfg.tlsKey)
		if err != nil {
			return nil, err
		}
		srv.TLSConfig = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	case len(cfg.acmeDomains) > 0:
		m := &autocert.Manager{
			Prompt:     autocert.AcceptTOS,
			HostPolicy: autocert.HostWhitelist(cfg.acmeDomains...),
			Cache:      autocert.DirCache(filepath.Join(cfg.dataDir, "acme")),
			Email:      cfg.acmeEmail,
		}
		srv.TLSConfig = m.TLSConfig()
		srv.TLSConfig.MinVersion = tls.VersionTLS12
	}
	return srv, nil
}

// shutdownGrace is how long in-flight requests (e.g. a 4 MiB upload part) get
// to finish after SIGTERM before their connections are closed.
var shutdownGrace = 25 * time.Second

// serve accepts connections on ln, over TLS when srv has a TLS config, until
// ctx is done. It then stops accepting and waits up to shutdownGrace for
// in-flight requests; any still running then are cut off.
func serve(ctx context.Context, srv *http.Server, ln net.Listener) error {
	errc := make(chan error, 1)
	go func() {
		if srv.TLSConfig != nil {
			errc <- srv.ServeTLS(ln, "", "")
		} else {
			errc <- srv.Serve(ln)
		}
	}()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	sctx, cancel := context.WithTimeout(context.Background(), shutdownGrace)
	defer cancel()
	err := srv.Shutdown(sctx)
	if errors.Is(err, context.DeadlineExceeded) {
		log.Printf("requests still running after %v were cut off", shutdownGrace)
		return srv.Close()
	}
	return err
}

// serveMetrics serves m on /metrics at addr until the process ends.
func serveMetrics(addr string, m *server.Metrics) {
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", m.Handler())
	srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}
	log.Printf("metrics on %s", addr)
	log.Fatal(srv.ListenAndServe())
}

// startMailer starts the notification mailer when an SMTP relay is set and
// hands it to the API and metrics; it runs until ctx is done.
func startMailer(ctx context.Context, cfg *config) {
	if cfg.mail.Host == "" {
		return
	}
	m := notify.NewMailer(cfg.mail)
	if cfg.server.Metrics != nil {
		cfg.server.Metrics.AddQueue("email", m.Stats)
	}
	go m.Run(ctx)
	cfg.api.Notify = m.Notify
}

// minTextBytes is the smallest padded meta plaintext (see envelope.pad); a
// lower --max-text-bytes would reject every secret.
const minTextBytes = 256

type sweeper interface {
	Sweep(ctx context.Context, now time.Time) ([]store.Expired, error)
	CleanUp(ctx context.Context, now time.Time) (more bool, err error)
}

// sweepEvery runs sweepOn with a tick per interval.
func sweepEvery(ctx context.Context, st sweeper, interval time.Duration, emit func(events.Event)) {
	tick := time.NewTicker(interval)
	defer tick.Stop()
	sweepOn(ctx, st, tick.C, emit)
}

// sweepOn runs sweep on every tick until ctx is done. A sweep deletes a limited
// number of files, so CleanUp then works off the rest without waiting for the
// next tick, which still gets its sweep if it comes before the end.
func sweepOn(ctx context.Context, st sweeper, ticks <-chan time.Time, emit func(events.Event)) {
	for {
		var now time.Time
		select {
		case <-ctx.Done():
			return
		case now = <-ticks:
			sweep(ctx, st, now, emit)
		}
		for more := true; more; {
			select {
			case <-ctx.Done():
				return
			case now = <-ticks:
				sweep(ctx, st, now, emit)
			default:
			}
			var err error
			if more, err = st.CleanUp(ctx, now); err != nil {
				log.Printf("cleanup: %s", sweepReason(err))
			}
		}
	}
}

// sweep runs st.Sweep once and emits an expiry event for each secret and request it expired.
func sweep(ctx context.Context, st sweeper, now time.Time, emit func(events.Event)) {
	expired, err := st.Sweep(ctx, now)
	if err != nil {
		log.Printf("sweep: %s", sweepReason(err))
	}
	for _, x := range expired {
		e := events.Event{TS: now, Event: events.SecretExpired, IDHash: events.IDHash(x.ID),
			OneTime: new(x.OneTime), HasFile: new(x.HasFile), ExpiresAt: new(x.ExpiresAt)}
		if x.Request {
			e.Event, e.OneTime = events.RequestExpired, nil
		}
		emit(e)
	}
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	go func() {
		<-ctx.Done()
		stop() // a second Ctrl-C or SIGTERM kills the process at once
	}()
	// Background work outlives ctx, so events from requests that finish during
	// the shutdown grace period are still delivered.
	bg, stopBackground := context.WithCancel(context.Background())
	cfg, err := parseConfig(os.Args[1:], os.Getenv)
	if err != nil {
		log.Fatal(err)
	}
	log.Print("policy: ", policy(cfg))
	for _, w := range warnings(cfg) {
		log.Print("warning: ", w)
	}
	assets, err := fs.Sub(web.Dist, "dist")
	if err != nil {
		log.Fatal(err)
	}
	st, err := store.Open(cfg.dataDir)
	if err != nil {
		log.Fatal(err)
	}
	audit := os.Stdout
	if cfg.auditLog != "" {
		if audit, err = os.OpenFile(cfg.auditLog, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600); err != nil {
			log.Fatal(err)
		}
	}
	logged := events.Audit(audit)
	var counted func(events.Event)
	var sw sweeper = st
	if cfg.metricsAddr != "" {
		m := server.NewMetrics()
		m.CleanupAge = func(ctx context.Context) (time.Duration, error) { return st.OldestCleanup(ctx, time.Now()) }
		cfg.server.Metrics = m
		counted = m.Emit
		sw = countedSweeper{st, m.CleanupFailed}
	}
	if cfg.webhookURL != "" {
		wh := notify.NewWebhook(cfg.webhookURL, cfg.webhookSecret)
		if cfg.server.Metrics != nil {
			cfg.server.Metrics.AddQueue("webhook", wh.Stats)
		}
		go wh.Run(bg)
		logged = events.Fanout(logged, wh.Emit)
	}
	emit := newEmitter(time.Now, logged, counted)
	startMailer(bg, &cfg)
	if cfg.server.Metrics != nil { // complete now
		go serveMetrics(cfg.metricsAddr, cfg.server.Metrics)
	}
	handler, err := newHandler(cfg, st, assets, time.Now, emit)
	if err != nil {
		log.Fatal(err)
	}
	go sweepEvery(bg, sw, time.Minute, emit)
	srv, err := newServer(cfg, handler)
	if err != nil {
		log.Fatal(err)
	}
	ln, err := net.Listen("tcp", srv.Addr)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("repass-server listening on %s (TLS %v)", srv.Addr, srv.TLSConfig != nil)
	if err := serve(ctx, srv, ln); err != nil {
		log.Fatal(err)
	}
	stopBackground()
	if err := st.Close(); err != nil {
		log.Fatal(err)
	}
	log.Print("repass-server stopped")
}
