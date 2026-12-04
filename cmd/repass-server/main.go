// Command repass-server runs the repass HTTP server.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"math"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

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
	fset.StringVar(&cfg.webhookURL, "webhook-url", "", "URL to POST every event to, signed with --webhook-secret")
	fset.StringVar(&cfg.webhookSecret, "webhook-secret", "", "HMAC-SHA256 key for the Repass-Signature header")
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

// tokens is a flag.Value for API tokens given as name:secret,… It never prints the secrets.
type tokens struct{ m *map[string]string }

func (tokens) String() string { return "" }

func (v tokens) Set(s string) error {
	m := map[string]string{}
	for _, item := range strings.Split(s, ",") {
		name, secret, _ := strings.Cut(strings.TrimSpace(item), ":")
		if name == "" || secret == "" {
			return errors.New("want name:secret")
		}
		if _, dup := m[name]; dup {
			return fmt.Errorf("token name %q given twice", name)
		}
		m[name] = secret
	}
	*v.m = m
	return nil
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
	return server.New(assets, a.API(api.New(st, cfg.api, now)), a.Routes()), nil
}

// minTextBytes is the smallest padded meta plaintext (see envelope.pad); a
// lower --max-text-bytes would reject every secret.
const minTextBytes = 256

type sweeper interface {
	Sweep(ctx context.Context, now time.Time) ([]store.Expired, error)
}

// sweepEvery runs sweep on every tick until ctx is done.
func sweepEvery(ctx context.Context, st sweeper, interval time.Duration, emit func(events.Event)) {
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-tick.C:
			sweep(ctx, st, now, emit)
		}
	}
}

// sweep runs st.Sweep once and emits an expiry event for each secret and request it expired.
func sweep(ctx context.Context, st sweeper, now time.Time, emit func(events.Event)) {
	expired, err := st.Sweep(ctx, now)
	if err != nil {
		log.Printf("sweep: %v", err)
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
	cfg, err := parseConfig(os.Args[1:], os.Getenv)
	if err != nil {
		log.Fatal(err)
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
	emit := events.Audit(audit)
	if cfg.webhookURL != "" {
		wh := notify.NewWebhook(cfg.webhookURL, cfg.webhookSecret)
		go wh.Run(context.Background())
		emit = events.Fanout(emit, wh.Emit)
	}
	handler, err := newHandler(cfg, st, assets, time.Now, emit)
	if err != nil {
		log.Fatal(err)
	}
	go sweepEvery(context.Background(), st, time.Minute, emit)
	addr := net.JoinHostPort(cfg.address, strconv.Itoa(cfg.port))
	log.Printf("repass-server listening on %s", addr)
	srv := &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		// Bounds slow request bodies; file part uploads extend it per request.
		ReadTimeout: time.Minute,
		IdleTimeout: 2 * time.Minute,
	}
	log.Fatal(srv.ListenAndServe())
}
