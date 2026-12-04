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
	"repass/internal/server"
	"repass/internal/store"
	"repass/web"
)

type config struct {
	address   string
	port      int
	publicURL string
	dataDir   string
	api       api.Config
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
	fset.StringVar(&cfg.publicURL, "public-url", "", "external base URL, e.g. https://secrets.example.com")
	fset.StringVar(&cfg.dataDir, "data-dir", "data", "directory for the database and encrypted files")
	fset.IntVar(&cfg.api.MaxTextBytes, "max-text-bytes", 65536, "largest accepted text envelope, in bytes")
	fset.Int64Var(&cfg.api.MaxFileBytes, "max-file-bytes", 100<<20, "largest accepted file, in bytes")
	fset.BoolVar(&cfg.api.AllowCustomExpiry, "allow-custom-expiry", true, "accept expiry values other than the presets")
	fset.Var(duration{&cfg.api.MaxExpiry}, "max-expiry", "longest custom expiry, e.g. 30d or 12h")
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
	return cfg, err
}

// minTextBytes is the smallest padded meta plaintext (see envelope.pad); a
// lower --max-text-bytes would reject every secret.
const minTextBytes = 256

type sweeper interface {
	Sweep(ctx context.Context, now time.Time) ([]string, error)
}

// sweepEvery runs st.Sweep on every tick until ctx is done.
func sweepEvery(ctx context.Context, st sweeper, interval time.Duration) {
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-tick.C:
			if _, err := st.Sweep(ctx, now); err != nil {
				log.Printf("sweep: %v", err)
			}
		}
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
	go sweepEvery(context.Background(), st, time.Minute)
	addr := net.JoinHostPort(cfg.address, strconv.Itoa(cfg.port))
	log.Printf("repass-server listening on %s", addr)
	handler := server.New(assets, api.New(st, cfg.api, time.Now))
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
