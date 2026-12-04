// Command repass-server runs the repass HTTP server.
package main

import (
	"flag"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"repass/internal/server"
	"repass/web"
)

type config struct {
	address   string
	port      int
	publicURL string
}

// parseConfig reads flags, then fills every flag not given on the command line
// from REPASS_<FLAG_NAME> (upper case, dashes as underscores).
func parseConfig(args []string, getenv func(string) string) (config, error) {
	var cfg config
	fset := flag.NewFlagSet("repass-server", flag.ContinueOnError)
	fset.StringVar(&cfg.address, "address", "", "listen address")
	fset.IntVar(&cfg.port, "port", 8080, "listen port")
	fset.StringVar(&cfg.publicURL, "public-url", "", "external base URL, e.g. https://secrets.example.com")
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
	return cfg, err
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
	addr := net.JoinHostPort(cfg.address, strconv.Itoa(cfg.port))
	log.Printf("repass-server listening on %s", addr)
	srv := &http.Server{Addr: addr, Handler: server.New(assets), ReadHeaderTimeout: 10 * time.Second}
	log.Fatal(srv.ListenAndServe())
}
