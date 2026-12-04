// Command mockidp serves oidctest.Provider for the browser tests.
package main

import (
	"flag"
	"log"
	"net/http"

	"repass/internal/auth/oidctest"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:18766", "listen address")
	flag.Parse()
	log.Fatal(http.ListenAndServe(*addr, oidctest.New()))
}
