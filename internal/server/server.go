// Package server wires the HTTP routes of repass.
package server

import (
	"io/fs"
	"net/http"
	"strings"
)

// New returns the root handler. assets holds the built SPA (index.html at its
// root); api serves everything under /api/ and auth everything under /auth/.
func New(assets fs.FS, api, auth http.Handler) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte("ok"))
	})
	mux.Handle("/api/", api)
	mux.Handle("/auth/", auth)
	mux.Handle("/", spa(assets))
	return mux
}

// spa serves files from assets and falls back to index.html for client-side routes.
func spa(assets fs.FS) http.Handler {
	files := http.FileServerFS(assets)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(r.URL.Path, "/")
		if name != "" {
			if info, err := fs.Stat(assets, name); err == nil && !info.IsDir() {
				files.ServeHTTP(w, r)
				return
			}
		}
		http.ServeFileFS(w, r, assets, "index.html")
	})
}
