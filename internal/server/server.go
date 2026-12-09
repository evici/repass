// Package server wires the HTTP routes of repass.
package server

import (
	"io/fs"
	"mime"
	"net/http"
	"strings"
)

func init() {
	// Go's MIME table has no .webmanifest; without this it is sniffed as text/plain.
	mime.AddExtensionType(".webmanifest", "application/manifest+json")
}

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

// spa serves files from assets and falls back to index.html for client-side
// routes. index.html is no-store, so the HTTP cache never keeps a page that
// showed a secret (browsers may still keep one in the back/forward cache);
// the build's hashed files under assets/ never change.
func spa(assets fs.FS) http.Handler {
	files := http.FileServerFS(assets)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(r.URL.Path, "/")
		if name != "" {
			if info, err := fs.Stat(assets, name); err == nil && !info.IsDir() {
				if strings.HasPrefix(name, "assets/") {
					w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
				}
				files.ServeHTTP(w, r)
				return
			}
		}
		w.Header().Set("Cache-Control", "no-store")
		http.ServeFileFS(w, r, assets, "index.html")
	})
}
