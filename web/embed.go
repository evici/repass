// Package web embeds the built single-page app.
package web

import "embed"

// Dist is the Vite build output; run `make web` before building the server.
//
//go:embed all:dist
var Dist embed.FS
