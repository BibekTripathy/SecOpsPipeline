// Package web embeds the built reviewer dashboard (the Vite build output in
// dist/) so the gateway can serve it from its admin listener at /dashboard/.
//
// dist/ is committed, so `go build` needs no Node toolchain. Rebuild it with
// `make web` after changing anything under src/; CI fails if the committed
// build is stale.
package web

import "embed"

// Dist holds the built single-page app: dist/index.html plus content-hashed
// assets under dist/assets/.
//
//go:embed all:dist
var Dist embed.FS
