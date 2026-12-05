package main

import (
	"net/http"

	"github.com/BibekTripathy/SecOpsPipeline/internal/clientip"
	"github.com/BibekTripathy/SecOpsPipeline/internal/config"
)

// clientIPHandlers wraps the git and admin listeners' handlers with a client
// address resolver built from cfg.Server, so everything behind either listener
// gets the client from clientip.From. Both handlers share one resolver. A nil
// admin (no admin listener) yields a nil wrapped admin.
func clientIPHandlers(cfg *config.Config, git, admin http.Handler) (http.Handler, http.Handler, error) {
	res, err := clientip.New(cfg.Server.TrustedProxies, cfg.Server.ClientIPHeader)
	if err != nil {
		return nil, nil, err
	}
	var wrappedAdmin http.Handler
	if admin != nil {
		wrappedAdmin = res.Wrap(admin)
	}
	return res.Wrap(git), wrappedAdmin, nil
}
