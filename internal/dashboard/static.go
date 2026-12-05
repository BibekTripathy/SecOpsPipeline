package dashboard

import (
	"bytes"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strings"
	"time"
)

const (
	spaPrefix   = "/dashboard/"
	assetPrefix = "assets/"
)

// contentTypes pins the types of what the build emits, so serving does not
// depend on the host's mime tables (/etc/mime.types can say anything).
var contentTypes = map[string]string{
	".html":  "text/html; charset=utf-8",
	".js":    "text/javascript; charset=utf-8",
	".mjs":   "text/javascript; charset=utf-8",
	".css":   "text/css; charset=utf-8",
	".svg":   "image/svg+xml",
	".json":  "application/json",
	".map":   "application/json",
	".png":   "image/png",
	".ico":   "image/x-icon",
	".woff2": "font/woff2",
}

func contentTypeFor(name string) string {
	ext := strings.ToLower(path.Ext(name))
	if ct, ok := contentTypes[ext]; ok {
		return ct
	}
	if ct := mime.TypeByExtension(ext); ct != "" {
		return ct
	}
	return "application/octet-stream"
}

// serveSPA serves /dashboard/...: hashed build output under assets/, other
// real files in dist (the favicon), and index.html for everything else so a
// deep link such as /dashboard/holds/abc loads the app and lets the client
// router take over.
func (s *Server) serveSPA(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	name := strings.TrimPrefix(r.URL.Path, spaPrefix)

	if strings.HasPrefix(name, assetPrefix) {
		// A missing asset must be a real 404: answering with index.html would
		// hand the browser HTML where it expects a script, and mask a stale
		// build as a baffling syntax error.
		if !s.serveFile(w, r, name, "public, max-age=31536000, immutable") {
			http.NotFound(w, r)
		}
		return
	}
	if name != "" && name != "index.html" && fs.ValidPath(name) &&
		s.serveFile(w, r, name, "no-cache") {
		return
	}
	s.serveIndex(w, r)
}

// serveIndex writes index.html, uncached: it names the current hashed assets,
// so a stale copy would point at files a new build has removed.
func (s *Server) serveIndex(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Type", contentTypes[".html"])
	h.Set("Cache-Control", "no-store")
	http.ServeContent(w, r, "index.html", time.Time{}, bytes.NewReader(s.index))
}

// serveFile serves one regular file from the embedded dist, reporting whether
// it existed. Directories do not count.
func (s *Server) serveFile(w http.ResponseWriter, r *http.Request, name, cacheControl string) bool {
	if !fs.ValidPath(name) {
		return false
	}
	b, err := fs.ReadFile(s.assets, name)
	if err != nil {
		return false
	}
	h := w.Header()
	h.Set("Content-Type", contentTypeFor(name))
	h.Set("Cache-Control", cacheControl)
	http.ServeContent(w, r, name, time.Time{}, bytes.NewReader(b))
	return true
}
