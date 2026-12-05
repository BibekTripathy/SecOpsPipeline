package dashboard

import "net/http"

// contentSecurityPolicy allows only same-origin scripts, styles, images and
// fetches. There is no 'unsafe-inline': the built SPA has no inline script or
// style, and keeping it that way is what makes an XSS bug unexploitable.
const contentSecurityPolicy = "default-src 'none'; script-src 'self'; style-src 'self'; " +
	"img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"

// securityHeaders sets the fixed hardening headers before anything else runs,
// so they are present on every response -- HTML, assets, API, redirects and
// error pages alike.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", contentSecurityPolicy)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		// API responses carry session state and review data; none of it
		// may sit in a browser or proxy cache.
		if len(r.URL.Path) >= 5 && r.URL.Path[:5] == "/api/" {
			h.Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}
