package dashboard

import (
	"net/http"
	"sort"
	"strings"
)

// router is a small method-aware layer over http.ServeMux.
//
// ServeMux's own method patterns answer a wrong method with a plain-text 405,
// and a catch-all "/api/" pattern would swallow wrong-method requests as 404.
// The API promises JSON errors everywhere, so routes are registered here by
// (method, path) and the router produces the JSON 404 and 405 itself.
//
// Routes must be registered before the server starts serving; the maps are
// not guarded.
type router struct {
	mux      *http.ServeMux
	byPath   map[string]map[string]http.Handler
	notFound http.HandlerFunc
}

func newRouter(notFound http.HandlerFunc) *router {
	return &router{
		mux:      http.NewServeMux(),
		byPath:   map[string]map[string]http.Handler{},
		notFound: notFound,
	}
}

// handle registers h for one method on a ServeMux path pattern (without a
// method prefix; wildcards such as /api/holds/{id} are fine).
func (rt *router) handle(method, path string, h http.Handler) {
	methods, seen := rt.byPath[path]
	if !seen {
		methods = map[string]http.Handler{}
		rt.byPath[path] = methods
		rt.mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			rt.dispatch(methods, w, r)
		})
	}
	methods[method] = h
}

func (rt *router) dispatch(methods map[string]http.Handler, w http.ResponseWriter, r *http.Request) {
	m := r.Method
	if m == http.MethodHead {
		if _, ok := methods[http.MethodHead]; !ok {
			m = http.MethodGet
		}
	}
	if h, ok := methods[m]; ok {
		h.ServeHTTP(w, r)
		return
	}
	allowed := make([]string, 0, len(methods))
	for k := range methods {
		allowed = append(allowed, k)
	}
	sort.Strings(allowed)
	w.Header().Set("Allow", strings.Join(allowed, ", "))
	writeError(w, http.StatusMethodNotAllowed, "method not allowed")
}

func (rt *router) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if _, pattern := rt.mux.Handler(r); pattern == "" {
		rt.notFound(w, r)
		return
	}
	rt.mux.ServeHTTP(w, r)
}
