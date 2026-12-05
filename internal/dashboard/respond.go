package dashboard

import (
	"context"
	"encoding/json"
	"net/http"
)

// contextT only shortens the Authenticator signatures.
type contextT = context.Context

// writeJSON writes a JSON body. Encoding failures are ignored: the status line
// is already out, and these bodies are small fixed shapes.
func writeJSON(w http.ResponseWriter, code int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(body)
}

// writeError sends the {"error": "..."} shape from the API contract. msg is
// always a fixed string chosen by the caller, never request data, so an error
// response cannot echo a token, body or query string back.
func writeError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

// apiNotFound answers any /api/ path nothing is registered for.
func (s *Server) apiNotFound(w http.ResponseWriter, _ *http.Request) {
	writeError(w, http.StatusNotFound, "not found")
}
