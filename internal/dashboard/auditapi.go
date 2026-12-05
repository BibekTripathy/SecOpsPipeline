package dashboard

import (
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/audit"
	"github.com/BibekTripathy/SecOpsPipeline/internal/gateway"
)

const (
	defaultPerPage = 50
	maxPerPage     = 200
)

// auditCache remembers the last walk of the audit log. Verifying the chain
// reads every entry, so it is redone only when the file's size or mtime
// changed (the log is append-only, so any write changes the size).
type auditCache struct {
	path string

	mu      sync.Mutex
	size    int64
	mtime   time.Time
	loaded  bool
	entries []audit.Entry // the valid prefix of the log, oldest first
	verr    error         // why verification stopped, nil if the chain is intact
	walks   int           // how many times the log was walked (tests)
}

// load returns the entries and verification result for the log as it is now.
// The cache key is the snapshot (size+mtime) taken under the audit file's
// shared lock, and the walk is bounded to that snapshot, so the key describes
// exactly the bytes verified; an entry appended mid-walk is neither read nor
// hidden by the cache, and the next call walks again.
func (c *auditCache) load() ([]audit.Entry, error, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	snap, err := audit.Snapshot(c.path)
	if err != nil {
		return nil, nil, err
	}
	if c.loaded && snap.Size == c.size && snap.ModTime.Equal(c.mtime) {
		return c.entries, c.verr, nil
	}
	var entries []audit.Entry
	_, verr := audit.WalkSnapshot(c.path, snap, func(_ int, e audit.Entry) { entries = append(entries, e) })
	c.walks++
	c.size, c.mtime, c.loaded = snap.Size, snap.ModTime, true
	c.entries, c.verr = entries, verr
	return entries, verr, nil
}

type auditVerification struct {
	OK      bool    `json:"ok"`
	Entries int     `json:"entries"`
	Error   *string `json:"error"`
}

type auditEntryView struct {
	Time         string   `json:"time"`
	PushID       string   `json:"push_id"`
	Repo         string   `json:"repo"`
	Ref          string   `json:"ref"`
	Actor        string   `json:"actor"`
	Verdict      string   `json:"verdict"`
	FindingCount int      `json:"finding_count"`
	Reasons      []string `json:"reasons"`
	Attempt      int      `json:"attempt"`
	Hash         string   `json:"hash"`
}

// pageParam parses ?name=. Absent gives def; anything but a positive integer
// is an error. ok is false once a 400 has been written.
func pageParam(w http.ResponseWriter, r *http.Request, name string, def int) (int, bool) {
	raw := r.URL.Query().Get(name)
	if raw == "" {
		return def, true
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 {
		writeError(w, http.StatusBadRequest, name+" must be a positive integer")
		return 0, false
	}
	return n, true
}

// listAudit answers GET /api/audit. It only reads the log. Entries are
// newest first; a per_page above the maximum is capped rather than refused.
//
// Verification covers the whole chain whoever asks, but a token limited to
// some repos sees only those repos' entries (the log names every repo).
func (s *Server) listAudit(w http.ResponseWriter, r *http.Request) {
	page, ok := pageParam(w, r, "page", 1)
	if !ok {
		return
	}
	perPage, ok := pageParam(w, r, "per_page", defaultPerPage)
	if !ok {
		return
	}
	perPage = min(perPage, maxPerPage)

	all, verr, err := s.audit.load()
	if err != nil {
		s.log.Error("dashboard: read audit log", "error", err)
		msg := "audit log cannot be read"
		writeJSON(w, http.StatusOK, map[string]any{
			"verification": auditVerification{Error: &msg},
			"total":        0, "page": page, "per_page": perPage,
			"entries": []auditEntryView{},
		})
		return
	}
	ver := auditVerification{OK: verr == nil, Entries: len(all)}
	if verr != nil {
		msg := verr.Error()
		ver.Error = &msg
	}

	p, _ := PrincipalFrom(r.Context())
	visible := all
	if len(p.repos) > 0 {
		visible = make([]audit.Entry, 0, len(all))
		for _, e := range all {
			if p.CanAccess(e.Repo) {
				visible = append(visible, e)
			}
		}
	}

	rows := []auditEntryView{}
	start := (page - 1) * perPage
	for i := start; i < start+perPage && i < len(visible); i++ {
		e := visible[len(visible)-1-i] // newest first
		reasons := e.Reasons
		if reasons == nil {
			reasons = []string{}
		}
		rows = append(rows, auditEntryView{
			Time: rfc3339(e.Time), PushID: e.PushID, Repo: e.Repo, Ref: gateway.DisplayRef(e.Ref),
			Actor: e.Actor, Verdict: e.Verdict, FindingCount: e.FindingCount,
			Reasons: reasons, Attempt: e.Attempt, Hash: e.Hash,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"verification": ver, "total": len(visible),
		"page": page, "per_page": perPage, "entries": rows,
	})
}
