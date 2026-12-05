package dashboard

import (
	"context"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/gateway"
	"github.com/BibekTripathy/SecOpsPipeline/internal/gitutil"
	"github.com/BibekTripathy/SecOpsPipeline/internal/store"
)

// maxCommits caps the commit list of one hold; a huge first push must not make
// the page (or git) do unbounded work. The response says when it was cut.
const maxCommits = 200

// commitView is one commit in a hold's detail. Only the subject line is ever
// shown, never the body, and only when no finding points at the message.
type commitView struct {
	SHA             string  `json:"sha"`
	Short           string  `json:"short"`
	Author          string  `json:"author"`
	Date            string  `json:"date"`
	Subject         *string `json:"subject"`
	SubjectWithheld bool    `json:"subject_withheld"`
}

// revPattern admits only full hex object ids, so a value from the database can
// never be read by git as an option or a revision expression.
var revPattern = regexp.MustCompile(`^[0-9a-f]{40}([0-9a-f]{24})?$`)

// withheldSubjects returns the commits whose message a finding points at.
//
// The secrets scanner reports a commit-message hit with File "commit:<sha>"
// and Commit <sha>. Either spelling marks the commit; a finding with Commit
// set but a real file path (a secret in a file of that commit) is not about
// the message and does not hide the subject.
func withheldSubjects(h store.HeldPush) map[string]bool {
	out := map[string]bool{}
	for _, f := range h.Findings {
		if sha, ok := strings.CutPrefix(f.File, "commit:"); ok {
			out[sha] = true
			if f.Commit != "" {
				out[f.Commit] = true
			}
		}
	}
	return out
}

// commitsOf lists the commits a hold introduces, read from its quarantine
// repository: old..new for an update, and for a new branch the commits not
// reachable from any ref the quarantine already had (refs/held/* are this
// gateway's own anchors for held tips and are excluded, or the push would hide
// itself). If the quarantine is gone or git fails the list is empty; the page
// is still useful without it.
func (s *Server) commitsOf(ctx context.Context, h store.HeldPush) (out []commitView, truncated bool) {
	out = []commitView{}
	if !quarantineExists(h) || !revPattern.MatchString(h.NewRev) {
		return out, false
	}
	var rev []string
	switch {
	case h.OldRev == "" || h.OldRev == gitutil.ZeroOID:
		rev = []string{h.NewRev, "--not", "--exclude=refs/held/*", "--all"}
	case revPattern.MatchString(h.OldRev):
		rev = []string{h.OldRev + ".." + h.NewRev}
	default:
		return out, false
	}
	// -z ends each record with NUL; %x00 separates fields. Names and subjects
	// cannot contain NUL, so the split is unambiguous.
	args := append([]string{"log", "-z", "--max-count=" + strconv.Itoa(maxCommits+1),
		"--format=%H%x00%an%x00%aI%x00%s"}, rev...)
	raw, err := gitutil.Run(ctx, gitutil.At(h.QuarantinePath), args...)
	if err != nil {
		s.log.Warn("dashboard: list commits", "push", h.ID, "error", err)
		return out, false
	}
	parts := strings.Split(string(raw), "\x00")
	if len(parts)%4 == 1 && parts[len(parts)-1] == "" {
		parts = parts[:len(parts)-1]
	}
	hidden := withheldSubjects(h)
	for i := 0; i+3 < len(parts); i += 4 {
		if len(out) == maxCommits {
			return out, true
		}
		sha := parts[i]
		c := commitView{SHA: sha, Short: gateway.ShortRev(sha), Author: gateway.DisplayAuthor(parts[i+1])}
		if t, err := time.Parse(time.RFC3339, parts[i+2]); err == nil {
			c.Date = rfc3339(t)
		}
		if hidden[sha] {
			c.SubjectWithheld = true
		} else {
			subj := parts[i+3]
			c.Subject = &subj
		}
		out = append(out, c)
	}
	return out, false
}
