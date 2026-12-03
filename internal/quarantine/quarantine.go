// Package quarantine manages the throwaway bare repositories that hold a push
// while it is being scanned.
//
// Layout under the configured root:
//
//	<root>/mirrors/<repo>.git        persistent mirror of the upstream remote
//	<root>/pushes/<push-id>.git      per-push quarantine, deleted after verdict
//
// The mirror exists so the quarantine repo already knows the upstream history:
// the client then sends only the new objects, and the gateway can compute
// old..new without fetching anything at push time.
package quarantine

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/gitutil"
)

// defaultFetchTimeout bounds one upstream refresh when Options leaves it unset.
const defaultFetchTimeout = 30 * time.Second

// Options tunes how the mirror is refreshed from upstream.
type Options struct {
	// FetchTimeout bounds one refresh. Zero means 30s.
	FetchTimeout time.Duration
	// FetchMinInterval is the minimum time between two refresh attempts for
	// one repo. Zero refreshes every time.
	FetchMinInterval time.Duration
}

// Manager creates and reaps quarantine repositories.
type Manager struct {
	root string
	opts Options
	now  func() time.Time // injectable for tests

	// mu serializes mirror creation per repo so two concurrent first pushes
	// to the same repo do not race to initialize the same mirror.
	mu      sync.Mutex
	mirrors map[string]*sync.Mutex
	// lastFetch is when each repo's last refresh attempt started, guarded by
	// that repo's lock. Failed attempts count, so a dead upstream costs one
	// timeout per interval rather than one per push.
	lastFetch map[string]time.Time
}

// New prepares the quarantine root on disk.
func New(root string, opts Options) (*Manager, error) {
	if opts.FetchTimeout <= 0 {
		opts.FetchTimeout = defaultFetchTimeout
	}
	for _, dir := range []string{"mirrors", "pushes"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o700); err != nil {
			return nil, fmt.Errorf("prepare quarantine root: %w", err)
		}
	}
	return &Manager{
		root:      root,
		opts:      opts,
		now:       time.Now,
		mirrors:   map[string]*sync.Mutex{},
		lastFetch: map[string]time.Time{},
	}, nil
}

// Push is one quarantined push. Call Close when the verdict is recorded.
type Push struct {
	// ID is a random identifier used in paths, logs and the audit trail.
	ID string
	// Repo is the logical repository name, e.g. "acme/api".
	Repo string
	// Path is the quarantine bare repo holding the pushed objects.
	Path string
}

// MirrorPath returns the persistent mirror for a repo.
func (m *Manager) MirrorPath(repo string) string {
	return filepath.Join(m.root, "mirrors", SafeName(repo)+".git")
}

// EnsureMirror creates the upstream mirror for repo if it does not exist yet.
// It never contacts upstream; call Refresh for that. upstreamURL may be empty
// for a repo that has no upstream yet, in which case an empty bare repo is
// created.
func (m *Manager) EnsureMirror(ctx context.Context, repo, upstreamURL string) (string, error) {
	path := m.MirrorPath(repo)
	lock := m.lockFor(repo)
	lock.Lock()
	defer lock.Unlock()

	if _, err := os.Stat(filepath.Join(path, "HEAD")); os.IsNotExist(err) {
		if err := os.MkdirAll(path, 0o700); err != nil {
			return "", fmt.Errorf("create mirror dir: %w", err)
		}
		if _, err := gitutil.Run(ctx, gitutil.At(path), "init", "--bare", "--quiet"); err != nil {
			return "", fmt.Errorf("init mirror: %w", err)
		}
		if upstreamURL != "" {
			if _, err := gitutil.Run(ctx, gitutil.At(path), "remote", "add", "origin", upstreamURL); err != nil {
				return "", fmt.Errorf("add upstream remote: %w", err)
			}
		}
	} else if err != nil {
		return "", fmt.Errorf("stat mirror: %w", err)
	}
	return path, nil
}

// Refresh fetches upstream into repo's mirror. It is skipped when the last
// attempt was less than FetchMinInterval ago, and bounded by FetchTimeout, so
// a slow or dead upstream cannot stall pushes for long.
//
// A failure is not fatal for the push: the mirror just stays stale, which only
// widens the old..new range that gets scanned. The error is returned so the
// caller can log it.
func (m *Manager) Refresh(ctx context.Context, repo string) error {
	path := m.MirrorPath(repo)
	lock := m.lockFor(repo)
	lock.Lock()
	defer lock.Unlock()

	// A mirror without an origin remote (repo has no upstream) has nothing
	// to fetch.
	if out, err := gitutil.Run(ctx, gitutil.At(path), "remote"); err != nil || strings.TrimSpace(string(out)) == "" {
		return nil
	}

	now := m.now()
	if last, ok := m.lastFetch[repo]; ok && now.Sub(last) < m.opts.FetchMinInterval {
		return nil
	}
	m.lastFetch[repo] = now

	fctx, cancel := context.WithTimeout(ctx, m.opts.FetchTimeout)
	defer cancel()
	if _, err := gitutil.Run(fctx, gitutil.At(path), "fetch", "--prune", "origin", "+refs/heads/*:refs/heads/*"); err != nil {
		return fmt.Errorf("refresh mirror %s: %w", repo, err)
	}
	return nil
}

// Begin creates a quarantine repo for one push, seeded from the repo mirror so
// the client only has to send new objects.
//
// The quarantine borrows objects from the mirror via alternates rather than
// copying them, which keeps setup O(1) in repository size.
func (m *Manager) Begin(ctx context.Context, repo, mirrorPath string) (*Push, error) {
	id, err := newID()
	if err != nil {
		return nil, err
	}

	path := filepath.Join(m.root, "pushes", id+".git")
	if err := os.MkdirAll(path, 0o700); err != nil {
		return nil, fmt.Errorf("create quarantine dir: %w", err)
	}
	if _, err := gitutil.Run(ctx, gitutil.At(path), "init", "--bare", "--quiet"); err != nil {
		os.RemoveAll(path)
		return nil, fmt.Errorf("init quarantine: %w", err)
	}

	if mirrorPath != "" {
		objects := filepath.Join(mirrorPath, "objects")
		alternates := filepath.Join(path, "objects", "info", "alternates")
		if err := os.WriteFile(alternates, []byte(objects+"\n"), 0o600); err != nil {
			os.RemoveAll(path)
			return nil, fmt.Errorf("link quarantine to mirror objects: %w", err)
		}
		// Copy the mirror's refs so git-receive-pack advertises the real
		// upstream tips and the client sends a minimal packfile.
		if _, err := gitutil.Run(ctx, gitutil.At(path), "fetch", "--quiet", mirrorPath, "+refs/heads/*:refs/heads/*"); err != nil {
			os.RemoveAll(path)
			return nil, fmt.Errorf("seed quarantine refs: %w", err)
		}
	}

	return &Push{ID: id, Repo: repo, Path: path}, nil
}

// Close removes the quarantine repo. It is safe to call more than once.
func (p *Push) Close() error {
	if p == nil || p.Path == "" {
		return nil
	}
	err := os.RemoveAll(p.Path)
	p.Path = ""
	return err
}

func (m *Manager) lockFor(repo string) *sync.Mutex {
	m.mu.Lock()
	defer m.mu.Unlock()
	if l, ok := m.mirrors[repo]; ok {
		return l
	}
	l := &sync.Mutex{}
	m.mirrors[repo] = l
	return l
}

// idBytes is the entropy of a push id; its hex form is twice as long.
const idBytes = 8

// pushDirRe matches the directory names Begin creates: newID's lowercase hex
// plus ".git". Sweep only ever touches names matching it.
var pushDirRe = regexp.MustCompile(`^([0-9a-f]{` + fmt.Sprint(2*idBytes) + `})\.git$`)

func newID() (string, error) {
	b := make([]byte, idBytes)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate push id: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// SafeName flattens a repo name into a single path-safe segment, so a repo
// called "../../etc" cannot escape the quarantine root. It is the one
// definition of the on-disk mirror directory name; the mapping is not
// injective, so CheckNames rejects configured names that collide.
func SafeName(repo string) string {
	repo = strings.TrimSuffix(strings.Trim(repo, "/"), ".git")
	var b strings.Builder
	for _, r := range repo {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
			b.WriteRune(r)
		default:
			b.WriteRune('_')
		}
	}
	if b.Len() == 0 {
		return "unnamed"
	}
	return b.String()
}

// CheckNames returns an error if two distinct repo names flatten to the same
// mirror directory, which would mix their objects and refs. The result is
// deterministic: names are sorted and the first colliding pair is reported.
func CheckNames(names []string) error {
	sorted := append([]string(nil), names...)
	sort.Strings(sorted)
	seen := make(map[string]string, len(sorted))
	for _, n := range sorted {
		dir := SafeName(n)
		if prev, ok := seen[dir]; ok && prev != n {
			return fmt.Errorf("repos %q and %q would share the mirror directory %q; rename one", prev, n, dir)
		}
		seen[dir] = n
	}
	return nil
}
