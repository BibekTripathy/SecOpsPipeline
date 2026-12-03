package githttp

import (
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/auth"
	"github.com/BibekTripathy/SecOpsPipeline/internal/store"
)

type fakeAuth struct {
	token string
	id    auth.Identity
}

func (f fakeAuth) Authenticate(_ context.Context, secret string) (auth.Identity, error) {
	if secret != f.token {
		return auth.Identity{}, store.ErrNotFound
	}
	return f.id, nil
}

type fakePushes struct {
	advertised string
	received   string
	calls      int
	bytesRead  int64

	// entered and release, when set, let a test hold Receive open.
	entered chan struct{}
	release chan struct{}
}

func (f *fakePushes) Advertise(_ context.Context, repo string, w io.Writer) error {
	f.calls++
	f.advertised = repo
	_, err := io.WriteString(w, "advertisement")
	return err
}

func (f *fakePushes) Receive(_ context.Context, _ auth.Identity, repo string, body io.Reader, w io.Writer) error {
	f.calls++
	f.received = repo
	if f.entered != nil {
		f.entered <- struct{}{}
		<-f.release
	}
	// Like git, write nothing until the whole body has been consumed.
	n, err := io.Copy(io.Discard, body)
	f.bytesRead = n
	if err != nil {
		return err
	}
	_, err = io.WriteString(w, "result")
	return err
}

func testServer(t *testing.T) (*Server, *fakePushes) {
	t.Helper()
	pushes := &fakePushes{}
	return &Server{
		Auth: fakeAuth{token: "sqg_good", id: auth.Identity{
			User:   auth.User{Username: "dev"},
			Scopes: []auth.Scope{auth.ScopePush},
		}},
		Pushes: pushes,
		Log:    slog.New(slog.NewTextHandler(io.Discard, nil)),
		Repos:  func(name string) bool { return name == "acme/api" },
	}, pushes
}

func TestAdvertiseRequiresAuth(t *testing.T) {
	s, _ := testServer(t)
	rr := httptest.NewRecorder()
	s.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/acme/api.git/info/refs?service=git-receive-pack", nil))

	if rr.Code != http.StatusUnauthorized {
		t.Errorf("code = %d, want 401", rr.Code)
	}
	if rr.Header().Get("WWW-Authenticate") == "" {
		t.Error("missing WWW-Authenticate header; git will not prompt for credentials")
	}
}

func TestAdvertiseWithValidToken(t *testing.T) {
	s, pushes := testServer(t)
	req := httptest.NewRequest(http.MethodGet, "/acme/api.git/info/refs?service=git-receive-pack", nil)
	req.SetBasicAuth("token", "sqg_good")
	rr := httptest.NewRecorder()
	s.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("code = %d, want 200", rr.Code)
	}
	if got := rr.Header().Get("Content-Type"); got != "application/x-git-receive-pack-advertisement" {
		t.Errorf("content type = %q", got)
	}
	// The service header must be pkt-line framed and followed by a flush.
	if want := "001f# service=git-receive-pack\n0000advertisement"; rr.Body.String() != want {
		t.Errorf("body = %q, want %q", rr.Body.String(), want)
	}
	if pushes.advertised != "acme/api" {
		t.Errorf("repo = %q, want acme/api", pushes.advertised)
	}
}

func TestReceivePack(t *testing.T) {
	s, pushes := testServer(t)
	req := httptest.NewRequest(http.MethodPost, "/acme/api.git/git-receive-pack", bytes.NewBufferString("packdata"))
	req.SetBasicAuth("token", "sqg_good")
	rr := httptest.NewRecorder()
	s.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK || rr.Body.String() != "result" {
		t.Errorf("code = %d body = %q", rr.Code, rr.Body.String())
	}
	if pushes.received != "acme/api" {
		t.Errorf("repo = %q, want acme/api", pushes.received)
	}
}

func TestRejectsBadToken(t *testing.T) {
	s, _ := testServer(t)
	req := httptest.NewRequest(http.MethodPost, "/acme/api.git/git-receive-pack", nil)
	req.SetBasicAuth("token", "sqg_wrong")
	rr := httptest.NewRecorder()
	s.ServeHTTP(rr, req)

	if rr.Code != http.StatusUnauthorized {
		t.Errorf("code = %d, want 401", rr.Code)
	}
}

func TestRejectsTokenWithoutPushScope(t *testing.T) {
	s, _ := testServer(t)
	s.Auth = fakeAuth{token: "sqg_good", id: auth.Identity{
		User:   auth.User{Username: "reviewer"},
		Scopes: []auth.Scope{auth.ScopeApprove},
	}}
	req := httptest.NewRequest(http.MethodPost, "/acme/api.git/git-receive-pack", nil)
	req.SetBasicAuth("token", "sqg_good")
	rr := httptest.NewRecorder()
	s.ServeHTTP(rr, req)

	if rr.Code != http.StatusForbidden {
		t.Errorf("code = %d, want 403", rr.Code)
	}
}

func TestRejectsUploadPack(t *testing.T) {
	s, _ := testServer(t)
	req := httptest.NewRequest(http.MethodGet, "/acme/api.git/info/refs?service=git-upload-pack", nil)
	req.SetBasicAuth("token", "sqg_good")
	rr := httptest.NewRecorder()
	s.ServeHTTP(rr, req)

	if rr.Code != http.StatusForbidden {
		t.Errorf("code = %d, want 403; the gateway must not serve an unscanned fetch path", rr.Code)
	}
}

func TestRejectsPathTraversal(t *testing.T) {
	s, _ := testServer(t)
	for _, path := range []string{
		"/../../etc/passwd/git-receive-pack",
		"/a/b/c/git-receive-pack",
		"/acme/api.git/hooks/pre-receive",
	} {
		req := httptest.NewRequest(http.MethodPost, path, nil)
		req.SetBasicAuth("token", "sqg_good")
		rr := httptest.NewRecorder()
		s.ServeHTTP(rr, req)
		if rr.Code != http.StatusNotFound {
			t.Errorf("%s: code = %d, want 404", path, rr.Code)
		}
	}
}

func TestRejectsUnconfiguredRepo(t *testing.T) {
	for _, tc := range []struct {
		name, method, path string
	}{
		{"advertise", http.MethodGet, "/evil/other.git/info/refs?service=git-receive-pack"},
		{"receive", http.MethodPost, "/evil/other.git/git-receive-pack"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, pushes := testServer(t)
			req := httptest.NewRequest(tc.method, tc.path, bytes.NewBufferString("packdata"))
			req.SetBasicAuth("token", "sqg_good")
			rr := httptest.NewRecorder()
			s.ServeHTTP(rr, req)

			if rr.Code != http.StatusNotFound {
				t.Errorf("code = %d, want 404", rr.Code)
			}
			if want := `repository "evil/other" is not configured on this gateway`; !strings.Contains(rr.Body.String(), want) {
				t.Errorf("body = %q, want it to contain %q", rr.Body.String(), want)
			}
			if pushes.calls != 0 {
				t.Errorf("Pushes was called %d times for an unconfigured repo", pushes.calls)
			}
		})
	}
}

func TestUnconfiguredRepoRejectedWhenReposIsNil(t *testing.T) {
	s, pushes := testServer(t)
	s.Repos = nil
	req := httptest.NewRequest(http.MethodGet, "/acme/api.git/info/refs?service=git-receive-pack", nil)
	req.SetBasicAuth("token", "sqg_good")
	rr := httptest.NewRecorder()
	s.ServeHTTP(rr, req)

	if rr.Code != http.StatusNotFound || pushes.calls != 0 {
		t.Errorf("code = %d calls = %d, want 404 and no calls (fail closed)", rr.Code, pushes.calls)
	}
}

// An unauthenticated caller must get 401 whether or not the repo exists, so
// the response cannot be used to enumerate configured repositories.
func TestUnconfiguredRepoWithoutAuthIs401(t *testing.T) {
	s, pushes := testServer(t)
	rr := httptest.NewRecorder()
	s.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/evil/other.git/info/refs?service=git-receive-pack", nil))

	if rr.Code != http.StatusUnauthorized {
		t.Errorf("code = %d, want 401", rr.Code)
	}
	if pushes.calls != 0 {
		t.Errorf("Pushes was called %d times", pushes.calls)
	}
}

func push(s *Server, user string, body io.Reader) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/acme/api.git/git-receive-pack", body)
	req.SetBasicAuth("token", user)
	rr := httptest.NewRecorder()
	s.ServeHTTP(rr, req)
	return rr
}

func TestGzipBombRejected(t *testing.T) {
	s, pushes := testServer(t)
	s.MaxBodyBytes = 4096

	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	gz.Write(make([]byte, 1<<20)) // 1 MiB of zeros compresses to ~2 KiB
	gz.Close()
	if int64(buf.Len()) > s.MaxBodyBytes {
		t.Fatalf("test setup: compressed body %d bytes should fit under the limit", buf.Len())
	}

	req := httptest.NewRequest(http.MethodPost, "/acme/api.git/git-receive-pack", &buf)
	req.Header.Set("Content-Encoding", "gzip")
	req.SetBasicAuth("token", "sqg_good")
	rr := httptest.NewRecorder()
	s.ServeHTTP(rr, req)

	if rr.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("code = %d, want 413", rr.Code)
	}
	if pushes.bytesRead > s.MaxBodyBytes {
		t.Errorf("receiver saw %d bytes, more than the %d limit", pushes.bytesRead, s.MaxBodyBytes)
	}
}

func TestOversizeContentLengthRejectedUpFront(t *testing.T) {
	s, pushes := testServer(t)
	s.MaxBodyBytes = 10
	rr := push(s, "sqg_good", strings.NewReader(strings.Repeat("x", 11)))

	if rr.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("code = %d, want 413", rr.Code)
	}
	if pushes.calls != 0 {
		t.Error("Receive was called for a body declared too large")
	}
}

func TestOversizeChunkedBodyRejected(t *testing.T) {
	s, pushes := testServer(t)
	s.MaxBodyBytes = 10
	req := httptest.NewRequest(http.MethodPost, "/acme/api.git/git-receive-pack", strings.NewReader(strings.Repeat("x", 11)))
	req.ContentLength = -1
	req.SetBasicAuth("token", "sqg_good")
	rr := httptest.NewRecorder()
	s.ServeHTTP(rr, req)

	if rr.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("code = %d, want 413", rr.Code)
	}
	if pushes.bytesRead > s.MaxBodyBytes {
		t.Errorf("receiver saw %d bytes, more than the limit", pushes.bytesRead)
	}
}

func TestBodyExactlyAtLimitAccepted(t *testing.T) {
	s, pushes := testServer(t)
	s.MaxBodyBytes = 10
	req := httptest.NewRequest(http.MethodPost, "/acme/api.git/git-receive-pack", strings.NewReader(strings.Repeat("x", 10)))
	req.ContentLength = -1
	req.SetBasicAuth("token", "sqg_good")
	rr := httptest.NewRecorder()
	s.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK || rr.Body.String() != "result" {
		t.Errorf("code = %d body = %q, want 200 result", rr.Code, rr.Body.String())
	}
	if pushes.bytesRead != 10 {
		t.Errorf("bytesRead = %d, want 10", pushes.bytesRead)
	}
}

func TestConcurrentPushCap(t *testing.T) {
	s, pushes := testServer(t)
	s.MaxConcurrentPushes = 1
	pushes.entered = make(chan struct{})
	pushes.release = make(chan struct{})

	var wg sync.WaitGroup
	var first *httptest.ResponseRecorder
	wg.Add(1)
	go func() {
		defer wg.Done()
		first = push(s, "sqg_good", strings.NewReader("a"))
	}()
	<-pushes.entered // the first push now holds the only slot

	second := push(s, "sqg_good", strings.NewReader("b"))
	if second.Code != http.StatusServiceUnavailable {
		t.Errorf("second code = %d, want 503", second.Code)
	}
	if second.Header().Get("Retry-After") == "" {
		t.Error("503 is missing Retry-After")
	}

	close(pushes.release)
	wg.Wait()
	pushes.entered = nil // later pushes must not block
	if first.Code != http.StatusOK {
		t.Errorf("first code = %d, want 200", first.Code)
	}
	if third := push(s, "sqg_good", strings.NewReader("c")); third.Code != http.StatusOK {
		t.Errorf("third code = %d, want 200 after the slot was released", third.Code)
	}
}

func TestPushRateLimit(t *testing.T) {
	s, _ := testServer(t)
	s.PushesPerMinute = 2
	s.PushBurst = 2
	clock := time.Unix(1_000_000, 0)
	s.now = func() time.Time { return clock }
	// A second user, to show buckets are per user.
	s.Auth = multiAuth{
		"sqg_good":  auth.Identity{User: auth.User{Username: "dev"}, Scopes: []auth.Scope{auth.ScopePush}},
		"sqg_other": auth.Identity{User: auth.User{Username: "other"}, Scopes: []auth.Scope{auth.ScopePush}},
	}

	for i := 0; i < 2; i++ {
		if rr := push(s, "sqg_good", strings.NewReader("x")); rr.Code != http.StatusOK {
			t.Fatalf("push %d code = %d, want 200", i+1, rr.Code)
		}
	}
	rr := push(s, "sqg_good", strings.NewReader("x"))
	if rr.Code != http.StatusTooManyRequests {
		t.Fatalf("third push code = %d, want 429", rr.Code)
	}
	if got := rr.Header().Get("Retry-After"); got != "30" {
		t.Errorf("Retry-After = %q, want 30", got)
	}
	if rr := push(s, "sqg_other", strings.NewReader("x")); rr.Code != http.StatusOK {
		t.Errorf("other user code = %d, want 200", rr.Code)
	}

	clock = clock.Add(30 * time.Second)
	if rr := push(s, "sqg_good", strings.NewReader("x")); rr.Code != http.StatusOK {
		t.Errorf("push after 30s code = %d, want 200", rr.Code)
	}
	if rr := push(s, "sqg_good", strings.NewReader("x")); rr.Code != http.StatusTooManyRequests {
		t.Errorf("immediate follow-up code = %d, want 429", rr.Code)
	}
}

type multiAuth map[string]auth.Identity

func (m multiAuth) Authenticate(_ context.Context, secret string) (auth.Identity, error) {
	if id, ok := m[secret]; ok {
		return id, nil
	}
	return auth.Identity{}, store.ErrNotFound
}

// restrictedServer serves acme/api and acme/web, with a token limited to
// the given repos.
func restrictedServer(repos []string) *Server {
	return &Server{
		Auth: fakeAuth{token: "sqg_good", id: auth.Identity{
			User:   auth.User{Username: "dev"},
			Scopes: []auth.Scope{auth.ScopePush},
			Repos:  repos,
		}},
		Pushes: &fakePushes{},
		Log:    slog.New(slog.NewTextHandler(io.Discard, nil)),
		Repos:  func(name string) bool { return name == "acme/api" || name == "acme/web" },
	}
}

func serve(s *Server, method, path string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, bytes.NewBufferString("packdata"))
	req.SetBasicAuth("token", "sqg_good")
	rr := httptest.NewRecorder()
	s.ServeHTTP(rr, req)
	return rr
}

// TestRestrictedTokenCannotTellForbiddenFromMissing: for a repo outside the
// token's allowlist the response must be byte-identical to the one for a
// repo the gateway does not have at all.
func TestRestrictedTokenCannotTellForbiddenFromMissing(t *testing.T) {
	restricted := restrictedServer([]string{"acme/api"})
	// Same repo name, but this gateway does not configure it.
	missing := restrictedServer(nil)
	missing.Repos = func(name string) bool { return name == "acme/api" }

	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/acme/web.git/info/refs?service=git-receive-pack"},
		{http.MethodPost, "/acme/web.git/git-receive-pack"},
	} {
		got := serve(restricted, tc.method, tc.path)
		want := serve(missing, tc.method, tc.path)
		if got.Code != http.StatusNotFound {
			t.Errorf("%s %s: code = %d, want 404", tc.method, tc.path, got.Code)
		}
		if got.Code != want.Code || got.Body.String() != want.Body.String() ||
			!reflect.DeepEqual(got.Header(), want.Header()) {
			t.Errorf("%s %s: forbidden and unconfigured responses differ:\n%d %q %v\n%d %q %v",
				tc.method, tc.path, got.Code, got.Body.String(), got.Header(),
				want.Code, want.Body.String(), want.Header())
		}
		if p := restricted.Pushes.(*fakePushes); p.calls != 0 {
			t.Errorf("%s %s: handler reached for a disallowed repo", tc.method, tc.path)
		}
	}
}

func TestRestrictedTokenAllowedRepoWorks(t *testing.T) {
	for name, repos := range map[string][]string{
		"exact": {"acme/api"},
		"glob":  {"acme/*"},
		"empty": nil,
	} {
		t.Run(name, func(t *testing.T) {
			s := restrictedServer(repos)
			if rr := serve(s, http.MethodGet, "/acme/api.git/info/refs?service=git-receive-pack"); rr.Code != http.StatusOK {
				t.Errorf("info/refs code = %d, want 200", rr.Code)
			}
			if rr := serve(s, http.MethodPost, "/acme/api.git/git-receive-pack"); rr.Code != http.StatusOK {
				t.Errorf("receive-pack code = %d, want 200", rr.Code)
			}
		})
	}
}
