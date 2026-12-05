package verify

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/finding"
	"github.com/BibekTripathy/SecOpsPipeline/internal/scanner/secrets"
)

// Test credentials: the shapes the scanner rules match, not real keys.
var (
	awsTestID1  = fakeAWSKeyID(401)
	awsTestID2  = fakeAWSKeyID(402)
	awsTestSec1 = fakeAWSSecret(501)
	awsTestSec2 = fakeAWSSecret(502)
	awsTestSec3 = fakeAWSSecret(503)
)

var awsFixedNow = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

const awsErrXML = `<ErrorResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">` +
	`<Error><Type>Sender</Type><Code>%s</Code><Message>%s</Message></Error>` +
	`<RequestId>01234567-89ab-cdef-0123-456789abcdef</RequestId></ErrorResponse>`

const awsOKXML = `<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">` +
	`<GetCallerIdentityResult><Arn>arn:aws:iam::123456789012:user/x</Arn><UserId>AIDAX</UserId>` +
	`<Account>123456789012</Account></GetCallerIdentityResult></GetCallerIdentityResponse>`

func TestAWSTestCredentialsHaveScannerShape(t *testing.T) {
	for _, id := range []string{awsTestID1, awsTestID2} {
		if !regexp.MustCompile(`^AKIA[0-9A-Z]{16}$`).MatchString(id) {
			t.Errorf("bad key id shape %q", id)
		}
	}
	for _, s := range []string{awsTestSec1, awsTestSec2, awsTestSec3} {
		if len(s) != 40 {
			t.Errorf("secret length %d", len(s))
		}
	}
}

// awsServer is an httptest STS stand-in that records and re-verifies every
// request it gets.
type awsServer struct {
	*httptest.Server
	t       *testing.T
	mu      sync.Mutex
	reqs    []awsSeen
	handler func(w http.ResponseWriter, r *http.Request)
	// secrets maps access key id to the secret the server expects, for the
	// server-side signature re-check. Unknown ids are not checked.
	secrets map[string]string
}

type awsSeen struct {
	Method, Path, Body, ContentType, Auth, Date, Host string
}

func newAWSServer(t *testing.T, h func(w http.ResponseWriter, r *http.Request)) *awsServer {
	s := &awsServer{t: t, handler: h, secrets: map[string]string{}}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		s.mu.Lock()
		s.reqs = append(s.reqs, awsSeen{r.Method, r.URL.Path, string(b), r.Header.Get("Content-Type"),
			r.Header.Get("Authorization"), r.Header.Get("X-Amz-Date"), r.Host})
		s.mu.Unlock()
		s.checkSignature(r, b)
		if s.handler == nil {
			fmt.Fprint(w, awsOKXML)
			return
		}
		s.handler(w, r)
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *awsServer) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.reqs)
}

func (s *awsServer) last() awsSeen {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.reqs) == 0 {
		return awsSeen{}
	}
	return s.reqs[len(s.reqs)-1]
}

var authRe = regexp.MustCompile(`^AWS4-HMAC-SHA256 Credential=(AKIA[0-9A-Z]{16})/(\d{8})/([a-z0-9-]+)/sts/aws4_request, SignedHeaders=([a-z0-9;-]+), Signature=([0-9a-f]{64})$`)

// checkSignature recomputes the signature from the received request and the
// secret the server holds for that key id, so a signer bug fails the test.
func (s *awsServer) checkSignature(r *http.Request, body []byte) {
	auth := r.Header.Get("Authorization")
	m := authRe.FindStringSubmatch(auth)
	if m == nil {
		s.t.Errorf("malformed Authorization header %q", auth)
		return
	}
	id, date, region, signed := m[1], m[2], m[3], strings.Split(m[4], ";")
	have := map[string]bool{}
	for _, h := range signed {
		have[h] = true
	}
	if !have["host"] || !have["x-amz-date"] {
		s.t.Errorf("SignedHeaders %v must include host and x-amz-date", signed)
	}
	xd := r.Header.Get("X-Amz-Date")
	ts, err := time.Parse("20060102T150405Z", xd)
	if err != nil || ts.Format("20060102") != date {
		s.t.Errorf("x-amz-date %q does not match credential date %q", xd, date)
		return
	}
	sec, ok := s.secrets[id]
	if !ok {
		return
	}
	hdr := map[string]string{}
	for _, h := range signed {
		switch h {
		case "host":
			hdr[h] = r.Host
		default:
			hdr[h] = r.Header.Get(h)
		}
	}
	want := signV4(sigV4Request{Method: r.Method, Path: r.URL.EscapedPath(), Query: r.URL.RawQuery, Headers: hdr, Body: body},
		sigV4Creds{AccessKeyID: id, Secret: sec, Region: region, Service: "sts"}, ts)
	if want != auth {
		s.t.Errorf("server-side signature check failed: signature does not match the known secret")
	}
}

func awsHandler(status int, code, msg string) func(http.ResponseWriter, *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		if code != "" {
			fmt.Fprintf(w, awsErrXML, code, msg)
		}
	}
}

func awsCand(id string, secs ...string) secrets.Candidate {
	return secrets.Candidate{RuleID: "aws-access-key-id", Secret: id,
		Companions: map[string][]string{"aws-secret-access-key": secs}}
}

type awsEnv struct {
	e   *Engine
	p   *awsVerifier
	srv *awsServer
	log *syncBuf
}

func newAWSEnv(t *testing.T, h func(http.ResponseWriter, *http.Request), o Options) *awsEnv {
	t.Helper()
	srv := newAWSServer(t, h)
	srv.secrets[awsTestID1] = awsTestSec1
	srv.secrets[awsTestID2] = awsTestSec2
	prov := NewAWS(srv.URL, "eu-west-1", NewHTTPClient(10*time.Second)).(*awsVerifier)
	prov.now = func() time.Time { return awsFixedNow }
	buf := &syncBuf{}
	o.Log = slog.New(slog.NewTextHandler(buf, nil))
	return &awsEnv{e: NewEngine([]Provider{prov}, o), p: prov, srv: srv, log: buf}
}

// noLeak fails if text contains a key id, a secret or any 8-character window
// of a secret.
func noLeak(t *testing.T, what, text string) {
	t.Helper()
	for _, id := range []string{awsTestID1, awsTestID2} {
		if strings.Contains(text, id) {
			t.Errorf("%s leaks key id %s", what, id)
		}
	}
	for _, s := range []string{awsTestSec1, awsTestSec2, awsTestSec3} {
		for i := 0; i+8 <= len(s); i++ {
			if strings.Contains(text, s[i:i+8]) {
				t.Errorf("%s leaks a window of a secret", what)
				return
			}
		}
	}
}

func (a *awsEnv) verify(t *testing.T, cs ...secrets.Candidate) []secrets.Result {
	t.Helper()
	res := a.e.VerifyAll(context.Background(), cs)
	noLeak(t, "engine log", a.log.String())
	return res
}

func want(t *testing.T, r secrets.Result, st finding.Verification, reason string) {
	t.Helper()
	if r.Status != st || r.Reason != reason {
		t.Errorf("result = %s/%s, want %s/%s", r.Status, r.Reason, st, reason)
	}
}

func TestAWSLiveKeyIsVerifiedAndRequestIsWellFormed(t *testing.T) {
	a := newAWSEnv(t, nil, Options{})
	res := a.verify(t, awsCand(awsTestID1, awsTestSec1))
	want(t, res[0], finding.VerificationVerified, secrets.VerifyProvider)

	if a.srv.count() != 1 {
		t.Fatalf("requests = %d, want 1", a.srv.count())
	}
	r := a.srv.last()
	if r.Method != http.MethodPost || r.Path != "/" {
		t.Errorf("request = %s %s", r.Method, r.Path)
	}
	if r.Body != "Action=GetCallerIdentity&Version=2011-06-15" {
		t.Errorf("body = %q", r.Body)
	}
	if r.ContentType != "application/x-www-form-urlencoded; charset=utf-8" {
		t.Errorf("content-type = %q", r.ContentType)
	}
	if r.Date != "20260102T030405Z" {
		t.Errorf("x-amz-date = %q", r.Date)
	}
	wantAuth := "AWS4-HMAC-SHA256 Credential=" + awsTestID1 + "/20260102/eu-west-1/sts/aws4_request, " +
		"SignedHeaders=content-type;host;x-amz-date, Signature="
	if !strings.HasPrefix(r.Auth, wantAuth) || !authRe.MatchString(r.Auth) {
		t.Errorf("authorization = %q", r.Auth)
	}
	// The secret itself is never sent.
	if strings.Contains(r.Auth+r.Body+r.Date, awsTestSec1) {
		t.Error("the secret key was sent")
	}
}

func TestAWSTrailingSlashInSTSURL(t *testing.T) {
	a := newAWSEnv(t, nil, Options{})
	a.p.stsURL = a.srv.URL + "/"
	res := a.verify(t, awsCand(awsTestID1, awsTestSec1))
	want(t, res[0], finding.VerificationVerified, secrets.VerifyProvider)
	if a.srv.last().Path != "/" {
		t.Errorf("path = %q", a.srv.last().Path)
	}
}

func TestAWSRevokedKeyIsUnverified(t *testing.T) {
	for _, tc := range []struct {
		status int
		code   string
	}{
		{403, "InvalidClientTokenId"},
		{403, "SignatureDoesNotMatch"},
		{400, "InvalidClientTokenId"},
	} {
		t.Run(fmt.Sprintf("%d-%s", tc.status, tc.code), func(t *testing.T) {
			a := newAWSEnv(t, awsHandler(tc.status, tc.code, "The security token included in the request is invalid."), Options{})
			res := a.verify(t, awsCand(awsTestID1, awsTestSec1))
			want(t, res[0], finding.VerificationUnverified, secrets.VerifyProvider)
		})
	}
}

func TestAWSInconclusiveAnswersAreErrors(t *testing.T) {
	// A message that echoes the credentials must never reach logs or errors.
	echo := "denied for " + awsTestID1 + " using " + awsTestSec1
	for _, tc := range []struct {
		name string
		h    func(http.ResponseWriter, *http.Request)
	}{
		{"AccessDenied", awsHandler(403, "AccessDenied", echo)},
		{"Throttling", awsHandler(400, "Throttling", echo)},
		{"ExpiredToken", awsHandler(403, "ExpiredToken", echo)},
		{"5xx", awsHandler(500, "InternalFailure", echo)},
		{"503-empty", awsHandler(503, "", "")},
		{"429", awsHandler(429, "", "")},
		{"403-no-xml", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(403); fmt.Fprint(w, "forbidden "+echo) }},
		{"403-bad-xml", func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(403)
			fmt.Fprint(w, "<ErrorResponse><Error>"+echo)
		}},
		{"code-only-in-text", func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(403)
			fmt.Fprint(w, "<Foo>InvalidClientTokenId</Foo>")
		}},
		{"oversized", func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(403)
			fmt.Fprintf(w, awsErrXML, "InvalidClientTokenId", strings.Repeat("x", MaxBodyBytes+10))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := newAWSEnv(t, tc.h, Options{})
			res := a.verify(t, awsCand(awsTestID1, awsTestSec1))
			want(t, res[0], finding.VerificationUnknown, secrets.VerifyError)

			// The provider's own error is fixed text.
			st, err := a.p.Verify(context.Background(), awsCand(awsTestID1, awsTestSec1))
			if err == nil || st == finding.VerificationVerified || st == finding.VerificationUnverified {
				t.Fatalf("Verify = %v, %v", st, err)
			}
			noLeak(t, "error", err.Error())
			if strings.Contains(err.Error(), a.srv.URL) || strings.Contains(err.Error(), "127.0.0.1") {
				t.Error("error contains the URL")
			}
		})
	}
}

func TestAWSTransportFailureErrorHasNoURL(t *testing.T) {
	srv := httptest.NewServer(nil)
	url := srv.URL
	srv.Close() // connection refused
	p := NewAWS(url, "us-east-1", NewHTTPClient(time.Second))
	_, err := p.Verify(context.Background(), awsCand(awsTestID1, awsTestSec1))
	if err == nil {
		t.Fatal("expected an error")
	}
	if strings.Contains(err.Error(), "127.0.0.1") || strings.Contains(err.Error(), url) {
		t.Errorf("error contains the URL: %v", err)
	}
	noLeak(t, "error", err.Error())
	if errors.Is(err, context.DeadlineExceeded) {
		t.Error("a refused connection is not a timeout")
	}
}

func TestAWSTimeoutIsReasonTimeout(t *testing.T) {
	h := func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }
	a := newAWSEnv(t, h, Options{Timeout: 100 * time.Millisecond})
	start := time.Now()
	res := a.verify(t, awsCand(awsTestID1, awsTestSec1))
	want(t, res[0], finding.VerificationUnknown, secrets.VerifyTimeout)
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("took %v", d)
	}

	st, err := a.p.Verify(canceledAfter(50*time.Millisecond), awsCand(awsTestID1, awsTestSec1))
	if st == finding.VerificationVerified || !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Verify = %v, %v; want a DeadlineExceeded error", st, err)
	}
	noLeak(t, "error", err.Error())
	// Close waits for every handler to return: none is left blocked.
	a.srv.Close()
}

func TestAWSClientTimeoutIsReasonTimeout(t *testing.T) {
	srv := newAWSServer(t, func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() })
	prov := NewAWS(srv.URL, "us-east-1", NewHTTPClient(80*time.Millisecond))
	buf := &syncBuf{}
	e := NewEngine([]Provider{prov}, Options{Timeout: 5 * time.Second, Log: slog.New(slog.NewTextHandler(buf, nil))})
	res := e.VerifyAll(context.Background(), []secrets.Candidate{awsCand(awsTestID1, awsTestSec1)})
	want(t, res[0], finding.VerificationUnknown, secrets.VerifyTimeout)
	noLeak(t, "log", buf.String())
	srv.Close() // waits for the handler to return
}

func canceledAfter(d time.Duration) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	_ = cancel // released when the timeout fires
	return ctx
}

func TestAWSSharedLimiterExhaustion(t *testing.T) {
	a := newAWSEnv(t, nil, Options{Burst: 1, Rate: 0.0001})
	res := a.verify(t, awsCand(awsTestID1, awsTestSec1), awsCand(awsTestID2, awsTestSec2))
	if a.srv.count() != 1 {
		t.Fatalf("requests = %d, want exactly 1", a.srv.count())
	}
	want(t, res[0], finding.VerificationVerified, secrets.VerifyProvider)
	want(t, res[1], finding.VerificationUnknown, secrets.VerifyRateLimited)
}

func TestAWSCache(t *testing.T) {
	a := newAWSEnv(t, nil, Options{})
	c := awsCand(awsTestID1, awsTestSec1)
	want(t, a.verify(t, c)[0], finding.VerificationVerified, secrets.VerifyProvider)
	want(t, a.verify(t, c)[0], finding.VerificationVerified, secrets.VerifyCached)
	if a.srv.count() != 1 {
		t.Fatalf("requests = %d, want 1 (second answer cached)", a.srv.count())
	}
	// The same key id with a different companion secret is a different key
	// (the server now expects the new secret for the signature re-check).
	a.srv.mu.Lock()
	a.srv.secrets[awsTestID1] = awsTestSec3
	a.srv.mu.Unlock()
	want(t, a.verify(t, awsCand(awsTestID1, awsTestSec3))[0], finding.VerificationVerified, secrets.VerifyProvider)
	if a.srv.count() != 2 {
		t.Errorf("requests = %d, want 2", a.srv.count())
	}
}

func TestAWSMissingPairMakesNoRequest(t *testing.T) {
	a := newAWSEnv(t, nil, Options{})
	res := a.verify(t, secrets.Candidate{RuleID: "aws-access-key-id", Secret: awsTestID1})
	want(t, res[0], finding.VerificationUnknown, secrets.VerifyMissingPair)
	if a.srv.count() != 0 {
		t.Errorf("requests = %d, want 0", a.srv.count())
	}
	// Called directly, the provider says so with the typed error.
	_, err := a.p.Verify(context.Background(), secrets.Candidate{RuleID: "aws-access-key-id", Secret: awsTestID1})
	if !errors.Is(err, ErrMissingPair) {
		t.Errorf("err = %v, want ErrMissingPair", err)
	}
	if a.srv.count() != 0 {
		t.Errorf("requests = %d, want 0", a.srv.count())
	}
}

func TestAWSOnlyTheNearestSecretIsTried(t *testing.T) {
	a := newAWSEnv(t, awsHandler(403, "SignatureDoesNotMatch", "wrong secret"), Options{})
	// Nearest first: awsTestSec2 is wrong for ID1; the others must never be tried.
	a.srv.secrets[awsTestID1] = awsTestSec2 // re-verify the signature against the nearest secret
	res := a.verify(t, awsCand(awsTestID1, awsTestSec2, awsTestSec1, awsTestSec3))
	want(t, res[0], finding.VerificationUnverified, secrets.VerifyProvider)
	if a.srv.count() != 1 {
		t.Fatalf("requests = %d, want exactly 1 (one attempt per key id)", a.srv.count())
	}
}

func TestAWSRedirectIsNotFollowed(t *testing.T) {
	other := newAWSServer(t, nil)
	a := newAWSEnv(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/", http.StatusFound)
	}, Options{})
	res := a.verify(t, awsCand(awsTestID1, awsTestSec1))
	want(t, res[0], finding.VerificationUnknown, secrets.VerifyError)
	if other.count() != 0 {
		t.Errorf("redirect target saw %d requests, want 0", other.count())
	}
	_, err := a.p.Verify(context.Background(), awsCand(awsTestID1, awsTestSec1))
	if err == nil {
		t.Fatal("expected an error")
	}
	noLeak(t, "error", err.Error())
	if strings.Contains(err.Error(), other.URL) {
		t.Error("error contains the redirect URL")
	}
}

func TestAWSLogsNeverContainSecrets(t *testing.T) {
	a := newAWSEnv(t, awsHandler(500, "InternalFailure", awsTestID1+awsTestSec1), Options{})
	a.verify(t, awsCand(awsTestID1, awsTestSec1))
	if !strings.Contains(a.log.String(), "credential verification") {
		t.Errorf("expected the summary line, got %q", a.log.String())
	}
}

func TestAWSProviderDescribesItself(t *testing.T) {
	p := NewAWS("https://sts.amazonaws.com", "us-east-1", nil)
	if p.Name() != "aws" || len(p.RuleIDs()) != 1 || p.RuleIDs()[0] != "aws-access-key-id" ||
		len(p.Needs()) != 1 || p.Needs()[0] != "aws-secret-access-key" {
		t.Errorf("%s %v %v", p.Name(), p.RuleIDs(), p.Needs())
	}
}

// End to end through the scanner: the key id and its secret key on nearby
// lines come out verified and Critical with the same reason.
func TestAWSEndToEndThroughTheScanner(t *testing.T) {
	srv := newAWSServer(t, nil)
	srv.secrets[itAWSID] = itAWSSec
	prov := NewAWS(srv.URL, "us-east-1", NewHTTPClient(5*time.Second))
	buf := &syncBuf{}
	s := secrets.New(NewEngine([]Provider{prov}, Options{Log: slog.New(slog.NewTextHandler(buf, nil))}))
	fs, err := s.Scan(context.Background(), push(t, map[string]string{
		"both.env": "aws_access_key_id = " + itAWSID + "\naws_secret_access_key = \"" + itAWSSec + "\"\n",
	}))
	if err != nil {
		t.Fatal(err)
	}
	id, sec := find(fs, "both.env", "aws-access-key-id"), find(fs, "both.env", "aws-secret-access-key")
	if id == nil || sec == nil {
		t.Fatalf("findings = %+v", fs)
	}
	for _, f := range []*finding.Finding{id, sec} {
		if f.Verification != finding.VerificationVerified || f.Severity != finding.SeverityCritical ||
			f.Metadata[secrets.MetaVerificationReason] != secrets.VerifyProvider {
			t.Errorf("%s: %q %v %q", f.RuleID, f.Verification, f.Severity, f.Metadata[secrets.MetaVerificationReason])
		}
		if strings.Contains(fmt.Sprintf("%+v", f), itAWSSec) {
			t.Error("finding carries the raw secret")
		}
	}
	if srv.count() != 1 {
		t.Errorf("requests = %d, want 1", srv.count())
	}
	if strings.Contains(buf.String(), itAWSSec) || strings.Contains(buf.String(), itAWSID) {
		t.Error("log leaks a credential")
	}
}
