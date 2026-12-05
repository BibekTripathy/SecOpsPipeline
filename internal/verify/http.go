package verify

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"
)

// MaxBodyBytes caps how much of a provider's response is ever read.
const MaxBodyBytes = 64 << 10

// ErrBodyTooLarge is returned by ReadBody for a response over MaxBodyBytes.
var ErrBodyTooLarge = errors.New("provider response too large")

// NewHTTPClient returns the client providers must use: it never follows
// redirects (a redirect could carry the credential, in a header, to another
// host), takes its proxy from the environment, and gives up after timeout.
func NewHTTPClient(timeout time.Duration) *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = http.ProxyFromEnvironment
	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// ReadBody reads a response body up to MaxBodyBytes.
func ReadBody(r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, MaxBodyBytes+1))
	if err != nil {
		return nil, errors.New("reading provider response failed")
	}
	if len(b) > MaxBodyBytes {
		return nil, ErrBodyTooLarge
	}
	return b, nil
}

// ValidateEndpoint accepts an https URL, or an http URL on a loopback host
// (for tests). The error never echoes the URL, which could carry a secret.
func ValidateEndpoint(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return errors.New("is not a valid absolute URL")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("must not contain credentials, a query or a fragment")
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if isLoopback(u.Hostname()) {
			return nil
		}
		return errors.New("must use https (http is only allowed on a loopback host)")
	}
	return fmt.Errorf("must use https (scheme %q is not allowed)", u.Scheme)
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
