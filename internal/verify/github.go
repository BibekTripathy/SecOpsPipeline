package verify

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"

	"github.com/BibekTripathy/SecOpsPipeline/internal/finding"
	"github.com/BibekTripathy/SecOpsPipeline/internal/scanner/secrets"
)

// githubProvider verifies github-token matches with GET {api_url}/user.
//
// 200 means the token is live and 401 that GitHub rejected it. Anything
// else, including 403 (rate limit, SSO, a token without the scope) and 429, is
// inconclusive and becomes an error. In particular ghs_ installation tokens
// are refused by /user with a non-200/401 answer, so they end up Unknown, never
// Unverified: a live credential must not be reported as revoked.
type githubProvider struct {
	url    string
	client *http.Client
}

// NewGitHub returns the github provider. apiURL is the GitHub API base (for
// example https://api.github.com), already validated by the configuration;
// a trailing slash is optional. client should come from NewHTTPClient.
func NewGitHub(apiURL string, client *http.Client) Provider {
	return &githubProvider{url: strings.TrimRight(apiURL, "/") + "/user", client: client}
}

func (*githubProvider) Name() string      { return "github" }
func (*githubProvider) RuleIDs() []string { return []string{"github-token"} }
func (*githubProvider) Needs() []string   { return nil }

func (g *githubProvider) Verify(ctx context.Context, c secrets.Candidate) (finding.Verification, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, g.url, nil)
	if err != nil {
		return finding.VerificationUnknown, errors.New("github: bad request")
	}
	req.Header.Set("Authorization", "Bearer "+c.Secret)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "secops-gateway-verify")

	resp, err := g.client.Do(req)
	if err != nil {
		// err is a *url.Error carrying the URL: map it, never wrap it.
		if ctx.Err() == context.DeadlineExceeded || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) {
			return finding.VerificationUnknown, fmt.Errorf("github: request timed out: %w", context.DeadlineExceeded)
		}
		return finding.VerificationUnknown, errors.New("github: request failed")
	}
	defer resp.Body.Close()
	if _, err := ReadBody(resp.Body); err != nil {
		return finding.VerificationUnknown, errors.New("github: bad response body")
	}
	switch resp.StatusCode {
	case http.StatusOK:
		return finding.VerificationVerified, nil
	case http.StatusUnauthorized:
		return finding.VerificationUnverified, nil
	}
	return finding.VerificationUnknown, fmt.Errorf("github: unexpected status %d", resp.StatusCode)
}
