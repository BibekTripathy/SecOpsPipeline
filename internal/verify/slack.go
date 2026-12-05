package verify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"

	"github.com/BibekTripathy/SecOpsPipeline/internal/finding"
	"github.com/BibekTripathy/SecOpsPipeline/internal/scanner/secrets"
)

// slackRejected are the auth.test errors that mean the token is dead.
// Anything else (ratelimited, internal_error, ...) is inconclusive.
var slackRejected = map[string]bool{
	"invalid_auth": true, "not_authed": true, "token_revoked": true,
	"token_expired": true, "account_inactive": true,
}

// slackProvider verifies slack-token matches with POST {api_url}/auth.test.
type slackProvider struct {
	url    string
	client *http.Client
}

// NewSlack returns the slack provider. apiURL is the Slack Web API base (for
// example https://slack.com/api), already validated by the configuration;
// a trailing slash is optional. client should come from NewHTTPClient.
func NewSlack(apiURL string, client *http.Client) Provider {
	return &slackProvider{url: strings.TrimRight(apiURL, "/") + "/auth.test", client: client}
}

func (*slackProvider) Name() string      { return "slack" }
func (*slackProvider) RuleIDs() []string { return []string{"slack-token"} }
func (*slackProvider) Needs() []string   { return nil }

func (s *slackProvider) Verify(ctx context.Context, c secrets.Candidate) (finding.Verification, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.url, strings.NewReader(""))
	if err != nil {
		return finding.VerificationUnknown, errors.New("slack: bad request")
	}
	req.Header.Set("Authorization", "Bearer "+c.Secret)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", "secops-gateway-verify")

	resp, err := s.client.Do(req)
	if err != nil {
		// err is a *url.Error carrying the URL: map it, never wrap it.
		if ctx.Err() == context.DeadlineExceeded || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) {
			return finding.VerificationUnknown, fmt.Errorf("slack: request timed out: %w", context.DeadlineExceeded)
		}
		return finding.VerificationUnknown, errors.New("slack: request failed")
	}
	defer resp.Body.Close()
	body, err := ReadBody(resp.Body)
	if err != nil {
		return finding.VerificationUnknown, errors.New("slack: bad response body")
	}
	if resp.StatusCode != http.StatusOK {
		return finding.VerificationUnknown, fmt.Errorf("slack: unexpected status %d", resp.StatusCode)
	}
	var r struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
	}
	if json.Unmarshal(body, &r) != nil {
		return finding.VerificationUnknown, errors.New("slack: unreadable response")
	}
	switch {
	case r.OK:
		return finding.VerificationVerified, nil
	case slackRejected[r.Error]:
		return finding.VerificationUnverified, nil
	}
	return finding.VerificationUnknown, errors.New("slack: inconclusive answer")
}
