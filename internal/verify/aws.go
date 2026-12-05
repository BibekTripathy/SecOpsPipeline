package verify

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/finding"
	"github.com/BibekTripathy/SecOpsPipeline/internal/scanner/secrets"
)

const (
	awsKeyIDRule  = "aws-access-key-id"
	awsPairedRule = "aws-secret-access-key"
	awsSTSBody    = "Action=GetCallerIdentity&Version=2011-06-15"
	awsContent    = "application/x-www-form-urlencoded; charset=utf-8"
)

// Fixed errors: none may carry the key id, the secret, the signature, the
// response or the URL.
var (
	errAWSRequest = errors.New("aws: request failed")
	errAWSTimeout = timeoutError{}
	errAWSStatus  = errors.New("aws: unexpected response")
)

// timeoutError satisfies errors.Is(err, context.DeadlineExceeded) with fixed
// text, so the engine reports reason "timeout".
type timeoutError struct{}

func (timeoutError) Error() string        { return "aws: request timed out" }
func (timeoutError) Is(target error) bool { return target == context.DeadlineExceeded }

type awsVerifier struct {
	stsURL string
	region string
	client *http.Client
	now    func() time.Time // injectable for tests
}

// NewAWS returns the provider that verifies an AWS access key id, together
// with its nearest secret access key from the same blob, by calling
// sts:GetCallerIdentity. THE KEY ID IS SENT TO AWS and the secret is used
// only to sign the request. Exactly one attempt is made per key id.
func NewAWS(stsURL, region string, client *http.Client) Provider {
	if client == nil {
		client = NewHTTPClient(5 * time.Second)
	}
	return &awsVerifier{stsURL: stsURL, region: region, client: client, now: time.Now}
}

func (*awsVerifier) Name() string      { return "aws" }
func (*awsVerifier) RuleIDs() []string { return []string{awsKeyIDRule} }
func (*awsVerifier) Needs() []string   { return []string{awsPairedRule} }

type stsError struct {
	Code string `xml:"Error>Code"`
}

func (p *awsVerifier) Verify(ctx context.Context, c secrets.Candidate) (finding.Verification, error) {
	pair := c.Companions[awsPairedRule]
	if len(pair) == 0 {
		return finding.VerificationUnknown, ErrMissingPair
	}
	secret := pair[0] // the nearest; no other combination is ever tried

	u, err := url.Parse(strings.TrimRight(p.stsURL, "/") + "/")
	if err != nil || u.Host == "" {
		return finding.VerificationUnknown, errAWSRequest
	}
	t := p.now().UTC()
	body := []byte(awsSTSBody)
	hdr := map[string]string{
		"Content-Type": awsContent,
		"Host":         u.Host,
		"X-Amz-Date":   amzDate(t),
	}
	auth := signV4(sigV4Request{Method: http.MethodPost, Path: u.EscapedPath(), Headers: hdr, Body: body},
		sigV4Creds{AccessKeyID: c.Secret, Secret: secret, Region: p.region, Service: "sts"}, t)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return finding.VerificationUnknown, errAWSRequest
	}
	req.Header.Set("Content-Type", awsContent)
	req.Header.Set("X-Amz-Date", hdr["X-Amz-Date"])
	req.Header.Set("Authorization", auth)

	resp, err := p.client.Do(req)
	if err != nil {
		// Never wrap err: a *url.Error carries the URL.
		var ne net.Error
		if ctx.Err() == context.DeadlineExceeded || errors.Is(err, context.DeadlineExceeded) ||
			(errors.As(err, &ne) && ne.Timeout()) {
			return finding.VerificationUnknown, errAWSTimeout
		}
		return finding.VerificationUnknown, errAWSRequest
	}
	defer resp.Body.Close()
	raw, err := ReadBody(resp.Body)
	if err != nil {
		return finding.VerificationUnknown, errAWSStatus
	}

	switch resp.StatusCode {
	case http.StatusOK:
		return finding.VerificationVerified, nil
	case http.StatusForbidden, http.StatusBadRequest:
		var e stsError
		if xml.Unmarshal(raw, &e) == nil {
			switch e.Code {
			// ExpiredToken (session credentials) is deliberately not
			// here: it is inconclusive, so it stays an error (Unknown).
			case "InvalidClientTokenId", "SignatureDoesNotMatch":
				return finding.VerificationUnverified, nil
			}
		}
	}
	return finding.VerificationUnknown, errAWSStatus
}
