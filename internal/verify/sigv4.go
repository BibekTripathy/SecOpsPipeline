package verify

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"sort"
	"strings"
	"time"
)

// A minimal AWS Signature Version 4 signer, standard library only. It signs
// requests with a header-carried signature (the Authorization header) and
// supports what the credential check needs: any method, a path, a query, a
// set of headers and a body.

const sigV4Algorithm = "AWS4-HMAC-SHA256"

// sigV4Request is the request to sign. Headers must include every header to
// be signed, host and x-amz-date among them; names are matched
// case-insensitively.
type sigV4Request struct {
	Method  string
	Path    string // URI path as it is sent; empty means "/"
	Query   string // raw query string, without the "?"
	Headers map[string]string
	Body    []byte
}

// sigV4Creds is the signing identity and scope.
type sigV4Creds struct {
	AccessKeyID string
	Secret      string
	Region      string
	Service     string
}

func hexSHA256(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func hmacSHA256(key []byte, data string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(data))
	return m.Sum(nil)
}

// amzDate is the ISO 8601 basic format AWS uses for x-amz-date.
func amzDate(t time.Time) string { return t.UTC().Format("20060102T150405Z") }

// awsEscape percent-encodes everything except RFC 3986 unreserved characters.
func awsEscape(s string) string {
	const hexd = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9',
			c == '-', c == '_', c == '.', c == '~':
			b.WriteByte(c)
		default:
			b.WriteByte('%')
			b.WriteByte(hexd[c>>4])
			b.WriteByte(hexd[c&15])
		}
	}
	return b.String()
}

// canonicalQuery sorts the query parameters by name then value and encodes
// them the AWS way.
func canonicalQuery(raw string) string {
	if raw == "" {
		return ""
	}
	vals, _ := url.ParseQuery(raw)
	var parts []string
	for k, vs := range vals {
		for _, v := range vs {
			parts = append(parts, awsEscape(k)+"="+awsEscape(v))
		}
	}
	sort.Strings(parts)
	return strings.Join(parts, "&")
}

// canonicalHeaders returns the canonical header block (lowercase names
// sorted, values trimmed with inner runs of spaces collapsed, one per line,
// trailing newline) and the semicolon-joined signed header names.
func canonicalHeaders(h map[string]string) (block, signed string) {
	names := make([]string, 0, len(h))
	vals := map[string]string{}
	for k, v := range h {
		n := strings.ToLower(strings.TrimSpace(k))
		names = append(names, n)
		vals[n] = strings.Join(strings.Fields(v), " ")
	}
	sort.Strings(names)
	var b strings.Builder
	for _, n := range names {
		b.WriteString(n + ":" + vals[n] + "\n")
	}
	return b.String(), strings.Join(names, ";")
}

// canonicalRequest builds the canonical request text and the signed-headers
// list.
func canonicalRequest(r sigV4Request) (text, signedHeaders string) {
	path := r.Path
	if path == "" {
		path = "/"
	}
	block, signed := canonicalHeaders(r.Headers)
	text = strings.Join([]string{
		r.Method,
		path,
		canonicalQuery(r.Query),
		block, // ends with "\n", giving the blank line before the signed list
		signed,
		hexSHA256(r.Body),
	}, "\n")
	return text, signed
}

func credentialScope(t time.Time, region, service string) string {
	return t.UTC().Format("20060102") + "/" + region + "/" + service + "/aws4_request"
}

func stringToSign(t time.Time, scope, canonicalReq string) string {
	return strings.Join([]string{sigV4Algorithm, amzDate(t), scope, hexSHA256([]byte(canonicalReq))}, "\n")
}

// signingKey derives kSigning from the secret, the date (YYYYMMDD), region
// and service.
func signingKey(secret, date, region, service string) []byte {
	k := hmacSHA256([]byte("AWS4"+secret), date)
	k = hmacSHA256(k, region)
	k = hmacSHA256(k, service)
	return hmacSHA256(k, "aws4_request")
}

// signV4 returns the Authorization header value for r at time t.
func signV4(r sigV4Request, c sigV4Creds, t time.Time) string {
	canon, signed := canonicalRequest(r)
	scope := credentialScope(t, c.Region, c.Service)
	sts := stringToSign(t, scope, canon)
	key := signingKey(c.Secret, t.UTC().Format("20060102"), c.Region, c.Service)
	sig := hex.EncodeToString(hmacSHA256(key, sts))
	return sigV4Algorithm + " Credential=" + c.AccessKeyID + "/" + scope +
		", SignedHeaders=" + signed + ", Signature=" + sig
}
