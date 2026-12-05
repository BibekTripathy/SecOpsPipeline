package verify

import (
	"encoding/hex"
	"testing"
	"time"
)

// Known-answer vectors from the AWS Signature Version 4 documentation (the
// IAM ListUsers example, and the signing key derivation example).
const (
	vecSecret = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"
	vecKeyID  = "AKIDEXAMPLE"
)

var vecTime = time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC)

func vecRequest() sigV4Request {
	return sigV4Request{
		Method: "GET",
		Path:   "/",
		Query:  "Action=ListUsers&Version=2010-05-08",
		Headers: map[string]string{
			"Content-Type": "application/x-www-form-urlencoded; charset=utf-8",
			"Host":         "iam.amazonaws.com",
			"X-Amz-Date":   "20150830T123600Z",
		},
	}
}

func TestSigV4CanonicalRequest(t *testing.T) {
	want := "GET\n/\nAction=ListUsers&Version=2010-05-08\n" +
		"content-type:application/x-www-form-urlencoded; charset=utf-8\n" +
		"host:iam.amazonaws.com\n" +
		"x-amz-date:20150830T123600Z\n\n" +
		"content-type;host;x-amz-date\n" +
		"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	got, signed := canonicalRequest(vecRequest())
	if got != want {
		t.Errorf("canonical request:\n%q\nwant\n%q", got, want)
	}
	if signed != "content-type;host;x-amz-date" {
		t.Errorf("signed headers = %q", signed)
	}
	const wantHash = "f536975d06c0309214f805bb90ccff089219ecd68b2577efef23edd43b7e1a59"
	if h := hexSHA256([]byte(got)); h != wantHash {
		t.Errorf("canonical request hash = %s, want %s", h, wantHash)
	}
}

func TestSigV4StringToSign(t *testing.T) {
	canon, _ := canonicalRequest(vecRequest())
	scope := credentialScope(vecTime, "us-east-1", "iam")
	if scope != "20150830/us-east-1/iam/aws4_request" {
		t.Errorf("scope = %q", scope)
	}
	want := "AWS4-HMAC-SHA256\n20150830T123600Z\n20150830/us-east-1/iam/aws4_request\n" +
		"f536975d06c0309214f805bb90ccff089219ecd68b2577efef23edd43b7e1a59"
	if got := stringToSign(vecTime, scope, canon); got != want {
		t.Errorf("string to sign:\n%q\nwant\n%q", got, want)
	}
}

func TestSigV4SigningKey(t *testing.T) {
	const want = "f4780e2d9f65fa895f9c67b32ce1baf0b0d8a43505a000a1a9e090d414db404d"
	got := hex.EncodeToString(signingKey(vecSecret, "20120215", "us-east-1", "iam"))
	if got != want {
		t.Errorf("signing key = %s, want %s", got, want)
	}
}

func TestSigV4Signature(t *testing.T) {
	const wantSig = "5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"
	canon, _ := canonicalRequest(vecRequest())
	scope := credentialScope(vecTime, "us-east-1", "iam")
	key := signingKey(vecSecret, "20150830", "us-east-1", "iam")
	if got := hex.EncodeToString(hmacSHA256(key, stringToSign(vecTime, scope, canon))); got != wantSig {
		t.Errorf("signature = %s, want %s", got, wantSig)
	}
	want := "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, " +
		"SignedHeaders=content-type;host;x-amz-date, Signature=" + wantSig
	got := signV4(vecRequest(), sigV4Creds{AccessKeyID: vecKeyID, Secret: vecSecret, Region: "us-east-1", Service: "iam"}, vecTime)
	if got != want {
		t.Errorf("authorization:\n%s\nwant\n%s", got, want)
	}
}

func TestSigV4HeaderAndQueryNormalisation(t *testing.T) {
	r := sigV4Request{
		Method:  "POST",
		Query:   "b=2&a=1&a=0&c=x y",
		Headers: map[string]string{"Host": "h", "X-Amz-Date": "d", "X-Extra": "  a   b  "},
	}
	got, _ := canonicalRequest(r)
	want := "POST\n/\na=0&a=1&b=2&c=x%20y\nhost:h\nx-amz-date:d\nx-extra:a b\n\nhost;x-amz-date;x-extra\n" +
		"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	if got != want {
		t.Errorf("got\n%q\nwant\n%q", got, want)
	}
}
