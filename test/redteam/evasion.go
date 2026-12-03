package redteam

import (
	"encoding/base64"
	"math/rand"
)

// evasionPositives plants credentials in the places a scanner's own
// exemptions used to leave blind: file names on the skip list, and encoding.
//
// It has its own generator, seeded off Seed, so adding cases here does not
// shift the values drawn for the rest of the corpus.
func evasionPositives() []Case {
	g := generator{r: rand.New(rand.NewSource(Seed + 1))}
	var cases []Case
	add := func(c Case) { cases = append(cases, c) }

	k := g.awsKeyID()
	add(mk("aws-key-in-dot-lock-file", "x.lock", "aws-access-key-id", k, fmtLines(
		"# not really a lockfile",
		"AWS_ACCESS_KEY_ID="+k,
	), "text under a skip-listed name (*.lock) must still be scanned"))

	k = g.awsKeyID()
	add(mk("aws-key-in-dot-png-file", "x.png", "aws-access-key-id", k, fmtLines(
		"AWS_ACCESS_KEY_ID="+k,
	), "text under a skip-listed name (*.png) must still be scanned"))

	k = g.awsKeyID()
	add(mk("aws-key-in-go-sum", "go.sum", "aws-access-key-id", k, fmtLines(
		"github.com/acme/lib v1.2.3 h1:"+g.pick(b64, 43)+"=",
		"AWS_ACCESS_KEY_ID="+k,
	), "text under a skip-listed exact name must still be scanned"))

	// Kubernetes Secret manifests are base64 by definition, and `base64`
	// on the command line is the cheapest obfuscation there is.
	enc := base64.StdEncoding.EncodeToString([]byte("AWS_ACCESS_KEY_ID=" + g.awsKeyID() + "\n"))
	add(mk("aws-key-base64-in-k8s-secret", "k8s/secret.yaml", "aws-access-key-id", enc, fmtLines(
		"apiVersion: v1",
		"kind: Secret",
		"metadata:",
		"  name: aws-creds",
		"data:",
		"  credentials: "+enc,
	), "base64-encoded key=value pair in a Secret manifest"))

	enc = base64.RawURLEncoding.EncodeToString([]byte(g.awsKeyID()))
	add(mk("aws-key-base64-bare-in-json", "config/auth.json", "aws-access-key-id", enc, fmtLines(
		"{",
		`  "auth": "`+enc+`"`,
		"}",
	), "unpadded URL-safe base64 of the bare key"))

	return cases
}
