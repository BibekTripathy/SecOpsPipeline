package verify

import (
	"math/rand/v2"
	"strings"
	"testing"
)

// Fake credentials used by these tests are built at run time rather than
// written as string literals. A file full of realistic tokens is exactly what
// secret scanners exist to stop, so committing literals would trip GitHub push
// protection and this gateway's own self-scan. Building them from short,
// individually harmless pieces keeps credential-shaped text out of the source
// entirely. Every value is deterministic: the same seed always yields the same
// string, so test runs are reproducible.

const (
	tcDigits = "0123456789"
	tcUpper  = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	tcLower  = "abcdefghijklmnopqrstuvwxyz"
	tcAlnum  = tcDigits + tcUpper + tcLower
	tcUpNum  = tcDigits + tcUpper
)

// testCred returns prefix followed by n characters drawn from alphabet using a
// PCG generator seeded with seed.
func testCred(seed uint64, prefix, alphabet string, n int) string {
	r := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))
	var b strings.Builder
	b.WriteString(prefix)
	for i := 0; i < n; i++ {
		b.WriteByte(alphabet[r.IntN(len(alphabet))])
	}
	return b.String()
}

func fakeGitHubToken(seed uint64) string { return testCred(seed, "gh"+"p_", tcAlnum, 36) }

func fakeSlackBotToken(seed uint64) string {
	return testCred(seed, "xo"+"xb-", tcDigits, 10) + "-" +
		testCred(seed+1, "", tcDigits, 10) + "-" +
		testCred(seed+2, "", tcAlnum, 24)
}

func fakeAWSKeyID(seed uint64) string { return testCred(seed, "AK"+"IA", tcUpNum, 16) }

func fakeAWSSecret(seed uint64) string { return testCred(seed, "", tcAlnum, 40) }

func TestTestCredentialsAreDeterministicAndDistinct(t *testing.T) {
	if fakeGitHubToken(7) != fakeGitHubToken(7) || fakeSlackBotToken(7) != fakeSlackBotToken(7) ||
		fakeAWSKeyID(7) != fakeAWSKeyID(7) || fakeAWSSecret(7) != fakeAWSSecret(7) {
		t.Fatal("generator is not deterministic")
	}
	vals := map[string]string{
		"pvGHToken": pvGHToken, "pvGHToken2": pvGHToken2,
		"pvSlackToken": pvSlackToken, "pvSlackTok2": pvSlackTok2,
		"awsTestID1": awsTestID1, "awsTestID2": awsTestID2,
		"awsTestSec1": awsTestSec1, "awsTestSec2": awsTestSec2, "awsTestSec3": awsTestSec3,
	}
	seen := map[string]string{}
	for name, v := range vals {
		if other, dup := seen[v]; dup {
			t.Errorf("%s and %s are identical", name, other)
		}
		seen[v] = name
	}
}
