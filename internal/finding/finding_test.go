package finding

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestVerificationValid(t *testing.T) {
	cases := []struct {
		v    Verification
		want bool
	}{
		{VerificationNone, false},
		{VerificationVerified, true},
		{VerificationUnverified, true},
		{VerificationUnknown, true},
		{Verification("VERIFIED"), false},
		{Verification("live"), false},
	}
	for _, c := range cases {
		if got := c.v.Valid(); got != c.want {
			t.Errorf("Verification(%q).Valid() = %v, want %v", c.v, got, c.want)
		}
	}
}

func TestVerificationOmittedWhenEmpty(t *testing.T) {
	b, err := json.Marshal(Finding{RuleID: "deps.x", Scanner: "deps"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), `"verification"`) {
		t.Errorf("empty Verification should be omitted, got %s", b)
	}
}

func TestVerificationEmittedWhenSet(t *testing.T) {
	b, err := json.Marshal(Finding{
		RuleID:       "aws-access-key-id",
		Scanner:      "secrets",
		Verification: VerificationUnverified,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"verification":"unverified"`) {
		t.Errorf("want verification field in JSON, got %s", b)
	}

	var back Finding
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	if back.Verification != VerificationUnverified {
		t.Errorf("round trip Verification = %q, want %q", back.Verification, VerificationUnverified)
	}
}
