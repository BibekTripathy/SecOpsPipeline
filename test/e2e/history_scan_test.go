package e2e

import "testing"

// secretConfig is a Go file embedding a well-known example AWS access key.
const secretConfig = "package main\n\nconst key = \"AKIAIOSFODNN7EXAMPLE\"\n"

// TestPushRejectsSecretInEarlierCommitOfNewBranch: a secret introduced in the
// first of several commits must block the push even though later commits do
// not touch it. Scanning only the tip of a new branch misses it.
func TestPushRejectsSecretInEarlierCommitOfNewBranch(t *testing.T) {
	h := newHarness(t, blockSecretsPolicy())

	h.commit("config.go", secretConfig, "add config")
	h.commit("README.md", "# docs\n", "add readme")
	h.commit("util.go", "package main\n\nfunc util() {}\n", "add util")

	out, err := h.push("main")
	if err == nil {
		t.Fatalf("push with a secret in an earlier commit succeeded; it must be rejected\n%s", out)
	}
	if got := h.upstreamRev("refs/heads/main"); got != "" {
		t.Errorf("upstream has refs/heads/main = %q; nothing should have been forwarded", got)
	}
}

// TestPushRejectsSecretAddedThenRemovedInSamePush: a secret added and then
// removed within the same push is absent from the net diff but still lives in
// the history being pushed, so it must still block.
func TestPushRejectsSecretAddedThenRemovedInSamePush(t *testing.T) {
	h := newHarness(t, blockSecretsPolicy())

	h.commit("config.go", "package main\n\nvar key = \"\"\n", "add base config")
	h.seedUpstream("main")
	seeded := h.upstreamRev("refs/heads/main")
	if seeded == "" {
		t.Fatal("seeding upstream did not create refs/heads/main")
	}

	h.commit("config.go", secretConfig, "add key")
	h.commit("config.go", "package main\n\nvar key = \"\"\n", "remove key")

	out, err := h.push("main")
	if err == nil {
		t.Fatalf("push containing a secret in an intermediate commit succeeded; it must be rejected\n%s", out)
	}
	if got := h.upstreamRev("refs/heads/main"); got != seeded {
		t.Errorf("upstream main = %q, want it unchanged at seeded rev %q", got, seeded)
	}
}
