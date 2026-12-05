// Package verify checks whether credentials the secrets scanner matched are
// live, by asking the provider that issued them.
//
// Verification SENDS THE CREDENTIAL TO THAT PROVIDER, so it is off by default
// and enabled per provider. The raw secret exists only in memory while a push
// is scanned: it is never logged, cached, put in an error or copied into a
// finding. Any failure becomes Unknown, and a verdict can only ever raise a
// finding's severity, so verification can never turn a block into a release.
package verify

import (
	"context"
	"errors"

	"github.com/BibekTripathy/SecOpsPipeline/internal/finding"
	"github.com/BibekTripathy/SecOpsPipeline/internal/scanner/secrets"
)

// Provider verifies one provider's credentials.
type Provider interface {
	Name() string      // "github", "slack", "aws"
	RuleIDs() []string // rules it verifies
	Needs() []string   // companion rule IDs it needs (aws: aws-secret-access-key); part of the cache key
	// Verify returns Verified or Unverified for a definitive answer, or an
	// error (=> Unknown). Errors must be built from fixed text or the typed
	// errors below, never from response bodies or the secret.
	Verify(ctx context.Context, c secrets.Candidate) (finding.Verification, error)
}

// ErrMissingPair is returned by a provider whose companion secret was not in
// the same blob. The engine reports it as reason missing_pair.
var ErrMissingPair = errors.New("companion secret not in the same blob")
