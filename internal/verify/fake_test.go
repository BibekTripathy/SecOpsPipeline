package verify

import (
	"context"
	"sync"
	"sync/atomic"

	"github.com/BibekTripathy/SecOpsPipeline/internal/finding"
	"github.com/BibekTripathy/SecOpsPipeline/internal/scanner/secrets"
)

// FakeProvider is a configurable Provider for tests of the engine and of
// anything built on it.
type FakeProvider struct {
	ProviderName string
	Rules        []string
	NeedRules    []string
	// Fn answers a call. Nil answers Verified.
	Fn func(ctx context.Context, c secrets.Candidate) (finding.Verification, error)

	calls atomic.Int64
	mu    sync.Mutex
	seen  []string // secrets seen, in call order
}

func (f *FakeProvider) Name() string {
	if f.ProviderName == "" {
		return "fake"
	}
	return f.ProviderName
}
func (f *FakeProvider) RuleIDs() []string { return f.Rules }
func (f *FakeProvider) Needs() []string   { return f.NeedRules }

func (f *FakeProvider) Verify(ctx context.Context, c secrets.Candidate) (finding.Verification, error) {
	f.calls.Add(1)
	f.mu.Lock()
	f.seen = append(f.seen, c.Secret)
	f.mu.Unlock()
	if f.Fn == nil {
		return finding.VerificationVerified, nil
	}
	return f.Fn(ctx, c)
}

// Calls is how many times Verify ran.
func (f *FakeProvider) Calls() int { return int(f.calls.Load()) }

// Seen returns the secrets Verify was called with.
func (f *FakeProvider) Seen() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.seen...)
}

// answer returns a Fn that always gives st.
func answer(st finding.Verification) func(context.Context, secrets.Candidate) (finding.Verification, error) {
	return func(context.Context, secrets.Candidate) (finding.Verification, error) { return st, nil }
}
