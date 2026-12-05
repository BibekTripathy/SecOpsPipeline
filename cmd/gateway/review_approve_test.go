package main

import (
	"testing"

	"github.com/BibekTripathy/SecOpsPipeline/internal/gateway"
)

func TestApprovedMessageSaysQueuedNotForwarded(t *testing.T) {
	cases := map[string]struct {
		res  gateway.ApproveResult
		want string
	}{
		"delivered": {
			gateway.ApproveResult{PushID: "p1", Attempted: true, Forward: gateway.ForwardOutcome{Result: gateway.ResultForwarded}},
			"approved p1; queued for forwarding (state: forwarded)",
		},
		"failed": {
			gateway.ApproveResult{PushID: "p1", Attempted: true, Forward: gateway.ForwardOutcome{Result: gateway.ResultFailed, Detail: "timeout"}},
			"approved p1; queued for forwarding (state: pending retry)\n  first attempt: timeout",
		},
		"not attempted": {
			gateway.ApproveResult{PushID: "p1"},
			"approved p1; queued for forwarding (state: pending retry)",
		},
	}
	for name, c := range cases {
		if got := approvedMessage(c.res); got != c.want {
			t.Errorf("%s: message = %q, want %q", name, got, c.want)
		}
	}
}
