# Test failures

## TestPushedBlobs* (internal/gitutil/gitutil_test.go), first run

- Error: every case returned one extra entry with an empty Path (for example
  `{Path: Status:A Blob:a2e82e...}`), so "want one blob" assertions failed.
- Suspected cause: `git rev-list --objects --filter=object:type=blob` still
  lists commits (the filter only drops trees and other non-blob objects), and
  commits are printed with no path.
- Fix: `PushedBlobs` now skips path-less lines, since a commit is the only
  object listed without a path. Assertions were not changed.

## TestDecideFailsClosedWhenAuditWriteFails/* (internal/gateway/audit_failclosed_test.go), first run

- Error: `git commit` in the test's temp repo failed with `gpg: signing
  failed: Timeout` / `fatal: failed to write commit object` (each subtest
  waited ~60s on a pinentry prompt before failing).
- Suspected cause: the developer's global git config has `commit.gpgsign=true`,
  so the test's helper repo tried to sign its fixture commit. The fault was in
  the test's setup, not in the fail-closed logic under test.
- Fix: the test's git helper passes `-c commit.gpgsign=false`. No assertions
  were changed.

## TestDetectionThroughPush (test/redteam/push_test.go), first run

- Error: push-path detection reported 0/56 while ScanContent reported 56/56.
- Suspected cause: the fixture left the `feature` branch ref in place, so
  `PushedBlobs` (`--not --all`) correctly treated every corpus blob as
  already known. Fixture bug, not a detection gap.
- Fix: the fixture deletes the branch ref before describing the push, as a
  real pre-receive push would have no ref yet. Assertions unchanged.

## TestCleanPushReachesUpstream (test/e2e/push_test.go), after audited forwarding

- Error: `push_test.go:42: audit verdicts = [release forwarded], want [release]`.
- Suspected cause: the test is out of date, not the code. It asserted that a
  clean push leaves exactly one audit entry, which was true only because the
  forward outcome was never recorded. Recording `forwarded` / `forward_failed`
  is the point of this change (a forward that fails must not be invisible).
- Fix: none to the implementation. The expectation now states the new
  contract, `[release forwarded]`, which is stricter than before: it also
  proves a successful forward is audited. No assertion was removed or
  loosened.

## TestFailedForwardKeepsQuarantineAndRow and five more (internal/gateway/outbox_test.go), first run

- Error: rows read back with `State:` empty, so the retry and ordering tests
  failed (for example `want pending, 1 attempt, the error`, `outcomes = [],
  want one forwarded on attempt 2`, `ForwardByID(b-newer): not found`).
- Suspected cause: a bug in the new code, not in the tests. `release` built
  the outbox row without a `State`, and the update after a failed attempt
  then wrote an empty state, which no query matches as pending.
- Fix: `release` sets `State: store.ForwardPending` when it creates the row.
  The tests were not changed.
