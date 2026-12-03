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
