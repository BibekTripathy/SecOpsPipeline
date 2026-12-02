# Test failures

## TestPushedBlobs* (internal/gitutil/gitutil_test.go), first run

- Error: every case returned one extra entry with an empty Path (for example
  `{Path: Status:A Blob:a2e82e...}`), so "want one blob" assertions failed.
- Suspected cause: `git rev-list --objects --filter=object:type=blob` still
  lists commits (the filter only drops trees and other non-blob objects), and
  commits are printed with no path.
- Fix: `PushedBlobs` now skips path-less lines, since a commit is the only
  object listed without a path. Assertions were not changed.
