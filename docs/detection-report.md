# Secrets scanner detection report

Corpus seed `20261026`. Regenerate with `make redteam`.

| Metric | Value |
|---|---|
| Planted secrets | 56 |
| Detected | 56 |
| **Detection rate** | **100.0%** |
| Look-alike files | 27 |
| False positives | 0 |

## By rule

| Rule | Detected | Planted |
|---|---|---|
| aws-access-key-id | 13 | 13 |
| aws-secret-access-key | 3 | 3 |
| gateway-token | 1 | 1 |
| generic-assigned-secret | 8 | 8 |
| github-token | 12 | 12 |
| google-api-key | 3 | 3 |
| jwt | 3 | 3 |
| private-key | 6 | 6 |
| slack-token | 3 | 3 |
| stripe-secret-key | 4 | 4 |

## What this number means

Every case in the corpus was written against a rule that already exists, so
a high rate means the scanner has not regressed -- not that nothing escapes
it. The corpus earns its keep in two other ways: it caught two real gaps in
the generic-assignment rule (a quoted JSON key, and a keyword with a suffix
such as `SECRET_KEY`), and it fails the build if a rule change
breaks detection or starts firing on look-alikes.

The false positive count is the number to watch. A scanner that cries wolf
gets bypassed, which is worse than no scanner at all.

## Detection through the push path

The rate above calls the scanner's `ScanContent` directly. To check that the
real push path does not lose anything on the way, `TestDetectionThroughPush`
(`test/redteam/push_test.go`) builds one temporary git repository holding the
whole corpus (positives and look-alikes) spread over 10 commits, then adds an
unrelated tip commit that deletes every corpus file. The net diff of the push
is therefore just one harmless file; the secrets only survive in history. The
test describes the push as `gateway.describe` does (`gitutil.NewCommits`,
`ChangedFiles`, `PushedBlobs`, with a shared `gitutil.BlobReader`) and runs
the secrets scanner's `Scan` over it. It does not stand up the full gateway
or quarantine repo.

| Path | Detected | Rate |
|---|---|---|
| `ScanContent` | 56/56 | 100.0% |
| Push path (history only, 84 blobs) | 56/56 | 100.0% |

Look-alikes producing extra findings via the push path: 0 of 27. The test
fails if the push-path rate drops below the `ScanContent` rate or if a
look-alike fires via push when it did not directly. Note that
`make redteam` regenerates this file from `TestReportFile`, which does not yet
emit this section.
