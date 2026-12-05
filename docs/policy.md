# Policy and baselines

Scanners produce **findings**. Findings are facts. What a finding *means* is a
policy decision, and it differs between repositories — which is why the two
are separate.

- [Policy](#policy)
- [Secrets settings](#secrets-settings)
- [How rules are evaluated](#how-rules-are-evaluated)
- [The three verdicts](#the-three-verdicts)
- [fail_closed](#fail_closed)
- [Per-repo policies](#per-repo-policies)
- [Baselines](#baselines)

---

## Policy

[`configs/policy.example.yaml`](../configs/policy.example.yaml):

```yaml
version: 1
default: release
fail_closed: true

rules:
  - name: any-verified-secret
    scanner: secrets
    min_severity: high
    action: block

  - name: live-credential
    scanner: secrets
    verification: [verified]
    action: block

  - name: unverified-secret-needs-review
    scanner: secrets
    min_severity: medium
    action: hold

  - name: critical-dependency-vulnerability
    scanner: deps
    min_severity: critical
    action: block

  - name: critical-infrastructure-change
    scanner: iac
    min_severity: critical
    action: block

  - name: unsigned-commit
    scanner: signature
    rule_id: commit-unsigned
    action: hold
```

| Field | Meaning |
|---|---|
| `name` | unique; appears in the developer's terminal and the audit log |
| `scanner` | plugin name (`secrets`, `deps`, `iac`, `signature`), or `*` |
| `rule_id` | the finding's id; globs supported |
| `min_severity` | `info` / `low` / `medium` / `high` / `critical` |
| `verification` | a list of `verified`, `unverified` and/or `unknown`; matches only a secrets finding whose status is in the list. Findings from other scanners have no status and never match it |
| `path_glob` | matched against the finding's file; `**` supported |
| `action` | `release`, `block`, or `hold` |

A rule matches a finding only if **every** field it sets matches. Fields left
out are wildcards.

`verification` depends on the gateway's `scan.verify` settings. With no
provider enabled, every secrets finding is `unknown`, so a rule that lists
only `verified` never matches. Enable a provider in the
[configuration](configuration.md#scanning) to get `verified` and `unverified`
answers. The statuses are described in [scanners](scanners.md#3-verification).

### Globs

`*` matches within a path segment, `**` crosses separators, and a pattern
with no `/` is matched against the base name — the semantics you already know
from `.gitignore`:

```yaml
path_glob: "*_test.go"        # any test file, at any depth
path_glob: "**/testdata/**"   # anything under any testdata directory
path_glob: "infra/*.tf"       # Terraform directly under infra/
```

---

## Secrets settings

An optional top-level `secrets:` section tunes how the secrets scanner treats
files it cannot fully scan. Every field is optional, and omitting the section
keeps today's behaviour.

```yaml
secrets:
  max_file_bytes: 4194304
  skip_globs: ["*.png", "*.woff2"]
  on_skip: hold
```

| Field | Default | Meaning |
|---|---|---|
| `max_file_bytes` | `1048576` (1 MiB) | How much of each file is scanned. The first `max_file_bytes` are scanned and the rest is reported as skipped (`too-large`). `0` means the default; the maximum is 64 MiB, because the scanner holds that much of a file in memory. |
| `skip_globs` | `*.min.js`, `*.lock`, `go.sum`, `*.pdf`, `*.png`, `*.jpg` | Basename globs of files expected to be binary. Matching one **never exempts text** from scanning; it only labels a binary file's skip as `skipped-extension`. Absent keeps the built-in list; an explicit `[]` clears it. |
| `on_skip` | `report` | What a skipped file does to the verdict: `report` leaves it alone, `hold` parks the push, `block` rejects it. |

All three are checked when the policy is loaded: an unknown `on_skip`, a
negative or oversized `max_file_bytes`, an empty or malformed glob, or a
misspelt field name fails with an error naming the field.

Every skip is a `secrets.skipped` finding (`low` severity, with `reason`
metadata of `binary`, `too-large` or `skipped-extension`) and counts toward
`gateway_scan_skipped_total{reason="…"}`; see
[scanners](scanners.md#skipped-content-is-reported-never-silent). `on_skip`
is shorthand for a rule that matches that finding. This is equivalent to
`on_skip: hold`, and lets you scope it:

```yaml
rules:
  - name: skipped-in-src
    scanner: secrets
    rule_id: secrets.skipped
    path_glob: "src/**"
    action: hold
```

**A skip is not a finding, so broad rules do not match it.** A rule that sets
no `rule_id` (or `*`), such as `scanner: secrets` with `action: block`, keeps
meaning "a credential was found" and ignores `secrets.skipped`. Only a rule
that names the notice (`secrets.skipped`, `secrets.*`, or `*.skipped` for every
scanner's) acts on it. This is what keeps the verdict for a clean push that
contains an image unchanged. The same holds for `iac.skipped` and
`deps.skipped`, below.

---

## IaC and dependencies settings

Optional top-level `iac:` and `dependencies:` sections do for the
[IaC](scanners.md#size-limit-and-skip-notices-1) and
[dependency](scanners.md#size-limit-and-skip-notices) scanners what `secrets:`
does for the secrets scanner. Both have the same two fields, and omitting
either section keeps the defaults.

```yaml
iac:
  max_file_bytes: 8388608
  on_skip: hold
dependencies:
  max_file_bytes: 67108864
  on_skip: block
```

| Field | Default | Meaning |
|---|---|---|
| `iac.max_file_bytes` | `4194304` (4 MiB) | The largest IaC file checked in full. A larger one has its first `max_file_bytes` checked (cut at a line boundary), except `.tf.json`, which is not checked at all. |
| `dependencies.max_file_bytes` | `33554432` (32 MiB) | The largest manifest parsed. A larger one is **not parsed** — a truncated lockfile or `go.mod` would give wrong results. |
| `iac.on_skip`, `dependencies.on_skip` | `report` | What a skip notice does to the verdict: `report` leaves it alone, `hold` parks the push, `block` rejects it. |

`0` means the default and the maximum is 256 MiB, because the scanners hold
that much of a file in memory (a manifest several times over while parsing).
An unknown `on_skip`, a negative or oversized `max_file_bytes`, or a misspelt
field fails at load with an error naming the field (`iac.on_skip`,
`dependencies.max_file_bytes`, …).

A file the scanner did not fully check is an `iac.skipped` or `deps.skipped`
finding (`low`, with `reason` metadata: `too-large`, `binary` for IaC,
`unparseable` for dependencies) and counts toward
`gateway_scan_skipped_total{scanner="…",reason="…"}`. Each scanner's `on_skip`
governs only its own notices; `secrets.on_skip` does not affect `iac.skipped`.
Like `secrets.on_skip`, each is shorthand for a rule on the notice, so this is
equivalent to `dependencies.on_skip: hold` and can be scoped:

```yaml
rules:
  - name: skipped-manifest-in-services
    scanner: deps
    rule_id: deps.skipped
    path_glob: "services/**"
    action: hold
```

---

## How rules are evaluated

**Every rule is evaluated against every finding, and the strictest matching
action wins.** Strictness is `block` > `hold` > `release`.

Credential verification is evaluated twice. The verdict is computed once on
the findings as they are, and once with every credential status treated as
`unknown`. Severities are never lowered, so the second pass is at least as
strict as the same push with verification off. The stricter of the two
verdicts is applied. A `verification` rule can therefore
make a push stricter, but a provider's answer can never make it more lenient:
a `block` cannot become a `hold`, and a `hold` cannot become a `release`.

This means **rule order in the file cannot change a verdict**. You can
reorder, group and comment the file freely without worrying that you have
quietly changed behaviour — which is the whole reason the engine is a plain
data structure evaluated exhaustively rather than a first-match-wins list or
an embedded language.

A reviewer should be able to read a policy file and predict what a push will
do. If you later need real logic, an OPA/Rego backend can sit behind the same
call site.

Validate before deploying:

```sh
gateway policy -check configs/policy.example.yaml
# policy configs/policy.example.yaml is valid: 8 rule(s), default release, fail_closed true
```

---

## The three verdicts

| Verdict | Developer sees | Upstream |
|---|---|---|
| `release` | push succeeds | forwarded with the gateway's deploy key |
| `block` | push rejected, findings shown | nothing forwarded |
| `hold` | push rejected, "awaiting review" | nothing yet; objects preserved |

`hold` rejects at the git level on purpose. If a held push reported success,
the developer would move on believing their commits had landed.

Use `hold` where a human judgement is genuinely needed — an unverified secret
that might be a test fixture, an infrastructure change that might be
deliberate. Use `block` where the answer is never "it's fine".

See [reviewing held pushes](usage.md#reviewing-held-pushes).

---

## `fail_closed`

```yaml
fail_closed: true   # the default
```

When a scanner crashes or times out, the push is blocked rather than released.

Without this, **crashing the scanner would be a bypass**: feed it input that
makes it panic and your push sails through. With it, a broken scanner is
loud and inconvenient, which is the correct trade for a security control.

Watch `gateway_scanner_errors_total` — with `fail_closed`, a rising error rate
means developers are being blocked for reasons that have nothing to do with
their code.

---

## Per-repo policies

```yaml
repos:
  acme/api:
    url: git@github.com:acme/api.git
    policy_file: ./configs/policy.acme-api.yaml
```

The per-repo file **replaces** the global one; it is not merged. A repo
without one uses the global policy.

Every per-repo policy is loaded and validated at startup, so a typo in one
team's file stops the gateway coming up rather than failing that team's pushes
weeks later. The error names the repo.

---

## Baselines

A policy says what findings mean. A baseline says which specific findings have
already been accepted.

### Why this exists

Turning the gateway on in front of a repository that has any history is
otherwise all-or-nothing. The first push is blocked by findings that predate
the gateway and that nobody can fix in the moment. The usual response is to
disable the tool — the worst outcome available.

A baseline makes adoption incremental: accept what is already there, block
what is new.

### Format

```yaml
version: 1

entries:
  - rule: aws-access-key-id
    path: "**/testdata/**"
    reason: planted fixtures for the detection tests, not credentials

  - scanner: iac
    rule: docker-latest-tag
    path: "examples/*"
    reason: example compose files, never deployed
    expires: "2027-01-01"

  - rule: commit-unsigned
    reason: commit signing is being rolled out, see TICKET-412
    expires: "2026-12-31"
```

| Field | Meaning |
|---|---|
| `rule` | finding id, or `*` |
| `scanner` | plugin name, or `*` |
| `path` | glob against the finding's file, `**` supported |
| `reason` | **required** |
| `expires` | `YYYY-MM-DD`; omit for no expiry |

### The guardrails

A suppression mechanism is one bad decision away from being an off switch, so:

- **A reason is required.** An unexplained exception is indistinguishable from
  someone quietly disabling a rule. The reason is what a reviewer reads in six
  months.
- **An entry matching everything is refused at load time.** Disabling a
  scanner wholesale is what the policy file is for, where it is visible.
- **Expiries are honoured** — a lapsed entry stops suppressing, the finding
  comes back, and somebody decides again. Lapsed entries are logged at
  startup.
- **Waived findings still appear in the SARIF report**, carrying their
  justification through SARIF's own suppression mechanism, and are counted in
  `gateway_findings_suppressed_total`. Nothing is silently dropped.

Prefer `expires` on anything that is a "we'll fix it later". An exception that
has to be renewed is one somebody is still thinking about.

### Watch the trend

`gateway_findings_suppressed_total` climbing release over release means the
baseline is absorbing more each time. That is the metric that tells you the
gateway is being worked around rather than used.

### Dogfooding

This repository uses one on itself —
[`.gateway-baseline.yaml`](../.gateway-baseline.yaml) — so `make scan` passes.
Its entries are real: detection rules and tests necessarily contain
credential-shaped literals.

---

## See also

- [Scanners](scanners.md) — what produces the findings
- [Configuration](configuration.md) — where these files are wired in
- [Using the gateway](usage.md) — what a verdict looks like to a developer
