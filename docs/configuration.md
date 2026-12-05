# Configuration

Two files: the gateway config, and the policy it evaluates. Both ship as
documented examples in [`configs/`](../configs).

- [Gateway config](#gateway-config)
- [Dashboard](#dashboard)
- [Scanning](#scanning)
- [Upstream credentials](#upstream-credentials)
- [Audit](#audit)
- [Repositories](#repositories)
- [Validation at startup](#validation-at-startup)

---

## Gateway config

[`configs/gateway.example.yaml`](../configs/gateway.example.yaml) for local
use, [`configs/gateway.docker.yaml`](../configs/gateway.docker.yaml) baked
into the image.

```yaml
listen: 0.0.0.0:8080          # where developers push
admin_listen: 127.0.0.1:9090  # /metrics, /healthz, /readyz
data_dir: /data

policy_file: /etc/gateway/policy.yaml
baseline_file: ""             # optional, accepted findings
hold_expiry: 168h             # reclaim un-reviewed holds

log:
  level: info                 # debug | info | warn | error
  format: json                # json | text
```

| Setting | Default | Notes |
|---|---|---|
| `listen` | `127.0.0.1:8080` | The push endpoint. Put TLS in front of it. |
| `admin_listen` | `127.0.0.1:9090` | Operational endpoints. Empty disables them. |
| `data_dir` | `./data` | Everything stateful lives here. |
| `policy_file` | *(built-in default)* | See [policy](policy.md). Its `secrets:` section sets the scan size limit, skip globs and what a skipped file does to the verdict; `iac:` and `dependencies:` set the size limit and skip handling of those scanners. |
| `baseline_file` | *(none)* | See [baselines](policy.md#baselines). |
| `hold_expiry` | `168h` | Zero disables automatic expiry. |

### Why `admin_listen` is separate

`/metrics` describes your security posture — block rates, which scanners
fire, how much the baseline is absorbing. That is not something to hand to
everyone who holds a push token. **The gateway refuses to start if
`admin_listen` equals `listen`.**

In a container, bind it to loopback on the host side
(`-p 127.0.0.1:9090:9090`) and let your scraper reach it over the Docker
network.

### What lives in `data_dir`

```
data/
├── gateway.db              users, tokens, held pushes, forward outbox
├── audit.jsonl             hash-chained verdict log
├── hook.sock               unix socket the pre-receive hook calls back on
├── advisories/             cached OSV records
├── quarantine/
│   ├── mirrors/            persistent mirrors of upstream remotes
│   └── pushes/             per-push bare repos, deleted after a verdict;
│                           kept for held pushes and undelivered releases
└── reports/                SARIF, one per push
```

**Back this up.** `audit.jsonl` is the record of every verdict the gateway has
ever reached, and `quarantine/pushes/` holds the objects of any push currently
awaiting review — losing it means those pushes can never be approved.

---

## Dashboard

```yaml
dashboard:
  enabled: true               # the code default; see below
  allow_remote: false         # mount on a non-loopback admin_listen
  session_ttl: 8h             # how long a login lasts
  origin: ""                  # public origin behind a TLS proxy, e.g. https://gateway.example.com
```

The [reviewer dashboard](usage.md#reviewer-dashboard) is served on the admin
listener at `/dashboard/`, with its JSON API under `/api/`.

| Setting | Default | Notes |
|---|---|---|
| `enabled` | `true` | Whether the dashboard is wanted. It is still mounted only when the admin listener is loopback or `allow_remote` is set, and never when `admin_listen` is empty. The shipped example configs leave the whole block commented out, so these defaults apply. |
| `allow_remote` | `false` | Permits mounting on an `admin_listen` that is not loopback (`127.0.0.0/8`, `::1`, `localhost`; `0.0.0.0`, `::` and a bare `:9090` are not loopback). Off by default because the login accepts personal access tokens: reaching it over a network should be deliberate, and behind TLS. |
| `session_ttl` | `8h` | Lifetime of a login. Must be positive. Sessions are held in memory, so a gateway restart also ends them. |
| `origin` | *(empty)* | The `scheme://host[:port]` browsers use. Login and every state-changing request must carry an `Origin` header equal to it; empty means the request's own scheme and host. Set it behind a reverse proxy that terminates TLS, where the gateway would otherwise see its internal address. An `https://` origin also makes the session cookie `Secure` and `__Host-` prefixed. Must be an absolute `http` or `https` origin with no path, query, fragment or credentials. |

When the dashboard is enabled but the admin listener is not loopback and
`allow_remote` is off, `gateway serve` starts without it and logs a warning
that says so. The Docker image binds `admin_listen` to `0.0.0.0`, so the
dashboard stays off there until you set `allow_remote: true` (see
[`configs/gateway.docker.yaml`](../configs/gateway.docker.yaml)); publish the
port only behind TLS.

The gateway does not terminate TLS itself. For remote use, put a TLS reverse
proxy in front of the admin listener and set `origin` to its public URL.

### The `review` token scope

Signing in needs a token with the `review` scope (or `admin`, which implies
every scope):

```sh
gateway token -user alice -issue dashboard -scopes review -repos acme/api
```

`review` allows viewing held pushes and the audit log and approving or
rejecting holds, within the token's `-repos` allowlist. It does not allow
pushing. The older `approve` scope remains reserved and is enforced nowhere.
`-scopes` accepts only `push`, `approve`, `review` and `admin`.

---

## Scanning

```yaml
scan:
  workers: 4                  # concurrent scanner plugins per push
  timeout: 5m                 # bounds the whole scan for one push
  max_push_bytes: 536870912   # 512 MiB uncompressed; larger pushes get 413
  iac: true
  require_signed_commits: false
  verify:
    github: {enabled: false, api_url: https://api.github.com}
    slack:  {enabled: false, api_url: https://slack.com/api}
    aws:    {enabled: false, sts_url: https://sts.amazonaws.com, region: us-east-1}
    timeout: 5s              # per provider call
    rate: 2                  # calls per second, shared by all providers and pushes
    burst: 5
    max_calls_per_push: 20
    push_budget: 10s         # all verification for one push
    cache_ttl: 1h
    cache_entries: 10000
  dependencies:
    enabled: false
    endpoint: ""              # an OSV mirror, for air-gapped deployments
    timeout: 15s
    cache_ttl: 24h
```

**`workers`** parallelises across *plugins*, not across files. With the
current four scanners, raising it past 4 buys nothing. It will matter when
SAST lands.

**`verify.<provider>.enabled`** turns on a live check of a matched credential,
so a policy can block a working key while merely holding a rotated one. The
providers are `github`, `slack` and `aws`, and each is **off by default.
Enabling a provider sends the credentials it matches to that provider.** Turn
one on only where that is acceptable. What each check does, and what its
statuses mean, is in [scanners](scanners.md#3-verification).

**`api_url`** (GitHub and Slack) and **`sts_url`** (AWS) set the endpoint each
check calls. **`region`** is the AWS region the STS request is signed for.
Endpoints must be `https`; plain `http` is accepted only on loopback, for
tests. Redirects are never followed.

**`timeout`**, **`rate`**, **`burst`**, **`max_calls_per_push`** and
**`push_budget`** bound what verification costs a push. `timeout` applies to
each provider call. `rate` and `burst` set one token bucket that every
provider and every push shares. When it is empty, the finding is `unknown`
with reason `rate_limited`, and the scanner does not wait. `max_calls_per_push`
caps the calls in one push, and `push_budget` caps the verification time for
one push. A push that contains verifiable credentials can take up to
`push_budget` longer, which is 10 seconds by default.

**`cache_ttl`** and **`cache_entries`** control the answer cache. Only
`verified` and `unverified` answers are cached, never `unknown`. The cache is
in memory, so it starts empty after a restart.

**`verify_secrets`** has been removed. Setting it to `true` is now a startup
error that names `scan.verify.<provider>.enabled`. Setting it to `false` is
accepted and ignored.

**`max_push_bytes`** is measured on the request body *after* gzip is
undone, so a small compressed body that inflates past the limit is rejected
too. A push over the limit gets `413 Request Entity Too Large` and nothing is
quarantined or forwarded. Zero is unlimited.

**`dependencies.enabled`** is off by default because it makes a network call
on any push that changes a manifest. With it on, only *changed* manifests are
parsed, so a push that does not touch dependencies costs nothing.

**`dependencies.timeout`** is short on purpose. This sits in the push path,
and a developer waiting on an unreachable vulnerability database is worse
than a failed scan that `fail_closed` can act on.

---

## Upstream credentials

```yaml
upstream:
  ssh_key_path: /etc/gateway/deploy_key
  known_hosts_path: /etc/gateway/known_hosts
  forward_timeout: 2m         # bounds one attempt to push upstream
  forward_max_attempts: 20    # then the push is marked dead
  forward_retry_interval: 30s # how often due retries are looked for
  fetch_timeout: 30s          # bounds one refresh of a repo's mirror
  fetch_min_interval: 10s     # at most one refresh per repo per interval
```

This is the key the gateway forwards released pushes with, and it is the
whole basis of the design:

> **Developers must not have write access to the upstream remote.** Only the
> gateway does. If both can write, there are two paths to the remote and the
> gateway is merely a suggestion.

The gateway checks the key's permissions at startup and refuses to run if it
is group- or world-readable. It never force-pushes.

`known_hosts_path` pins the upstream host key. Leaving it empty disables host
verification, which is acceptable in a lab and not in production. In that case
the gateway logs a warning at startup.

`forward_timeout` (default `2m`, must be positive) bounds one attempt to push
a released push upstream. Forwarding is detached from the developer's
connection, so a client that disconnects does not cancel delivery and this
timeout is what keeps a hung remote from blocking it forever.

`forward_max_attempts` (default `20`, at least 1) is how many times a released
push is sent upstream before it is marked **dead** and left for an operator.
Attempts back off exponentially from 30s, capped at one hour, so the default
spans roughly a day. A non-fast-forward rejection is final immediately and
does not use the budget: the gateway never force-pushes.

`forward_retry_interval` (default `30s`, must be positive) is how often the
background retrier wakes to look for pushes whose next attempt is due. It
bounds how late a retry can be, not how often one happens.

`fetch_timeout` (default `30s`, must be positive) bounds one refresh of a
repo's upstream mirror. The refresh holds that repo's mirror lock, so without
it one hung upstream would stall every push to the repo.

`fetch_min_interval` (default `10s`, zero refreshes every time) is the least
time between two refreshes of one mirror, counted from the last *attempt*, so
an unreachable upstream costs at most one `fetch_timeout` per interval. The
mirror is refreshed only when a client asks for the ref advertisement
(`info/refs`), never while receiving the push itself: `git push` always
advertises first, and refreshing again in between could move the mirror's
refs under the client and make receive-pack reject the push. A stale mirror
only makes the scanned range wider, never narrower. A failed refresh is
logged and the push continues against the mirror as it was.

---

## Limits

```yaml
limits:
  max_concurrent_pushes: 0    # receive-packs at once, gateway-wide; 0 = unlimited
  pushes_per_minute: 0        # per user; 0 = unlimited
  push_burst: 0               # back-to-back pushes allowed; 0 = pushes_per_minute
```

These apply to `git-receive-pack` (the push itself), not to `info/refs`.
They are checked after authentication and the repository check.

`max_concurrent_pushes` bounds how many pushes are quarantined, scanned and
held in memory at once. A push over the cap is refused immediately with
`503 Service Unavailable` and `Retry-After: 5`; it is not queued.

`pushes_per_minute` is a per-user token bucket holding `push_burst` tokens
(or `pushes_per_minute` when `push_burst` is zero). A push without a token
gets `429 Too Many Requests` with `Retry-After` set to when the next token
is due. The key is the token's user, so one user's many tokens share a bucket.

---

## Audit

```yaml
audit:
  anchor_interval: 5m         # publish the audit head; 0s disables
```

`anchor_interval` (default `5m`, must not be negative; write `0s` to disable —
a bare `0` is rejected for durations, as for `hold_expiry`) is how often
`gateway serve` publishes the current head of the audit log (entry count and
hash) as a structured log line (`msg: audit anchor`, `seq`, `hash`,
`anchor_time`). It publishes only when the head changed, plus once at startup
and once at shutdown. Ship gateway logs off-host with retention operators
cannot shorten; `gateway audit -verify -anchors <exported log>` then detects
tail truncation and full rewrites up to the latest anchor. See the
[Audit log](operations.md#audit-log) section of the operations guide.

---

## Repositories

> **Breaking change: only listed repositories are accepted.** The gateway now
> rejects (HTTP 404, `repository "x" is not configured on this gateway`) any
> push to a repo name that is not a key under `repos:`, after authentication
> and before creating anything on disk. Previously any name was accepted: the
> gateway created a mirror for it and "released" the push without forwarding
> it anywhere. **Migration:** list every repository developers push through
> the gateway under `repos:`, with its upstream `url`, before upgrading.

```yaml
repos:
  acme/api:
    url: git@github.com:acme/api.git
    policy_file: ./configs/policy.acme-api.yaml      # optional
    baseline_file: ./configs/baseline.acme-api.yaml  # optional
```

The key is the path developers push to:
`http://gateway:8080/acme/api.git`. Names are limited to at most two
identifier-like segments, so a crafted path cannot escape the quarantine root.

Names that would map to the same quarantine directory are rejected at startup.
Each repo gets one mirror directory named after the repo with every character
outside `A-Za-z0-9_-` replaced by `_`, so `acme/api` and `acme_api` (or
`a.b` and `a_b`) would share one mirror and mix their objects and refs. The
gateway refuses to start and names both repos:

```
repos "acme/api" and "acme_api" would share the mirror directory "acme_api"; rename one
```

Keys must also not end in `.git`: the gateway strips that suffix from the
request path, so such a key could never match a push.

Per-repo `policy_file` and `baseline_file` override the global ones entirely —
they are not merged. A repo with neither uses the global files.

---

## Validation at startup

Everything checkable is validated when the gateway starts, not when someone
pushes:

- the policy file and every per-repo policy parse and are internally
  consistent, including the `secrets:` section (`on_skip`, `max_file_bytes`,
  `skip_globs`)
- every baseline parses, and no entry matches everything
- the deploy key exists and is not group-readable
- a warning (not an error) when `ssh_key_path` is set without `known_hosts_path`
- `admin_listen` differs from `listen`
- repo names are unique once flattened to a mirror directory (`acme/api` and
  `acme_api` collide), and no repo key ends in `.git`
- `upstream.fetch_timeout` is positive and the `limits` values are not
  negative
- `audit.anchor_interval` is not negative
- `dashboard.session_ttl` is positive and `dashboard.origin` is empty or a bare
  `http(s)://host[:port]` origin
- unknown YAML keys are an error, so a typo is caught rather than ignored

A typo in one team's policy file **stops the gateway coming up**, where an
operator sees it immediately, rather than surfacing weeks later as a failed
push for that team alone.

Lapsed baseline entries are logged as warnings at startup — the finding is
about to come back, and somebody has to decide again.

Validate a policy without starting anything:

```sh
gateway policy -check configs/policy.example.yaml
```

---

## See also

- [Policy and baselines](policy.md)
- [Operations](operations.md) — deployment, metrics, backups
- [Scanners](scanners.md)
