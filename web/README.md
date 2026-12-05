# Reviewer dashboard (web/)

React + React Router + Tailwind CSS single-page app, built with Vite and
TypeScript. The gateway serves the build from its admin listener at
`/dashboard/` and talks to the JSON API under `/api/`.

## Develop

Use the Node version in `../.nvmrc` (enforced via `engines` and
`engine-strict`).

```sh
cd web
npm ci            # exact versions from package-lock.json
npm run dev       # Vite dev server; proxies /api to 127.0.0.1:8081
npm run build     # type-check, build into dist/, then check the CSP rules
```

Dependencies are pinned to exact versions. Runtime deps are only `react`,
`react-dom` and `react-router`; keep it that way.

## Why `dist/` is committed

`web/embed.go` embeds `dist/` into the gateway binary, so `go build` needs no
Node toolchain. The build is deterministic (content-hashed file names, no
timestamps), so CI rebuilds and runs `git diff --exit-code web/dist`: a source
change without a refreshed `dist/` fails. Refresh it with `make web` and commit
the result. `make web-check` does the same check locally.

## CSP rules

The gateway sends:

```
default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self';
connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'
```

So, in `src/` and the build output:

- no inline `<script>` or `<style>`, no `style=` attributes, no React
  `style={...}` props (use Tailwind classes);
- no `data:` URLs (`build.assetsInlineLimit: 0`), no external fonts or CDNs;
- no `eval`, no `dangerouslySetInnerHTML`; API strings render as text only.

`scripts/check-csp.mjs` runs after every build and fails it on any inline
script, `<style>`, HTML `style=` attribute or `data:` URL in `dist/`.

## Browser DOM redaction test

`scripts/dom-redaction.mjs` drives the real dashboard in headless Chromium
(Playwright, a devDependency: never bundled into `dist/`, and `npm ci` does not
download a browser). It is run by the Go test `TestDashboardDOMRedaction`
(`test/e2e/dashboard_dom_test.go`), which starts the real `gateway serve`, holds
two pushes containing secrets and hands the script the forbidden strings. On
every page it checks the HTML, `innerText`, every network response and the
console for a forbidden string, that the CSP is sent and never violated, and
that the token is in no storage. Run it from the repo root:

```
cd web && npm ci && npx playwright install --with-deps chromium && cd ..
make dom-test        # = DASHBOARD_DOM_TEST=1 go test -race -count=1 -run TestDashboardDOMRedaction ./test/e2e/
```

Without node or `web/node_modules/playwright` the test skips; with
`DASHBOARD_DOM_TEST=1` (CI, `make dom-test`) it fails instead. If Playwright's
own Chromium is not installed, set `PW_CHROMIUM_PATH` to a Chromium binary.
A failure names the page and the forbidden string's index, never the secret.

## Security notes

- The access token is submitted once to `POST /api/session` from an
  uncontrolled input that is cleared immediately; it is never stored.
- The CSRF token lives in React state only and is re-fetched with
  `GET /api/session` on load; it is sent as `X-CSRF-Token` on POST/DELETE.
- Nothing is written to `localStorage`, `sessionStorage`, IndexedDB or cookies.
