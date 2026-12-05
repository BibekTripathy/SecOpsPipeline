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

## Security notes

- The access token is submitted once to `POST /api/session` from an
  uncontrolled input that is cleared immediately; it is never stored.
- The CSRF token lives in React state only and is re-fetched with
  `GET /api/session` on load; it is sent as `X-CSRF-Token` on POST/DELETE.
- Nothing is written to `localStorage`, `sessionStorage`, IndexedDB or cookies.
