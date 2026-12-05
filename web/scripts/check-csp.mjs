// Fails the build if anything in dist/ would violate the gateway's CSP:
//   default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self';
//   connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'
// No dependencies; run automatically as the npm "postbuild" step.
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join, extname, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'

const dist = join(dirname(fileURLToPath(import.meta.url)), '..', 'dist')
const problems = []
const DATA_URL = /\bdata:(?:[a-z0-9.+-]+\/[a-z0-9.+*-]+(?:;[^,"')\s]*)?|;base64|),/i

function walk(dir) {
  return readdirSync(dir).flatMap((n) => {
    const p = join(dir, n)
    return statSync(p).isDirectory() ? walk(p) : [p]
  })
}

const textExt = new Set(['.html', '.htm', '.js', '.mjs', '.css', '.svg', '.json'])
const files = walk(dist)
if (!files.some((f) => f.endsWith('index.html'))) problems.push('dist/index.html missing')

for (const f of files) {
  const rel = f.slice(dist.length + 1)
  const ext = extname(f).toLowerCase()
  if (!textExt.has(ext)) continue
  const src = readFileSync(f, 'utf8')

  // A data URL is data:[<type>/<subtype>][;param]*,  (object literals like
  // `{data:null,...}` in minified JS must not match).
  const m = src.match(DATA_URL)
  if (m) problems.push(`${rel}: data: URL (${m[0]})`)
  if (ext === '.html' || ext === '.htm' || ext === '.svg') {
    for (const m of src.matchAll(/<script\b([^>]*)>/gi)) {
      if (!/\bsrc\s*=/.test(m[1])) problems.push(`${rel}: inline <script> without src`)
    }
    for (const m of src.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script>/gi)) {
      if (m[1].trim() !== '') problems.push(`${rel}: <script> with inline body`)
    }
    if (/<style\b/i.test(src)) problems.push(`${rel}: <style> element`)
    if (/\sstyle\s*=/i.test(src)) problems.push(`${rel}: style= attribute`)
    if (/\son[a-z]+\s*=\s*["']/i.test(src)) problems.push(`${rel}: inline event handler attribute`)
  }
}

if (problems.length) {
  console.error('check-csp: FAILED')
  for (const p of problems) console.error('  - ' + p)
  process.exit(1)
}
console.log(`check-csp: ok (${files.length} files in dist/)`)
