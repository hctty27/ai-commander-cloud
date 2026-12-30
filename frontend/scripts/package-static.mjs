// Produce a deterministic, same-origin Web artifact without modifying the
// embedded dashboard. It can be deployed independently once the backend
// implements the dashboard-config.js contract. No credentials are packaged.
import { createHash } from 'node:crypto'
import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs'
import { dirname, extname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const here = dirname(fileURLToPath(import.meta.url))
export const CSP = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
const configPath = '/assets/dashboard-config.js'
const assets = [
  ['commander-icon.svg', 'assets/ai-commander.svg', 'image/svg+xml'],
  ['theme-init.js', 'web/theme-init.js', 'text/javascript; charset=utf-8'],
  ['dashboard.css', 'web/dashboard.css', 'text/css; charset=utf-8'],
  ['dashboard.js', 'web/dashboard.js', 'text/javascript; charset=utf-8']
]
function sha(bytes, encoding = 'hex') {
  return createHash('sha256').update(bytes).digest(encoding)
}

export function packageStatic(destination, root = resolve(here, '../..')) {
  const dir = resolve(destination)
  if (existsSync(dir) && readdirSync(dir).length !== 0) {
    throw Error('Destination must be empty; existing releases are never overwritten.')
  }
  const version = readFileSync(resolve(root, 'frontend/web.version'), 'utf8').trim()
  if (!/^v\d+\.\d+\.\d+$/.test(version)) throw Error('Invalid Web version')
  let html = readFileSync(resolve(root, 'web/index.html'), 'utf8')
  const manifest = { format: 1, version, api_contract: 1, same_origin_config: configPath, assets: [] }
  const assetBytes = new Map()
  for (const [name, source, type] of assets) {
    const raw = readFileSync(resolve(root, source))
    const hash = sha(raw)
    const ext = extname(name)
    const file = name.slice(0, -ext.length) + '.' + hash + ext
    const path = '/assets/' + file
    const original = '"/assets/' + name + '"'
    if (html.split(original).length !== 2) throw Error('Unexpected HTML reference: ' + original)
    // Include SRI for the executable and stylesheet resources. All four
    // asset paths contain a full digest, never a mutable "latest" alias.
    const integrity = ext === '.js' || ext === '.css'
      ? ' integrity="sha256-' + sha(raw, 'base64') + '"'
      : ''
    html = html.replace(original, '"' + path + '"' + integrity)
    assetBytes.set(file, raw)
    manifest.assets.push({ path, sha256: hash, size: raw.length, content_type: type })
  }
  const theme = manifest.assets.find(a => a.path.startsWith('/assets/theme-init.'))
  const before = '<script src="' + theme.path + '"'
  if (html.split(before).length !== 2) throw Error('Theme script not present exactly once')
  html = html.replace(before, '<script src="' + configPath + '"></script>\n  ' + before)
  const index = Buffer.from(html, 'utf8')
  manifest.index = { path: '/index.html', sha256: sha(index), size: index.length }
  // Exact-path cache rules: no wildcard may cache account/session or the
  // backend-supplied regional/configuration script.
  const common = '  X-Content-Type-Options: nosniff\n  Content-Security-Policy: ' + CSP
  const headers = ['/', '/index.html'].map(path => path + '\n  Cache-Control: no-store\n' + common)
  for (const asset of manifest.assets) headers.push(asset.path + '\n  Cache-Control: public, max-age=31536000, immutable\n' + common)
  mkdirSync(resolve(dir, 'assets'), { recursive: true })
  for (const [file, raw] of assetBytes) writeFileSync(resolve(dir, 'assets', file), raw, { flag: 'wx' })
  writeFileSync(resolve(dir, 'index.html'), index, { flag: 'wx' })
  writeFileSync(resolve(dir, 'manifest.json'), JSON.stringify(manifest, null, 2) + '\n', { flag: 'wx' })
  writeFileSync(resolve(dir, '_headers'), headers.join('\n\n') + '\n', { flag: 'wx' })
  return manifest
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  if (process.argv.length !== 3) throw Error('Usage: node scripts/package-static.mjs OUTPUT_DIRECTORY')
  const result = packageStatic(process.argv[2])
  console.log('Packaged Web ' + result.version + ' (' + result.assets.length + ' immutable assets)')
}
