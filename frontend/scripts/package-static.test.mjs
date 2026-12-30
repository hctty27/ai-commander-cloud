import test from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdtempSync, readFileSync, rmSync, readdirSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { resolve } from 'node:path'
import { packageStatic, CSP } from './package-static.mjs'

const digest = bytes => createHash('sha256').update(bytes).digest('hex')
test('deterministic independent Web artifact, same origin and immutable assets', () => {
  const a = mkdtempSync(resolve(tmpdir(), 'aic-web-test-'))
  const b = mkdtempSync(resolve(tmpdir(), 'aic-web-test-'))
  try {
    const m = packageStatic(a)
    assert.deepEqual(m, packageStatic(b))
    assert.equal(m.api_contract, 1)
    for (const name of ['index.html', 'manifest.json', '_headers']) {
      assert.deepEqual(readFileSync(resolve(a, name)), readFileSync(resolve(b, name)))
    }
    assert.equal(readdirSync(resolve(a, 'assets')).length, 4)
    const html = readFileSync(resolve(a, 'index.html'), 'utf8')
    assert.equal(digest(Buffer.from(html)), m.index.sha256)
    const headers = readFileSync(resolve(a, '_headers'), 'utf8')
    assert.ok(headers.includes(CSP))
    assert.ok(headers.includes('/\n  Cache-Control: no-store'))
    assert.ok(!headers.includes('/assets/*'))
    assert.ok(!headers.includes('/assets/dashboard-config.js'))
    assert.ok(!headers.includes('/admin/session'))
    assert.ok(!headers.includes('/mcp'))
    assert.ok(html.indexOf(m.same_origin_config) < html.indexOf('/assets/theme-init.'))
    assert.ok(html.indexOf('/assets/theme-init.') < html.indexOf('/assets/dashboard.'))
    for (const asset of m.assets) {
      const raw = readFileSync(resolve(a, asset.path.slice(1)))
      assert.equal(digest(raw), asset.sha256)
      assert.equal(raw.length, asset.size)
      assert.ok(asset.path.includes('.' + asset.sha256 + '.'))
      assert.ok(html.includes('"' + asset.path + '"'))
      if (!asset.path.endsWith('.svg')) {
        const integrity = createHash('sha256').update(raw).digest('base64')
        assert.ok(html.includes('"' + asset.path + '" integrity="sha256-' + integrity + '"'))
      }
      assert.ok(headers.includes(asset.path + '\n  Cache-Control: public, max-age=31536000, immutable'))
    }
    assert.throws(() => packageStatic(a), /existing releases are never overwritten/)
  } finally {
    rmSync(a, { recursive: true, force: true })
    rmSync(b, { recursive: true, force: true })
  }
})
