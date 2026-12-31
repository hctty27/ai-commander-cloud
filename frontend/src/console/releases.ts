export function parseReleaseTag(raw) {
  if (typeof raw !== 'string' || raw.length > 64) return null
  const m =
    /^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$/.exec(
      raw
    )
  if (!m || m[0] !== raw) return null
  const pre = m[4] ? m[4].split('.') : []
  if (pre.some((x) => /^0[0-9]+$/.test(x))) return null
  return {
    core: m.slice(1, 4),
    pre,
    channel: pre.length ? (pre[0] === 'preview' ? 'Preview' : 'Pre-release') : 'Stable'
  }
}
function compareNumber(a, b) {
  return a.length !== b.length ? (a.length < b.length ? -1 : 1) : a === b ? 0 : a < b ? -1 : 1
}
export function compareReleaseTags(a, b) {
  for (let i = 0; i < 3; i++) {
    const d = compareNumber(a.core[i], b.core[i])
    if (d) return d
  }
  if (!a.pre.length || !b.pre.length)
    return a.pre.length === b.pre.length ? 0 : a.pre.length ? -1 : 1
  for (let i = 0; i < Math.min(a.pre.length, b.pre.length); i++) {
    const x = a.pre[i],
      y = b.pre[i],
      xn = /^[0-9]+$/.test(x),
      yn = /^[0-9]+$/.test(y)
    if (x === y) continue
    if (xn && yn) return compareNumber(x, y)
    if (xn !== yn) return xn ? -1 : 1
    return x < y ? -1 : 1
  }
  return a.pre.length === b.pre.length ? 0 : a.pre.length < b.pre.length ? -1 : 1
}

Object.assign(globalThis, { parseReleaseTag, compareReleaseTags })
