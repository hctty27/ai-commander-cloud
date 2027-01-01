import type { Snapshot, Device, Client } from './types'
import type { AuthorizedClient } from '../authorized-clients-contract'

export const uuid = (x: unknown): x is string =>
  typeof x === 'string' && /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(x)
export const validId = (x: unknown): x is string =>
  typeof x === 'string' && x.length > 0 && x.length <= 2048 && !/\p{Cc}/u.test(x)
export const versionOffer = (x: unknown): x is string =>
  typeof x === 'string' && /^v\d{1,10}\.\d{1,10}\.\d{1,10}$/.test(x)
export const platform = (x: unknown): Device['platform'] =>
  x === 'linux' || x === 'windows' ? x : 'unknown'
export const emptySnapshot = (): Snapshot => ({
  devices: [],
  groups: [],
  spaces: [],
  clients: [],
  usage: {
    used: 0,
    limit: null,
    remaining: null,
    reserved: 0,
    reset: '',
    start: '',
    history: [],
    membership: null
  },
  account: { email: '', provider: null, googleLink: 'unavailable', verified: false },
  signedIn: false
})

const configured = document.documentElement.dataset.releaseOrigin
const releaseOrigin =
  typeof configured === 'string' && /^https:\/\/[a-z0-9.-]+(?::[1-9][0-9]{0,4})?$/.test(configured)
    ? configured
    : 'https://ai-commander.hcsi.cc'
const repoRaw = document.documentElement.dataset.releaseRepository
export const repository =
  typeof repoRaw === 'string' && /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(repoRaw)
    ? repoRaw
    : 'hctty27/ai-commander'
export const legacyCommands = Object.freeze({
  linux: 'curl -fsSL ' + releaseOrigin + '/install/linux.sh | sh',
  windows: 'irm ' + releaseOrigin + '/install/windows.ps1 | iex'
})

const dateIso = (n: number) => new Date(n * 1000).toISOString()
export function readUsage(value: any) {
  if (
    !value ||
    !Number.isSafeInteger(value.used) ||
    value.used < 0 ||
    !Number.isSafeInteger(value.reserved) ||
    value.reserved < 0 ||
    !Number.isSafeInteger(value.period_start) ||
    !Number.isSafeInteger(value.resets_at) ||
    value.resets_at <= value.period_start
  )
    return null
  if (
    value.limit !== null &&
    (!Number.isSafeInteger(value.limit) ||
      value.limit <= 0 ||
      !Number.isSafeInteger(value.remaining) ||
      value.remaining < 0)
  )
    return null
  if (value.limit === null && value.remaining !== null) return null
  const history: { start: string; used: number }[] = []
  if (value.history !== undefined) {
    if (!Array.isArray(value.history) || value.history.length > 6) return null
    for (const h of value.history) {
      if (
        !h ||
        !Number.isSafeInteger(h.period_start) ||
        h.period_start < 0 ||
        !Number.isSafeInteger(h.used) ||
        h.used < 0
      )
        return null
      history.push({ start: dateIso(h.period_start), used: h.used })
    }
  }
  let membership: Snapshot['usage']['membership'] = null
  const m = value.membership
  if (m !== undefined && m?.active !== false) {
    if (
      !m ||
      !['free', 'pro'].includes(m.effective_plan) ||
      !Number.isSafeInteger(m.free_monthly_limit) ||
      m.free_monthly_limit <= 0 ||
      (m.expires_at !== null && (!Number.isSafeInteger(m.expires_at) || m.expires_at <= 0)) ||
      (m.pro_price_display !== null && typeof m.pro_price_display !== 'string')
    )
      return null
    membership = {
      effectivePlan: m.effective_plan,
      expires: m.expires_at !== null ? dateIso(m.expires_at) : null,
      freeLimit: m.free_monthly_limit,
      price: m.pro_price_display
    }
  }
  return {
    membership,
    used: value.used,
    limit: value.limit,
    remaining: value.remaining,
    reserved: value.reserved,
    start: dateIso(value.period_start),
    reset: dateIso(value.resets_at),
    history
  }
}
export function clientView(r: AuthorizedClient): Client {
  return {
    id: r.client_id,
    name: r.client_name_unverified,
    families: r.grant_families.map((f) => ({
      id: f.id,
      expires: dateIso(f.expires_at),
      expiresAt: f.expires_at,
      alias: f.alias
    })),
    familyCount: r.grant_family_count,
    previous: r.grant_families_previous,
    next: r.grant_families_next
  }
}
export function isSpace(
  value: any
): value is { id: string; name: string; role: 'owner' | 'member' } {
  return (
    value &&
    uuid(value.id) &&
    typeof value.name === 'string' &&
    ['owner', 'member'].includes(value.role)
  )
}
