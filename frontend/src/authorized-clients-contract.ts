export type GrantFamily = {
  id: string
  redirect_uri: string
  expires_at: number
  alias?: string | null
}
export type AuthorizedClient = {
  client_id: string
  client_name_unverified: string
  active_redirect_uris: string[]
  authorized_at: number | null
  expires_at: number | null
  grant_families: GrantFamily[]
  grant_family_count: number
  grant_families_previous: string | null
  grant_families_next: string | null
}
const validFamilyCursor = (x: unknown): x is string =>
  typeof x === 'string' && /^[A-Za-z0-9+/]{43}=$/.test(x)
const validClientCursor = (x: unknown): x is string =>
  typeof x === 'string' && x.length > 0 && x.length <= 2048 && !/\p{Cc}/u.test(x)
const cursor = (value: unknown, valid: (x: unknown) => boolean): string | null => {
  if (value === undefined || value === null) return null
  if (!valid(value)) throw new Error('Invalid page cursor')
  return value as string
}
export function readAuthorizedClients(value: unknown): AuthorizedClient[] {
  const data = value as Record<string, unknown> | null
  if (!data || !Array.isArray(data.clients)) throw new Error('Invalid client list')
  const seen = new Set<string>()
  return data.clients.map((candidate: unknown) => {
    const row = candidate as Record<string, unknown> | null
    if (
      !row ||
      typeof row.client_id !== 'string' ||
      !row.client_id ||
      seen.has(row.client_id) ||
      typeof row.client_name_unverified !== 'string' ||
      !Array.isArray(row.active_redirect_uris) ||
      !row.active_redirect_uris.every((x) => typeof x === 'string') ||
      !(
        row.authorized_at === null ||
        (typeof row.authorized_at === 'number' &&
          Number.isSafeInteger(row.authorized_at) &&
          row.authorized_at >= 0 &&
          row.authorized_at <= 8640000000000)
      )
    )
      throw new Error('Invalid client row')
    const validTime = (x: unknown): x is number =>
      typeof x === 'number' && Number.isSafeInteger(x) && x >= 0 && x <= 8640000000000
    const rawFamilies = row.grant_families ?? []
    if (
      !Array.isArray(rawFamilies) ||
      !(row.expires_at === undefined || row.expires_at === null || validTime(row.expires_at))
    )
      throw new Error('Invalid authorization expiry')
    const ids = new Set<string>()
    const families: GrantFamily[] = rawFamilies.map((item) => {
      if (
        !item ||
        typeof item.id !== 'string' ||
        !/^[A-Za-z0-9+/]{43}=$/.test(item.id) ||
        ids.has(item.id) ||
        typeof item.redirect_uri !== 'string' ||
        !(row.active_redirect_uris as string[]).includes(item.redirect_uri) ||
        !validTime(item.expires_at)
      )
        throw new Error('Invalid authorization family')
      ids.add(item.id)
      if (
        item.alias !== undefined &&
        item.alias !== null &&
        (typeof item.alias !== 'string' ||
          !item.alias.trim() ||
          Array.from(item.alias).length > 80 ||
          /\p{Cc}/u.test(item.alias))
      )
        throw new Error('Invalid client alias')
      return {
        id: item.id,
        redirect_uri: item.redirect_uri,
        expires_at: item.expires_at,
        alias: item.alias
      }
    })
    const loadedExpiry = families.length ? Math.max(...families.map((f) => f.expires_at)) : null
    const count = row.grant_family_count ?? families.length
    if (typeof count !== 'number' || !Number.isSafeInteger(count) || count < families.length)
      throw new Error('Invalid authorization count')
    const previous = cursor(row.grant_families_previous, validFamilyCursor),
      next = cursor(row.grant_families_next, validFamilyCursor)
    const expiry = (row.expires_at ?? null) as number | null
    if (count === families.length) {
      if (expiry !== loadedExpiry || previous || next)
        throw new Error('Invalid authorization expiry')
    } else if (
      expiry === null ||
      !validTime(expiry) ||
      (loadedExpiry !== null && expiry < loadedExpiry) ||
      (!previous && !next)
    )
      throw new Error('Invalid partial authorization page')
    seen.add(row.client_id)
    return {
      client_id: row.client_id,
      client_name_unverified: row.client_name_unverified,
      active_redirect_uris: row.active_redirect_uris as string[],
      authorized_at: row.authorized_at as number | null,
      expires_at: expiry,
      grant_families: families,
      grant_family_count: count,
      grant_families_previous: previous,
      grant_families_next: next
    }
  })
}

export function readAuthorizedClientPage(value: unknown) {
  const data = value as Record<string, unknown>
  return {
    rows: readAuthorizedClients(value),
    previous: cursor(data.previous_client, validClientCursor),
    next: cursor(data.next_client, validClientCursor)
  }
}
