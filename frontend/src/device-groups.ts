export type Group = { id: string; name: string; parent_id?: string | null }
export type Groups = {
  groups: Group[]
  memberships: { device_id: string; group_id: string }[]
  tree_enabled?: boolean
}
export type GroupAction = 'create' | 'rename' | 'delete' | 'assign' | 'move'
export const emptyGroups = (): Groups => ({ groups: [], memberships: [] })
const uuid = (value: unknown): value is string =>
  typeof value === 'string' && /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(value)
export function readDeviceGroups(raw: unknown): Groups {
  if (!raw || typeof raw !== 'object') throw new Error('Invalid device groups')
  const data = raw as Groups
  if (!Array.isArray(data.groups) || !Array.isArray(data.memberships))
    throw new Error('Invalid device groups')
  const ids = new Set<string>(),
    devices = new Set<string>()
  for (const g of data.groups) {
    if (
      !g ||
      !uuid(g.id) ||
      typeof g.name !== 'string' ||
      !g.name.trim() ||
      [...g.name].length > 64 ||
      ids.has(g.id)
    )
      throw new Error('Invalid group')
    ids.add(g.id)
  }
  for (const g of data.groups) {
    if (g.parent_id != null && (!uuid(g.parent_id) || !ids.has(g.parent_id)))
      throw new Error('Invalid parent')
    if (!groupPath(data.groups, g.id).length) throw new Error('Invalid group ancestry')
  }
  for (const m of data.memberships) {
    if (!m || !uuid(m.device_id) || !ids.has(m.group_id) || devices.has(m.device_id))
      throw new Error('Invalid membership')
    devices.add(m.device_id)
  }
  return data
}
export function validGroupReceipt(
  action: GroupAction,
  payload: Record<string, unknown>,
  result: unknown
): boolean {
  if (!result || typeof result !== 'object') return false
  const r = result as Record<string, unknown>
  if (action === 'create' || action === 'rename')
    return (
      uuid(r.id) &&
      r.name === payload.name &&
      (action !== 'rename' || r.id === payload.group_id) &&
      (action !== 'create' || payload.parent_id === undefined || r.parent_id === payload.parent_id)
    )
  if (action === 'move') return r.id === payload.group_id && r.parent_id === payload.parent_id
  return action === 'delete' ? r.deleted === true : r.assigned === true
}

export function groupPath(groups: Group[], id: string): Group[] {
  const byId = new Map(groups.map((g) => [g.id, g]))
  const seen = new Set<string>()
  const out: Group[] = []
  let cursor: string | null | undefined = id
  while (cursor) {
    if (seen.has(cursor)) return []
    seen.add(cursor)
    const g = byId.get(cursor)
    if (!g) return []
    out.unshift(g)
    cursor = g.parent_id
  }
  return out
}
export function groupLabel(groups: Group[], id: string): string {
  return groupPath(groups, id)
    .map((g) => g.name)
    .join(' / ')
}
export type TreeRow<D> =
  | { kind: 'group'; group: Group; depth: number; count: number }
  | { kind: 'device'; device: D; depth: number }
export function deviceTree<D extends { group: string | null }>(
  groups: Group[],
  devices: D[],
  collapsed: Set<string>,
  filtered: boolean
): TreeRow<D>[] {
  const rows: TreeRow<D>[] = []
  const counts = new Map<string, number>()
  for (const device of devices)
    if (device.group)
      for (const g of groupPath(groups, device.group)) counts.set(g.id, (counts.get(g.id) || 0) + 1)
  function visit(parent: string | null, depth: number) {
    for (const g of groups.filter((g) => (g.parent_id || null) === parent)) {
      const count = counts.get(g.id) || 0
      if (filtered && !count) continue
      rows.push({ kind: 'group', group: g, depth, count })
      if (filtered || !collapsed.has(g.id)) visit(g.id, depth + 1)
    }
    for (const device of devices.filter((d) => d.group === parent))
      rows.push({ kind: 'device', device, depth })
  }
  visit(null, 0)
  return rows
}
