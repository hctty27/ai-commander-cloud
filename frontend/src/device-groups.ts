export type Group = { id: string; name: string }
export type Groups = { groups: Group[]; memberships: { device_id: string; group_id: string }[] }
export type GroupAction = 'create' | 'rename' | 'delete' | 'assign'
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
      uuid(r.id) && r.name === payload.name && (action !== 'rename' || r.id === payload.group_id)
    )
  return action === 'delete' ? r.deleted === true : r.assigned === true
}
