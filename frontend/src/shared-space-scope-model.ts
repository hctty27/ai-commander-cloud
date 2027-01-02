/**
 * Pure selection planner. This module is deliberately not an authorization
 * source, and is not imported by a live runtime or dashboard entry point.
 * Native receipts, OAuth and per-instance epoch fencing remain server duties.
 */
export type Directory = {
  ownerId: string
  id: string
  name: string
  parentId: string | null
}
export type Device = {
  ownerId: string
  id: string
  name: string
  groupId: string | null
}
export type Rule = {
  snapshotDeviceIds: readonly string[]
  dynamicDirectoryIds: readonly string[]
  excludedDeviceIds: readonly string[]
}
export type Inventory = {
  ownerId: string
  directories: readonly Directory[]
  devices: readonly Device[]
}
export type PlannedDevice = {
  id: string
  name: string
  path: readonly string[]
}
export type Selection = {
  devices: readonly PlannedDevice[]
  directoryIds: readonly string[]
}
export type Plan = {
  pool: Selection
  member: Selection
  pending: Selection
  confirmedPreview: Selection
}

type Indexed = {
  dirs: Map<string, Directory>
  devices: PlannedDevice[]
}

function index(inventory: Inventory): Indexed {
  const dirs = new Map<string, Directory>()
  for (const row of inventory.directories) {
    if (row.ownerId !== inventory.ownerId) continue
    if (!row.id || dirs.has(row.id)) throw new Error('Ambiguous directory identity')
    dirs.set(row.id, row)
  }
  const paths = new Map<string, string[]>()
  // An orphan or cycle causes the whole selection to fail closed. Never
  // normalize corrupt directory ancestry into root or follow a foreign row.
  function directoryPath(id: string): string[] {
    const cached = paths.get(id)
    if (cached) return cached
    const trace = new Set<string>()
    const reverse: string[] = []
    let cursor: string | null = id
    while (cursor !== null) {
      if (trace.has(cursor)) throw new Error('Directory cycle')
      const row = dirs.get(cursor)
      if (!row) throw new Error('Orphan or foreign directory')
      trace.add(cursor)
      reverse.push(cursor)
      cursor = row.parentId
    }
    reverse.reverse()
    paths.set(id, reverse)
    return reverse
  }
  for (const id of dirs.keys()) directoryPath(id)
  const deviceIds = new Set<string>()
  const devices: PlannedDevice[] = []
  for (const row of inventory.devices) {
    if (row.ownerId !== inventory.ownerId) continue
    if (!row.id || deviceIds.has(row.id)) throw new Error('Ambiguous device identity')
    deviceIds.add(row.id)
    devices.push({
      id: row.id,
      name: row.name,
      path: row.groupId === null ? [] : directoryPath(row.groupId)
    })
  }
  return { dirs, devices }
}

function predicate(rule: Rule): (device: PlannedDevice) => boolean {
  const fixed = new Set(rule.snapshotDeviceIds)
  const dynamic = new Set(rule.dynamicDirectoryIds)
  const excluded = new Set(rule.excludedDeviceIds)
  return (device) =>
    !excluded.has(device.id) &&
    (fixed.has(device.id) || device.path.some((id) => dynamic.has(id)))
}

function projection(devices: PlannedDevice[]): Selection {
  const directoryIds = new Set<string>()
  for (const device of devices) {
    for (const id of device.path) directoryIds.add(id)
  }
  return { devices, directoryIds: [...directoryIds] }
}

/**
 * Snapshot current eligible device identities, not directory names. A
 * member snapshot must already be narrowed by the current owner pool.
 */
export function snapshotDirectory(
  inventory: Inventory,
  directoryId: string,
  pool?: Rule
): readonly string[] {
  const indexed = index(inventory)
  if (!indexed.dirs.has(directoryId)) return []
  const inPool = pool ? predicate(pool) : () => true
  return indexed.devices
    .filter((device) => device.path.includes(directoryId) && inPool(device))
    .map((device) => device.id)
}

/**
 * Render owner's intent preview. The supplied receipt IDs are *only*
 * presentation metadata from an already-authorized read projection:
 * never treat this function's output as a grant, receipt or admission check.
 * A future device appears pending unless explicitly present in that read
 * projection. Actual server runtime must separately validate every instance.
 */
export function planSelection(
  inventory: Inventory,
  pool: Rule,
  member: Rule,
  confirmedPreviewDeviceIds: readonly string[]
): Plan {
  const indexed = index(inventory)
  const poolDevices = indexed.devices.filter(predicate(pool))
  const memberDevices = poolDevices.filter(predicate(member))
  const confirmed = new Set(confirmedPreviewDeviceIds)
  return {
    pool: projection(poolDevices),
    member: projection(memberDevices),
    pending: projection(memberDevices.filter((device) => !confirmed.has(device.id))),
    confirmedPreview: projection(memberDevices.filter((device) => confirmed.has(device.id)))
  }
}
