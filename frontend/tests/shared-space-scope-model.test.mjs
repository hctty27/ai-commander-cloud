import assert from 'node:assert/strict'
import { test } from 'node:test'
import { planSelection, snapshotDirectory } from '../src/shared-space-scope-model.ts'

const groups = [
  { ownerId: 'owner', id: 'root-folder', name: '研发', parentId: null },
  { ownerId: 'owner', id: 'south', name: '华南', parentId: 'root-folder' },
  { ownerId: 'owner', id: 'office', name: '办公', parentId: null },
  { ownerId: 'owner', id: 'empty', name: '空目录', parentId: 'office' },
  { ownerId: 'other', id: 'foreign', name: '私密目录', parentId: null }
]
const devices = [
  { ownerId: 'owner', id: 'root-device', name: '主机', groupId: null },
  { ownerId: 'owner', id: 'rd1', name: '中台 01', groupId: 'root-folder' },
  { ownerId: 'owner', id: 'rd2', name: '中台 02', groupId: 'south' },
  { ownerId: 'owner', id: 'win', name: '工作电脑', groupId: 'office' },
  { ownerId: 'other', id: 'foreign-device', name: '隐私设备', groupId: 'foreign' }
]
const inventory = { ownerId: 'owner', directories: groups, devices }
const rule = (snapshotDeviceIds = [], dynamicDirectoryIds = [], excludedDeviceIds = []) => ({
  snapshotDeviceIds,
  dynamicDirectoryIds,
  excludedDeviceIds
})
const ids = (selection) => selection.devices.map((device) => device.id).sort()

test('a member is a strict intersection and exclusion always wins', () => {
  const p = planSelection(
    inventory,
    rule(['root-device'], ['root-folder'], ['rd2']),
    rule(['root-device', 'win', 'foreign-device'], ['root-folder', 'foreign'], ['root-device']),
    ['rd1', 'rd2', 'win', 'foreign-device']
  )
  assert.deepEqual(ids(p.pool), ['rd1', 'root-device'])
  assert.deepEqual(ids(p.member), ['rd1'])
  assert.deepEqual(ids(p.confirmedPreview), ['rd1'])
  assert.deepEqual(p.confirmedPreview.directoryIds, ['root-folder'])
})

test('snapshot respects pool at selection time and not future hierarchy', () => {
  assert.deepEqual(snapshotDirectory(inventory, 'root-folder').sort(), ['rd1', 'rd2'])
  assert.deepEqual(snapshotDirectory(inventory, 'root-folder', rule(['rd1'])), ['rd1'])
  assert.deepEqual(snapshotDirectory(inventory, 'foreign'), [])
  const future = {
    ...inventory,
    directories: [
      ...groups,
      { ownerId: 'owner', id: 'new-dir', name: '新目录', parentId: 'south' }
    ],
    devices: [...devices, { ownerId: 'owner', id: 'new', name: '未来设备', groupId: 'new-dir' }]
  }
  const pool = rule([], ['root-folder'])
  const snap = rule(snapshotDirectory(inventory, 'root-folder', pool))
  const dynamic = rule([], ['root-folder'])
  assert.deepEqual(ids(planSelection(future, pool, snap, ['rd1', 'rd2']).member), ['rd1', 'rd2'])
  const actual = planSelection(future, pool, dynamic, ['rd1', 'rd2'])
  assert.deepEqual(ids(actual.member), ['new', 'rd1', 'rd2'])
  assert.deepEqual(ids(actual.pending), ['new'])
  assert.deepEqual(actual.pending.directoryIds, ['root-folder', 'south', 'new-dir'])
  assert.deepEqual(ids(actual.confirmedPreview), ['rd1', 'rd2'])
  assert.deepEqual(actual.confirmedPreview.directoryIds, ['root-folder', 'south'])
})

test('directory moves use stable identity; snapshot device does not move with rule', () => {
  const moved = {
    ...inventory,
    directories: groups.map((g) => (g.id === 'south' ? { ...g, parentId: 'office' } : g))
  }
  const dynamicPool = rule([], ['root-folder'])
  const member = rule(['rd2'], ['root-folder'])
  assert.deepEqual(ids(planSelection(moved, dynamicPool, member, []).member), ['rd1'])
  const snapshotPool = rule(snapshotDirectory(inventory, 'root-folder'))
  assert.deepEqual(ids(planSelection(moved, snapshotPool, member, []).member), ['rd1', 'rd2'])
  assert.deepEqual(planSelection(moved, snapshotPool, member, []).member.devices[1].path, [
    'office',
    'south'
  ])
})

test('deleted directory rule never selects a reused name; deleted device disappears', () => {
  const changed = {
    ...inventory,
    directories: [
      ...groups.filter((g) => g.id !== 'south'),
      { ownerId: 'owner', id: 'other-south', name: '华南', parentId: 'root-folder' }
    ],
    devices: devices
      .filter((d) => d.id !== 'rd2')
      .concat({ ownerId: 'owner', id: 'replacement', name: 'new', groupId: 'other-south' })
  }
  assert.deepEqual(ids(planSelection(changed, rule([], ['south']), rule([], ['root-folder']), []).member), [])
  assert.deepEqual(ids(planSelection(changed, rule(['rd2']), rule(['rd2']), []).member), [])
  assert.deepEqual(ids(planSelection(changed, rule([], ['root-folder']), rule([], ['south']), []).member), [])
})

test('only necessary ancestor directories; no empty siblings or other owner metadata', () => {
  const p = planSelection(inventory, rule([], ['root-folder', 'office', 'foreign']), rule(['rd2']), ['rd2'])
  assert.deepEqual(ids(p.confirmedPreview), ['rd2'])
  assert.deepEqual(p.confirmedPreview.directoryIds, ['root-folder', 'south'])
  assert.deepEqual(planSelection(inventory, rule(['root-device']), rule(['root-device']), []).member.directoryIds, [])
})

test('orphan, foreign parent, cycles and duplicate IDs fail closed', () => {
  const check = (dirs, rows = devices) =>
    assert.throws(() => planSelection({ ...inventory, directories: dirs, devices: rows }, rule([], ['root-folder']), rule(['rd1']), []))
  check(groups.map((g) => (g.id === 'south' ? { ...g, parentId: 'missing' } : g)))
  check(groups.map((g) => (g.id === 'south' ? { ...g, parentId: 'foreign' } : g)))
  check(groups.map((g) => (g.id === 'root-folder' ? { ...g, parentId: 'south' } : g)))
  check([...groups, { ...groups[0] }])
  check(groups, [...devices, { ...devices[0] }])
  check(groups, devices.map((d) => (d.id === 'rd1' ? { ...d, groupId: 'foreign' } : d)))
})
