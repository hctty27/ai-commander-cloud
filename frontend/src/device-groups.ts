export type DeviceGroup = { id:string; name:string }
export type GroupMembership = { device_id:string; group_id:string }
export type GroupData = { groups:DeviceGroup[]; memberships:GroupMembership[] }
export type GroupAction =
  | { kind:'create'; name:string }
  | { kind:'rename'; group_id:string; name:string }
  | { kind:'delete'; group_id:string }
  | { kind:'move'; device_id:string; group_id:string|null }
export const emptyGroups = ():GroupData => ({groups:[],memberships:[]})
const id = (value:unknown):value is string => typeof value==='string'&&/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(value)
export function readGroups(value:unknown):GroupData {
  if(!value||typeof value!=='object')throw Error('invalid groups')
  const input=value as Record<string,unknown>
  if(!Array.isArray(input.groups)||!Array.isArray(input.memberships))throw Error('invalid groups')
  const ids=new Set<string>(),devices=new Set<string>()
  const groups=input.groups.map(row=>{
    if(!row||!id(row.id)||typeof row.name!=='string'||!row.name.trim()||[...row.name].length>64||ids.has(row.id))throw Error('invalid group')
    ids.add(row.id);return {id:row.id as string,name:row.name as string}
  })
  const memberships=input.memberships.map(row=>{
    if(!row||!id(row.device_id)||!id(row.group_id)||!ids.has(row.group_id)||devices.has(row.device_id))throw Error('invalid membership')
    devices.add(row.device_id);return {device_id:row.device_id as string,group_id:row.group_id as string}
  })
  return {groups,memberships}
}
