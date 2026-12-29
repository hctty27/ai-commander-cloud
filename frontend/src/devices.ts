import { createApp, h, shallowRef } from 'vue'
import DeviceList from './DeviceList.vue'
import type { GroupAction, GroupData } from './device-groups'
import { emptyGroups } from './device-groups'
type Device = { update?: { id: string; version: string }; id: string; device_name: string; device_alias?: string; original_device_name?: string; status: string; release_version?: string; platform?: string; last_connection_event_at_unix_seconds?:number|null }
type VersionInfo = { label: string; status?: string; href?: string; link?: string }
export function mountDevices(translate: (key:string, values?:Record<string,unknown>)=>string, version:(device:Device)=>VersionInfo, perform:(kind:'disconnect'|'revoke'|'update', device:Device)=>Promise<void>, rename:(device:Device, alias:string|null)=>Promise<string|null>, changeGroup:(action:GroupAction)=>Promise<string|null>) {
  const state = shallowRef({ devices: [] as Device[], locale: 'en', groups:emptyGroups(), groupStatus:'disabled' as 'disabled'|'loading'|'ready'|'error' })
  createApp({ setup: () => () => h(DeviceList, { ...state.value, translate, version, perform, rename, changeGroup }) }).mount('#device-rows')
  return { update(devices:Device[], locale:string, groups:GroupData=emptyGroups(), groupStatus:'disabled'|'loading'|'ready'|'error'='disabled') { state.value={ devices, locale,groups,groupStatus } } }
}
