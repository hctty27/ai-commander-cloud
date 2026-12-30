import { createApp, h, shallowRef } from 'vue'
import DeviceList from './DeviceList.vue'
import {emptyGroups, type Groups, type GroupAction} from './device-groups'
type Device = { update_progress?: {id:string;version:string;phase:string}; update?: { id: string; version: string }; id: string; device_name: string; device_alias?: string; original_device_name?: string; status: string; release_version?: string; platform?: string; last_connection_event_at_unix_seconds?:number|null }
type VersionInfo = { label: string; status?: string; href?: string; link?: string }
export function mountDevices(translate: (key:string, values?:Record<string,unknown>)=>string, version:(device:Device)=>VersionInfo, perform:(kind:'disconnect'|'revoke'|'update', device:Device)=>Promise<void|'requested'|'rejected'|'unknown'>, rename:(device:Device, alias:string|null)=>Promise<string|null>, groupAction:(kind:GroupAction,payload:Record<string,unknown>)=>Promise<string|null>) {
  const state = shallowRef({ devices: [] as Device[], locale: 'en', groups:emptyGroups(), grouping:false, groupSession:0 })
  createApp({ setup: () => () => h(DeviceList, { ...state.value, translate, version, perform, rename, groupAction }) }).mount('#device-rows')
  return { update(devices:Device[], locale:string, groups:Groups=emptyGroups(), grouping=false, groupSession=0) { state.value={ devices, locale,groups,grouping,groupSession } } }
}
