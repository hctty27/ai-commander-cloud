<script setup lang="ts">
import { computed, nextTick, onUnmounted, reactive, ref, shallowRef, watch } from 'vue'
import type {Group,Groups,GroupAction} from './device-groups'
import { AlertDialogRoot, AlertDialogPortal, AlertDialogOverlay, AlertDialogContent, AlertDialogTitle, AlertDialogDescription, AlertDialogCancel } from 'reka-ui'
import PlatformIcon from './PlatformIcon.vue'
type Device = { update_progress?: {id:string;version:string;phase:string}; update?: { id: string; version: string }; id: string; device_name: string; device_alias?: string; original_device_name?: string; status: string; reconnecting?: boolean; release_version?: string; manual_update_version?: string; platform?: string; last_connection_event_at_unix_seconds?:number|null }
type VersionInfo = { label: string; status?: string; href?: string; link?: string }
type Translate = (key: string, values?: Record<string, unknown>) => string
const props = defineProps<{
  devices: Device[]
  locale: string
  translate: Translate
  version: (device: Device) => VersionInfo
  perform: (kind: 'disconnect' | 'revoke' | 'update', device: Device) => Promise<void|'requested'|'rejected'|'unknown'>
  rename: (device: Device, alias: string | null) => Promise<string | null>
  groups: Groups
  grouping: boolean
  groupSession: number
  groupAction: (kind:GroupAction,payload:Record<string,unknown>)=>Promise<string|null>
}>()
const pending = reactive(new Set<string>())
type UpdatePhase='requesting'|'waiting'|'unknown'|'success'|'busy'|'rejected'
const updates=reactive(new Map<string,{version:string;phase:UpdatePhase;server?:boolean}>())
const timers=new Map<string,ReturnType<typeof setTimeout>>()
function clearUpdate(id:string){clearTimeout(timers.get(id));timers.delete(id);updates.delete(id)}
function clearUpdates(){for(const id of [...updates.keys()])clearUpdate(id);pending.clear()}
onUnmounted(clearUpdates)
function updating(id:string){const phase=updates.get(id)?.phase;return phase==='requesting'||phase==='waiting'}
function checkUpdates(){
 // Authoritative progress survives reloads, navigation and device reconnect.
 const phases:Record<string,UpdatePhase>={updating:'waiting',unknown:'unknown',success:'success',busy:'busy',rejected:'rejected'}
 for(const device of props.devices){
  const progress=device.update_progress
  if(!progress||typeof progress.version!=='string'||!/^v\d{1,10}\.\d{1,10}\.\d{1,10}$/.test(progress.version)||!Object.prototype.hasOwnProperty.call(phases,progress.phase))continue
  const phase=phases[progress.phase]
  clearTimeout(timers.get(device.id));timers.delete(device.id)
  updates.set(device.id,{version:progress.version,phase,server:true})
 }
 for(const [id,state] of updates){
  const device=props.devices.find(d=>d.id===id)
  if(!device || (state.server&&!device.update_progress)){clearUpdate(id);continue}
  if(!state.server&&(state.phase==='waiting'||state.phase==='unknown')&&device.status==='online'&&device.release_version===state.version){
   clearTimeout(timers.get(id));updates.set(id,{version:state.version,phase:'success'})
   timers.set(id,setTimeout(()=>clearUpdate(id),5000))
  }
 }
}
watch(()=>props.devices,checkUpdates,{immediate:true})
function updateLabel(id:string){
 const phase=updates.get(id)?.phase
 return updating(id)?'Updating…':phase==='success'?'Updated successfully':phase==='busy'?'Device has active tasks':phase==='rejected'?'Update declined':'Update result unconfirmed'
}
function scheduleUnknown(id:string,version:string){
 clearTimeout(timers.get(id))
 timers.set(id,setTimeout(()=>{const state=updates.get(id);if(state?.version===version&&state.phase==='waiting')updates.set(id,{version,phase:'unknown'});timers.delete(id)},120000))
}
const key = (kind: string, id: string) => JSON.stringify([kind, id])
function label(text: string, values?: Record<string, unknown>) {
  // Explicit reactive locale dependency for translations held by the core.
  void props.locale
  return props.translate(text, values)
}
function offer(device: Device) {
  const target = device.update
  if (device.status !== 'online' || !target || typeof target.id !== 'string' ||
      !/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(target.id) ||
      typeof target.version !== 'string' || !/^v\d{1,10}\.\d{1,10}\.\d{1,10}$/.test(target.version)) return
  return target
}
function current(item: Selection) {
  const device = props.devices.find(row => row.id === item.device.id)
  if (!device) return false
  if (item.kind !== 'update') return true
  const next = offer(device)
  return !!next && next.id === item.device.update?.id && next.version === item.device.update.version
}
function lastConnection(device:Device) {
  const value=device.last_connection_event_at_unix_seconds
  if(typeof value!=='number'||!Number.isSafeInteger(value)||value<0||value>8640000000000)return label('Last connection event unknown')
  return label('Last connection event: {time}',{time:new Intl.DateTimeFormat(props.locale,{dateStyle:'medium',timeStyle:'short'}).format(new Date(value*1000))})
}
function release(device: Device) {
  void props.locale
  return props.version(device)
}
type Selection = { kind: 'disconnect' | 'revoke' | 'update' | 'rename'; device: Device }
const selection = shallowRef<Selection|null>(null)
const busy = ref(false)
const aliasInput = ref('')
const aliasError = ref('')
const aliasValid = () => [...aliasInput.value.trim()].length <= 64
let returnTrigger: HTMLElement|null = null
let returnMenu: HTMLDetailsElement|null = null
function ask(kind: Selection['kind'], device: Device, event: MouseEvent) {
  if (selection.value || busy.value || pending.has(key(kind,device.id)) || updating(device.id)) return
  returnTrigger = event.currentTarget as HTMLButtonElement
  returnMenu = returnTrigger.closest("details.compact-menu")
  // Snapshot exactly the device the owner clicked. Never infer an alias from its name.
  if (kind === 'rename') { aliasInput.value = device.device_alias ?? device.device_name; aliasError.value = '' }
  selection.value = {kind, device: {...device}}
}
function closeSelection() {
  if(!selection.value)return
  const trigger=returnTrigger, menu=returnMenu
  returnTrigger=null;returnMenu=null
  selection.value=null
  // Restore after the modal focus scope has finished unmounting. A successful
  // disconnect/revoke may remove the original button, so use the visible refresh.
  void nextTick(()=>setTimeout(()=>{
    if(selection.value)return
    if(trigger?.isConnected&&!trigger.hasAttribute('disabled')&&trigger.getClientRects().length)trigger.focus()
    else {
      // A successful disconnect removed its action. Close the original popover
      // so it cannot cover the next device row; then restore accessible focus.
      if(menu?.isConnected)menu.open=false
      const fallback=document.getElementById('reload')
      if(fallback?.getClientRects().length)fallback.focus()
    }
  },0))
}
function focusRename(event: Event) {
  if (selection.value?.kind !== 'rename') return
  event.preventDefault()
  void nextTick(() => {
    const input = document.getElementById('device-alias-input') as HTMLInputElement | null
    input?.focus(); input?.select()
  })
}
function dialogOpen(open: boolean) {
  if (!open && !busy.value) closeSelection()
}
async function execute() {
  const item=selection.value
  if(!item || busy.value)return
  if(!current(item))return closeSelection()
  const k=key(item.kind,item.device.id)
  if(pending.has(k))return
  if(item.kind==='update'){
    const id=item.device.id,version=item.device.update!.version,session=props.groupSession
    pending.add(k);updates.set(id,{version,phase:'requesting'});closeSelection()
    try{
      const result=await props.perform('update',item.device)
      if(session!==props.groupSession||!updates.has(id)||updates.get(id)?.server)return
      if(result==='requested'){updates.set(id,{version,phase:'waiting'});scheduleUnknown(id,version);checkUpdates()}
      else if(result==='rejected')clearUpdate(id)
      else updates.set(id,{version,phase:'unknown'})
    }catch{if(session===props.groupSession&&updates.has(id))updates.set(id,{version,phase:'unknown'})}
    finally{if(session===props.groupSession)pending.delete(k)}
    return
  }
  busy.value=true
  pending.add(k)
  let close = true
  try {
    if (item.kind === 'rename') {
      if (!aliasValid()) { close = false; return }
      const alias = aliasInput.value.trim() || null
      const error = await props.rename(item.device, alias)
      close = error === null
      aliasError.value = error ?? ''
    } else await props.perform(item.kind,item.device)
  }
  finally {
    pending.delete(k)
    busy.value=false
    if(selection.value===item && (close || !current(item)))closeSelection()
  }
}
// If a refresh removes the selected device (including sign-out), close without
// sending a new action. An already confirmed request retains its existing semantics.
watch(()=>props.devices,()=>{
  const item=selection.value
  if(item&&!busy.value&&!current(item))closeSelection()
})

const collapsed=reactive(new Set<string>())
const memberships=computed(()=>new Map(props.groups.memberships.map(m=>[m.device_id,m.group_id])))
const query=ref(''),statusFilter=ref('all'),groupFilter=ref('all'),page=ref(1)
const pageSize=50
const selectedGroups=computed(()=>props.grouping?props.groups.groups:[])
const filteredSections=computed(()=>{
 const groups=selectedGroups.value,q=query.value.trim().toLocaleLowerCase(props.locale)
 const rows=[...groups.map(group=>({id:group.id,group,devices:[] as Device[]})),{id:'ungrouped',group:null,devices:[] as Device[]}]
 const byId=new Map(rows.map(row=>[row.id,row])),ungrouped=byId.get('ungrouped')!
 for(const device of props.devices){
  const section=byId.get(memberships.value.get(device.id)||'')??ungrouped
  if(groupFilter.value!=='all'&&section.id!==groupFilter.value)continue
  if(statusFilter.value!=='all'&&(statusFilter.value==='online'?device.status!=='online':device.status==='online'))continue
  if(q&&![device.device_name,device.platform,section.group?.name??label('Ungrouped')].some(v=>typeof v==='string'&&v.toLocaleLowerCase(props.locale).includes(q)))continue
  section.devices.push(device)
 }
 return rows.filter(s=>groupFilter.value==='all'||s.id===groupFilter.value)
})
const filteredCount=computed(()=>filteredSections.value.reduce((n,s)=>n+s.devices.length,0))
const pageCount=computed(()=>Math.max(1,Math.ceil(filteredCount.value/pageSize)))
const filtering=computed(()=>query.value.trim()!==''||statusFilter.value!=='all'||groupFilter.value!=='all')
const sections=computed(()=>{
 const from=(page.value-1)*pageSize,to=from+pageSize;let start=0
 return filteredSections.value.flatMap(section=>{
  const count=section.devices.length,deviceRows=section.devices.slice(Math.max(0,from-start),Math.max(0,to-start))
  start+=count
  return deviceRows.length||(!count&&!filtering.value&&page.value===1&&section.group)||(!count&&groupFilter.value===section.id)?[{...section,devices:deviceRows,count}]:[]
 })
})
watch([query,statusFilter,groupFilter],()=>{page.value=1})
watch(pageCount,n=>{if(page.value>n)page.value=n})
watch(selectedGroups,g=>{if(groupFilter.value!=='all'&&groupFilter.value!=='ungrouped'&&!g.some(row=>row.id===groupFilter.value))groupFilter.value='all'})
const groupSelection=shallowRef<{kind:GroupAction;group?:Group;device?:Device;session:number}|null>(null)
const groupInput=ref(''), groupTarget=ref(''),groupError=ref(''),groupBusy=ref(false)
let groupTrigger:HTMLElement|null=null
const groupNameValid=()=>!!groupInput.value.trim()&&[...groupInput.value.trim()].length<=64
function askGroup(kind:GroupAction,event:MouseEvent,group?:Group,device?:Device){
 if(!props.grouping||selection.value||groupSelection.value||groupBusy.value||(device&&updating(device.id)))return
 groupTrigger=event.currentTarget as HTMLElement;groupInput.value=group?.name||'';groupTarget.value=device?memberships.value.get(device.id)||'':'';
 groupError.value='';groupSelection.value={kind,group,device,session:props.groupSession}
}
function closeGroup(){
 const trigger=groupTrigger;groupTrigger=null;groupSelection.value=null
 void nextTick(()=>setTimeout(()=>{if(groupSelection.value)return; if(trigger?.isConnected&&trigger.getClientRects().length)trigger.focus();else document.getElementById('group-create')?.focus()},0))
}
watch(()=>props.groupSession,()=>{groupSelection.value=null;groupTrigger=null;groupBusy.value=false;collapsed.clear();query.value='';statusFilter.value='all';groupFilter.value='all';page.value=1;clearUpdates()})
watch(()=>props.grouping,enabled=>{if(!enabled&&!groupBusy.value)closeGroup()})
function groupFocus(event:Event){if(groupSelection.value?.kind!=='delete'){event.preventDefault();void nextTick(()=>document.getElementById(groupSelection.value?.kind==='assign'?'device-group-select':'group-name-input')?.focus())}}
async function saveGroup(){
 const item=groupSelection.value;if(!item||groupBusy.value||item.session!==props.groupSession||!props.grouping)return
 if((item.kind==='create'||item.kind==='rename')&&!groupNameValid())return
 if(item.group&&!props.groups.groups.some(g=>g.id===item.group?.id)||item.device&&!props.devices.some(d=>d.id===item.device?.id))return closeGroup()
 const body:Record<string,unknown>={}
 if(item.kind==='create'||item.kind==='rename')body.name=groupInput.value.trim()
 if(item.group)body.group_id=item.group.id
 if(item.kind==='assign'){body.device_id=item.device?.id;body.group_id=groupTarget.value||null;if(groupTarget.value&&!props.groups.groups.some(g=>g.id===groupTarget.value))return}
 groupBusy.value=true;try{
   const error=await props.groupAction(item.kind,body)
   if(groupSelection.value!==item||item.session!==props.groupSession)return
   if(error===null){if(item.kind==='assign')collapsed.delete(groupTarget.value||'ungrouped');closeGroup()}else groupError.value=error
 }finally{if(item.session===props.groupSession)groupBusy.value=false}
}
</script>
<template>
  <div class="device-filterbar">
    <label class="search-field" for="device-search"><svg class="icon" aria-hidden="true" viewBox="0 0 24 24"><circle cx="10.5" cy="10.5" r="6.5"/><path d="m16 16 4 4"/></svg><input id="device-search" v-model="query" type="search" :placeholder="label('Search devices')" :aria-label="label('Search devices')" autocomplete="off"/></label>
    <select id="device-status-filter" v-model="statusFilter" :aria-label="label('Device status filter')"><option value="all">{{ label('All statuses') }}</option><option value="online">{{ label('Online') }}</option><option value="offline">{{ label('Offline') }}</option></select>
    <select v-if="grouping && selectedGroups.length" id="device-group-filter" v-model="groupFilter" :aria-label="label('Device group filter')"><option value="all">{{ label('All groups') }}</option><option value="ungrouped">{{ label('Ungrouped') }}</option><option v-for="group in selectedGroups" :key="group.id" :value="group.id">{{ group.name }}</option></select>
  </div>
  <div v-if="grouping" class="group-toolbar">
    <h2>{{ label('Groups') }}</h2>
    <button id="group-create" type="button" class="ghost" @click="askGroup('create',$event)"><svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 5v14M5 12h14"/></svg>{{ label('New group') }}</button>
  </div>
  <div v-if="!devices.length && !groups.groups.length" class="empty">
    <svg aria-hidden="true" viewBox="0 0 88 68" fill="none">
      <circle fill="var(--tint)" cx="44" cy="34" r="33"/>
      <g stroke="currentColor" stroke-width="2.3" stroke-linejoin="round" stroke-linecap="round">
        <rect x="16" y="13" width="49" height="34" rx="4" fill="var(--paper)"/>
        <path d="M30 54h21m-11-7v7M25 23l6 5-6 5m11 0h7"/>
        <circle cx="63" cy="43" r="13" fill="var(--paper)"/><path d="M63 37v12m-6-6h12"/>
      </g>
    </svg>
    <p>{{ label('No devices yet. Pair a device to get started.') }}</p>
  </div>
  <p v-else-if="filtering && filteredCount===0" class="filter-empty">{{ label('No matching devices') }}</p>
  <template v-for="section in sections" :key="section.id">
    <div v-if="grouping && groups.groups.length && (section.group || section.devices.length)" class="group-header">
      <button type="button" class="group-toggle" :aria-expanded="filtering || !collapsed.has(section.id)" @click="collapsed.has(section.id)?collapsed.delete(section.id):collapsed.add(section.id)">
        <svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><path :d="collapsed.has(section.id)?'m9 6 6 6-6 6':'m6 9 6 6 6-6'"/></svg>
        <span>{{ section.group?.name || label('Ungrouped') }}</span><span class="group-number">{{ section.count }}</span>
      </button>
      <details v-if="section.group" class="compact-menu group-menu">
        <summary :aria-label="label('Group actions for {name}',{name:section.group.name})">⋯</summary>
        <div class="compact-menu-content device-menu-actions">
          <button type="button" class="quiet" @click="askGroup('rename',$event,section.group)">{{ label('Rename group') }}</button>
          <button type="button" class="quiet danger" @click="askGroup('delete',$event,section.group)">{{ label('Delete group') }}</button>
        </div>
      </details>
    </div>
    <template v-if="!grouping || !groups.groups.length || filtering || !collapsed.has(section.id)">
    <p v-if="section.group && !section.devices.length" class="group-empty">{{ label('No devices in this group') }}</p>
    <div v-for="device in section.devices" :key="device.id" class="row device-card">
      <div class="row-info">
        <PlatformIcon :platform="device.platform" class="computer"/>
        <div>
          <div class="row-name-line"><span class="row-name">{{ device.device_name }}</span></div>
          <div class="row-version"><span class="device-platform-name">{{ device.platform==='windows'?'Windows':device.platform==='linux'?'Linux':label('OS not reported') }} · </span><span class="version-label">{{ release(device).label }}</span></div>
          <div v-if="device.status !== 'online'" class="subtle">{{ lastConnection(device) }}</div>
          <span v-if="updates.has(device.id)" class="update-indicator" :data-phase="updates.get(device.id)?.phase" role="status"><i v-if="updating(device.id)" class="row-spinner" aria-hidden="true"></i>{{ label(updateLabel(device.id)) }}</span>
          <button v-if="offer(device) && !updating(device.id) && updates.get(device.id)?.phase!=='success'" type="button" class="device-update update-inline" :disabled="pending.has(key('update',device.id)) || updating(device.id)" @click="ask('update',device,$event)">{{ label('Update to {version}',{version:device.update?.version}) }}</button>
          <span v-if="release(device).status" class="version-status">{{ release(device).status }}</span>
        </div>
      </div>
      <span class="badge" :class="{ online: device.status === 'online' }">{{ label(device.status === 'online' ? 'Online' : device.reconnecting === true ? 'Offline · Reconnecting' : 'Offline') }}</span>
      <details class="compact-menu device-menu">
        <summary :aria-label="label('Device actions for {name}',{name:device.device_name})" :title="label('Actions')">⋯</summary>
        <div class="compact-menu-content">
          <a v-if="release(device).href" class="version-update" :href="release(device).href" target="_blank" rel="noreferrer">{{ release(device).link }}</a>
          <div class="device-menu-actions">
            <button type="button" class="quiet device-rename" :aria-label="label('Rename {name}',{name:device.device_name})" :disabled="pending.has(key('rename',device.id)) || updating(device.id)" @click="ask('rename',device,$event)">{{ label('Rename device') }}</button>
            <button v-if="grouping && groups.groups.length" type="button" class="quiet" :disabled="updating(device.id)" @click="askGroup('assign',$event,undefined,device)">{{ label('Move to group') }}</button>
            <button v-if="device.status === 'online'" type="button" class="quiet" :disabled="pending.has(key('disconnect',device.id)) || updating(device.id)" @click="ask('disconnect',device,$event)">{{ label('Disconnect') }}</button>
            <button type="button" class="quiet danger" :disabled="pending.has(key('revoke',device.id)) || updating(device.id)" @click="ask('revoke',device,$event)">{{ label('Revoke') }}</button>
          </div>
        </div>
      </details>
    </div>
    </template>
  </template>
  <div v-if="pageCount>1" class="device-pagination">
    <span>{{ label('{from}–{to} of {total}',{from:(page-1)*pageSize+1,to:Math.min(page*pageSize,filteredCount),total:filteredCount}) }}</span>
    <button class="ghost" type="button" :disabled="page===1" @click="page--">{{ label('Previous page') }}</button><button class="ghost" type="button" :disabled="page===pageCount" @click="page++">{{ label('Next page') }}</button>
  </div>
  <AlertDialogRoot :open="selection!==null" @update:open="dialogOpen">
    <AlertDialogPortal>
      <AlertDialogOverlay class="device-dialog-overlay"/>
      <AlertDialogContent v-if="selection" class="device-dialog" @open-auto-focus="focusRename" @close-auto-focus="$event.preventDefault()" @escape-key-down="busy && $event.preventDefault()">
        <div class="device-dialog-mark" :class="{ destructive: selection.kind==='revoke' }" aria-hidden="true">
          <svg viewBox="0 0 24 24" class="icon">
            <path v-if="selection.kind==='revoke'" d="M4 6h16M9 6V3h6v3M6 6l1 13a2 2 0 0 0 2 2h6a2 2 0 0 0 2-2l1-13m-8 4v7m4-7v7"/>
            <path v-else-if="selection.kind==='rename'" d="m14 5 5 5M4 20l5-1 12-12-5-5L4 14z"/>
            <path v-else-if="selection.kind==='update'" d="M12 3v12m-5-5 5 5 5-5M4 16v4h16v-4"/>
            <path v-else d="M12 2v10m-5-7a9 9 0 1 0 10 0"/>
          </svg>
        </div>
        <AlertDialogTitle>{{ label(selection.kind==='rename'?'Rename device':selection.kind==='update'?'Update device':selection.kind==='revoke'?'Revoke device access':'Disconnect device') }}</AlertDialogTitle>
        <AlertDialogDescription>{{ label(selection.kind==='rename'?'Only the display name changes. The original device name and permissions stay the same.':selection.kind==='update'?'Update {name} to {version}? Remote access will pause while the device restarts.':selection.kind==='revoke'?'Revoke access for {name}? A new pairing will be required.':'Stop remote access to {name}? Running tasks will be interrupted.',{name:selection.device.device_name,version:selection.device.update?.version}) }}</AlertDialogDescription>
        <div v-if="selection.kind==='rename'" class="device-alias-field">
          <label for="device-alias-input">{{ label('Device name') }}</label>
          <input id="device-alias-input" v-model="aliasInput" @input="aliasError=''" :placeholder="selection.device.original_device_name || selection.device.device_name" autocomplete="off" :disabled="busy" @keydown.enter.prevent="execute"/>
          <div class="device-alias-meta">
            <span>{{ label('Original name: {name}', {name:selection.device.original_device_name || selection.device.device_name}) }}</span>
            <button type="button" class="quiet" :disabled="busy" @click="aliasInput=''; aliasError=''">{{ label('Restore original name') }}</button>
          </div>
          <p v-if="!aliasValid()" class="device-alias-error" role="alert">{{ label('Use at most 64 characters.') }}</p>
          <p v-else-if="aliasError" class="device-alias-error" role="alert">{{ label(aliasError) }}</p>
        </div>
        <div class="device-dialog-actions">
          <AlertDialogCancel id="device-action-cancel" class="ghost" type="button" :disabled="busy">{{ label('Cancel') }}</AlertDialogCancel>
          <button id="device-action-confirm" type="button" :class="selection.kind==='revoke'?'destructive-action':'primary'" :disabled="busy || (selection.kind==='rename' && !aliasValid())" @click="execute">
            {{ label(selection.kind==='rename'?'Save':selection.kind==='update'?'Update':selection.kind==='revoke'?'Revoke':'Disconnect') }}
          </button>
        </div>
      </AlertDialogContent>
    </AlertDialogPortal>
  </AlertDialogRoot>

  <AlertDialogRoot :open="groupSelection!==null" @update:open="open=>{if(!open&&!groupBusy)closeGroup()}">
    <AlertDialogPortal>
      <AlertDialogOverlay class="device-dialog-overlay"/>
      <AlertDialogContent v-if="groupSelection" class="device-dialog" @open-auto-focus="groupFocus" @close-auto-focus="$event.preventDefault()" @escape-key-down="groupBusy && $event.preventDefault()">
        <AlertDialogTitle>{{ label(groupSelection.kind==='create'?'New group':groupSelection.kind==='rename'?'Rename group':groupSelection.kind==='delete'?'Delete group':'Move to group') }}</AlertDialogTitle>
        <AlertDialogDescription>{{ label(groupSelection.kind==='delete'?'This only removes the group. Its devices stay paired.':groupSelection.kind==='assign'?'Choose a group for {name}.':'Group names are only visible in this dashboard.',{name:groupSelection.device?.device_name}) }}</AlertDialogDescription>
        <div v-if="groupSelection.kind==='create'||groupSelection.kind==='rename'" class="device-alias-field">
          <label for="group-name-input">{{ label('Group name') }}</label>
          <input id="group-name-input" v-model="groupInput" autocomplete="off" :disabled="groupBusy" @input="groupError=''" @keydown.enter.prevent="saveGroup"/>
        </div>
        <div v-if="groupSelection.kind==='assign'" class="device-alias-field">
          <label for="device-group-select">{{ label('Group name') }}</label>
          <select id="device-group-select" v-model="groupTarget" :disabled="groupBusy" @change="groupError=''">
            <option value="">{{ label('No group') }}</option>
            <option v-for="g in groups.groups" :key="g.id" :value="g.id">{{ g.name }}</option>
          </select>
        </div>
        <p v-if="groupError" role="alert" class="device-alias-error">{{ label(groupError) }}</p>
        <div class="device-dialog-actions">
          <AlertDialogCancel type="button" class="ghost" :disabled="groupBusy">{{ label('Cancel') }}</AlertDialogCancel>
          <button type="button" id="group-action-confirm" :class="groupSelection.kind==='delete'?'destructive-action':'primary'" :disabled="groupBusy||((groupSelection.kind==='create'||groupSelection.kind==='rename')&&!groupNameValid())" @click="saveGroup">{{ label(groupSelection.kind==='delete'?'Delete':'Save') }}</button>
        </div>
      </AlertDialogContent>
    </AlertDialogPortal>
  </AlertDialogRoot>
</template>
