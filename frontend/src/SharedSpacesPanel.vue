<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from 'vue'

type Space={id:string;name:string;role:'owner'|'member'}
type Member={account_id:string;email:string|null;joined:number}
type OwnedDevice={id:string;device_name:string;platform?:string|null}
type DeviceRequest={device_id:string;share_epoch:string;created:number;state:'pending_local_consent'|'approved'}
type SharedDevice={device_id:string;device_name:string;platform:string|null;state:'approved';connection:'confirmed'|'unknown'}
const props=defineProps<{locale:string;active:boolean;request:(path:string,method?:string,body?:Record<string,unknown>)=>Promise<any>}>()
const labels:Record<string,string>={
  'Create space':'创建空间','Join space':'加入空间','Space name':'空间名称','Invitation code':'邀请码',
  'Invite by email':'发送邀请邮件','Invitation email accepted for delivery.':'邀请邮件已提交发送。',
  'Email delivery not confirmed. You can copy the invitation code.':'邮件发送未确认，你可以复制邀请码手动分享。',
  'Members':'成员','Owner':'所有者','Member':'成员','Leave':'退出','Remove':'移除','Email address':'邮箱地址',
  'Copy invitation':'复制邀请码','Copied':'已复制','Device sharing is not enabled yet.':'设备共享暂未启用。',
  'No spaces yet.':'暂无共享空间。','Request failed. Please try again.':'操作失败，请重试。',
  'Loading…':'加载中…','Confirm leave?':'确认退出空间？','Confirm removal?':'确认移除成员？',
  'Confirm':'确认','Cancel':'取消','No members yet.':'暂无成员。','Unknown member':'成员',
  'Devices':'设备','Select device':'选择设备','Request sharing':'申请共享','Pending local consent':'等待本机确认',
  'Use a supported Agent and confirm on the device.':'请使用支持共享的新版 Agent，并在设备本机确认。',
  'Cancel request':'取消申请','Confirm cancellation?':'确认取消申请？','No device requests yet.':'暂无共享设备。',
  'Device unavailable':'设备不可用','Sharing confirmed':'共享已确认','Revoke sharing':'撤销共享',
  'Confirm revoke sharing?':'确认撤销该设备共享？','Shared devices':'共享设备','No shared devices yet.':'暂无已授权共享设备。',
  'Authorization confirmed':'授权已确认','Connection confirmed':'连接已确认','Connection unknown':'连接状态待确认',
  'Refresh':'刷新','Invitation unavailable. Use the invited account with a verified email, or sign in again with Google.':'邀请码不可用。请使用受邀且邮箱已验证的账号，或重新登录 Google 刷新邮箱证明。'
}
const t=(key:string)=>props.locale.startsWith('zh')?labels[key]||key:key
const rows=ref<Space[]>([]),members=ref<Member[]>([]),deviceRequests=ref<DeviceRequest[]>([]),ownedDevices=ref<OwnedDevice[]>([]),sharedDevices=ref<SharedDevice[]>([])
const selectedDevice=ref(''),selected=ref(''),busy=ref(false),refreshing=ref(false),available=ref(false),error=ref('')
const name=ref(''),email=ref(''),join=ref(''),invite=ref(''),inviteSent=ref<boolean|null>(null),copied=ref(false)
const confirm=ref<{kind:'leave'|'remove'|'cancel-device'|'revoke-device';member?:string;device?:DeviceRequest}|null>(null)
const space=computed(()=>rows.value.find(s=>s.id===selected.value))
const candidates=computed(()=>ownedDevices.value.filter(d=>!deviceRequests.value.some(r=>r.device_id===d.id)))
const requestPath=(id:string)=>'/shared-spaces/'+encodeURIComponent(id)+'/device-requests'
const memberPath=(id:string)=>'/shared-spaces/'+encodeURIComponent(id)+'/devices'
const deviceName=(id:string)=>ownedDevices.value.find(d=>d.id===id)?.device_name||t('Device unavailable')
const platformName=(value?:string|null)=>value==='linux'?'Linux':value==='windows'?'Windows':''
const ownerPlatform=(id:string)=>platformName(ownedDevices.value.find(d=>d.id===id)?.platform)
let revision=0,backgroundGeneration=0
let timer:ReturnType<typeof setInterval>|undefined
function clearDetails(){members.value=[];deviceRequests.value=[];ownedDevices.value=[];sharedDevices.value=[];selectedDevice.value='';confirm.value=null}
function reset(){
  revision++;backgroundGeneration++;busy.value=false;refreshing.value=false;available.value=false
  if(timer!==undefined){clearInterval(timer);timer=undefined}
  rows.value=[];clearDetails();selected.value='';name.value='';email.value='';join.value='';invite.value='';inviteSent.value=null;copied.value=false;error.value=''
}
onUnmounted(reset)
function current(id:string,epoch:number){return revision===epoch&&selected.value===id&&props.active}
function applyDeviceState(data:any,role:Space['role']){
  available.value=data.device_sharing_available===true
  if(role==='owner'){
    deviceRequests.value=Array.isArray(data.requests)?data.requests:[]
    if(!candidates.value.some(d=>d.id===selectedDevice.value))selectedDevice.value=''
  }else{
    sharedDevices.value=Array.isArray(data.devices)?data.devices:[]
  }
}
async function loadDetails(id:string,epoch:number,all=true){
  const role=rows.value.find(s=>s.id===id)?.role
  if(!role)return
  if(role==='owner'&&all){
    const [data,pending,devices]=await Promise.all([
      props.request('/account/shared-spaces/'+encodeURIComponent(id)+'/members'),
      props.request(requestPath(id)),props.request('/devices')
    ])
    if(current(id,epoch)){
      members.value=Array.isArray(data.members)?data.members:[]
      ownedDevices.value=Array.isArray(devices)?devices:[]
      applyDeviceState(pending,role)
    }
  }else{
    const data=await props.request(role==='owner'?requestPath(id):memberPath(id))
    if(current(id,epoch))applyDeviceState(data,role)
  }
}
async function refresh(epoch:number){
  const data=await props.request('/account/shared-spaces')
  if(revision!==epoch)return
  rows.value=Array.isArray(data.spaces)?data.spaces:[]
  available.value=data.device_sharing_available===true
  if(!rows.value.some(s=>s.id===selected.value)){clearDetails();selected.value=rows.value[0]?.id||''}
  await loadDetails(selected.value,epoch)
}
async function run(fn:(epoch:number)=>Promise<void>){
  if(!props.active||busy.value)return
  const epoch=++revision
  busy.value=true;error.value=''
  try{await fn(epoch)}catch{
    if(revision===epoch){sharedDevices.value=[];error.value='Request failed. Please try again.'}
  }finally{if(revision===epoch)busy.value=false}
}
async function refreshStatus(){
  if(!props.active||busy.value||refreshing.value||confirm.value||!selected.value)return
  const epoch=revision,id=selected.value,generation=++backgroundGeneration
  refreshing.value=true
  try{await loadDetails(id,epoch,false)}
  catch{
    if(current(id,epoch)){
      // Do not keep a stale member projection after a failed revalidation.
      if(space.value?.role==='member')sharedDevices.value=[]
      void run(refresh)
    }
  }finally{if(generation===backgroundGeneration)refreshing.value=false}
}
watch(()=>props.active,active=>{
  reset()
  if(active){void run(refresh);timer=setInterval(()=>{void refreshStatus()},6000)}
},{immediate:true})
function select(id:string){
  if(busy.value||selected.value===id)return
  selected.value=id;clearDetails();invite.value='';inviteSent.value=null;copied.value=false
  void run(epoch=>loadDetails(id,epoch))
}
function create(){if(!name.value.trim())return;void run(async epoch=>{const data=await props.request('/account/shared-spaces','POST',{name:name.value.trim()});if(revision!==epoch)return;name.value='';clearDetails();selected.value=data.id;await refresh(epoch)})}
function accept(){if(!join.value.trim())return;void run(async epoch=>{let data;try{data=await props.request('/account/shared-spaces/accept','POST',{token:join.value.trim()})}catch{if(revision===epoch)error.value='Invitation unavailable. Use the invited account with a verified email, or sign in again with Google.';return}if(revision!==epoch)return;join.value='';clearDetails();selected.value=data.id;await refresh(epoch)})}
function sendInvite(){if(!space.value||!email.value.trim())return;const id=space.value.id;invite.value='';inviteSent.value=null;copied.value=false;void run(async epoch=>{const data=await props.request('/account/shared-spaces/'+encodeURIComponent(id)+'/invite','POST',{email:email.value.trim(),send_email:true,locale:props.locale.startsWith('zh')?'zh-CN':'en'});if(revision===epoch){invite.value=typeof data.token==='string'?data.token:'';inviteSent.value=data.sent===true;email.value=''}})}
async function copy(){try{await navigator.clipboard.writeText(invite.value);copied.value=true}catch{error.value='Request failed. Please try again.'}}
function requestDevice(){if(!available.value||space.value?.role!=='owner'||!selectedDevice.value)return;const id=space.value.id,device=selectedDevice.value;void run(async epoch=>{await props.request(requestPath(id),'POST',{device_id:device});if(revision===epoch){selectedDevice.value='';await loadDetails(id,epoch)}})}
const confirmationText=computed(()=>confirm.value?.kind==='leave'?'Confirm leave?':confirm.value?.kind==='cancel-device'?'Confirm cancellation?':confirm.value?.kind==='revoke-device'?'Confirm revoke sharing?':'Confirm removal?')
function decide(){
  if(!confirm.value||!space.value)return
  const id=space.value.id,action=confirm.value;confirm.value=null
  void run(async epoch=>{
    if((action.kind==='cancel-device'||action.kind==='revoke-device')&&action.device){
      await props.request(requestPath(id)+'/cancel','POST',{device_id:action.device.device_id,share_epoch:action.device.share_epoch})
    }else{
      await props.request('/account/shared-spaces/'+encodeURIComponent(id)+'/'+action.kind,'POST', action.kind==='remove'?{account_id:action.member}:{})
    }
    if(revision===epoch){invite.value='';await refresh(epoch)}
  })
}
</script>
<template>
  <div class="shared-space-layout" :aria-busy="busy">
    <p v-if="error" class="field-error" role="alert">{{t(error)}}</p>
    <div class="card shared-space-actions">
      <form class="shared-space-form" @submit.prevent="create">
        <label for="space-name">{{t('Space name')}}</label>
        <div class="inline"><input id="space-name" v-model="name" maxlength="80" required :disabled="busy"><button class="primary" type="submit" :disabled="busy||!name.trim()">{{t('Create space')}}</button></div>
      </form>
      <form class="shared-space-form" @submit.prevent="accept">
        <label for="space-join">{{t('Invitation code')}}</label>
        <div class="inline"><input id="space-join" v-model="join" autocomplete="off" spellcheck="false" maxlength="43" required :disabled="busy"><button class="ghost" type="submit" :disabled="busy||!join.trim()">{{t('Join space')}}</button></div>
      </form>
    </div>
    <div class="shared-space-grid">
      <section class="card shared-space-list"><p v-if="!rows.length" class="subtle">{{t(busy?'Loading…':'No spaces yet.')}}</p>
        <button v-for="row in rows" :key="row.id" type="button" class="ghost shared-space-row" :aria-pressed="selected===row.id" :disabled="busy" @click="select(row.id)"><strong>{{row.name}}</strong><span class="subtle">{{t(row.role==='owner'?'Owner':'Member')}}</span></button>
      </section>
      <section v-if="space" class="card shared-space-detail">
        <div class="space-heading"><div><h2>{{space.name}}</h2><span class="subtle">{{t(space.role==='owner'?'Owner':'Member')}}</span></div><button type="button" class="ghost refresh-button" :disabled="busy||refreshing" @click="run(refresh)">{{t('Refresh')}}</button></div>
        <p v-if="!available" class="subtle availability-note">{{t('Device sharing is not enabled yet.')}}</p>
        <template v-if="space.role==='owner'">
          <form class="shared-space-form" @submit.prevent="sendInvite"><label for="space-email">{{t('Email address')}}</label><div class="inline"><input id="space-email" v-model="email" type="email" autocomplete="off" required :disabled="busy"><button type="submit" class="primary" :disabled="busy||!email.trim()">{{t('Invite by email')}}</button></div></form>
          <div v-if="invite" class="shared-space-form"><p class="subtle" role="status">{{t(inviteSent?'Invitation email accepted for delivery.':'Email delivery not confirmed. You can copy the invitation code.')}}</p><label for="invite-receipt">{{t('Invitation code')}}</label><div class="inline"><input id="invite-receipt" :value="invite" readonly><button type="button" class="ghost" @click="copy">{{t(copied?'Copied':'Copy invitation')}}</button></div></div>
          <h3>{{t('Devices')}}</h3>
          <form v-if="available" class="shared-space-form" @submit.prevent="requestDevice"><label for="share-device">{{t('Select device')}}</label><div class="inline"><select id="share-device" v-model="selectedDevice" :disabled="busy"><option value="">{{t('Select device')}}</option><option v-for="device in candidates" :key="device.id" :value="device.id">{{device.device_name}}</option></select><button type="submit" class="ghost" :disabled="busy||!selectedDevice">{{t('Request sharing')}}</button></div></form>
          <p v-if="!deviceRequests.length" class="subtle">{{t('No device requests yet.')}}</p>
          <div v-for="device in deviceRequests" :key="device.share_epoch" class="device-row">
            <div class="device-copy">
              <div class="device-title"><strong>{{deviceName(device.device_id)}}</strong><span v-if="ownerPlatform(device.device_id)" class="platform">{{ownerPlatform(device.device_id)}}</span></div>
              <span class="device-state" :class="device.state==='approved'?'confirmed':'pending'"><span class="state-dot"></span>{{t(device.state==='approved'?'Sharing confirmed':'Pending local consent')}}</span>
              <p v-if="device.state!=='approved'" class="subtle pending-label">{{t('Use a supported Agent and confirm on the device.')}}</p>
            </div>
            <button type="button" class="ghost" :disabled="busy" @click="confirm={kind:device.state==='approved'?'revoke-device':'cancel-device',device}">{{t(device.state==='approved'?'Revoke sharing':'Cancel request')}}</button>
          </div>
          <h3>{{t('Members')}}</h3><p v-if="!members.length" class="subtle">{{t('No members yet.')}}</p>
          <div v-for="member in members" :key="member.account_id" class="inline shared-member"><span>{{member.email||t('Unknown member')}}</span><button type="button" class="ghost" :disabled="busy" @click="confirm={kind:'remove',member:member.account_id}">{{t('Remove')}}</button></div>
        </template>
        <template v-else>
          <h3>{{t('Shared devices')}}</h3>
          <p v-if="available&&!sharedDevices.length" class="subtle">{{t('No shared devices yet.')}}</p>
          <div v-for="device in sharedDevices" :key="device.device_id" class="device-row">
            <div class="device-copy">
              <div class="device-title"><strong>{{device.device_name}}</strong><span v-if="platformName(device.platform)" class="platform">{{platformName(device.platform)}}</span></div>
              <span class="device-state confirmed"><span class="state-dot"></span>{{t('Authorization confirmed')}}</span>
              <p class="subtle pending-label">{{t(device.connection==='confirmed'?'Connection confirmed':'Connection unknown')}}</p>
            </div>
          </div>
          <button class="ghost leave-button" type="button" :disabled="busy" @click="confirm={kind:'leave'}">{{t('Leave')}}</button>
        </template>
        <div v-if="confirm" class="shared-confirm" role="group" aria-live="polite"><p>{{t(confirmationText)}}</p><div class="inline"><button class="primary" type="button" @click="decide">{{t('Confirm')}}</button><button class="ghost" type="button" @click="confirm=null">{{t('Cancel')}}</button></div></div>
      </section>
    </div>
  </div>
</template>
<style scoped>
.space-heading{display:flex;align-items:flex-start;justify-content:space-between;gap:12px}.space-heading>div{min-width:0}.space-heading h2{margin-bottom:3px}.refresh-button,.leave-button{justify-self:start;white-space:nowrap}.availability-note{margin:0}.device-row{display:flex;align-items:center;justify-content:space-between;gap:12px;min-width:0;padding:12px 0;border-bottom:1px solid color-mix(in srgb,currentColor 10%,transparent)}.device-row:last-of-type{border-bottom:0}.device-copy{min-width:0;overflow-wrap:anywhere}.device-title{display:flex;align-items:center;flex-wrap:wrap;gap:6px 10px;margin-bottom:4px}.platform{font-size:.78rem;opacity:.72}.device-state{display:inline-flex;align-items:center;gap:6px;font-size:.85rem;font-weight:600}.state-dot{width:7px;height:7px;border-radius:50%;background:currentColor;flex:none}.device-state.confirmed .state-dot{background:var(--accent)}.device-state.pending{opacity:.8}.device-row button{flex:none;white-space:nowrap}@media(max-width:480px){.device-row{align-items:flex-start;flex-wrap:wrap}.device-row button{min-height:44px}}

.shared-space-layout,.shared-space-actions,.shared-space-form,.shared-space-detail,.shared-space-list{display:grid;gap:12px}.shared-space-grid{display:grid;grid-template-columns:minmax(160px,260px) minmax(0,1fr);gap:16px;align-items:start}.shared-space-form label{font-weight:600}.shared-space-form .inline{display:flex;gap:8px;flex-wrap:wrap}.shared-space-form input,.shared-space-form select{flex:1;min-width:0;max-width:100%}.pending-label{margin:3px 0 0}.shared-space-row{display:flex;justify-content:space-between;gap:8px;text-align:left;min-height:44px;overflow-wrap:anywhere}.shared-space-row[aria-pressed=true]{border-color:var(--accent);font-weight:600}.shared-member{justify-content:space-between;gap:8px;overflow-wrap:anywhere}.shared-space-detail h2,.shared-space-detail h3{margin:0;overflow-wrap:anywhere}.shared-confirm{padding:12px;border:1px solid currentColor;border-radius:8px;display:grid;gap:8px}@media(max-width:650px){.shared-space-grid{grid-template-columns:1fr}.shared-space-form button{min-height:44px}}
</style>
