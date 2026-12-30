<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from 'vue'
type Space={id:string;name:string;role:'owner'|'member'}
type Member={account_id:string;email:string|null;joined:number}
type OwnedDevice={id:string;device_name:string}
type DeviceRequest={device_id:string;share_epoch:string;created:number}
const props=defineProps<{locale:string;active:boolean;request:(path:string,method?:string,body?:Record<string,unknown>)=>Promise<any>}>()
const labels:Record<string,string>={'Create space':'创建空间','Join space':'加入空间','Space name':'空间名称','Invitation code':'邀请码','Invite':'发送邀请邮件','Invite by email':'发送邀请邮件','Invitation email accepted for delivery.':'邀请邮件已提交发送。','Email delivery not confirmed. You can copy the invitation code.':'邮件发送未确认，你可以复制邀请码手动分享。','Members':'成员','Owner':'所有者','Member':'成员','Leave':'退出','Remove':'移除','Email address':'邮箱地址','Copy invitation':'复制邀请码','Copied':'已复制','Device sharing is not enabled yet.':'设备共享暂未启用。','No spaces yet.':'暂无共享空间。','Request failed. Please try again.':'操作失败，请重试。','Loading…':'加载中…','Confirm leave?':'确认退出空间？','Confirm removal?':'确认移除成员？','Confirm':'确认','Cancel':'取消','No members yet.':'暂无成员。','Unknown member':'成员','Devices':'设备','Select device':'选择设备','Request sharing':'申请共享','Pending local consent':'等待本机确认','Cancel request':'取消申请','Confirm cancellation?':'确认取消申请？','No device requests yet.':'暂无设备共享申请。','Device unavailable':'设备不可用','Invitation unavailable. Use the invited account with a verified email, or sign in again with Google.':'邀请码不可用。请使用受邀且邮箱已验证的账号，或重新登录 Google 刷新邮箱证明。'}
const t=(key:string)=>props.locale.startsWith('zh')?labels[key]||key:key
const rows=ref<Space[]>([]),members=ref<Member[]>([]),deviceRequests=ref<DeviceRequest[]>([]),ownedDevices=ref<OwnedDevice[]>([]),selectedDevice=ref(''),selected=ref(''),busy=ref(false),error=ref(''),name=ref(''),email=ref(''),join=ref(''),invite=ref(''),inviteSent=ref<boolean|null>(null),copied=ref(false)
const confirm=ref<{kind:'leave'|'remove'|'cancel-device';member?:string;device?:DeviceRequest}|null>(null)
const space=computed(()=>rows.value.find(s=>s.id===selected.value))
const candidates=computed(()=>ownedDevices.value.filter(d=>!deviceRequests.value.some(r=>r.device_id===d.id)))
const requestPath=(id:string)=>'/shared-spaces/'+encodeURIComponent(id)+'/device-requests'
const deviceName=(id:string)=>ownedDevices.value.find(d=>d.id===id)?.device_name||t('Device unavailable')
let revision=0
function reset(){revision++;busy.value=false;rows.value=[];members.value=[];deviceRequests.value=[];ownedDevices.value=[];selectedDevice.value='';selected.value='';name.value='';email.value='';join.value='';invite.value='';inviteSent.value=null;copied.value=false;error.value='';confirm.value=null}
onUnmounted(reset)
async function loadMembers(id:string,epoch:number){members.value=[];deviceRequests.value=[];ownedDevices.value=[];selectedDevice.value='';if(rows.value.find(s=>s.id===id)?.role!=='owner')return
 const [data,pending,devices]=await Promise.all([props.request('/account/shared-spaces/'+encodeURIComponent(id)+'/members'),props.request(requestPath(id)),props.request('/devices')])
 if(revision===epoch&&selected.value===id){members.value=Array.isArray(data.members)?data.members:[];deviceRequests.value=Array.isArray(pending.requests)?pending.requests:[];ownedDevices.value=Array.isArray(devices)?devices:[]}}
async function refresh(epoch:number){const data=await props.request('/account/shared-spaces');if(revision!==epoch)return
 rows.value=Array.isArray(data.spaces)?data.spaces:[]
 if(!rows.value.some(s=>s.id===selected.value))selected.value=rows.value[0]?.id||''
 await loadMembers(selected.value,epoch)}
async function run(fn:(epoch:number)=>Promise<void>){if(!props.active||busy.value)return;const epoch=revision;busy.value=true;error.value=''
 try{await fn(epoch)}catch{if(revision===epoch)error.value='Request failed. Please try again.'}finally{if(revision===epoch)busy.value=false}}
watch(()=>props.active,active=>{reset();if(active)void run(refresh)},{immediate:true})
function select(id:string){if(busy.value||selected.value===id)return;selected.value=id;invite.value='';inviteSent.value=null;copied.value=false;confirm.value=null;void run(epoch=>loadMembers(id,epoch))}
function create(){if(!name.value.trim())return;void run(async epoch=>{const data=await props.request('/account/shared-spaces','POST',{name:name.value.trim()});if(revision!==epoch)return;name.value='';selected.value=data.id;await refresh(epoch)})}
function accept(){if(!join.value.trim())return;void run(async epoch=>{let data;try{data=await props.request('/account/shared-spaces/accept','POST',{token:join.value.trim()})}catch{if(revision===epoch)error.value='Invitation unavailable. Use the invited account with a verified email, or sign in again with Google.';return}if(revision!==epoch)return;join.value='';selected.value=data.id;await refresh(epoch)})}
function sendInvite(){if(!space.value||!email.value.trim())return;const id=space.value.id;invite.value='';inviteSent.value=null;copied.value=false;void run(async epoch=>{const data=await props.request('/account/shared-spaces/'+encodeURIComponent(id)+'/invite','POST',{email:email.value.trim(),send_email:true,locale:props.locale.startsWith('zh')?'zh-CN':'en'});if(revision===epoch){invite.value=typeof data.token==='string'?data.token:'';inviteSent.value=data.sent===true;email.value=''}})}
async function copy(){try{await navigator.clipboard.writeText(invite.value);copied.value=true}catch{error.value='Request failed. Please try again.'}}
function requestDevice(){if(!space.value||!selectedDevice.value)return;const id=space.value.id,device=selectedDevice.value;void run(async epoch=>{await props.request(requestPath(id),'POST',{device_id:device});if(revision===epoch)await loadMembers(id,epoch)})}
function decide(){if(!confirm.value||!space.value)return;const id=space.value.id,action=confirm.value;confirm.value=null;void run(async epoch=>{if(action.kind==='cancel-device'&&action.device){await props.request(requestPath(id)+'/cancel','POST',{device_id:action.device.device_id,share_epoch:action.device.share_epoch})}else{await props.request('/account/shared-spaces/'+encodeURIComponent(id)+'/'+action.kind,'POST', action.kind==='remove'?{account_id:action.member}:{})};if(revision===epoch){invite.value='';await refresh(epoch)}})}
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
        <div class="inline"><h2>{{space.name}}</h2><span class="subtle">{{t(space.role==='owner'?'Owner':'Member')}}</span></div>
        <p class="subtle">{{t('Device sharing is not enabled yet.')}}</p>
        <template v-if="space.role==='owner'">
          <form class="shared-space-form" @submit.prevent="sendInvite"><label for="space-email">{{t('Email address')}}</label><div class="inline"><input id="space-email" v-model="email" type="email" autocomplete="off" required :disabled="busy"><button type="submit" class="primary" :disabled="busy||!email.trim()">{{t('Invite by email')}}</button></div></form>
          <div v-if="invite" class="shared-space-form"><p class="subtle" role="status">{{t(inviteSent?'Invitation email accepted for delivery.':'Email delivery not confirmed. You can copy the invitation code.')}}</p><label for="invite-receipt">{{t('Invitation code')}}</label><div class="inline"><input id="invite-receipt" :value="invite" readonly><button type="button" class="ghost" @click="copy">{{t(copied?'Copied':'Copy invitation')}}</button></div></div>
          <h3>{{t('Devices')}}</h3>
          <form class="shared-space-form" @submit.prevent="requestDevice"><label for="share-device">{{t('Select device')}}</label><div class="inline"><select id="share-device" v-model="selectedDevice" :disabled="busy"><option value="">{{t('Select device')}}</option><option v-for="device in candidates" :key="device.id" :value="device.id">{{device.device_name}}</option></select><button type="submit" class="ghost" :disabled="busy||!selectedDevice">{{t('Request sharing')}}</button></div></form>
          <p v-if="!deviceRequests.length" class="subtle">{{t('No device requests yet.')}}</p>
          <div v-for="pending in deviceRequests" :key="pending.device_id" class="inline shared-member"><div><strong>{{deviceName(pending.device_id)}}</strong><p class="subtle pending-label">{{t('Pending local consent')}}</p></div><button type="button" class="ghost" :disabled="busy" @click="confirm={kind:'cancel-device',device:pending}">{{t('Cancel request')}}</button></div>
          <h3>{{t('Members')}}</h3><p v-if="!members.length" class="subtle">{{t('No members yet.')}}</p>
          <div v-for="member in members" :key="member.account_id" class="inline shared-member"><span>{{member.email||t('Unknown member')}}</span><button type="button" class="ghost" :disabled="busy" @click="confirm={kind:'remove',member:member.account_id}">{{t('Remove')}}</button></div>
        </template>
        <button v-else class="ghost" type="button" :disabled="busy" @click="confirm={kind:'leave'}">{{t('Leave')}}</button>
        <div v-if="confirm" class="shared-confirm" role="group" aria-live="polite"><p>{{t(confirm.kind==='leave'?'Confirm leave?':confirm.kind==='cancel-device'?'Confirm cancellation?':'Confirm removal?')}}</p><div class="inline"><button class="primary" type="button" @click="decide">{{t('Confirm')}}</button><button class="ghost" type="button" @click="confirm=null">{{t('Cancel')}}</button></div></div>
      </section>
    </div>
  </div>
</template>
<style scoped>
.shared-space-layout,.shared-space-actions,.shared-space-form,.shared-space-detail,.shared-space-list{display:grid;gap:12px}.shared-space-grid{display:grid;grid-template-columns:minmax(160px,260px) minmax(0,1fr);gap:16px;align-items:start}.shared-space-form label{font-weight:600}.shared-space-form .inline{display:flex;gap:8px;flex-wrap:wrap}.shared-space-form input,.shared-space-form select{flex:1;min-width:0;max-width:100%}.pending-label{margin:3px 0 0}.shared-space-row{display:flex;justify-content:space-between;gap:8px;text-align:left;min-height:44px;overflow-wrap:anywhere}.shared-space-row[aria-pressed=true]{border-color:var(--accent);font-weight:600}.shared-member{justify-content:space-between;gap:8px;overflow-wrap:anywhere}.shared-space-detail h2,.shared-space-detail h3{margin:0;overflow-wrap:anywhere}.shared-confirm{padding:12px;border:1px solid currentColor;border-radius:8px;display:grid;gap:8px}@media(max-width:650px){.shared-space-grid{grid-template-columns:1fr}.shared-space-form button{min-height:44px}}
</style>