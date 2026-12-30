import { mountLanguage } from './language.ts';
import { mountTheme, readTheme, applyTheme } from './theme.ts';
import { mountDevices } from './devices.ts';
import { emptyGroups, readDeviceGroups, validGroupReceipt } from './device-groups.ts';
import { mountPairPanel } from './pairing.ts';
import { FULL_ACCOUNT, FULL_ROOT } from './pairing-contract';
import { mountConnector } from './connector.ts';
import { mountAccountViews } from './account-view';
import { mountSharedSpaces } from './shared-spaces';
import { mountAuthorizedClients } from './authorized-clients';
import { readAuthorizedClientPage } from './authorized-clients-contract';
import { emailAuthText } from './email-auth-copy';
import { captureAccountFlow, readAccountCapabilities, submitAccount, linkGoogle } from './account-http';
const zh={
  "Main navigation":"主导航",
  "Devices":"设备",
  "Shared spaces":"共享空间",
  "Pairing":"配对",
  "AI assistants":"AI 助手",
  "Account":"账户",
  "Usage":"用量",
  "Monthly tool calls":"本月调用次数",
  "Loading usage…":"正在加载用量…",
  "Usage unavailable":"暂时无法获取用量",
  "Next reset":"下次重置",
  "{n} remaining":"剩余 {n} 次",
  "{n} in progress":"{n} 次调用进行中",
  "Unlimited":"不限次数",
  "You have used at least 80% of your monthly allowance.":"本月调用额度已使用至少 80%。",
  "Monthly allowance reached. New metered calls resume after the reset.":"本月额度已用尽，重置后可继续发起计费调用。",
  "All remaining calls are currently reserved.":"剩余额度暂由进行中的调用占用。",
  "Your devices, connected.":"连接你的设备",
  "Device summary":"设备概览",
  "Total devices":"全部设备",
  "Search devices":"搜索设备",
  "All statuses":"全部状态",
  "All groups":"全部分组",
  "No matching devices":"没有符合条件的设备",
  "Updating…":"正在更新…",
  "Update result unconfirmed":"更新结果未确认",
  "Updated successfully":"更新成功",
  "Update declined":"更新被拒绝",
  "Device has active tasks":"设备有任务正在执行",
  "Device actions for {name}":"{name} 的操作",
  "Client actions for {name}":"{name} 的操作",
  "Device status filter":"设备状态筛选",
  "Device group filter":"设备分组筛选",
  "{from}–{to} of {total}":"第 {from}–{to} 台，共 {total} 台",
  "Update request failed":"更新请求失败",


  "Groups":"分组",
  "New group":"新建分组",
  "Ungrouped":"未分组",
  "Group name":"分组名称",
  "Rename group":"重命名分组",
  "Delete group":"删除分组",
  "Move to group":"移动到分组",
  "No group":"不分组",
  "This only removes the group. Its devices stay paired.":"仅删除分组，设备配对保持不变。",
  "No devices in this group":"此分组暂无设备",
  "Group name already in use":"分组名称已存在",
  "Invalid group name":"分组名称无效",
  "Group or device no longer exists":"分组或设备已不存在",
  "Group updated":"分组已更新",
  "Group actions for {name}":"{name} 的分组操作",
  "Choose a group for {name}.":"选择 {name} 所属分组。",
  "Group refresh unavailable":"分组加载失败",
  "Group names are only visible in this dashboard.":"分组仅用于网页管理。",
  "Delete":"删除",

  "Language": "语言",
  "Sign out": "退出登录",
  "Checking sign-in status…": "正在检查登录状态…",
  "Try again": "重试",
  "Previous page": "上一页",
  "Next page": "下一页",
  "Show credential": "显示凭据",
  "Enter your credential": "请输入凭据",
  "Device": "设备",
  "Status": "状态",
  "Client version": "客户端版本",
  "Actions": "操作",
  "Local development preview. Google and email OAuth are not enabled.": "本地开发预览，暂未启用 Google 或邮箱 OAuth。",
  "Local test owner credential": "本地测试凭据",
  "Continue": "继续",
  "The credential remains in this page’s memory and is not saved in the browser.": "凭据仅保留在当前页面内存中，不会保存到浏览器。",
  "Sign in with the verified owner account. This is a local development preview.": "请使用已验证的所有者账号登录。当前为本地开发预览。",
  "Sign in": "登录",
  "Sign in with test identity provider": "使用测试身份提供方登录",
  "Sign in with Google": "使用 Google 账号登录",
  "Your devices": "我的设备",
  "Connect your computers and use them with AI assistants.": "连接电脑，让 AI 助手直接协助你工作。",
  "Refresh": "刷新",
  "Registered devices": "已注册设备",
  "Authorized clients": "已授权客户端",
  "Authorized": "已授权",
  "Client details": "客户端详情",
  "Latest expiry: {time}": "最晚到期：{time}",
  "Client details for {name}": "{name} 的客户端详情",
  "Device details for {name}": "{name} 的设备详情",
  "Expires {time}": "到期时间：{time}",
  "{days} days remaining": "剩余 {days} 天",
  "Authorization expiry unknown": "授权期限未知",
  "Extend authorization": "延长授权",
  "Keep the same authorization for {name}. Maximum validity is 90 days from today.": "继续为 {name} 保留原授权，有效期最长为从今天起 90 天。",
  "Extend by": "延长时间",
  "{days} days": "{days} 天",
  "New expiration: {time}": "新的到期时间：{time}",
  "Authorization changed. Refresh and try again.": "授权状态已变更，请刷新后重试。",
  "Authorization extended": "已延长授权",
  "OS not reported": "系统未上报",
  "Device details": "设备详情",
  "Last connection event: {time}": "最后连接记录：{time}",
  "Last connection event unknown": "连接记录未知",
  "Use ai-commander update once to {version}": "请执行 ai-commander update 更新至 {version}",
  "Authorized at {time}": "授权时间：{time}",
  "Loading authorized clients…": "正在加载已授权客户端…",
  "Could not load authorized clients": "无法加载已授权客户端",
  "No authorized clients yet.": "暂无已授权客户端。",
  "Revoke client authorization": "撤销客户端授权",
  "Revoke {name} for this account? The client must be authorized again. Devices remain paired.": "确定撤销 {name} 对当前账户的授权？该客户端需要重新授权，设备配对保留。",
  "Client authorization revoked": "已撤销客户端授权",
  "Pair a device": "配对设备",
  "Install the client": "安装客户端",
  "Operating system": "操作系统",
  "Installation command": "安装命令",
  "Copy command": "复制命令",
  "Copy the command from the field": "复制失败，请手动复制命令",
  "Verify the device": "验证设备",
  "Please wait…": "请稍候…",
  "Enter the code shown on your device.": "输入设备显示的验证码。",
  "Verification code": "验证码",
  "Enter the verification code.": "请输入验证码。",
  "Use the 12-character code (0–9, A–F).": "请输入 12 位验证码（0–9、A–F）。",
  "Device code": "设备验证码",
  "Verify": "验证",
  "Check this device": "确认此设备",
  "Authorize device": "授权设备",
  "Machine-wide Linux root access": "Linux 整机 root 权限",
  "This device has locally authorized machine-wide root access. Authorized MCP clients on your account may use it.": "设备已在本机授权整机 root 权限。你账号下已授权的 MCP 客户端均可使用该设备。",
  "Current OS account access": "当前操作系统账户访问范围",
  "The device has authorized access within its current operating-system account. Authorized MCP clients on your account may use this device.": "设备已在本机确认当前操作系统账户的访问范围。你账号下已授权的 MCP 客户端均可使用该设备。",
  "Authorized MCP client": "已授权的 MCP 客户端",
  "Connect and authorize an MCP client first, then verify again.": "请先连接并授权 MCP 客户端，再重新验证。",
  "The previously selected client is no longer eligible. Verify again or reconnect that client.": "此前选定的客户端已不再符合授权条件。请重新验证，或重新连接该客户端。",
  "Previously selected client (locked)": "此前选定的客户端（不可更改）",
  "Unnamed client": "未命名客户端",
  "Unverified client name": "客户端名称未经验证",
  "Selected": "已选定",
  "Client identity and callbacks": "客户端身份与回调地址",
  "Client ID": "客户端 ID",
  "Active callbacks": "有效回调地址",
  "Cancel": "取消",
  "Connect an AI assistant": "连接 AI 助手",
  "Use your own Remote MCP endpoint with ChatGPT, Claude or Codex.": "在 ChatGPT、Claude 或 Codex 中添加下方地址。",
  "Select AI client": "选择 AI 客户端",
  "Other": "其他",
  "Connection guide": "接入指南",
  "Set up with your AI": "让 AI 帮你接入",
  "Copy the setup prompt into your AI client. Sign in yourself when asked.": "将接入提示词发送给 AI，浏览器授权时由你登录确认。",
  "Copy setup prompt": "复制接入提示词",
  "Setup prompt": "接入提示词",
  "Copy the setup prompt manually": "复制失败，请手动复制接入提示词",
  "Manual setup": "手动接入",
  "Copy command": "复制命令",
  "AI-assisted setup": "AI 辅助接入",
  "Open Gemini Apps": "打开 Gemini 应用",
  "Open Claude Connectors": "打开 Claude 连接器",
  "Open ChatGPT Plugins": "打开 ChatGPT 插件",
  "Official client documentation": "官方接入文档",
  "MCP server URL": "MCP 服务器地址",
  "Copy": "复制",
  "This preview uses a loopback address. Public deployment is not enabled.": "当前预览使用本地回环地址，未启用公网部署。",
  "Help": "帮助",
  "Online": "在线",
  "Offline": "离线",
  "Offline · Reconnecting": "离线 · 重连中",
  "Version not reported": "版本未上报",
  "Device-reported {version} · {channel}": "设备自报 {version} · {channel}",
  "Preview": "预览版",
  "Stable": "稳定版",
  "Pre-release": "预发布版",
  "Preview update available: {version}": "可升级预览版：{version}",
  "Matches published preview": "与当前已发布预览版一致",
  "Newer than the published preview": "高于当前已发布预览版",
  "Stable update available: {version}": "可升级稳定版：{version}",
  "Matches published stable version": "与当前已发布稳定版一致",
  "Newer than the published stable version": "高于当前已发布稳定版",
  "No stable release listed": "暂无已列出的稳定版",
  "Manual upgrade only": "仅支持手动升级",
  "Use the tray to update once to {version}": "请先从托盘更新至 {version}",
  "Update to {version}": "更新至 {version}",
  "Update device": "更新设备",
  "Update": "更新",
  "Update {name} to {version}? Remote access will pause while the device restarts.": "将 {name} 更新至 {version}？设备端程序重启时，远程连接会短暂中断。",
  "Update requested. Check the version after reconnection.": "已请求更新，设备重新连接后请核对版本。",
  "Device has active tasks. Wait and manually retry the update.": "设备有任务正在执行，请等待任务结束后手动更新。",
  "Update unavailable. Refresh the device list.": "更新已不可用，请刷新设备列表。",
  "Update status unknown. Check the device before retrying.": "更新结果未确认，请先核对设备状态。",
  "Rename device": "重命名设备",
  "Rename {name}": "重命名 {name}",
  "Device name": "设备名称",
  "Original name: {name}": "原始名称：{name}",
  "Only the display name changes. The original device name and permissions stay the same.": "仅修改显示名称，不改变设备原始名称和权限。",
  "Restore original name": "恢复原始名称",
  "Use at most 64 characters.": "名称最多 64 个字符。",
  "Device name updated": "设备名称已更新",
  "This name is already used by another device": "此名称已被其他设备使用",
  "Invalid device name": "设备名称无效",
  "Save": "保存",
  "Disconnect": "断开连接",
  "Revoke": "撤销授权",
  "Disconnect device": "断开设备连接",
  "Revoke device access": "撤销设备授权",
  "Stop remote access to {name}? Running tasks will be interrupted.": "确定停止对 {name} 的远程访问？正在运行的任务将被中断。",
  "Revoke access for {name}? A new pairing will be required.": "确定撤销 {name} 的访问权限？此设备需要重新配对。",
  "Device rejected disconnect": "设备拒绝断开连接",
  "Disconnect requested": "已请求断开连接",
  "Device revoked": "已撤销设备授权",
  "{count} device": "{count} 台设备",
  "{count} devices": "{count} 台设备",
  "No devices yet. Pair a device to get started.": "暂无设备，配对一台设备即可开始使用。",
  "Sign-out failed": "退出登录失败",
  "Could not check sign-in status": "无法检查登录状态",
  "Copied": "已复制",
  "Copy the URL from the field": "复制失败，请手动复制地址",
  "Authorized. Waiting for the device to connect.": "设备已授权，正在等待连接。",
  "Sign in first": "请先登录",
  "Unexpected response": "服务器返回了非预期响应",
  "Request failed: {status}": "请求失败（HTTP {status}）",
  "Request failed. Please try again.": "操作失败，请重试。",
  "Sign in with the verified owner account.": "请使用已验证的所有者账号登录。",
};
const configuredOrigin=document.documentElement.dataset.releaseOrigin;
const releaseOrigin=typeof configuredOrigin==='string' && /^https:\/\/[a-z0-9.-]+(?::[1-9][0-9]{0,4})?$/.test(configuredOrigin)?configuredOrigin:'https://ai-commander.hcsi.cc';
const configuredRepository=document.documentElement.dataset.releaseRepository;
const releaseRepository=typeof configuredRepository==='string' && /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(configuredRepository)?configuredRepository:'hctty27/ai-commander';
const configuredCloudRepository=document.documentElement.dataset.cloudRepository;
const cloudRepository=typeof configuredCloudRepository==='string' && /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(configuredCloudRepository)?configuredCloudRepository:'hctty27/ai-commander-cloud';
const helpLink=document.getElementById('project-help');
if(helpLink)helpLink.href='https://github.com/'+cloudRepository+'/blob/main/docs/help/pair-device.md';
// Official defaults remain exact for existing installers and local previews.
const installCommands=Object.freeze({linux:"curl -fsSL https://ai-commander.hcsi.cc/install/linux.sh | sh",windows:"irm https://ai-commander.hcsi.cc/install/windows.ps1 | iex"});
const configuredInstallCommands=releaseOrigin==='https://ai-commander.hcsi.cc'?installCommands:Object.freeze({linux:"curl -fsSL "+releaseOrigin+"/install/linux.sh | sh",windows:"irm "+releaseOrigin+"/install/windows.ps1 | iex"});
const LOCALE_KEY='ai-commander.dashboard.locale';
function initialLocale(){
 try{const saved=localStorage.getItem(LOCALE_KEY);if(saved==='zh-CN'||saved==='en')return saved}catch{}
 const regional=document.documentElement.dataset.regionalLanguage;
 if(regional==='zh-CN'||regional==='en')return regional;
 const preferred=Array.from(navigator.languages||[]).find(value=>typeof value==='string'&&value.trim())||navigator.language||'';
 return /^zh(?:-|$)/i.test(preferred)?'zh-CN':'en';
}
let locale=initialLocale(),devices=[],lastMessage=null;
let groupingEnabled=false,groupsAvailable=false,groupRows=emptyGroups(),groupRevision=0;
let monthlyUsageEnabled=false,monthlyUsage=null,usageRevision=0,usageBusy=false;
function t(key,values={}){const phrase=locale==='zh-CN'?(zh[key]||emailAuthText(locale,key)):key;return phrase.replace(/\{(\w+)\}/g,(_,name)=>String(values[name]??''))}
function applyLocale(){
 document.documentElement.lang=locale;
 for(const n of document.querySelectorAll('[data-i18n]'))n.textContent=t(n.dataset.i18n);
 for(const n of document.querySelectorAll('[data-placeholder]'))n.placeholder=t(n.dataset.placeholder);
 for(const n of document.querySelectorAll('[data-aria]'))n.setAttribute('aria-label',t(n.dataset.aria));
 languageControl.setLocale(locale);themeControl.setLocale(locale);pairView.setLocale(locale);connectorView.setLocale(locale);accountViews.setLocale(locale);authorizedClientView.setLocale(locale);sharedSpaceView.setLocale(locale);
 if(loggedIn()){renderDevices();renderUsage()}
 if(lastMessage)$('message').textContent=t(lastMessage.key,lastMessage.values);
}
function setLocale(next){locale=next;try{localStorage.setItem(LOCALE_KEY,next)}catch{}applyLocale()}
class UiError extends Error{constructor(key,values={}){super(key);this.key=key;this.values=values}}
class StaleSession extends Error{}
function showError(error){if(error instanceof StaleSession)return;message(error instanceof UiError?error.key:'Request failed. Please try again.',true,error instanceof UiError?error.values:{})}

const $=id=>document.getElementById(id);let owner='',csrf='',mode='loading',noticeTimer=null,refreshTimer=null;
let sessionEpoch=0, sessionController=new AbortController(),authInitController=null,signoutPending=false;
let sessionRenewAt=Infinity,renewInFlight=false;
function scheduleSessionRenewal(seconds){sessionRenewAt=Number.isSafeInteger(seconds)&&seconds>=0&&seconds<=604800?Date.now()+seconds*1000:Infinity}
async function maybeRenewSession(){
 if(document.hidden||mode!=='oidc'||!csrf||renewInFlight||Date.now()<sessionRenewAt)return;
 const epoch=sessionEpoch;renewInFlight=true;
 // Ordinary active user interaction renews only the currently signed-in
 // browser credential, never a background poll or a remote OAuth grant.
 sessionRenewAt=Date.now()+60000;
 try{
   const response=await fetch('/admin/session/renew',{method:'POST',credentials:'same-origin',cache:'no-store',headers:{'X-AIC-CSRF':csrf},signal:sessionController.signal});
   ensureSession(epoch);
   if(response.ok){const value=await response.json();ensureSession(epoch);scheduleSessionRenewal(value.session_renew_after)}
 }catch(e){/* retain the original valid session; existing refresh handles auth failure */}
 finally{if(epoch===sessionEpoch)renewInFlight=false}
}
document.addEventListener('pointerdown',()=>void maybeRenewSession(),{passive:true});
document.addEventListener('keydown',()=>void maybeRenewSession());
document.addEventListener('visibilitychange',()=>{if(!document.hidden)void maybeRenewSession()});
let accountCapabilities={enabled:false,registration:false,identity:null,authorizedClients:false,sharedSpaces:false};
let authorizedClientRows=[],authorizedClientRevision=0,authorizedClientNavigation={previous:null,next:null};
const accountFlow=captureAccountFlow(new URL(location.href),path=>history.replaceState(null,'',path));
function ensureSession(epoch){if(epoch!==sessionEpoch)throw new StaleSession()}
function combineSignal(outer){
 const scoped=sessionController.signal;
 if(!outer)return {signal:scoped,cleanup:()=>{}};
 const controller=new AbortController();const abort=()=>controller.abort();
 if(scoped.aborted||outer.aborted)abort();else{scoped.addEventListener('abort',abort,{once:true});outer.addEventListener('abort',abort,{once:true})}
 return {signal:controller.signal,cleanup:()=>{scoped.removeEventListener('abort',abort);outer.removeEventListener('abort',abort)}};
}
function clearMessage(){clearTimeout(noticeTimer);$('message').textContent='';$('message').classList.remove('error');lastMessage=null}

function positionMessage(){
 if(!lastMessage)return;
 const header=document.querySelector('.header');
 if(header)$('message').style.setProperty('--message-top',Math.min(144, Math.max(12,Math.ceil(header.getBoundingClientRect().bottom+8)))+'px');
}
function message(key,error=false,values={}){const n=$('message');lastMessage={key,values};positionMessage();n.textContent=t(key,values);n.classList.toggle('error',error);clearTimeout(noticeTimer);noticeTimer=setTimeout(()=>{n.textContent='';lastMessage=null},3500)}
if(typeof ResizeObserver==='function')new ResizeObserver(positionMessage).observe(document.querySelector('.header'));
window.addEventListener('scroll',positionMessage,{passive:true});
window.addEventListener('resize',positionMessage,{passive:true});
function clearMatchingMessage(key){if(lastMessage?.key===key){clearTimeout(noticeTimer);$('message').textContent='';$('message').classList.remove('error');lastMessage=null}}
function loggedIn(){return mode==='oidc'?Boolean(csrf):mode==='local'&&Boolean(owner)}
async function request(path,method='GET',body,signal,epoch=sessionEpoch){
 ensureSession(epoch);
 if(!loggedIn())throw new UiError('Sign in first');
 const headers=mode==='oidc'?(method==='GET'?{}:{'X-AIC-CSRF':csrf}):{Authorization:`Bearer ${owner}`};
 const linked=combineSignal(signal);
 const opts={method,headers,cache:'no-store',credentials:mode==='oidc'?'same-origin':'omit',signal:linked.signal};
 if(body!==undefined){opts.headers['Content-Type']='application/json';opts.body=JSON.stringify(body)}
 if(path==='/device/update'&&method==='POST'&&body?.background===true)opts.keepalive=true;
 let res,data;
 try{
   res=await fetch(path,opts);ensureSession(epoch);
   try{data=await res.json()}catch{ensureSession(epoch);throw new UiError('Unexpected response')}
   ensureSession(epoch);
 }catch(error){ensureSession(epoch);throw error}finally{linked.cleanup()}
 if(!res.ok){if(res.status===401&&mode==='oidc')resetSession();
  if(path==='/device/update'&&res.status===409&&data?.error==='update_busy')throw new UiError('Device has active tasks. Wait and manually retry the update.',{status:409});
  throw new UiError('Request failed: {status}',{status:res.status})}
 return data
}
// Checked against the published GitHub release; updated only after a new
// release is actually published. No external queries or automatic upgrades.
const publishedReleases=Object.freeze({Preview:'v0.1.0-preview.1'});
function parseReleaseTag(raw){
 if(typeof raw!=='string'||raw.length>64)return null;
 const m=/^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$/.exec(raw);
 if(!m||m[0]!==raw)return null;
 const pre=m[4]?m[4].split('.'):[];
 if(pre.some(x=>/^0[0-9]+$/.test(x)))return null;
 return {core:m.slice(1,4),pre,channel:pre.length?(pre[0]==='preview'?'Preview':'Pre-release'):'Stable'};
}
function compareNumber(a,b){return a.length!==b.length?(a.length<b.length?-1:1):(a===b?0:a<b?-1:1)}
function compareReleaseTags(a,b){
 for(let i=0;i<3;i++){const d=compareNumber(a.core[i],b.core[i]);if(d)return d}
 if(!a.pre.length||!b.pre.length)return a.pre.length===b.pre.length?0:a.pre.length?-1:1;
 for(let i=0;i<Math.min(a.pre.length,b.pre.length);i++){
  const x=a.pre[i],y=b.pre[i],xn=/^[0-9]+$/.test(x),yn=/^[0-9]+$/.test(y);
  if(x===y)continue;
  if(xn&&yn)return compareNumber(x,y);
  if(xn!==yn)return xn?-1:1;
  return x<y?-1:1;
 }
 return a.pre.length===b.pre.length?0:a.pre.length<b.pre.length?-1:1;
}
Object.assign(globalThis,{parseReleaseTag,compareReleaseTags});
function deviceRelease(d){
 const tag=d.status==='online'?parseReleaseTag(d.release_version):null;
 if(!tag)return {label:t('Version not reported')};
 const info={label:t('Device-reported {version} · {channel}',{version:d.release_version,channel:t(tag.channel)})};
 // Stable releases differ by platform; the device wire reports only a version.
 // Never infer OS from a name, a version, or a browser/device request.
 if(tag.channel==='Stable'){
  const stable={label:t('{version} · {channel}',{version:d.release_version,channel:t(tag.channel)})};
  const manual=parseReleaseTag(d.manual_update_version);
  if((d.platform==='windows'||d.platform==='linux')&&!d.update&&manual?.channel==='Stable'&&compareReleaseTags(tag,manual)<0){
   stable.status=t(d.platform==='windows'?'Use the tray to update once to {version}':'Use ai-commander update once to {version}',{version:d.manual_update_version});
  }
  return stable;
 }
 // Preview notices remain advisory and compare only that same channel.
 const publishedRelease=publishedReleases[tag.channel];
 const published=parseReleaseTag(publishedRelease);
 if(published?.channel===tag.channel){
  const order=compareReleaseTags(tag,published),preview=tag.channel==='Preview';
  if(order<0){
   info.link=t(preview?'Preview update available: {version}':'Stable update available: {version}',{version:publishedRelease});
   info.href='https://github.com/'+releaseRepository+'/releases/tag/'+publishedRelease;
   info.status=t('Manual upgrade only');
  }else{
   info.status=t(preview?(order===0?'Matches published preview':'Newer than the published preview'):(order===0?'Matches published stable version':'Newer than the published stable version'));
  }
 }
 return info;
}
async function deviceAction(kind,d){
 const epoch=sessionEpoch;
 try{
  if(kind==='update'){
   if(!d.update || !devices.some(row=>row.id===d.id&&row.status==='online'&&row.update?.id===d.update.id)){
    message('Update unavailable. Refresh the device list.',true);return 'rejected';
   }
   let outcome='unknown';
   const controller=new AbortController(),deadline=setTimeout(()=>controller.abort(),30000);
   try{
    const result=await request('/device/update','POST',{device_id:d.id,offer_id:d.update.id,background:true},controller.signal,epoch);
    if(result?.status!=='requested'||result.version!==d.update.version)throw new UiError('Unexpected response');
    outcome='requested';
   }catch(error){
    ensureSession(epoch);
    const refused=error instanceof UiError&&(error.key==='Device has active tasks. Wait and manually retry the update.'||[404,409].includes(error.values?.status));
    outcome=refused?'rejected':'unknown';
    message(error instanceof UiError && error.key==='Device has active tasks. Wait and manually retry the update.'?
     error.key:error instanceof UiError && [404,409].includes(error.values?.status)?
     'Update unavailable. Refresh the device list.':'Update status unknown. Check the device before retrying.',true);
   }finally{clearTimeout(deadline)}
   try{await refresh(undefined,epoch)}catch(error){showError(error)}
   return outcome;
  }else if(kind==='disconnect'){
   const result=await request('/device/disconnect','POST',{device_id:d.id},undefined,epoch);
   if(result.isError)throw new UiError('Device rejected disconnect');
   message('Disconnect requested');await refresh(undefined,epoch);
  }else if(kind==='revoke'){
   await request('/device/revoke','POST',{device_id:d.id},undefined,epoch);message('Device revoked');await refresh(undefined,epoch);
  }
 }catch(e){showError(e)}
}
async function renameDevice(device,alias){
 const epoch=sessionEpoch;
 try {
  const result=await request('/device/rename','POST',{device_id:device.id,alias},undefined,epoch);
  if(result?.renamed!==true||result.device_id!==device.id)throw new UiError('Unexpected response');
  await refresh(undefined,epoch);
  message('Device name updated');
  return null;
 } catch(error) {
  if(error instanceof UiError && error.values?.status===409)return 'This name is already used by another device';
  if(error instanceof UiError && error.values?.status===400)return 'Invalid device name';
  if(error instanceof StaleSession)return 'Sign in first';
  return 'Request failed. Please try again.';
 }
}
async function groupAction(kind,payload){
 const epoch=sessionEpoch;
 if(!loggedIn()||!groupingEnabled||!groupsAvailable)return 'Group refresh unavailable';
 try{
   const result=await request('/device-groups/'+kind,'POST',payload,undefined,epoch);
   if(!validGroupReceipt(kind,payload,result))throw new UiError('Unexpected response');
   await refresh(undefined,epoch);ensureSession(epoch);
   message('Group updated');return null;
 }catch(error){
   if(error instanceof StaleSession)return 'Sign in first';
   if(error instanceof UiError&&error.values?.status===409)return 'Group name already in use';
   if(error instanceof UiError&&error.values?.status===400)return 'Invalid group name';
   if(error instanceof UiError&&error.values?.status===404)return 'Group or device no longer exists';
   return 'Request failed. Please try again.';
 }
}
const deviceView=mountDevices(t,deviceRelease,deviceAction,renameDevice,groupAction);
function renderDevices(){
 const d=devices,online=d.filter(row=>row.status==='online').length;
 $('device-count').textContent=t(d.length===1?'{count} device':'{count} devices',{count:d.length});
 $('summary-total').textContent=String(d.length);$('summary-online').textContent=String(online);$('summary-offline').textContent=String(d.length-online);
 deviceView.update(d,locale,groupRows,groupingEnabled&&groupsAvailable,sessionEpoch)
}
async function refresh(signal,epoch=sessionEpoch){
 ensureSession(epoch);if(!loggedIn())return;const revision=++groupRevision;
 const d=await request('/devices','GET',undefined,signal,epoch);ensureSession(epoch);if(!loggedIn())return;
 if(groupingEnabled){
   let next=emptyGroups(),available=false;
   try{next=readDeviceGroups(await request('/device-groups','GET',undefined,signal,epoch));available=true}catch(error){ensureSession(epoch)}
   if(revision!==groupRevision)return;
   groupRows=next;groupsAvailable=available;
 }
 if(revision!==groupRevision)return;devices=d;renderDevices()
}
async function refreshAuthorizedClients(epoch=sessionEpoch,query={}){
 ensureSession(epoch);
 if(!loggedIn()||!accountCapabilities.authorizedClients)return;
 const revision=++authorizedClientRevision,controller=new AbortController(),deadline=setTimeout(()=>controller.abort(),12000);
 authorizedClientView.update(authorizedClientRows,'loading',epoch);
 try{
   const suffix=new URLSearchParams(query).toString();
   const result=readAuthorizedClientPage(await request('/account/clients'+(suffix?'?'+suffix:''),'GET',undefined,controller.signal,epoch));
   ensureSession(epoch);
   if(revision!==authorizedClientRevision)return;
   authorizedClientRows=result.rows;authorizedClientNavigation={previous:result.previous,next:result.next};authorizedClientView.update(result.rows,'ready',epoch,authorizedClientNavigation);
 }catch(e){
   if(epoch!==sessionEpoch||revision!==authorizedClientRevision)return;
   authorizedClientRows=[];authorizedClientView.update([],'error',epoch);
 }finally{clearTimeout(deadline)}
}
async function pageAuthorizedClients(direction,cursor){
 return refreshAuthorizedClients(sessionEpoch,{[direction==='previous'?'before_client':'after_client']:cursor});
}
async function pageAuthorizedFamilies(client,direction,cursor){
 const epoch=sessionEpoch,revision=authorizedClientRevision;
 if(!loggedIn()||!authorizedClientRows.some(row=>row.client_id===client.client_id))return;
 const controller=new AbortController(),deadline=setTimeout(()=>controller.abort(),12000);
 try{
   const query=new URLSearchParams({client:client.client_id,[direction==='previous'?'before_family':'after_family']:cursor});
   const result=readAuthorizedClientPage(await request('/account/clients?'+query,'GET',undefined,controller.signal,epoch));
   ensureSession(epoch);if(revision!==authorizedClientRevision)return;
   if(result.rows.length!==1||result.rows[0].client_id!==client.client_id){await refreshAuthorizedClients(epoch);return}
   authorizedClientRows=authorizedClientRows.map(row=>row.client_id===client.client_id?result.rows[0]:row);
   authorizedClientView.update(authorizedClientRows,'ready',epoch,authorizedClientNavigation);
 }catch(e){if(epoch===sessionEpoch&&revision===authorizedClientRevision)showError(e)}
 finally{clearTimeout(deadline)}
}
async function revokeAuthorizedClient(client){
 const epoch=sessionEpoch;
 if(!loggedIn()||!accountCapabilities.authorizedClients||!authorizedClientRows.some(row=>row.client_id===client.client_id))return;
 const controller=new AbortController(),deadline=setTimeout(()=>controller.abort(),15000);
 try{
   const result=await request('/account/clients/revoke','POST',{client_id:client.client_id},controller.signal,epoch);
   ensureSession(epoch);
   if(!result||result.revoked!==true)throw new UiError('Unexpected response');
   authorizedClientRows=authorizedClientRows.filter(row=>row.client_id!==client.client_id);
   ++authorizedClientRevision;
   authorizedClientView.update(authorizedClientRows,'ready',epoch);
   message('Client authorization revoked');
 }catch(e){if(epoch===sessionEpoch)showError(e)}
 finally{clearTimeout(deadline)}
 if(epoch===sessionEpoch)await refreshAuthorizedClients(epoch);
}
async function extendAuthorizedClient(client,family,days){
 const epoch=sessionEpoch;
 if(!loggedIn()||!accountCapabilities.authorizedClients||!authorizedClientRows.some(row=>row.client_id===client.client_id&&row.grant_families.some(g=>g.id===family.id&&g.expires_at===family.expires_at)))return false;
 const controller=new AbortController(),deadline=setTimeout(()=>controller.abort(),15000);
 try{
   const result=await request('/account/clients/extend','POST',{client_id:client.client_id,family_id:family.id,expected_expires_at:family.expires_at,days},controller.signal,epoch);
   ensureSession(epoch);
   if(!Number.isSafeInteger(result?.expires_at)||result.expires_at<=family.expires_at)throw new UiError('Unexpected response');
   message('Authorization extended');return true;
 }catch(e){if(epoch===sessionEpoch)showError(e);return false}
 finally{clearTimeout(deadline);if(epoch===sessionEpoch)await refreshAuthorizedClients(epoch)}
}
document.addEventListener('toggle',event=>{
 const menu=event.target;
 if(!(menu instanceof HTMLDetailsElement)||!menu.matches('.compact-menu')||!menu.open)return;
 for(const other of document.querySelectorAll('details.compact-menu[open]'))if(other!==menu)other.open=false;
 const content=menu.querySelector('.compact-menu-content');
 if(content){menu.removeAttribute('data-up');const b=content.getBoundingClientRect();const trigger=menu.getBoundingClientRect();if(b.bottom>window.innerHeight&&trigger.top>=b.height+8)menu.setAttribute('data-up','true')}
},true);
document.addEventListener('pointerdown',event=>{
 if(event.target.closest('.device-dialog,.device-dialog-overlay,.compact-menu'))return;
 for(const menu of document.querySelectorAll('details.compact-menu[open]'))menu.open=false;
},{passive:true});
document.addEventListener('keydown',event=>{
 if(event.key!=='Escape'||document.querySelector('.device-dialog'))return;
 const menu=document.querySelector('details.compact-menu[open]');if(menu){menu.open=false;menu.querySelector('summary')?.focus()}
});
function readMonthlyUsage(value){
 if(!value||!Number.isSafeInteger(value.used)||value.used<0||!Number.isSafeInteger(value.reserved)||value.reserved<0||!Number.isSafeInteger(value.period_start)||!Number.isSafeInteger(value.resets_at)||value.resets_at<=value.period_start)return null;
 if(value.limit!==null&&(!Number.isSafeInteger(value.limit)||value.limit<=0||!Number.isSafeInteger(value.remaining)||value.remaining<0))return null;
 if(value.limit===null&&value.remaining!==null)return null;
 return value;
}
function renderUsage(){
 const v=monthlyUsage;
 $('usage-content').hidden=!v;
 if(!v)return;
 const number=new Intl.NumberFormat(locale);
 $('usage-used').textContent=number.format(v.used);
 $('usage-limit').textContent=v.limit===null?t('Unlimited'):'/ '+number.format(v.limit);
 const progress=$('usage-progress'),pct=v.limit===null?0:v.used/v.limit*100;
 progress.hidden=v.limit===null;progress.value=Math.min(100,pct);
 $('usage-percent').textContent=v.limit===null?'':new Intl.NumberFormat(locale,{style:'percent',maximumFractionDigits:1}).format(pct/100);
 $('usage-remaining').textContent=v.limit===null?t('Unlimited'):t('{n} remaining',{n:number.format(v.remaining)});
 $('usage-reserved').hidden=v.reserved===0;$('usage-reserved').textContent=t('{n} in progress',{n:number.format(v.reserved)});
 $('usage-reset').textContent=new Intl.DateTimeFormat(locale,{dateStyle:'medium',timeStyle:'short'}).format(new Date(v.resets_at*1000));
 const warning=$('usage-warning');
 warning.hidden=v.limit===null||(pct<80&&v.remaining>0);
 warning.textContent=pct>=100?t('Monthly allowance reached. New metered calls resume after the reset.'):v.remaining===0?t('All remaining calls are currently reserved.'):t('You have used at least 80% of your monthly allowance.');
}
async function refreshUsage(epoch=sessionEpoch){
 if(!monthlyUsageEnabled||usageBusy||!loggedIn())return;
 const revision=++usageRevision;usageBusy=true;
 if(!monthlyUsage){$('usage-loading').hidden=false;$('usage-unavailable').hidden=true;}
 try {
  const v=readMonthlyUsage(await request('/account/usage','GET',undefined,undefined,epoch));
  if(!v)throw new UiError('Unexpected response');
  if(epoch!==sessionEpoch||revision!==usageRevision)return;
  monthlyUsage=v;$('usage-unavailable').hidden=true;renderUsage();
 }catch(error){
  if(epoch===sessionEpoch&&revision===usageRevision){monthlyUsage=null;$('usage-unavailable').hidden=false;renderUsage();}
 }finally{
  if(epoch===sessionEpoch&&revision===usageRevision){usageBusy=false;$('usage-loading').hidden=true;}
 }
}
const consoleViews=['devices','pair','clients','usage','spaces','account'];
function showConsoleView(view,focus=false){
 if(focus)for(const menu of document.querySelectorAll('details.compact-menu[open]'))menu.open=false;
 if(!consoleViews.includes(view)||view==='account'&&!accountCapabilities.identity||view==='usage'&&!monthlyUsageEnabled||view==='spaces'&&!accountCapabilities.sharedSpaces)view='devices';
 for(const section of document.querySelectorAll('[data-console-view]'))section.hidden=section.dataset.consoleView!==view;
 for(const link of document.querySelectorAll('[data-console-nav]')){
   if(link.dataset.consoleNav===view)link.setAttribute('aria-current','page');
   else link.removeAttribute('aria-current');
 }
 if(view==='usage')void refreshUsage();
 sharedSpaceView.show(view==='spaces');
 if(focus){
   window.scrollTo({top:0,behavior:'auto'});
   const heading=document.querySelector('[data-console-view="'+view+'"] h1');
   if(heading){heading.setAttribute('tabindex','-1');heading.focus({preventScroll:true})}
 }
}
function currentConsoleView(){return location.hash.slice(1)||'devices'}
window.addEventListener('hashchange',()=>{if(loggedIn())showConsoleView(currentConsoleView(),true)});
document.querySelector('#app').addEventListener('click',event=>{
 const link=event.target.closest('a[href^="#"]');
 if(!link||event.button!==0||event.metaKey||event.ctrlKey||event.shiftKey||event.altKey)return;
 const view=link.getAttribute('href').slice(1);
 if(!consoleViews.includes(view))return;
 event.preventDefault();
 if(location.hash!=='#'+view)history.pushState(null,'','#'+view);
 showConsoleView(view,true);
});
window.addEventListener('popstate',()=>{if(loggedIn())showConsoleView(currentConsoleView(),true)});
function invalidateSession(){
 sessionController.abort();sessionController=new AbortController();sessionEpoch++;sessionRenewAt=Infinity;renewInFlight=false;
 monthlyUsageEnabled=false;monthlyUsage=null;usageBusy=false;++usageRevision;document.querySelector('[data-console-nav=usage]').hidden=true;renderUsage();$('usage-unavailable').hidden=true;$('usage-loading').hidden=false;
 owner='';csrf='';devices=[];groupingEnabled=false;groupsAvailable=false;groupRows=emptyGroups();++groupRevision;accountCapabilities.identity=null;accountCapabilities.authorizedClients=false;clearInterval(refreshTimer);clearMessage();
 authorizedClientRows=[];authorizedClientNavigation={previous:null,next:null};++authorizedClientRevision;$('authorized-clients').hidden=true;authorizedClientView.update([],'loading',sessionEpoch);
 signoutPending=false;$('signout').disabled=false;
 $('app').hidden=true;$('signout').hidden=true;$('account-root').hidden=true;document.body.removeAttribute('data-console');document.querySelector('[data-console-nav=account]').hidden=true;
 sharedSpaceView.enable(false);document.querySelector('[data-console-nav=spaces]').hidden=true;accountCapabilities.sharedSpaces=false;
 accountViews.setIdentity(null);deviceView.update([],locale,emptyGroups(),false,sessionEpoch);pairView.setLocalizedInstallers(false);pairView.reset();
 $('reload').disabled=false;$('reload').setAttribute('aria-busy','false');
}
function syncSignIn(view=accountFlow.entry){
 const enabled=mode==='oidc'&&accountCapabilities.enabled;
 $('email-auth-root').hidden=!enabled;
 $('signin-title').hidden=enabled;$('signin-lead').hidden=enabled;
 $('local-auth').hidden=mode!=='local';
 $('oidc-auth').hidden=mode!=='oidc'||(enabled&&view!=='login');
 $('auth-divider').hidden=!(enabled&&view==='login');
 $('oidc-auth').querySelector('.notice').hidden=enabled;
 accountViews.show(enabled,accountCapabilities.registration,accountFlow.entry);
}
function resetSession(){invalidateSession();if(consoleViews.includes(location.hash.slice(1)))history.replaceState(null,'',location.pathname+location.search);syncSignIn();$('signin').hidden=false}
async function enterDashboard(signal,epoch=sessionEpoch){
 await refresh(signal,epoch);ensureSession(epoch);
 $('signin').hidden=true;$('app').hidden=false;$('signout').hidden=false;
 const identity=accountCapabilities.identity;
 accountViews.setIdentity(identity);$('account-root').hidden=!identity;document.querySelector('[data-console-nav=account]').hidden=!identity;document.body.dataset.console='ready';document.querySelector('[data-console-nav=usage]').hidden=!monthlyUsageEnabled;sharedSpaceView.enable(accountCapabilities.sharedSpaces);document.querySelector('[data-console-nav=spaces]').hidden=!accountCapabilities.sharedSpaces;showConsoleView(currentConsoleView());
 $('authorized-clients').hidden=!accountCapabilities.authorizedClients;
 if(accountCapabilities.authorizedClients)void refreshAuthorizedClients(epoch);
 const local=['localhost','127.0.0.1','[::1]'].includes(location.hostname);connectorView.show(location.origin+'/mcp',local);
 clearInterval(refreshTimer);refreshTimer=setInterval(()=>{if(!document.hidden){refresh(undefined,epoch).catch(e=>showError(e));if(!$('usage-content').closest('[data-console-view]').hidden)void refreshUsage(epoch)}},5000)
}
function revealCredential(visible){
 $('credential').type=visible?'text':'password';
 $('reveal').setAttribute('aria-pressed',String(visible));
}
$('reveal').onclick=()=>revealCredential($('credential').type==='password');
function credentialError(invalid){
 const field=$('credential'),error=$('credential-error');
 field.setAttribute('aria-invalid',String(invalid));
 if(invalid)field.setAttribute('aria-describedby','credential-error');
 else field.removeAttribute('aria-describedby');
 error.hidden=!invalid;
 if(invalid)message('Enter your credential',true);
 else clearMatchingMessage('Enter your credential');
}
$('credential').oninput=()=>credentialError(false);
$('signin-form').onsubmit=async e=>{
 e.preventDefault();
 if(mode!=='local')return;
 if(!$('credential').value.trim()){credentialError(true);$('credential').focus();return}
 credentialError(false);
 const submit=e.currentTarget.querySelector('[type="submit"]');
 submit.disabled=true;
 owner=$('credential').value;
 $('credential').value='';
 revealCredential(false);
 const epoch=sessionEpoch;
 try{await enterDashboard(undefined,epoch)}
 catch(err){if(epoch===sessionEpoch){resetSession();showError(err)}}
 finally{submit.disabled=false}
};
$('signout').onclick=async()=>{
 if(signoutPending||!loggedIn())return;
 const epoch=sessionEpoch;signoutPending=true;$('signout').disabled=true;
 try{
   if(mode==='oidc'){
     const response=await fetch('/signin/logout',{method:'POST',credentials:'same-origin',cache:'no-store',signal:sessionController.signal,body:new URLSearchParams({csrf,consent_id:''})});
     ensureSession(epoch);
     if(!response.ok)throw new UiError('Sign-out failed')
   }
   ensureSession(epoch);resetSession()
 }catch(e){if(epoch===sessionEpoch)showError(e)}
 finally{if(epoch===sessionEpoch){signoutPending=false;$('signout').disabled=false}}
};
async function initAuth(){
 authInitController?.abort();
 invalidateSession();
 const epoch=sessionEpoch,controller=new AbortController();
 authInitController=controller;
 accountCapabilities={enabled:false,registration:false,identity:null,authorizedClients:false,sharedSpaces:false};
 mode='loading';
 $('signin').hidden=true;
 $('app').hidden=true;
 $('local-auth').hidden=true;
 $('oidc-auth').hidden=true;
 $('email-auth-root').hidden=true;
 $('auth-divider').hidden=true;
 accountViews.show(false,false,'login');
 $('session-loading').hidden=false;
 $('retry').hidden=true;
 const deadline=setTimeout(()=>controller.abort(),12000);
 try{
   const response=await fetch('/admin/session',{cache:'no-store',credentials:'same-origin',signal:controller.signal});
   ensureSession(epoch);
   if(!response.ok)throw new UiError('Could not check sign-in status');
   const session=await response.json();ensureSession(epoch);
   mode=session.mode;
   if(mode==='oidc'){
     if(typeof session.authenticated!=='boolean')throw new UiError('Unexpected response');
     accountCapabilities=readAccountCapabilities(session);
     groupingEnabled=session.authenticated===true&&session.device_groups===true;
     monthlyUsageEnabled=session.authenticated===true&&session.monthly_usage===true;
     pairView.setLocalizedInstallers(session.authenticated===true&&session.localized_installers===true);
     const notice=$('oidc-auth').querySelector('.notice');
     notice.dataset.i18n=session.mock?'Sign in with the verified owner account. This is a local development preview.':'Sign in with the verified owner account.';
     notice.textContent=t(notice.dataset.i18n);
     const link=$('oidc-link');
     link.classList.toggle('google',!session.mock);
     const label=link.querySelector('span');
     label.dataset.i18n=session.mock?'Sign in with test identity provider':'Sign in with Google';
     label.textContent=t(label.dataset.i18n);
     link.href=accountCapabilities.enabled&&accountFlow.consent?'/signin/start?consent_id='+encodeURIComponent(accountFlow.consent):'/signin/dashboard';
     if(accountCapabilities.enabled&&accountFlow.fromLink){
       // Token forms take precedence over any unrelated active browser account.
       // Never fetch or render devices until the user returns to a session view.
       syncSignIn();$('signin').hidden=false;
     }else if(session.authenticated){
       if(typeof session.csrf!=='string'||!session.csrf)throw new UiError('Unexpected response');
       csrf=session.csrf;
       scheduleSessionRenewal(session.session_renew_after);
       if(accountCapabilities.enabled&&accountFlow.consent){
         // The server resumes consent; this never approves or redirects to a client.
         location.assign('/authorize/resume?consent_id='+encodeURIComponent(accountFlow.consent));
         return
       }
       await enterDashboard(controller.signal,epoch);
       void maybeRenewSession();
     }else {syncSignIn();$('signin').hidden=false}
   }else if(mode==='local'){
     syncSignIn();$('signin').hidden=false;
   }else throw new UiError('Unexpected response');
 }catch(e){
   if(epoch===sessionEpoch){resetSession();showError(controller.signal.aborted?new UiError('Could not check sign-in status'):e);$('retry').hidden=false}
 }finally{
   clearTimeout(deadline);
   if(authInitController===controller){authInitController=null;$('session-loading').hidden=true}
 }
}
async function emailSubmit(action){
 const epoch=sessionEpoch;
 if(mode!=='oidc'||!accountCapabilities.enabled)return {result:'error',reason:'unavailable'};
 if(action.kind==='login'&&loggedIn())return {result:'error',reason:'account_switch_required'};
 const controller=new AbortController(),linked=combineSignal(controller.signal),deadline=setTimeout(()=>controller.abort(),15000);
 try{
   const result=await submitAccount(action,accountFlow,accountCapabilities.registration,linked.signal);
   ensureSession(epoch);
   return result
 }catch(e){ensureSession(epoch);return {result:'error',reason:'unavailable'}}
 finally{clearTimeout(deadline);linked.cleanup()}
}
async function googleLink(email,password){
 const epoch=sessionEpoch;
 if(mode!=='oidc'||!loggedIn()||accountCapabilities.identity?.provider!=='email'||accountCapabilities.identity?.googleLink!=='available')return 'unavailable';
 const controller=new AbortController(),linked=combineSignal(controller.signal),deadline=setTimeout(()=>controller.abort(),15000);
 try{
   const result=await linkGoogle(email,password,csrf,linked.signal);
   ensureSession(epoch);
   if(result.result==='redirecting')location.assign(result.url.href);
   return result.result
 }catch(e){ensureSession(epoch);return 'unavailable'}
 finally{clearTimeout(deadline);linked.cleanup()}
}
function emailViewChanged(view){
 if(!accountCapabilities.enabled||mode!=='oidc')return;
 $('oidc-auth').hidden=view!=='login';$('auth-divider').hidden=view!=='login';
 if(accountFlow.fromLink&&view!=='verify'&&view!=='reset')accountFlow.token=null;
 if(accountFlow.fromLink&&view==='login'){
   accountFlow.fromLink=false;accountFlow.entry='login';
   history.replaceState(null,'','/');
   void initAuth();
 }
}
$('retry').onclick=initAuth;
const pairView=mountPairPanel(locale,t,configuredInstallCommands,
 code=>request('/device/verify','POST',{user_code:code}),
 async (code,access)=>{const epoch=sessionEpoch;const full=access===FULL_ACCOUNT||access===FULL_ROOT;if(!full&&access!==undefined)throw new UiError('Unexpected response');const body={user_code:code};if(access===FULL_ROOT)body.requested_access=FULL_ROOT;const result=await request('/device/approve','POST',body,undefined,epoch);if(!result||result.approved!==true||result.requested_access!==access)throw new UiError('Unexpected response');message('Authorized. Waiting for the device to connect.');try{await refresh(undefined,epoch)}catch(e){if(epoch===sessionEpoch)showError(e)}},
 async command=>{try{await navigator.clipboard.writeText(command);clearMatchingMessage('Copy the command from the field');return true}catch{message('Copy the command from the field',true);return false}},
 error=>error instanceof StaleSession?'':t(error instanceof UiError?error.key:'Request failed. Please try again.',error instanceof UiError?error.values:{}),
 ()=>{});
const connectorView=mountConnector(locale,t,async (value,kind)=>{const warning=kind==='prompt'?'Copy the setup prompt manually':kind==='command'?'Copy the command from the field':'Copy the URL from the field';try{await navigator.clipboard.writeText(value);clearMatchingMessage(warning);return true}catch{message(warning,true);return false}});
const authorizedClientView=mountAuthorizedClients(locale,t,()=>void refreshAuthorizedClients().catch(e=>showError(e)),revokeAuthorizedClient,extendAuthorizedClient,pageAuthorizedClients,pageAuthorizedFamilies);
$('reload-clients').onclick=()=>void refreshAuthorizedClients().catch(e=>showError(e));
const accountViews=mountAccountViews(locale,emailSubmit,googleLink,key=>{message(key,true);if(key==='Sign out before switching accounts.')$('retry').hidden=false},clearMatchingMessage,()=>void initAuth(),emailViewChanged);
const sharedSpaceView=mountSharedSpaces(locale,request);
const initialTheme=readTheme();
applyTheme(initialTheme,false);
const themeControl=mountTheme(locale,initialTheme,(value)=>{applyTheme(value,true);themeControl.setMode(value)});
const languageControl=mountLanguage(locale,setLocale);applyLocale();initAuth();
$('reload').onclick=async()=>{
 const button=$('reload');
 if(button.disabled)return;
 const epoch=sessionEpoch;
 button.disabled=true;
 button.setAttribute('aria-busy','true');
 try{await Promise.all([refresh(undefined,epoch),refreshAuthorizedClients(epoch)])}
 catch(e){showError(e)}
 finally{if(epoch===sessionEpoch){button.disabled=false;button.setAttribute('aria-busy','false')}}
};
