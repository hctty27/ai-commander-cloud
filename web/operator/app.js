"use strict";
const $=s=>document.querySelector(s), content=$("#content"), editor=$("#editor");
const mobile=window.matchMedia("(max-width:700px), (hover:none) and (pointer:coarse) and (max-width:950px)");
// Match mobile console page-gesture policy without interfering with scrolling or OS magnification.
function preventPageGesture(event){if(mobile.matches&&event.cancelable)event.preventDefault()}
window.addEventListener("gesturestart",preventPageGesture,{passive:false});
window.addEventListener("gesturechange",preventPageGesture,{passive:false});
let csrf="",tab="overview",offset=0,query="",account=null,mutation=null,noticeTimer,requestGeneration=0;
const el=(tag,text,cls)=>{const n=document.createElement(tag);if(text!==undefined)n.textContent=String(text);if(cls)n.className=cls;return n};
const add=(p,...nodes)=>{p.append(...nodes);return p};
const button=(text,handler,cls="secondary")=>{const n=el("button",text,cls);n.addEventListener("click",handler);return n};
const localDate=d=>new Date(d-new Date(d).getTimezoneOffset()*60000).toISOString().slice(0,16);
const expiry=v=>{const t=Math.floor(new Date(String(v)).getTime()/1000);if(!Number.isSafeInteger(t)||t<=Date.now()/1000)throw Error("请填写未来的到期时间");return t};
const quantity=v=>{const t=Number(v);if(String(v).trim()===""||!Number.isSafeInteger(t)||t<0||t>1000000000)throw Error("请输入有效次数");return t};
const date=s=>s?new Date(s*1000).toLocaleString():"—", num=n=>Number(n||0).toLocaleString(), format=n=>n==null?"不限":num(n);
function notice(t){const n=$("#notice");if(editor.open)editor.prepend(n);else document.body.prepend(n);n.textContent=t;n.hidden=false;clearTimeout(noticeTimer);noticeTimer=setTimeout(()=>n.hidden=true,4000)}
const msgs={operator_authentication_required:"密码错误或会话已过期",operator_unavailable:"运营后台暂不可用",operator_login_rate_limit:"尝试过多，请一分钟后重试",operator_login_busy:"请求繁忙，请稍后重试",stale_revision:"数据已变更，请刷新后重试",operator_change_failed:"变更未完成，请检查参数",invalid_operator_csrf:"会话验证失败，请重新登录"};
function showLogin(){csrf="";lastData=null;lastView="";++requestGeneration;content.replaceChildren();content.removeAttribute("aria-busy");$("#console").hidden=true;$("#login").hidden=false;editor.open&&editor.close()}
function showConsole(){ $("#login").hidden=true;$("#console").hidden=false }
async function api(path,body){const session=csrf;const response=await fetch("/operator-api"+path,{credentials:"same-origin",headers:body!==undefined?{"Content-Type":"application/json","X-Aic-Operator-Csrf":csrf}:{},method:body!==undefined?"POST":"GET",...(body!==undefined?{body:JSON.stringify(body)}:{})});if(response.status===204)return null;const obj=await response.json();if(!response.ok){if(response.status===401&&path!=="/session"&&session===csrf)showLogin();throw Error(msgs[obj.error]||"服务暂不可用")}return obj}
async function guarded(f){try{await f()}catch(e){notice(e.message)}}
function field(label,name,value,type="text"){const div=el("div"),input=el("input");input.name=name;input.type=type;input.value=value??"";if(type==="number"){input.required=true;input.min="0";input.max="1000000000";input.step="1"}if(type==="datetime-local")input.required=true;input.id="edit-"+name;const caption=el("label",label);caption.htmlFor=input.id;return add(div,caption,input)}
editor.addEventListener("close",()=>{const n=$("#notice");if(n.parentNode===editor){n.hidden=true;document.body.prepend(n)}});
function edit(title,fields,handler){$("#edit-title").textContent=title;$("#edit-content").replaceChildren(...fields);$("#reason").value="";mutation=handler;editor.showModal()}
$("#edit-form").addEventListener("submit",e=>{e.preventDefault();if(!mutation)return;const f=new FormData(e.currentTarget);const submit=e.submitter;submit.disabled=true;guarded(async()=>{try{await mutation(f,$("#reason").value.trim());editor.close();notice("变更已保存");await load()}finally{submit.disabled=false}})});
for(const id of ["close","cancel"])$("#"+id).addEventListener("click",()=>editor.close());
$("#login-form").addEventListener("submit",e=>{e.preventDefault();const submit=e.submitter;submit.disabled=true;guarded(async()=>{try{const session=await api("/session",{password:$("#password").value});csrf=session.csrf;showConsole();await load()}finally{$("#password").value="";submit.disabled=false}})});
for(const id of ["logout","mobile-logout"])$("#"+id).addEventListener("click",()=>guarded(async()=>{await api("/logout",{});showLogin()}));$("#refresh").addEventListener("click",()=>guarded(load));
document.querySelectorAll("nav button").forEach(n=>n.addEventListener("click",()=>{tab=n.dataset.tab;offset=0;account=null;document.querySelectorAll("nav button").forEach(b=>{const selected=b.dataset.tab===tab;b.classList.toggle("active",selected);if(selected)b.setAttribute("aria-current","page");else b.removeAttribute("aria-current")});window.scrollTo(0,0);guarded(load)}));
const line=(k,v)=>add(el("div",undefined,"detail-line"),el("span",k),el("strong",v)),metric=(k,v)=>add(el("div",undefined,"card"),el("p",k,"muted"),el("p",v,"metric")),panel=(title,...nodes)=>add(el("section",undefined,"panel"),el("h2",title),...nodes);
function overview(d){const grid=el("div",undefined,"grid");for(const [k,v] of [["全部用户",d.users],["近 7 天新增",d.new_users_7d],["24 小时活跃",d.active_users_24h],[d.commercial_active?"Pro 用户":"已设置 Pro（待启用）",d.pro_users],["绑定设备",d.devices],["在线设备",d.online_devices],["24 小时调用记录",d.calls_24h],["当前节点",d.healthy?"正常":"异常"],["全局账号·放行",d.abuse?.admitted||0],["全局账号·已记录拦截",d.abuse?.throttled||0]])grid.append(metric(k,typeof v==="number"?num(v):v));const chart=el("div",undefined,"chart"),max=Math.max(1,...d.trend.map(r=>r.calls));for(const r of d.trend){const p=el("progress");p.max=max;p.value=r.calls;chart.append(add(el("div",undefined,"line"),el("span",new Date(r.day*86400000).toISOString().slice(5,10)),p,el("strong",num(r.calls))))}const node=d.local_node;const phases={ready:"正常",starting:"启动中",draining:"排空中",sealed:"已停止接入",faulted:"异常"};const mib=n=>(Number(n||0)/1048576).toLocaleString(undefined,{maximumFractionDigits:2})+" MiB";const nodes=el("div");for(const peer of d.cluster_nodes||[])nodes.append(line(peer.node,phases[peer.phase]||peer.phase));const telemetry=node?panel("当前连接节点",line("节点 ID",node.id),line("状态",phases[node.phase]||node.phase),line("入口限速拦截",num(node.ingress_throttled)),line("中继有效负载·传入",mib(node.relay_payload_bytes_in)),line("中继有效负载·传出",mib(node.relay_payload_bytes_out)),el("p","以上为当前 Cloud 进程启动以来的计数，不是整个集群总量。","muted")):el("div");content.replaceChildren(grid,panel("近期调用趋势",d.trend.length?chart:el("p","暂无调用记录","empty")),el("p","调用趋势基于现存 7 日记录；全局账号指标为共享数据库累计记录，部分拦截会延迟汇总。","muted"),telemetry,...((d.cluster_nodes||[]).length?[panel("集群节点",nodes)]:[]))}
function pager(more){const prev=button("上一页",()=>{offset=Math.max(0,offset-50);guarded(load)}),next=button("下一页",()=>{offset+=50;guarded(load)});prev.disabled=offset<=0;next.disabled=!more;return add(el("div",undefined,"pager"),prev,el("span","第 "+(offset/50+1)+" 页","muted"),next)}
function users(d){const input=el("input");input.id="search";input.type="search";input.placeholder="搜索邮箱或用户 ID";input.value=query;const form=el("form",undefined,"toolbar"),submit=el("button","搜索","secondary");submit.type="submit";form.append(input,submit);form.addEventListener("submit",e=>{e.preventDefault();offset=0;query=input.value;guarded(load)});const table=el("div",undefined,mobile.matches?"mobile-users":"table");for(const u of d.users){const id=add(el("div",undefined,"email"),el("span",u.email||"未记录邮箱"),el("br"),el("small",u.id));const staged=!u.commercial_active&&u.plan==="pro";const plan=el("span",staged?"Pro（待启用）":u.effective_plan==="pro"?"Pro":"免费","badge "+(u.effective_plan==="pro"||staged?"pro":""));const status=el("span",u.disabled?"账号禁用":u.suspended?"调用暂停":"正常","status badge "+(u.disabled||u.suspended?"warn":""));const open=button("管理",()=>{account=u;window.scrollTo(0,0);guarded(load)},"secondary details");if(mobile.matches){
const card=el("article",undefined,"user-card");
card.append(id,add(el("div",undefined,"user-tags"),plan,status),add(el("div",undefined,"user-card-footer"),el("span",num(u.devices)+" 台已绑定设备","muted"),open));table.append(card)
}else table.append(add(el("div",undefined,"row"),id,plan,el("span",num(u.devices)+" 台设备","muted"),status,open))}content.replaceChildren(form,d.users.length?table:el("p","没有匹配的用户","empty"),pager(d.more))}
function userDetail(d){const m=d.membership,u=d.usage,a=d.abuse,id=account.id;const back=button("← 用户列表",()=>{account=null;window.scrollTo(0,0);guarded(load)});const membership=panel("会员",line("当前权益",m.active===false?"待统一启用":m.effective_plan==="pro"?"Pro":"免费"),line("Pro 到期",date(m.expires_at)),line("设备记忆",m.active===false?"维持现有权限":m.device_memory?"可用":"不可用"));membership.append(add(el("div",undefined,"action-bar"),button("开通 / 延长 Pro",()=>edit("设置 Pro 到期时间",[field("到期日期","expiry",localDate(Math.max(Date.now()+86400000,(m.expires_at||0)*1000)),"datetime-local")],async(f,reason)=>api("/users/"+id,{action:"membership",revision:m.revision,expires_at:expiry(f.get("expiry")),reason}))),button("取消 Pro",()=>edit("立即降级为免费版",[el("p","现有记忆数据不会因降级自动删除。","muted")],async(f,reason)=>api("/users/"+id,{action:"membership",revision:m.revision,expires_at:null,reason})))));
const usage=panel("本周期调用",line("已使用",num(u.used)),line("已预留",num(u.reserved)),line("总额度",format(u.limit)),line("剩余",format(u.remaining)),line("额外额度",num(d.bonus)),line("重置时间",date(u.resets_at)));usage.append(add(el("div",undefined,"action-bar"),button("调整额外额度",()=>edit("本周期额外调用额度",[field("额外次数（非负）","calls",d.bonus,"number")],async(f,reason)=>api("/users/"+id,{action:"bonus",calls:quantity(f.get("calls")),reason})))));
const abuse=panel("调用保护",line("状态",a.suspended?"新调用暂停":"正常"),line("已放行",num(a.admitted)),line("已拦截",num(a.throttled)),line("最近更新",date(a.updated_at)));abuse.append(button(a.suspended?"恢复新调用":"暂停新调用",()=>edit(a.suspended?"恢复新调用":"暂停新调用",[el("p","只影响新任务，不中断进行中的任务或用户登录。","muted")],async(f,reason)=>api("/users/"+id,{action:"suspend",suspended:!a.suspended,reason}))));
content.replaceChildren(back,panel(account.email||"用户",line("用户 ID",id),line("注册时间",date(account.created)),line("账号状态",d.disabled?"禁用":"正常"),button(d.disabled?"恢复账号":"禁用账号",()=>edit(d.disabled?"恢复账号":"禁用账号",[el("p","禁用后不能访问用户控制台或使用 MCP；不会删除资料。","muted")],async(f,reason)=>api("/users/"+id,{action:"disabled",disabled:!d.disabled,reason})))),add(el("div",undefined,"split"),membership,usage),abuse)}
function plans(d){const free=panel("免费版",line("价格","免费"),line("每月 MCP 调用",num(d.free_monthly_limit)),line("设备记忆","不包含"));const pro=panel("Pro 版",line("价格",d.pro_price_display||"未设置"),line("每月 MCP 调用","不限"),line("设备记忆","包含"));content.replaceChildren(add(el("div",undefined,"split"),free,pro),panel("套餐配置",el("p",d.active?"会员规则已启用":"会员规则待集群统一启用，现有用户权益不变。","muted"),el("p","两档均支持设备、分组、共享空间与文件传输；这里仅调整免费调用额度及 Pro 展示价格。暂未接入支付。","muted"),add(el("div",undefined,"action-bar"),button("编辑配置",()=>edit("编辑套餐",[field("免费版月度次数","limit",d.free_monthly_limit,"number"),field("Pro 展示价格","price",d.pro_price_display)],async(f,reason)=>api("/plans",{revision:d.revision,free_monthly_limit:quantity(f.get("limit")),pro_price_display:String(f.get("price")).trim()||null,reason}))))))}
function audit(d){const list=el("div",undefined,"table");for(const r of d.entries){const details=el("details");details.append(el("summary","查看变更前后"),el("pre",JSON.stringify({before:r.before,after:r.after},null,2)));list.append(add(el("article",undefined,"audit-item"),el("h3",({membership:"会员变更",bonus:"额外额度",suspend:"调用保护",plan_config:"套餐配置",account_disabled:"账号状态"})[r.action]||r.action),el("p",date(r.created)+" · "+(r.account_id||"全局配置"),"muted"),el("p",r.reason),details))}content.replaceChildren(d.entries.length?list:el("p","暂无操作记录","empty"),pager(d.more))}
let lastData=null,lastView="";const viewKey=()=>tab+":"+(account?.id||"")+":"+offset+":"+query;
const render=d=>({overview,users:account?userDetail:users,plans,audit})[tab](d);
function onLayout(){if(!$("#console").hidden&&lastData&&lastView===viewKey())render(lastData)}
if(mobile.addEventListener)mobile.addEventListener("change",onLayout);else mobile.addListener(onLayout);
// Replace the old view immediately. Only the latest request may publish its
// result or error, including after rapid navigation or a responsive resize.
function loadState(error){
  const state=el("div",undefined,"view-state");
  if(error){
    state.append(el("p",error),button("重试",()=>guarded(load)));
    state.setAttribute("role","alert");
    content.removeAttribute("aria-busy");
  }else{
    const spinner=el("span",undefined,"view-spinner");
    spinner.setAttribute("aria-hidden","true");
    state.append(spinner,el("span","加载中…"));
    state.setAttribute("role","progressbar");
    state.setAttribute("aria-label","加载中…");
    content.setAttribute("aria-busy","true");
  }
  content.replaceChildren(state);
}
async function load(){
  const gen=++requestGeneration,key=viewKey();
  lastData=null;lastView="";
  $("#title").textContent=({overview:"概览",users:account?"用户详情":"用户与会员",plans:"套餐设置",audit:"操作记录"})[tab];
  const path=tab==="users"?(account?"/users/"+account.id:"/users?offset="+offset+"&q="+encodeURIComponent(query)):tab==="audit"?"/audit?offset="+offset:"/"+tab;
  loadState();
  try{
    const data=await api(path);
    if(gen!==requestGeneration||key!==viewKey())return;
    lastData=data;lastView=key;
    content.removeAttribute("aria-busy");
    render(data);
  }catch(error){
    if(gen!==requestGeneration||key!==viewKey())return;
    loadState(error.message||"加载失败，请重试");
  }
}
(async()=>{try{csrf=(await api("/session")).csrf;showConsole();await load()}catch(e){showLogin()}})();
