//! Cloud-only organization and explicit grant overlay. Device owner, native
//! consent and OAuth client binding remain independently authoritative.
use crate::{account_auth::AccountId, storage::{Connection, OptionalExtension, params}};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub(crate) const STATUS:i64=1;
pub(crate) const READ:i64=2;
pub(crate) const WRITE:i64=4;
pub(crate) const TERMINAL:i64=8;
pub(crate) const MANAGE:i64=16;
pub(crate) const ALL:i64=31;
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all="lowercase")]
pub(crate) enum Role { Owner, Admin, Member }
impl Role {
    fn parse(raw:&str)->Result<Self>{Ok(match raw {"owner"=>Self::Owner,"admin"=>Self::Admin,"member"=>Self::Member,_=>anyhow::bail!("invalid workspace role")})}
    fn text(self)->&'static str {match self{Self::Owner=>"owner",Self::Admin=>"admin",Self::Member=>"member"}}
    pub(crate) fn administers(self)->bool {matches!(self,Self::Owner|Self::Admin)}
}
#[derive(Debug, Serialize)]
pub(crate) struct Workspace {pub id:Uuid,pub name:String,pub kind:String,pub role:Role,pub member_epoch:Uuid}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub(crate) struct MembershipAuthority {pub role:Role,pub epoch:Uuid}
#[derive(Debug, Serialize)]
pub(crate) struct Member { pub account_id:Uuid, pub role:Role,pub joined:i64 }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct DeviceAccess {pub owner_account:AccountId,pub permissions:i64,pub membership_epoch:Uuid,pub device_epoch:Uuid,pub grant_epoch:Uuid}
impl DeviceAccess { pub fn allows(self,required:i64)->bool {required!=0&&(self.permissions&required)==required} }
#[derive(Debug, Serialize)]
pub(crate) struct DeviceMembership {pub device_id:Uuid,pub owner_account_id:Uuid,pub permissions:i64}
#[derive(Debug, Serialize)]
pub(crate) struct Share {pub device_id:Uuid,pub member_id:Uuid,pub permissions:i64,pub granted_by:Uuid,pub granted:i64}
#[derive(Debug, Serialize)]
pub(crate) struct Invite {pub id:Uuid,pub email:String,pub role:Role,pub created:i64,pub expires:i64}
#[derive(Debug, Serialize)]
pub(crate) struct AuditRow {pub id:Uuid,pub actor_account_id:Uuid,pub device_id:Option<Uuid>,pub action:String,pub tool:Option<String>,pub outcome:String,pub occurred:i64}
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Change {Applied,Unknown,Conflict,Forbidden}
fn now()->i64 {chrono::Utc::now().timestamp()}
fn uuid(raw:String)->Result<Uuid>{ let id=Uuid::parse_str(&raw)?;ensure!(!id.is_nil()&&id.to_string()==raw,"invalid workspace UUID");Ok(id) }
pub(crate) fn checked_name(raw:&str)->Option<(String,String)>{crate::device_groups::checked_name(raw)}
fn permission_mask(p:i64)->bool {p>0&&p&!ALL==0}

/// Called once after existing tenant marker/authority validation, in one
/// transaction. Existing old customers get a deterministic personal space.
/// The backfill is idempotent and does not overwrite a moved device.
pub(crate) fn initialize(c:&Connection)->Result<()> {
    c.enable_foreign_keys()?;
    let tx=c.unchecked_immediate_transaction()?;
    tx.execute_batch(include_str!("storage/sql/workspaces.sql"))?;
    tx.execute_batch("INSERT INTO workspaces(id,owner_account_id,kind,name,name_key) SELECT account_id,account_id,'personal','Personal','personal' FROM tenant_owners WHERE 1=1 ON CONFLICT(id) DO NOTHING; INSERT INTO workspace_members(workspace_id,account_id,role,joined,epoch) SELECT id,owner_account_id,'owner',0,owner_account_id FROM workspaces WHERE kind='personal' ON CONFLICT(workspace_id,account_id) DO NOTHING; INSERT INTO workspace_devices(device_id,workspace_id,owner_account_id,epoch) SELECT id,account_id,account_id,id FROM devices WHERE 1=1 ON CONFLICT(device_id) DO NOTHING;")?;
    tx.commit()
}
/// Ensure a current verified account has a personal space. Caller must derive
/// account from authenticated principal (never a request's account field).
pub(crate) fn ensure_personal(c:&Connection,account:AccountId)->Result<()> {
    c.execute("INSERT INTO tenant_owners(account_id) VALUES(?1) ON CONFLICT(account_id) DO NOTHING",[account.db()])?;
    c.execute("INSERT INTO workspaces(id,owner_account_id,kind,name,name_key) VALUES(?1,?1,'personal','Personal','personal') ON CONFLICT(id) DO NOTHING",[account.db()])?;
    c.execute("INSERT INTO workspace_members(workspace_id,account_id,role,joined,epoch) VALUES(?1,?1,'owner',0,?1) ON CONFLICT(workspace_id,account_id) DO NOTHING",[account.db()])?;
    ensure!(role(c,account,account.as_uuid())?==Some(Role::Owner),"personal workspace binding invalid");
    Ok(())
}
pub(crate) fn bind_new_device(c:&Connection,owner:AccountId,device:Uuid)->Result<()> {
    ensure_personal(c,owner)?;
    ensure!(c.execute("INSERT INTO workspace_devices(device_id,workspace_id,owner_account_id,epoch) VALUES(?1,?2,?2,?1)",params![device.to_string(),owner.db()])?==1,"device workspace binding failed");
    Ok(())
}
/// Invalid/cross-workspace membership is denied even if malformed persisted
/// rows somehow exist. The real owner is never inferred from a member role.
pub(crate) fn membership(c:&Connection,actor:AccountId,w:Uuid)->Result<Option<MembershipAuthority>>{
    let raw:Option<(String,String)>=c.query_row("SELECT m.role,m.epoch FROM workspace_members m JOIN workspaces w ON w.id=m.workspace_id WHERE m.workspace_id=?1 AND m.account_id=?2 AND ((m.role='owner' AND w.owner_account_id=m.account_id) OR (m.role IN ('admin','member') AND w.kind='enterprise' AND w.owner_account_id<>m.account_id))",params![w.to_string(),actor.db()],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
    raw.map(|(r,e)|Ok(MembershipAuthority{role:Role::parse(&r)?,epoch:uuid(e)?})).transpose()
}
pub(crate) fn role(c:&Connection,actor:AccountId,w:Uuid)->Result<Option<Role>>{Ok(membership(c,actor,w)?.map(|m|m.role))
}
/// Effective grant is an intersection with current membership. This is NOT
/// native runtime authorization; caller must separately enforce the precise
/// device stamp, native consent/approval and exact OAuth binding.
pub(crate) fn access(c:&Connection,actor:AccountId,w:Uuid,device:Uuid)->Result<Option<DeviceAccess>>{
    let Some(m)=membership(c,actor,w)? else{return Ok(None)};
    let row:Option<(String,i64,String,Option<String>)>=c.query_row("SELECT wd.owner_account_id, CASE WHEN wd.owner_account_id=?3 THEN 31 ELSE COALESCE(g.permissions,0) END, wd.epoch, CASE WHEN wd.owner_account_id=?3 THEN wd.epoch ELSE g.epoch END FROM workspace_devices wd JOIN devices d ON d.id=wd.device_id AND d.account_id=wd.owner_account_id LEFT JOIN workspace_grants g ON g.workspace_id=wd.workspace_id AND g.device_id=wd.device_id AND g.member_account_id=?3 JOIN workspace_members own ON own.workspace_id=wd.workspace_id AND own.account_id=wd.owner_account_id WHERE wd.workspace_id=?1 AND wd.device_id=?2 AND d.revoked=0",params![w.to_string(),device.to_string(),actor.db()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional()?;
    row.filter(|(_,p,_,g)|permission_mask(*p)&&g.is_some()).map(|(a,p,d,g)|Ok(DeviceAccess{owner_account:AccountId::from_db(&a)?,permissions:p,membership_epoch:m.epoch,device_epoch:uuid(d)?,grant_epoch:uuid(g.unwrap())?})).transpose()
}
pub(crate) fn list(c:&Connection,actor:AccountId)->Result<Vec<Workspace>>{
    let tx=c.unchecked_immediate_transaction()?;
    ensure_personal(&tx,actor)?;
    let mut q=tx.prepare("SELECT w.id,w.name,w.kind,m.role,m.epoch FROM workspace_members m JOIN workspaces w ON w.id=m.workspace_id WHERE m.account_id=?1 AND ((m.role='owner' AND w.owner_account_id=m.account_id) OR (m.role IN ('admin','member') AND w.kind='enterprise' AND w.owner_account_id<>m.account_id)) ORDER BY CASE WHEN w.kind='personal' THEN 0 ELSE 1 END,w.name_key,w.id")?;
    let rows=q.query_map([actor.db()],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,String>(3)?,r.get::<_,String>(4)?)))?.collect::<Result<Vec<_>>>()?;
    drop(q);tx.commit()?;
    rows.into_iter().map(|(id,name,kind,raw,e)|Ok(Workspace{id:uuid(id)?,name,kind,role:Role::parse(&raw)?,member_epoch:uuid(e)?})).collect()
}
pub(crate) fn devices(c:&Connection,actor:AccountId,w:Uuid)->Result<Option<Vec<DeviceMembership>>>{
    if role(c,actor,w)?.is_none(){return Ok(None)}
    let mut q=c.prepare("SELECT wd.device_id FROM workspace_devices wd JOIN devices d ON d.id=wd.device_id AND d.account_id=wd.owner_account_id WHERE wd.workspace_id=?1 AND d.revoked=0 ORDER BY wd.device_id")?;
    let ids=q.query_map([w.to_string()],|r|r.get::<_,String>(0))?.collect::<Result<Vec<_>>>()?;drop(q);
    let mut out=Vec::new();for raw in ids {let id=uuid(raw)?;if let Some(a)=access(c,actor,w,id)?{out.push(DeviceMembership{device_id:id,owner_account_id:a.owner_account.as_uuid(),permissions:a.permissions})}}
    Ok(Some(out))
}
pub(crate) fn record(c:&Connection,actor:AccountId,w:Uuid,device:Option<Uuid>,action:&str,tool:Option<&str>,outcome:&str)->Result<()> {
    // All callers use closed static action/outcome/tool identifiers; never
    // include arbitrary file paths, commands, prompts, tokens or arguments.
    fn valid(s:&str)->bool {!s.is_empty()&&s.len()<=64&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'_'||b==b'-')}
    ensure!(valid(action)&&valid(outcome)&&tool.is_none_or(valid),"invalid audit identifiers");
    ensure!(c.execute("INSERT INTO workspace_audit(id,workspace_id,actor_account_id,device_id,action,tool,outcome,occurred) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",params![Uuid::new_v4().to_string(),w.to_string(),actor.db(),device.map(|d|d.to_string()),action,tool,outcome,now()])?==1,"audit insert failed");Ok(())
}
pub(crate) fn create(c:&Connection,actor:AccountId,id:Uuid,name:&str,key:&str)->Result<Change>{
    let tx=c.unchecked_immediate_transaction()?;ensure_personal(&tx,actor)?;
    let changed=tx.execute("INSERT INTO workspaces(id,owner_account_id,kind,name,name_key) VALUES(?1,?2,'enterprise',?3,?4) ON CONFLICT(owner_account_id,name_key) DO NOTHING",params![id.to_string(),actor.db(),name,key])?;
    if changed==0{return Ok(Change::Conflict)}
    tx.execute("INSERT INTO workspace_members(workspace_id,account_id,role,joined,epoch) VALUES(?1,?2,'owner',?3,?4)",params![id.to_string(),actor.db(),now(),Uuid::new_v4().to_string()])?;
    record(&tx,actor,id,None,"workspace_created",None,"success")?;tx.commit()?;Ok(Change::Applied)
}
pub(crate) fn rename(c:&Connection,actor:AccountId,w:Uuid,name:&str,key:&str)->Result<Change>{
    let tx=c.unchecked_immediate_transaction()?;
    if role(&tx,actor,w)?!=Some(Role::Owner)||w==actor.as_uuid(){return Ok(Change::Unknown)}
    let changed=tx.execute("UPDATE workspaces SET name=?1,name_key=?2 WHERE id=?3 AND owner_account_id=?4 AND kind='enterprise' AND NOT EXISTS(SELECT 1 FROM workspaces WHERE owner_account_id=?4 AND name_key=?2 AND id<>?3)",params![name,key,w.to_string(),actor.db()])?;
    if changed==0{return Ok(Change::Conflict)}
    record(&tx,actor,w,None,"workspace_renamed",None,"success")?;tx.commit()?;Ok(Change::Applied)
}
pub(crate) fn members(c:&Connection,actor:AccountId,w:Uuid)->Result<Option<Vec<Member>>>{
    if role(c,actor,w)?.is_none(){return Ok(None)}
    let mut q=c.prepare("SELECT m.account_id,m.role,m.joined FROM workspace_members m JOIN workspaces w ON w.id=m.workspace_id WHERE m.workspace_id=?1 AND ((m.role='owner' AND w.owner_account_id=m.account_id) OR (m.role IN ('admin','member') AND w.kind='enterprise' AND w.owner_account_id<>m.account_id)) ORDER BY CASE m.role WHEN 'owner' THEN 0 WHEN 'admin' THEN 1 ELSE 2 END,m.account_id")?;
    let rows=q.query_map([w.to_string()],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,i64>(2)?)))?.collect::<Result<Vec<_>>>()?;
    Ok(Some(rows.into_iter().map(|(a,r,joined)|Ok(Member{account_id:uuid(a)?,role:Role::parse(&r)?,joined})).collect::<Result<Vec<_>>>()?))
}
pub(crate) fn change_role(c:&Connection,actor:AccountId,w:Uuid,member:AccountId,next:Role)->Result<Change>{
    if next==Role::Owner||member==actor{return Ok(Change::Forbidden)}
    let tx=c.unchecked_immediate_transaction()?;
    if role(&tx,actor,w)?!=Some(Role::Owner)||w==actor.as_uuid(){return Ok(Change::Unknown)}
    if tx.execute("UPDATE workspace_members SET role=?1 WHERE workspace_id=?2 AND account_id=?3 AND role IN ('admin','member')",params![next.text(),w.to_string(),member.db()])?!=1{return Ok(Change::Unknown)}
    record(&tx,actor,w,None,"member_role_changed",None,"success")?;tx.commit()?;Ok(Change::Applied)
}
/// Remove one member, revoke grants, and return their own physical devices to
/// their personal workspace (clear enterprise group/grant metadata first).
/// Never transfer another account's native credentials to organization owner.
pub(crate) fn remove_member(c:&Connection,actor:AccountId,w:Uuid,member:AccountId)->Result<Change>{
    let tx=c.unchecked_immediate_transaction()?;
    let Some(a)=role(&tx,actor,w)? else{return Ok(Change::Unknown)};
    let Some(m)=role(&tx,member,w)? else{return Ok(Change::Unknown)};
    if m==Role::Owner||!(actor==member||a==Role::Owner||(a==Role::Admin&&m==Role::Member)){return Ok(Change::Forbidden)}
    ensure_personal(&tx,member)?;
    tx.execute("DELETE FROM workspace_grants WHERE workspace_id=?1 AND device_id IN (SELECT device_id FROM workspace_devices WHERE workspace_id=?1 AND owner_account_id=?2)",params![w.to_string(),member.db()])?;
    tx.execute("DELETE FROM device_group_members WHERE workspace_id=?1 AND device_id IN (SELECT device_id FROM workspace_devices WHERE workspace_id=?1 AND owner_account_id=?2)",params![w.to_string(),member.db()])?;
    let mut stmt=tx.prepare("SELECT device_id FROM workspace_devices WHERE workspace_id=?1 AND owner_account_id=?2")?;let ids=stmt.query_map(params![w.to_string(),member.db()],|r|r.get::<_,String>(0))?.collect::<Result<Vec<_>>>()?;drop(stmt);for id in ids{tx.execute("UPDATE workspace_devices SET workspace_id=?2,epoch=?3 WHERE workspace_id=?1 AND owner_account_id=?2 AND device_id=?4",params![w.to_string(),member.db(),Uuid::new_v4().to_string(),id])?;}
    ensure!(tx.execute("DELETE FROM workspace_members WHERE workspace_id=?1 AND account_id=?2 AND role<>'owner'",params![w.to_string(),member.db()])?==1,"member changed");
    // Revocation invalidates outstanding invitations issued by this actor.
    tx.execute("DELETE FROM workspace_invites WHERE workspace_id=?1 AND invited_by=?2",params![w.to_string(),member.db()])?;
    record(&tx,actor,w,None,"member_removed",None,"success")?;tx.commit()?;Ok(Change::Applied)
}
pub(crate) fn move_device(c:&Connection,actor:AccountId,from:Uuid,to:Uuid,device:Uuid)->Result<Change>{
    let tx=c.unchecked_immediate_transaction()?;
    if role(&tx,actor,from)?.is_none()||role(&tx,actor,to)?.is_none(){return Ok(Change::Unknown)}
    if !access(&tx,actor,from,device)?.is_some_and(|a|a.owner_account==actor){return Ok(Change::Unknown)}
    if from==to{return Ok(Change::Applied)}
    tx.execute("DELETE FROM workspace_grants WHERE workspace_id=?1 AND device_id=?2",params![from.to_string(),device.to_string()])?;
    tx.execute("DELETE FROM device_group_members WHERE workspace_id=?1 AND device_id=?2",params![from.to_string(),device.to_string()])?;
    ensure!(tx.execute("UPDATE workspace_devices SET workspace_id=?1,epoch=?5 WHERE workspace_id=?2 AND device_id=?3 AND owner_account_id=?4",params![to.to_string(),from.to_string(),device.to_string(),actor.db(),Uuid::new_v4().to_string()])?==1,"device changed");
    record(&tx,actor,from,Some(device),"device_removed",None,"success")?;record(&tx,actor,to,Some(device),"device_added",None,"success")?;tx.commit()?;Ok(Change::Applied)
}
