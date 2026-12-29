use super::*;
use crate::{oauth_db::AuthDb, storage::params, tenant_migration::LegacyConfig};
use std::{os::unix::fs::DirBuilderExt, path::PathBuf};

struct Store(PathBuf);
impl Store {
    fn new() -> Result<Self> {
        let dir = std::env::temp_dir().join(format!("aic-calls-{}", Uuid::new_v4()));
        std::fs::DirBuilder::new().mode(0o700).create(&dir)?;
        Ok(Self(dir))
    }
    fn open(&self) -> Result<Db> {
        let legacy = LegacyConfig {
            auth_identity: &[1; 32],
            relay_identity: &[2; 32],
            session_binding: &[3; 32],
            oidc_issuer: "https://oidc.example.invalid",
            oidc_subject: "owner",
            oauth_subject: "owner",
            static_client: "fixture-client",
            static_redirect: "http://127.0.0.1:7777/callback",
        };
        let (mut auth, prepared) =
            AuthDb::open_tenant_prepare(&self.0.join("auth.sqlite"), &legacy, 1000)?;
        let (mut db, marker) =
            Db::open_tenant_prepare(&self.0.join("relay.sqlite"), &prepared, &legacy)?;
        db.set_tenant_ready(&auth.finish_tenant(&db, &prepared, &marker, &legacy)?)?;
        Ok(db)
    }
    fn sql(&self) -> Result<crate::storage::Connection> {
        crate::storage::Connection::open(&self.0.join("relay.sqlite"))
    }
}
impl Drop for Store {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn seed(db: &Db, store: &Store, count: usize) -> Result<(Access, Uuid, Uuid)> {
    let owner = AccountId::new();
    let device = Uuid::new_v4();
    db.ensure_tenant_account(owner)?;
    db.tenant_insert_device(
        owner,
        device,
        "test",
        &digest(&secret()),
        r#"{"time":1,"event":"pairing","outcome":"completed"}"#,
    )?;
    let sql = store.sql()?;
    let tx = sql.unchecked_transaction()?;
    let first = Uuid::new_v4();
    for n in 0..count {
        let mut c = RecordedCall::new(
            if n == 0 { first } else { Uuid::new_v4() },
            device,
            "ping".into(),
        );
        c.created = n as u64;
        c.status = "completed".into();
        c.deferred = n == 0;
        c.result = Some(ok("retained"));
        tx.execute("INSERT INTO remote_calls(id,created,status,record_json,account_id,device_id) VALUES(?1,?2,?3,?4,?5,?6)",
            params![c.id.to_string(), c.created, c.status, serde_json::to_string(&c)?, owner.db(), device.to_string()])?;
    }
    tx.commit()?;
    Ok((
        Access {
            scope: Scope::Tenant(owner),
            client: None,
        },
        device,
        first,
    ))
}

fn connect(relay: &Relay, device: Uuid) -> (Uuid, mpsc::Receiver<Dispatch>) {
    let (queue, rx) = mpsc::channel(1);
    let generation = Uuid::new_v4();
    let mut i = relay.inner.lock().unwrap();
    let d = i.devices.get_mut(&device).unwrap();
    d.conn = Some(Connection {
        scope: d.scope,
        generation,
        runtime: None,
        release_version: None,
        update: None,
        queue,
        transfer_queue: None,
        transfer_direct: false,
        transfer_extended: false,
        transfer_lock: Arc::new(tokio::sync::Mutex::new(())),
        stop: watch::channel(ConnectionStop::Running).0,
    });
    (generation, rx)
}

#[tokio::test]
async fn completed_history_does_not_block_dispatch_or_restart() -> Result<()> {
    let store = Store::new()?;
    let db = store.open()?;
    let (a, device, first) = seed(&db, &store, 256)?;
    let (b, _, foreign) = seed(&db, &store, 256)?;
    for _ in 2..32 {
        seed(&db, &store, 256)?;
    }
    let relay = Relay::persistent_tenant(db)?;
    assert!(relay.inner.lock().unwrap().calls.is_empty());
    let (generation, mut rx) = connect(&relay, device);
    let reply = relay
        .dispatch_mcp_scoped(device, "ping".into(), json!({}), &a)
        .await;
    let work = rx.try_recv()?;
    let id = work.job.id;
    assert_eq!(reply["structuredContent"]["call_id"], json!(id));
    assert!(relay.mark_executing_scoped(device, generation, id, &a));
    assert_eq!(
        relay.call_result_scoped(id, &a)["structuredContent"]["status"],
        "executing"
    );
    assert_eq!(
        relay.call_result_scoped(id, &b),
        relay.call_result_scoped(Uuid::new_v4(), &b)
    );
    work.reply.send(ok("done")).unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        while !relay.inner.lock().unwrap().calls.is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await?;
    // The caller timeout can win just after the finish transaction has
    // removed the live slot. Persisting the deferred marker must not
    // resurrect work, lose its terminal result, or trigger another dispatch.
    {
        let mut i = relay.inner.lock().unwrap();
        let mut completed = i.call(a.scope, id)?.unwrap();
        assert_eq!(completed.status, "completed");
        let result = completed.result.clone();
        completed.deferred = true;
        assert!(Relay::remember(&mut i, completed));
        assert!(i.calls.is_empty());
        assert_eq!(i.call(a.scope, id)?.unwrap().result, result);
    }
    let duplicate = ReviewAuthorization { id, generation };
    let denied = relay
        .dispatch_inner_scoped(
            device,
            "ping".into(),
            json!({}),
            Some(duplicate),
            a.clone(),
            false,
        )
        .await;
    assert_eq!(denied, fail("call ID already used; nothing ran"));
    assert!(rx.try_recv().is_err());
    drop(relay);

    let relay = Relay::persistent_tenant(store.open()?)?;
    assert_eq!(
        relay.who_am_i(&a)["structuredContent"]["usage"]["retained_remote_calls"],
        257
    );
    assert_eq!(
        relay.who_am_i(&b)["structuredContent"]["usage"]["retained_remote_calls"],
        256
    );
    for (access, call) in [(&a, first), (&b, foreign)] {
        assert_eq!(
            relay.call_result_scoped(call, access)["structuredContent"]["result"],
            ok("retained")
        );
    }
    assert_eq!(
        relay.call_result_scoped(id, &a)["structuredContent"]["result"],
        ok("done")
    );
    assert_eq!(
        relay.call_result_scoped(id, &b),
        relay.call_result_scoped(Uuid::new_v4(), &b)
    );
    assert!(
        relay
            .recent_deferred_scoped(20, &a)
            .to_string()
            .contains(&id.to_string())
    );
    assert!(
        !relay
            .recent_deferred_scoped(20, &b)
            .to_string()
            .contains(&id.to_string())
    );
    let i = relay.inner.lock().unwrap();
    let events = audit_rows(&i, a.scope)?;
    assert_eq!(events.len(), 2);
    assert_eq!(events[1].outcome, "completed");
    assert_eq!(audit_rows(&i, b.scope)?.len(), 1);
    Ok(())
}

#[test]
fn stale_or_inconsistent_result_is_not_exposed() -> Result<()> {
    let store = Store::new()?;
    let db = store.open()?;
    let (a, device, id) = seed(&db, &store, 1)?;
    let Scope::Tenant(owner) = a.scope else {
        unreachable!()
    };
    let mut stale = db.tenant_call(owner, id)?.unwrap();
    stale.binding_stamp = Some(
        crate::device_binding::DeviceBinding::new("retired".into(), Uuid::new_v4(), 1)?.stamp(),
    );
    let sql = store.sql()?;
    sql.execute(
        "UPDATE remote_calls SET record_json=?1 WHERE id=?2",
        params![serde_json::to_string(&stale)?, id.to_string()],
    )?;
    let relay = Relay::persistent_tenant(db)?;
    assert_eq!(
        relay.call_result_scoped(id, &a),
        fail("unknown or expired call_id")
    );
    assert_eq!(relay.recent_deferred_scoped(20, &a), ok("[]"));
    assert_eq!(
        relay.who_am_i(&a)["structuredContent"]["usage"]["retained_remote_calls"],
        0
    );
    sql.execute(
        "UPDATE remote_calls SET status='failed' WHERE device_id=?1",
        [device.to_string()],
    )?;
    assert_eq!(relay.call_result_scoped(id, &a)["isError"], true);
    assert_eq!(relay.recent_deferred_scoped(20, &a)["isError"], true);
    assert_eq!(
        relay.who_am_i(&a)["structuredContent"]["usage"]["available"],
        false
    );
    Ok(())
}

#[tokio::test]
async fn tenant_and_global_live_limits_reject_before_enqueue() -> Result<()> {
    let store = Store::new()?;
    let db = store.open()?;
    let (a, device, first) = seed(&db, &store, 1)?;
    let relay = Relay::persistent_tenant(db)?;
    let (_, mut rx) = connect(&relay, device);
    for global in [false, true] {
        {
            let mut i = relay.inner.lock().unwrap();
            i.calls.clear();
            for n in 0..if global { 8192 } else { 512 } {
                let scope = if global {
                    Scope::Tenant(AccountId::new())
                } else {
                    a.scope
                };
                let mut record = RecordedCall::new(Uuid::new_v4(), device, "ping".into());
                if n % 2 == 0 {
                    record.status = "executing".into();
                }
                i.calls.insert(record.id, OwnedCall { scope, record });
            }
        }
        assert_eq!(
            relay
                .dispatch_mcp_scoped(device, "ping".into(), json!({}), &a)
                .await,
            fail("remote queue capacity reached")
        );
        assert!(rx.try_recv().is_err());
        assert_eq!(
            relay.call_result_scoped(first, &a)["structuredContent"]["result"],
            ok("retained")
        );
    }
    Ok(())
}

#[tokio::test]
async fn failed_prune_rolls_back_and_restart_interrupts_without_replay() -> Result<()> {
    let store = Store::new()?;
    let db = store.open()?;
    let (a, device, first) = seed(&db, &store, 512)?;
    let (b, _, foreign) = seed(&db, &store, 1)?;
    let Scope::Tenant(owner) = a.scope else {
        unreachable!()
    };
    let mut pending = RecordedCall::new(Uuid::new_v4(), device, "ping".into());
    pending.created = 0;
    pending.deferred = true;
    assert!(db.tenant_insert_call(owner, &pending)?);
    let mut running = RecordedCall::new(Uuid::new_v4(), device, "ping".into());
    assert!(db.tenant_insert_call(owner, &running)?);
    running.status = "executing".into();
    db.tenant_save_call(owner, &running)?;
    let sql = store.sql()?;
    sql.execute_batch("CREATE TRIGGER deny_prune BEFORE DELETE ON remote_calls BEGIN SELECT RAISE(ABORT,'fixture'); END;")?;
    assert!(Relay::persistent_tenant(db).is_err());
    let db = store.open()?;
    assert_eq!(db.tenant_active_calls()?.len(), 2);
    assert_eq!(db.tenant_results(owner)?.len(), 512);
    sql.execute_batch("DROP TRIGGER deny_prune")?;
    let relay = Relay::persistent_tenant(db)?;
    assert!(relay.inner.lock().unwrap().calls.is_empty());
    for id in [pending.id, running.id] {
        let call = relay.call_result_scoped(id, &a);
        assert_eq!(call["structuredContent"]["status"], "interrupted");
        assert_eq!(call["structuredContent"]["result"]["isError"], true);
    }
    assert_eq!(
        relay.call_result_scoped(first, &a)["structuredContent"]["result"],
        ok("retained")
    );
    assert_eq!(
        relay.call_result_scoped(foreign, &b)["structuredContent"]["result"],
        ok("retained")
    );
    assert_eq!(
        sql.query_row(
            "SELECT count(*) FROM remote_calls WHERE account_id=?1",
            [owner.db()],
            |r| r.get::<_, i64>(0)
        )?,
        512
    );
    let (_, mut rx) = connect(&relay, device);
    sql.execute_batch("CREATE TRIGGER deny_insert BEFORE INSERT ON remote_calls BEGIN SELECT RAISE(ABORT,'fixture'); END;")?;
    assert_eq!(
        relay
            .dispatch_mcp_scoped(device, "ping".into(), json!({}), &a)
            .await,
        fail("could not persist call; not dispatched")
    );
    assert!(!relay.inner.lock().unwrap().healthy);
    assert!(rx.try_recv().is_err());
    assert_eq!(audit_rows(&relay.inner.lock().unwrap(), a.scope)?.len(), 1);
    Ok(())
}
