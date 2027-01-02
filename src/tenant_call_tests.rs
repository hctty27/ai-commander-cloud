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
            grant: None,
            forward_digest: None,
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
        cluster_route: None,
        cluster_parent: None,
        handoff_pending: false,
        standby_handoff: false,
        handoff_busy: 0,
        runtime: None,
        release_version: None,
        update: None,
        queue,
        transfer_queue: None,
        transfer_direct: false,
        transfer_public_ip: None,
        transfer_extended: false,
        transfer_shared: false,
        resource_streaming: false,
        memory_metadata: false,
        family_runtime: false,
        shared: None,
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
    work.reply
        .send(ok("synthetic-sensitive-result-never-durable-42").into())
        .unwrap();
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
        assert!(completed.ephemeral_result && completed.result.is_none());
        let result = completed.result.clone();
        completed.deferred = true;
        assert!(Relay::remember(&mut i, completed));
        assert!(i.calls.is_empty());
        assert_eq!(i.call(a.scope, id)?.unwrap().result, result);
    }
    let raw: String = store.sql()?.query_row(
        "SELECT record_json FROM remote_calls WHERE id=?1",
        [id.to_string()],
        |r| r.get(0),
    )?;
    assert!(!raw.contains("synthetic-sensitive-result-never-durable-42"));
    assert!(serde_json::from_str::<Value>(&raw)?["result"].is_null());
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
    let metadata = relay.call_result_scoped(id, &a);
    assert_eq!(metadata["structuredContent"]["status"], "completed");
    assert_eq!(
        metadata["structuredContent"]["result_availability"],
        "expired_or_unavailable"
    );
    assert!(metadata["structuredContent"]["result"].is_null());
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
fn same_database_history_projection_cost_and_older_rows() -> Result<()> {
    let store = Store::new()?;
    let db = store.open()?;
    let (a, device, first) = seed(&db, &store, 512)?;
    let Scope::Tenant(account) = a.scope else {
        unreachable!()
    };
    let sql = store.sql()?;
    let mut old = Vec::new();
    let mut new = Vec::new();
    let mut previous_bytes = 0;
    let mut current_bytes = 0;
    for _ in 0..25 {
        // Reference SQL from v0.4.2: materialize and deserialize every
        // retained summary (the old 512-row count cap), then count.
        let started = Instant::now();
        let legacy: Vec<RecordedCall> = sql
            .prepare(
                "SELECT json_remove(c.record_json,'$.result'),c.id,c.device_id,c.created,c.status
            FROM remote_calls c JOIN devices d ON d.id=c.device_id AND d.account_id=c.account_id
            WHERE c.account_id=?1 AND c.status IN ('completed','failed','interrupted')
            ORDER BY c.created DESC,c.id DESC LIMIT ?2",
            )?
            .query_map(params![account.db(), 512usize], |r| {
                Ok(serde_json::from_str(&r.get::<_, String>(0)?)?)
            })?
            .collect::<Result<_>>()?;
        assert_eq!(
            legacy.iter().filter(|c| c.status == "completed").count(),
            512
        );
        old.push(started.elapsed().as_micros());
        previous_bytes = serde_json::to_vec(&legacy)?.len();
        let started = Instant::now();
        let counts = db.tenant_result_counts(account, device, None)?;
        assert_eq!(counts, vec![("completed".into(), 512)]);
        new.push(started.elapsed().as_micros());
        current_bytes = serde_json::to_vec(&counts)?.len();
    }
    old.sort();
    new.sort();
    eprintln!(
        "PERF same SQLite 512 summaries vs aggregate: p50_us={}=>{} p95_us={}=>{} result_metadata_bytes={}=>{} (not RSS)",
        old[12], new[12], old[23], new[23], previous_bytes, current_bytes
    );
    assert!(current_bytes < previous_bytes);
    // Exact original ID survives additional history; no count deletion.
    for n in 0..256 {
        let mut c = RecordedCall::new(Uuid::new_v4(), device, "ping".into());
        c.created = 2000 + n;
        assert!(db.tenant_insert_call(account, &c)?);
        c.status = "completed".into();
        c.result = Some(ok("new"));
        db.tenant_save_call(account, &c)?;
    }
    assert_eq!(
        db.tenant_result_counts(account, device, None)?,
        vec![("completed".into(), 768)]
    );
    assert_eq!(
        db.tenant_call(account, first)?.unwrap().result,
        Some(ok("retained"))
    );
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
async fn large_live_metadata_count_is_not_an_artificial_quota() -> Result<()> {
    let store = Store::new()?;
    let db = store.open()?;
    let (a, device, first) = seed(&db, &store, 1)?;
    let relay = Relay::persistent_tenant(db)?;
    let (generation, mut rx) = connect(&relay, device);
    {
        let mut i = relay.inner.lock().unwrap();
        // This is synthetic metadata, not a real admission bypass: prove
        // the previous numeric quota no longer decides admission.
        for _ in 0..8192 {
            let record = RecordedCall::new(Uuid::new_v4(), device, "ping".into());
            i.calls.insert(
                record.id,
                OwnedCall {
                    scope: a.scope,
                    record,
                },
            );
        }
    }
    let response = relay
        .dispatch_mcp_scoped(device, "ping".into(), json!({}), &a)
        .await;
    let work = rx.try_recv()?;
    assert_eq!(response["structuredContent"]["call_id"], json!(work.job.id));
    assert!(relay.mark_executing_scoped(device, generation, work.job.id, &a));
    let id = work.job.id;
    work.reply.send(ok("done").into()).unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        while relay.inner.lock().unwrap().calls.contains_key(&id) {
            tokio::task::yield_now().await;
        }
    })
    .await?;
    assert_eq!(
        relay.call_result_scoped(first, &a)["structuredContent"]["result"],
        ok("retained")
    );
    let metadata = relay.call_result_scoped(id, &a);
    assert_eq!(metadata["structuredContent"]["status"], "completed");
    assert_eq!(
        metadata["structuredContent"]["result_availability"],
        "expired_or_unavailable"
    );
    assert!(metadata["structuredContent"]["result"].is_null());
    assert!(relay.inner.lock().unwrap().call_resources.is_empty());
    Ok(())
}
#[tokio::test]
async fn queue_delay_does_not_consume_native_execution_deadline() -> Result<()> {
    let store = Store::new()?;
    let db = store.open()?;
    let (a, device, _) = seed(&db, &store, 1)?;
    let relay = Relay::persistent_tenant(db)?;
    let (generation, mut rx) = connect(&relay, device);
    let first = relay
        .dispatch_mcp_scoped(device, "ping".into(), json!({}), &a)
        .await;
    let second = relay
        .dispatch_mcp_scoped(device, "ping".into(), json!({}), &a)
        .await;
    let first_id: Uuid = serde_json::from_value(first["structuredContent"]["call_id"].clone())?;
    let second_id: Uuid = serde_json::from_value(second["structuredContent"]["call_id"].clone())?;
    // Advance past the old fixed 10 s through the actual scheduler; no
    // simulated native execution here, both jobs still in the queue.
    tokio::time::sleep(Duration::from_secs(11)).await;
    assert_eq!(
        relay.call_result_scoped(second_id, &a)["structuredContent"]["status"],
        "pending"
    );
    let work = rx.try_recv()?;
    assert_eq!(work.job.id, first_id);
    assert!(relay.mark_executing_scoped(device, generation, first_id, &a));
    work.reply.send(ok("one").into()).unwrap();
    let work = tokio::time::timeout(Duration::from_secs(3), rx.recv())
        .await?
        .unwrap();
    assert_eq!(work.job.id, second_id);
    assert!(relay.mark_executing_scoped(device, generation, second_id, &a));
    work.reply.send(ok("two").into()).unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        while !relay.inner.lock().unwrap().calls.is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await?;
    let metadata = relay.call_result_scoped(second_id, &a);
    assert_eq!(metadata["structuredContent"]["status"], "completed");
    assert_eq!(
        metadata["structuredContent"]["result_availability"],
        "expired_or_unavailable"
    );
    assert!(metadata["structuredContent"]["result"].is_null());
    Ok(())
}

#[tokio::test]
async fn failed_completion_write_and_restart_interrupts_without_replay() -> Result<()> {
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
    sql.execute_batch("CREATE TRIGGER deny_prune BEFORE UPDATE ON remote_calls BEGIN SELECT RAISE(ABORT,'fixture'); END;")?;
    assert!(Relay::persistent_tenant(db).is_err());
    let db = store.open()?;
    assert_eq!(db.tenant_active_calls()?.len(), 2);
    assert_eq!(
        db.tenant_result_counts(owner, device, None)?,
        vec![("completed".into(), 512)]
    );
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
        514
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

#[tokio::test]
async fn immediate_result_delivered_without_persisting_and_restart_interrupts_new_rows()
-> Result<()> {
    let store = Store::new()?;
    let db = store.open()?;
    let (access, device, _) = seed(&db, &store, 1)?;
    let Scope::Tenant(account) = access.scope else {
        unreachable!()
    };
    let relay = Relay::persistent_tenant(db)?;
    let (generation, mut rx) = connect(&relay, device);
    let marker = "synthetic-immediate-payload-privacy-632";
    let (reply, id) = tokio::join!(
        relay.dispatch_mcp_scoped(device, "ping".into(), json!({}), &access),
        async {
            let work = rx.recv().await.unwrap();
            assert!(relay.mark_executing_scoped(device, generation, work.job.id, &access));
            let id = work.job.id;
            work.reply.send(ok(marker).into()).unwrap();
            id
        }
    );
    assert_eq!(reply, ok(marker));
    let sql = store.sql()?;
    let raw: String = sql.query_row(
        "SELECT record_json FROM remote_calls WHERE id=?1",
        [id.to_string()],
        |r| r.get(0),
    )?;
    assert!(!raw.contains(marker));
    assert_eq!(
        serde_json::from_str::<Value>(&raw)?["ephemeral_result"],
        true
    );
    let pending = Uuid::new_v4();
    let mut record = RecordedCall::new(pending, device, "ping".into());
    record.ephemeral_result = true;
    let mut i = relay.inner.lock().unwrap();
    assert!(i.tenant_db()?.tenant_insert_call(account, &record)?);
    record.status = "executing".into();
    i.tenant_db()?.tenant_save_call(account, &record)?;
    drop(i);
    drop(relay);
    let restored = Relay::persistent_tenant(store.open()?)?;
    let interrupted = restored.call_result_scoped(pending, &access);
    assert_eq!(interrupted["structuredContent"]["status"], "interrupted");
    assert!(interrupted["structuredContent"]["result"].is_null());
    assert!(
        interrupted
            .to_string()
            .contains("Do not automatically retry")
    );
    let old = restored.call_result_scoped(id, &access);
    assert_eq!(old["structuredContent"]["status"], "completed");
    assert_eq!(
        old["structuredContent"]["result_availability"],
        "expired_or_unavailable"
    );
    assert!(old["structuredContent"]["result"].is_null());
    Ok(())
}

#[test]
fn same_database_metadata_only_completion_write_cost() -> Result<()> {
    let store = Store::new()?;
    let db = store.open()?;
    let (access, device, _) = seed(&db, &store, 1)?;
    let Scope::Tenant(account) = access.scope else {
        unreachable!()
    };
    let payload = ok("x".repeat(256 * 1024));
    let sql = store.sql()?;
    let mut previous = Vec::new();
    let mut current = Vec::new();
    let mut previous_bytes = 0i64;
    let mut current_bytes = 0i64;
    for n in 0..24 {
        for metadata in if n % 2 == 0 {
            [false, true]
        } else {
            [true, false]
        } {
            let mut c = RecordedCall::new(Uuid::new_v4(), device, "read_file".into());
            c.ephemeral_result = metadata;
            assert!(db.tenant_insert_call(account, &c)?);
            c.status = "completed".into();
            if metadata {
                c.finish_metadata(Some(42));
            } else {
                c.result = Some(payload.clone());
            }
            let now = Instant::now();
            db.tenant_save_call(account, &c)?;
            let micros = now.elapsed().as_micros();
            let length = sql.query_row(
                "SELECT length(record_json) FROM remote_calls WHERE id=?1",
                [c.id.to_string()],
                |r| r.get::<_, i64>(0),
            )?;
            if metadata {
                current.push(micros);
                current_bytes += length;
            } else {
                previous.push(micros);
                previous_bytes += length;
            }
        }
    }
    previous.sort_unstable();
    current.sort_unstable();
    let old = (
        previous[previous.len() / 2],
        previous[(previous.len() * 95 / 100).min(previous.len() - 1)],
    );
    let new = (
        current[current.len() / 2],
        current[(current.len() * 95 / 100).min(current.len() - 1)],
    );
    assert!(current_bytes < previous_bytes / 100);
    println!(
        "PERF SQLite completion SQL/serialization 24 paired samples 256KiB synthetic outputs: old P50/P95 us={old:?} metadata-only={new:?}; actual durable record bytes old={previous_bytes} new={current_bytes}"
    );
    Ok(())
}

#[test]
fn metered_call_reservation_is_atomic_and_persists_only_confirmed_completion() -> Result<()> {
    let store = Store::new()?;
    let db = store.open()?;
    let (a, device, _) = seed(&db, &store, 0)?;
    let Scope::Tenant(account) = a.scope else {
        unreachable!()
    };
    let p = crate::usage::Period {
        start: 1000,
        end: 2000,
    };
    let sql = store.sql()?;
    sql.execute(
        "INSERT INTO account_usage_limits(account_id,monthly_limit) VALUES(?1,1)",
        [account.db()],
    )?;
    let mut call = RecordedCall::new(Uuid::new_v4(), device, "read_file".into());
    assert_eq!(
        db.tenant_insert_call_metered(account, &call, p)?,
        Some(true)
    );
    let again = RecordedCall::new(Uuid::new_v4(), device, "read_file".into());
    assert_eq!(db.tenant_insert_call_metered(account, &again, p)?, None);
    assert!(db.tenant_call(account, again.id)?.is_none());
    assert_eq!(db.usage(account, p)?.reserved, 1);
    call.status = "failed".into();
    db.tenant_save_call_metered(account, &call, Some(true))?;
    db.tenant_save_call_metered(account, &call, Some(true))?;
    assert_eq!(db.usage(account, p)?.used, 1);
    assert_eq!(db.usage(account, p)?.reserved, 0);
    assert_eq!(db.tenant_insert_call_metered(account, &again, p)?, None);
    let next = crate::usage::Period {
        start: 2000,
        end: 3000,
    };
    assert_eq!(
        db.tenant_insert_call_metered(account, &again, next)?,
        Some(true)
    );
    let mut interrupted = again.clone();
    interrupted.interrupt();
    db.tenant_save_call_metered(account, &interrupted, Some(false))?;
    assert_eq!(db.usage(account, next)?.used, 0);
    assert_eq!(db.usage(account, next)?.reserved, 0);
    let pending = RecordedCall::new(Uuid::new_v4(), device, "read_file".into());
    assert_eq!(
        db.tenant_insert_call_metered(account, &pending, next)?,
        Some(true)
    );
    drop(sql);
    drop(db);
    let relay = Relay::persistent_tenant(store.open()?)?;
    let i = relay.inner.lock().unwrap();
    let db = i.tenant_db()?;
    assert_eq!(db.usage(account, p)?.used, 1);
    assert_eq!(db.usage(account, next)?.reserved, 0);
    assert_eq!(
        db.tenant_call(account, pending.id)?.unwrap().status,
        "interrupted"
    );
    Ok(())
}

#[test]
fn device_directory_sqlite_and_mcp_path_filters_preserve_memberships() -> Result<()> {
    use crate::device_groups::Change;
    let store = Store::new()?;
    let db = store.open()?;
    let (access, device, _) = seed(&db, &store, 0)?;
    let Scope::Tenant(owner) = access.scope else {
        unreachable!()
    };
    let (foreign_access, foreign_device, _) = seed(&db, &store, 0)?;
    let Scope::Tenant(foreign) = foreign_access.scope else {
        unreachable!()
    };
    let root = Uuid::new_v4();
    let child = Uuid::new_v4();
    let outside = Uuid::new_v4();
    assert!(db.create_device_group(owner, root, "Team", "team")?);
    assert!(db.create_device_group(foreign, outside, "Team", "team")?);
    assert!(db.assign_device_group(owner, device, Some(root))?);
    assert_eq!(
        db.create_device_group_under(owner, child, "Production", "production", root)?,
        Change::Updated
    );
    assert_eq!(
        db.create_device_group_under(owner, Uuid::new_v4(), "Forbidden", "forbidden", outside)?,
        Change::Missing
    );
    assert_eq!(
        db.create_device_group_under(owner, Uuid::new_v4(), "Team", "team", child)?,
        Change::Duplicate
    );
    assert_eq!(
        db.move_device_group(owner, root, Some(child))?,
        Change::InvalidParent
    );
    assert_eq!(
        db.move_device_group(foreign, child, Some(outside))?,
        Change::Missing
    );
    assert!(!db.assign_device_group(owner, foreign_device, Some(child))?);
    assert!(!db.delete_device_group(owner, root)?);
    assert!(db.assign_device_group(owner, device, Some(child))?);
    let groups = db.device_groups(owner)?;
    assert_eq!(groups.memberships[0].group_id, child);
    let path = crate::device_groups::path(&groups.groups, child).unwrap();
    assert_eq!(path, vec!["Team", "Production"]);
    let rows = json!([{"id":device,"group_id":child,"group_name":"Production","group_path":path},{"id":Uuid::new_v4(),"group_id":null,"group_name":null,"group_path":[]}]);
    let selected = filter_device_groups(rows.clone(), &json!({"group_path":["team"]}));
    assert_eq!(selected.as_array().unwrap().len(), 1);
    assert_eq!(selected[0]["id"], json!(device));
    assert_eq!(
        filter_device_groups(rows.clone(), &json!({"group_path":[] }))[0]["group_path"],
        json!([])
    );
    assert!(
        filter_device_groups(rows.clone(), &json!({"group_path":["Other"]}))
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert!(filter_device_groups(rows, &json!({"group_path":"ambiguous"}))["isError"] == true);
    assert_eq!(db.move_device_group(owner, child, None)?, Change::Updated);
    assert!(db.delete_device_group(owner, root)?);
    assert_eq!(db.device_groups(owner)?.memberships[0].group_id, child);
    assert!(db.delete_device_group(owner, child)?);
    assert!(db.device_groups(owner)?.memberships.is_empty());
    assert!(db.tenant_owns_live_device(owner, device)?);
    Ok(())
}
