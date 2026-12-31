//! Bounded maintenance of ordinary call metadata. Security audit, uncertain
//! outcomes, live subscriptions and the exact cluster dispatch tombstones
//! survive independently. Never reset usage reservations or replay calls.
use crate::storage::{Connection, params};
use anyhow::Result;

const SEVEN_DAYS: i64 = 7 * 24 * 60 * 60;
pub(crate) const BATCH: i64 = 512;

pub(crate) fn cutoff(now: i64) -> i64 {
    now.saturating_sub(SEVEN_DAYS)
}

pub(crate) fn relay_indexes(conn: &Connection) -> Result<()> {
    conn.execute_schema(
        "CREATE INDEX IF NOT EXISTS ordinary_call_retention ON remote_calls(created,id) WHERE status IN ('completed','failed','interrupted');
         CREATE INDEX IF NOT EXISTS ordinary_call_audit_retention ON audit(CAST(json_extract(event_json,'$.time') AS BIGINT),id)
         WHERE json_extract(event_json,'$.event')='tool_call' AND json_extract(event_json,'$.outcome') IN ('completed','failed');",
        "CREATE INDEX IF NOT EXISTS ordinary_call_retention ON remote_calls(created,id) WHERE status IN ('completed','failed','interrupted');
         CREATE INDEX IF NOT EXISTS ordinary_call_audit_retention ON audit(CAST(event_json::jsonb ->> 'time' AS BIGINT),id)
         WHERE event_json::jsonb ->> 'event'='tool_call' AND event_json::jsonb ->> 'outcome' IN ('completed','failed');",
    )
}

pub(crate) fn relay(
    conn: &Connection,
    now: i64,
    node: Option<uuid::Uuid>,
    live: impl Fn(uuid::Uuid) -> bool,
) -> Result<(usize, usize)> {
    let age = cutoff(now);
    let (known, finished, routine) = if conn.is_postgres() {
        (
            "record_json::jsonb ->> 'ephemeral_result'='true' AND record_json::jsonb ->> 'origin' IS NOT NULL AND COALESCE(record_json::jsonb ->> 'outcome_uncertain','false')='false'",
            "CAST(record_json::jsonb ->> 'finished_at' AS BIGINT)",
            "event_json::jsonb ->> 'event'='tool_call' AND event_json::jsonb ->> 'outcome' IN ('completed','failed') AND CAST(event_json::jsonb ->> 'time' AS BIGINT)<?1 ORDER BY CAST(event_json::jsonb ->> 'time' AS BIGINT),id",
        )
    } else {
        (
            "json_extract(record_json,'$.ephemeral_result')=1 AND json_extract(record_json,'$.origin') IS NOT NULL AND COALESCE(json_extract(record_json,'$.outcome_uncertain'),0)=0",
            "CAST(json_extract(record_json,'$.finished_at') AS BIGINT)",
            "json_extract(event_json,'$.event')='tool_call' AND json_extract(event_json,'$.outcome') IN ('completed','failed') AND CAST(json_extract(event_json,'$.time') AS BIGINT)<?1 ORDER BY CAST(json_extract(event_json,'$.time') AS BIGINT),id",
        )
    };
    // An exact cluster dispatch row is a durable dedup tombstone; retain it
    // forever (a missing call record means denied, not proof nothing ran).
    // Avoid any row that could still participate in result recovery.
    let fence = if conn.is_shared_cluster() {
        " AND EXISTS(SELECT 1 FROM aic_cluster.dispatches d WHERE d.id=remote_calls.id AND d.phase='settled' AND d.settled_at<to_timestamp(CAST(CAST(?1 AS BIGINT) AS DOUBLE PRECISION)) AND (d.node_id=?3 OR NOT EXISTS(SELECT 1 FROM aic_cluster.nodes n WHERE n.id=d.node_id AND n.expires_at>clock_timestamp())))
          AND NOT EXISTS(SELECT 1 FROM aic_cluster.retained_result_routes r WHERE r.id=remote_calls.id AND r.expires_at>clock_timestamp())
          AND NOT EXISTS(SELECT 1 FROM aic_cluster.retained_result_handoffs h WHERE h.id=remote_calls.id AND h.expires_at>clock_timestamp())"
    } else {
        ""
    };
    let sql = format!(
        "SELECT id FROM remote_calls WHERE status IN ('completed','failed','interrupted') AND created<?1 AND {known}
         AND {finished}<?1 AND NOT EXISTS(SELECT 1 FROM account_usage_reservations r WHERE r.id=remote_calls.id){fence}
         ORDER BY created,id LIMIT ?2{}",
        if conn.is_shared_cluster() { " FOR UPDATE SKIP LOCKED" } else { "" }
    );
    let tx = conn.unchecked_immediate_transaction()?;
    let ids: Vec<String> = if conn.is_shared_cluster() {
        let node = node
            .ok_or_else(|| anyhow::anyhow!("retention needs exact cluster node"))?
            .to_string();
        tx.prepare(&sql)?
            .query_map(params![age, BATCH, node], |r| r.get(0))?
            .collect::<Result<_>>()?
    } else {
        tx.prepare(&sql)?
            .query_map(params![age, BATCH], |r| r.get(0))?
            .collect::<Result<_>>()?
    };
    let mut calls = 0;
    for id in ids {
        if !live(uuid::Uuid::parse_str(&id)?) {
            calls += tx.execute("DELETE FROM remote_calls WHERE id=?1", [id])?;
        }
    }
    tx.commit()?;
    let sql = format!(
        "DELETE FROM audit WHERE id IN (SELECT id FROM audit WHERE {routine} LIMIT ?2{})",
        if conn.is_shared_cluster() {
            " FOR UPDATE SKIP LOCKED"
        } else {
            ""
        }
    );
    Ok((calls, conn.execute(&sql, params![age, BATCH])?))
}

pub(crate) fn shared_indexes(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE INDEX IF NOT EXISTS shared_call_retention ON shared_space_runtime_audit(created,id) WHERE outcome IN ('completed','failed');
         CREATE INDEX IF NOT EXISTS shared_call_evidence ON shared_space_runtime_audit(call_id,actor_account_id,space_id,share_epoch,member_epoch,lease_id);"
    )
}
pub(crate) fn shared(conn: &Connection, now: i64) -> Result<usize> {
    // Pair the start and the terminal evidence of ordinary completed/failed
    // shared calls. Never erase unresolved starts, denials, revocations or
    // interruptions; those are not routine history.
    conn.execute(
        "WITH eligible AS MATERIALIZED (
            SELECT t.call_id,t.actor_account_id,t.space_id,t.share_epoch,t.member_epoch,t.lease_id
            FROM shared_space_runtime_audit t
            WHERE t.outcome IN ('completed','failed') AND t.created<?1
              AND NOT EXISTS(SELECT 1 FROM shared_space_runtime_audit n WHERE n.call_id=t.call_id
                AND n.actor_account_id=t.actor_account_id AND n.space_id=t.space_id AND n.share_epoch=t.share_epoch
                AND n.member_epoch=t.member_epoch AND n.lease_id=t.lease_id AND (n.outcome NOT IN ('started','completed','failed') OR n.created>=?1))
            ORDER BY t.created,t.id LIMIT ?2)
         DELETE FROM shared_space_runtime_audit WHERE outcome IN ('completed','failed','started') AND created<?1
           AND EXISTS(SELECT 1 FROM eligible e WHERE e.call_id=shared_space_runtime_audit.call_id
            AND e.actor_account_id=shared_space_runtime_audit.actor_account_id AND e.space_id=shared_space_runtime_audit.space_id
            AND e.share_epoch=shared_space_runtime_audit.share_epoch AND e.member_epoch=shared_space_runtime_audit.member_epoch
            AND e.lease_id=shared_space_runtime_audit.lease_id)", params![cutoff(now),BATCH])
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use uuid::Uuid;

    #[test]
    fn sqlite_prunes_only_ordinary_finished_call_history() -> Result<()> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch("CREATE TABLE remote_calls(id TEXT PRIMARY KEY,created BIGINT,status TEXT,record_json TEXT);
            CREATE TABLE audit(id INTEGER PRIMARY KEY,event_json TEXT);
            CREATE TABLE account_usage_reservations(id TEXT PRIMARY KEY);")?;
        relay_indexes(&conn)?;
        let now = 2 * SEVEN_DAYS;
        let old = cutoff(now) - 1;
        let mut ids = Vec::new();
        for (status, created, finished, uncertain, ephemeral, reserved) in [
            ("completed", old, old, false, true, false),
            ("failed", old, old, false, true, false),
            ("pending", old, old, false, true, false),
            ("interrupted", old, old, true, true, false),
            ("interrupted", old, old, false, true, false),
            ("completed", old, old, true, true, false),
            ("completed", old, old, false, false, false),
            ("completed", old, cutoff(now), false, true, false),
            ("completed", old, old, false, true, true),
            ("completed", old, old, false, true, false),
        ] {
            let id = Uuid::new_v4();
            conn.execute("INSERT INTO remote_calls VALUES(?1,?2,?3,?4)",
                params![id.to_string(),created,status,json!({"ephemeral_result":ephemeral,"origin":{},"finished_at":finished,"outcome_uncertain":uncertain}).to_string()])?;
            if reserved {
                conn.execute(
                    "INSERT INTO account_usage_reservations VALUES(?1)",
                    [id.to_string()],
                )?;
            }
            ids.push(id);
        }
        for (event, outcome, time) in [
            ("tool_call", "completed", old),
            ("tool_call", "failed", old),
            ("tool_call", "interrupted", old),
            ("tool_call", "denied_unavailable", old),
            ("review", "completed", old),
            ("tool_call", "completed", cutoff(now)),
        ] {
            conn.execute(
                "INSERT INTO audit(event_json) VALUES(?1)",
                [json!({"event":event,"outcome":outcome,"time":time}).to_string()],
            )?;
        }
        assert_eq!(relay(&conn, now, None, |id| id == ids[9])?, (3, 2));
        assert_eq!(
            conn.query_row("SELECT count(*) FROM remote_calls", [], |r| r
                .get::<_, i64>(0))?,
            7
        );
        assert_eq!(
            conn.query_row("SELECT count(*) FROM audit", [], |r| r.get::<_, i64>(0))?,
            4
        );
        assert_eq!(relay(&conn, now, None, |_| false)?, (1, 0));
        assert_eq!(relay(&conn, now, None, |_| false)?, (0, 0));
        assert_eq!(
            conn.query_row("SELECT count(*) FROM account_usage_reservations", [], |r| r
                .get::<_, i64>(0))?,
            1
        );
        Ok(())
    }

    #[test]
    fn sqlite_shared_ordinary_pairs_only() -> Result<()> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch("CREATE TABLE shared_space_runtime_audit(id TEXT PRIMARY KEY,created BIGINT,outcome TEXT,call_id TEXT,actor_account_id TEXT,space_id TEXT,share_epoch TEXT,member_epoch TEXT,lease_id TEXT);")?;
        shared_indexes(&conn)?;
        let now = 2 * SEVEN_DAYS;
        let old = cutoff(now) - 1;
        for (call, outcome, created) in [
            ("a", "started", old),
            ("a", "completed", old),
            ("b", "started", old),
            ("b", "failed", old),
            ("c", "started", old),
            ("d", "started", old),
            ("d", "revoked", old),
            ("e", "started", old),
            ("e", "completed", cutoff(now)),
            ("f", "started", old),
            ("f", "interrupted", old),
            ("g", "denied", old),
        ] {
            conn.execute("INSERT INTO shared_space_runtime_audit VALUES(?1,?2,?3,?4,'actor','space','share','member','lease')",
                params![Uuid::new_v4().to_string(),created,outcome,call])?;
        }
        assert_eq!(shared(&conn, now)?, 4);
        assert_eq!(
            conn.query_row("SELECT count(*) FROM shared_space_runtime_audit", [], |r| r
                .get::<_, i64>(0))?,
            8
        );
        assert_eq!(shared(&conn, now)?, 0);
        Ok(())
    }
}
