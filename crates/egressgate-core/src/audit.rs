use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use thiserror::Error;

pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Error)]
pub enum AuditError {
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AuditEventInput {
    pub agent_id: String,
    pub action: String,
    pub method: String,
    pub host: String,
    pub path: String,
    pub resolved_ip: Option<String>,
    pub status_code: u16,
    pub secret_injected: bool,
    pub cost_usd: f64,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AuditRecord {
    pub seq: i64,
    pub ts: String,
    pub agent_id: String,
    pub action: String,
    pub method: String,
    pub host: String,
    pub path: String,
    pub resolved_ip: Option<String>,
    pub status_code: u16,
    pub secret_injected: bool,
    pub cost_usd_micros: i64,
    pub cost_usd: f64,
    pub reason: String,
    pub prev_hash: String,
    pub entry_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentSpendSnapshot {
    pub day: String,
    pub agent_id: String,
    pub spent_usd: f64,
    pub request_count: i64,
    pub updated_at: String,
}

#[derive(Debug, Clone)]
pub struct BillingEventInput<'a> {
    pub event_id: &'a str,
    pub provider: &'a str,
    pub event_name: &'a str,
    pub customer_email: &'a str,
    pub tier: &'a str,
    pub seats: u32,
    pub license_id: &'a str,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BillingEventRecord {
    pub event_id: String,
    pub provider: String,
    pub event_name: String,
    pub customer_email: String,
    pub tier: String,
    pub seats: u32,
    pub license_id: String,
    pub received_at: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BillingRecordOutcome {
    Recorded,
    Duplicate,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChainVerification {
    pub valid: bool,
    pub checked_entries: usize,
    pub head_hash: String,
    pub first_corrupt_seq: Option<i64>,
    pub error: Option<String>,
}

#[derive(Serialize)]
struct CanonicalHashPayload<'a> {
    seq: i64,
    ts: &'a str,
    agent_id: &'a str,
    action: &'a str,
    method: &'a str,
    host: &'a str,
    path: &'a str,
    resolved_ip: Option<&'a str>,
    status_code: u16,
    secret_injected: bool,
    cost_usd_micros: i64,
    reason: &'a str,
    prev_hash: &'a str,
}

pub fn usd_to_micros(usd: f64) -> i64 {
    if !usd.is_finite() || usd <= 0.0 {
        0
    } else {
        (usd * 1_000_000.0).round() as i64
    }
}

pub fn compute_entry_hash(rec: &AuditRecord) -> Result<String, AuditError> {
    let payload = CanonicalHashPayload {
        seq: rec.seq,
        ts: &rec.ts,
        agent_id: &rec.agent_id,
        action: &rec.action,
        method: &rec.method,
        host: &rec.host,
        path: &rec.path,
        resolved_ip: rec.resolved_ip.as_deref(),
        status_code: rec.status_code,
        secret_injected: rec.secret_injected,
        cost_usd_micros: rec.cost_usd_micros,
        reason: &rec.reason,
        prev_hash: &rec.prev_hash,
    };
    let canonical = serde_json::to_vec(&payload)?;
    let mut hasher = Sha256::new();
    hasher.update(&canonical);
    Ok(hex::encode(hasher.finalize()))
}

#[derive(Clone)]
pub struct AuditStore {
    conn: Arc<Mutex<Connection>>,
    jsonl_path: Option<PathBuf>,
}

impl AuditStore {
    pub fn open(db_path: &Path, jsonl_path: Option<PathBuf>) -> Result<Self, AuditError> {
        if let Some(parent) = db_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let conn = Connection::open(db_path)?;
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA busy_timeout = 5000;
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS audit_events (
                seq INTEGER PRIMARY KEY,
                ts TEXT NOT NULL,
                agent_id TEXT NOT NULL,
                action TEXT NOT NULL,
                method TEXT NOT NULL,
                host TEXT NOT NULL,
                path TEXT NOT NULL,
                resolved_ip TEXT,
                status_code INTEGER NOT NULL,
                secret_injected INTEGER NOT NULL,
                cost_usd_micros INTEGER NOT NULL,
                reason TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                entry_hash TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_audit_events_agent_ts
                ON audit_events(agent_id, ts);

            CREATE TABLE IF NOT EXISTS agent_spend (
                day TEXT NOT NULL,
                agent_id TEXT NOT NULL,
                spent_usd_micros INTEGER NOT NULL DEFAULT 0,
                request_count INTEGER NOT NULL DEFAULT 0,
                updated_at TEXT NOT NULL,
                PRIMARY KEY (day, agent_id)
            );

            CREATE TABLE IF NOT EXISTS billing_events (
                event_id TEXT PRIMARY KEY,
                provider TEXT NOT NULL,
                event_name TEXT NOT NULL,
                customer_email TEXT NOT NULL,
                tier TEXT NOT NULL,
                seats INTEGER NOT NULL,
                license_id TEXT NOT NULL,
                received_at TEXT NOT NULL
            );
            ",
        )?;

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            jsonl_path,
        })
    }

    pub fn append_event(&self, input: AuditEventInput) -> Result<AuditRecord, AuditError> {
        let mut conn = self.conn.lock().expect("audit db mutex poisoned");
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;

        let last: Option<(i64, String)> = tx
            .query_row(
                "SELECT seq, entry_hash FROM audit_events ORDER BY seq DESC LIMIT 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;

        let (seq, prev_hash) = match last {
            Some((last_seq, hash)) => (last_seq + 1, hash),
            None => (1, GENESIS_HASH.to_string()),
        };

        let ts = Utc::now().to_rfc3339();
        let cost_usd_micros = usd_to_micros(input.cost_usd);
        let cost_usd = (cost_usd_micros as f64) / 1_000_000.0;

        let mut rec = AuditRecord {
            seq,
            ts,
            agent_id: input.agent_id,
            action: input.action,
            method: input.method,
            host: input.host,
            path: input.path,
            resolved_ip: input.resolved_ip,
            status_code: input.status_code,
            secret_injected: input.secret_injected,
            cost_usd_micros,
            cost_usd,
            reason: input.reason,
            prev_hash,
            entry_hash: String::new(),
        };

        rec.entry_hash = compute_entry_hash(&rec)?;

        tx.execute(
            "INSERT INTO audit_events (
                seq, ts, agent_id, action, method, host, path, resolved_ip,
                status_code, secret_injected, cost_usd_micros, reason, prev_hash, entry_hash
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
            params![
                rec.seq,
                rec.ts,
                rec.agent_id,
                rec.action,
                rec.method,
                rec.host,
                rec.path,
                rec.resolved_ip,
                rec.status_code as i64,
                if rec.secret_injected { 1i64 } else { 0i64 },
                rec.cost_usd_micros,
                rec.reason,
                rec.prev_hash,
                rec.entry_hash
            ],
        )?;

        tx.commit()?;

        if let Some(jsonl_path) = &self.jsonl_path {
            if let Some(parent) = jsonl_path.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)?;
                }
            }
            let mut file = OpenOptions::new()
                .create(true)
                .append(true)
                .open(jsonl_path)?;
            serde_json::to_writer(&mut file, &rec)?;
            file.write_all(b"\n")?;
        }

        Ok(rec)
    }

    pub fn current_daily_spend_usd(&self, agent_id: &str) -> Result<f64, AuditError> {
        let day = Utc::now().format("%Y-%m-%d").to_string();
        let conn = self.conn.lock().expect("audit db mutex poisoned");
        let micros: Option<i64> = conn
            .query_row(
                "SELECT spent_usd_micros FROM agent_spend WHERE day = ?1 AND agent_id = ?2",
                params![day, agent_id],
                |row| row.get(0),
            )
            .optional()?;
        Ok((micros.unwrap_or(0) as f64) / 1_000_000.0)
    }

    /// Atomically checks if agent is under its daily USD cap.
    /// Returns `(allowed, current_spent_usd)`.
    pub fn check_budget(
        &self,
        agent_id: &str,
        daily_cap_usd: f64,
    ) -> Result<(bool, f64), AuditError> {
        let cap_micros = usd_to_micros(daily_cap_usd);
        let day = Utc::now().format("%Y-%m-%d").to_string();
        let conn = self.conn.lock().expect("audit db mutex poisoned");
        let spent_micros: i64 = conn
            .query_row(
                "SELECT spent_usd_micros FROM agent_spend WHERE day = ?1 AND agent_id = ?2",
                params![day, agent_id],
                |row| row.get(0),
            )
            .optional()?
            .unwrap_or(0);
        let spent_usd = (spent_micros as f64) / 1_000_000.0;
        Ok((spent_micros < cap_micros, spent_usd))
    }

    /// Atomically increments daily spend for an agent in SQLite WAL.
    pub fn record_spend(&self, agent_id: &str, delta_usd: f64) -> Result<f64, AuditError> {
        let delta_micros = usd_to_micros(delta_usd);
        let day = Utc::now().format("%Y-%m-%d").to_string();
        let now = Utc::now().to_rfc3339();
        let mut conn = self.conn.lock().expect("audit db mutex poisoned");
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO agent_spend (day, agent_id, spent_usd_micros, request_count, updated_at)
             VALUES (?1, ?2, ?3, 1, ?4)
             ON CONFLICT(day, agent_id) DO UPDATE SET
               spent_usd_micros = spent_usd_micros + excluded.spent_usd_micros,
               request_count = request_count + 1,
               updated_at = excluded.updated_at",
            params![day, agent_id, delta_micros, now],
        )?;
        let total_micros: i64 = tx.query_row(
            "SELECT spent_usd_micros FROM agent_spend WHERE day = ?1 AND agent_id = ?2",
            params![day, agent_id],
            |row| row.get(0),
        )?;
        tx.commit()?;
        Ok((total_micros as f64) / 1_000_000.0)
    }

    pub fn recent_events(&self, limit: usize) -> Result<Vec<AuditRecord>, AuditError> {
        let conn = self.conn.lock().expect("audit db mutex poisoned");
        let mut stmt = conn.prepare(
            "SELECT seq, ts, agent_id, action, method, host, path, resolved_ip,
                    status_code, secret_injected, cost_usd_micros, reason, prev_hash, entry_hash
             FROM audit_events
             ORDER BY seq DESC
             LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], row_to_record)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn today_spend_snapshots(&self) -> Result<Vec<AgentSpendSnapshot>, AuditError> {
        let day = Utc::now().format("%Y-%m-%d").to_string();
        let conn = self.conn.lock().expect("audit db mutex poisoned");
        let mut stmt = conn.prepare(
            "SELECT day, agent_id, spent_usd_micros, request_count, updated_at
             FROM agent_spend
             WHERE day = ?1
             ORDER BY spent_usd_micros DESC",
        )?;
        let rows = stmt.query_map(params![day], |row| {
            let micros: i64 = row.get(2)?;
            Ok(AgentSpendSnapshot {
                day: row.get(0)?,
                agent_id: row.get(1)?,
                spent_usd: (micros as f64) / 1_000_000.0,
                request_count: row.get(3)?,
                updated_at: row.get(4)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Atomically records a processed billing webhook event for replay protection.
    /// Returns `Ok(BillingRecordOutcome::Duplicate)` if `event_id` was already processed.
    pub fn record_billing_event(
        &self,
        input: BillingEventInput<'_>,
    ) -> Result<BillingRecordOutcome, AuditError> {
        let now = Utc::now().to_rfc3339();
        let mut conn = self.conn.lock().expect("audit db mutex poisoned");
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let inserted = tx.execute(
            "INSERT OR IGNORE INTO billing_events (
                event_id, provider, event_name, customer_email, tier, seats, license_id, received_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                input.event_id,
                input.provider,
                input.event_name,
                input.customer_email,
                input.tier,
                input.seats as i64,
                input.license_id,
                now
            ],
        )?;
        tx.commit()?;
        if inserted == 0 {
            Ok(BillingRecordOutcome::Duplicate)
        } else {
            Ok(BillingRecordOutcome::Recorded)
        }
    }

    pub fn recent_billing_events(
        &self,
        limit: usize,
    ) -> Result<Vec<BillingEventRecord>, AuditError> {
        let conn = self.conn.lock().expect("audit db mutex poisoned");
        let mut stmt = conn.prepare(
            "SELECT event_id, provider, event_name, customer_email, tier, seats, license_id, received_at
             FROM billing_events
             ORDER BY received_at DESC
             LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |row| {
            Ok(BillingEventRecord {
                event_id: row.get(0)?,
                provider: row.get(1)?,
                event_name: row.get(2)?,
                customer_email: row.get(3)?,
                tier: row.get(4)?,
                seats: row.get::<_, i64>(5)? as u32,
                license_id: row.get(6)?,
                received_at: row.get(7)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn verify_sqlite_chain(&self) -> Result<ChainVerification, AuditError> {
        let conn = self.conn.lock().expect("audit db mutex poisoned");
        let mut stmt = conn.prepare(
            "SELECT seq, ts, agent_id, action, method, host, path, resolved_ip,
                    status_code, secret_injected, cost_usd_micros, reason, prev_hash, entry_hash
             FROM audit_events
             ORDER BY seq ASC",
        )?;
        let rows = stmt.query_map([], row_to_record)?;
        let mut records = Vec::new();
        for r in rows {
            records.push(r?);
        }
        verify_records(&records)
    }
}

fn row_to_record(row: &rusqlite::Row<'_>) -> rusqlite::Result<AuditRecord> {
    let micros: i64 = row.get(10)?;
    Ok(AuditRecord {
        seq: row.get(0)?,
        ts: row.get(1)?,
        agent_id: row.get(2)?,
        action: row.get(3)?,
        method: row.get(4)?,
        host: row.get(5)?,
        path: row.get(6)?,
        resolved_ip: row.get(7)?,
        status_code: row.get::<_, i64>(8)? as u16,
        secret_injected: row.get::<_, i64>(9)? != 0,
        cost_usd_micros: micros,
        cost_usd: (micros as f64) / 1_000_000.0,
        reason: row.get(11)?,
        prev_hash: row.get(12)?,
        entry_hash: row.get(13)?,
    })
}

pub fn verify_jsonl_chain(path: &Path) -> Result<ChainVerification, AuditError> {
    let file = std::fs::File::open(path)?;
    let reader = BufReader::new(file);
    let mut records = Vec::new();
    for (idx, line_res) in reader.lines().enumerate() {
        let line = line_res?;
        if line.trim().is_empty() {
            continue;
        }
        let rec: AuditRecord = match serde_json::from_str(&line) {
            Ok(r) => r,
            Err(e) => {
                return Ok(ChainVerification {
                    valid: false,
                    checked_entries: idx,
                    head_hash: records
                        .last()
                        .map(|r: &AuditRecord| r.entry_hash.clone())
                        .unwrap_or_else(|| GENESIS_HASH.to_string()),
                    first_corrupt_seq: Some((idx + 1) as i64),
                    error: Some(format!("corrupt JSON at line {}: {e}", idx + 1)),
                });
            }
        };
        records.push(rec);
    }
    verify_records(&records)
}

pub fn verify_records(records: &[AuditRecord]) -> Result<ChainVerification, AuditError> {
    let mut expected_prev = GENESIS_HASH.to_string();

    for (expected_seq, rec) in (1i64..).zip(records.iter()) {
        if rec.seq != expected_seq {
            return Ok(ChainVerification {
                valid: false,
                checked_entries: (expected_seq - 1) as usize,
                head_hash: expected_prev,
                first_corrupt_seq: Some(rec.seq),
                error: Some(format!(
                    "sequence discontinuity: expected seq {expected_seq}, found {}",
                    rec.seq
                )),
            });
        }
        if rec.prev_hash != expected_prev {
            return Ok(ChainVerification {
                valid: false,
                checked_entries: (expected_seq - 1) as usize,
                head_hash: expected_prev.clone(),
                first_corrupt_seq: Some(rec.seq),
                error: Some(format!(
                    "prev_hash mismatch at seq {}: expected {expected_prev}, found {}",
                    rec.seq, rec.prev_hash
                )),
            });
        }
        let recomputed = compute_entry_hash(rec)?;
        if recomputed != rec.entry_hash {
            return Ok(ChainVerification {
                valid: false,
                checked_entries: (expected_seq - 1) as usize,
                head_hash: expected_prev,
                first_corrupt_seq: Some(rec.seq),
                error: Some(format!(
                    "entry_hash tamper detected at seq {}: expected {recomputed}, found {}",
                    rec.seq, rec.entry_hash
                )),
            });
        }
        expected_prev = rec.entry_hash.clone();
    }

    Ok(ChainVerification {
        valid: true,
        checked_entries: records.len(),
        head_hash: expected_prev,
        first_corrupt_seq: None,
        error: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn hash_chain_verifies_and_detects_single_byte_tamper_in_sqlite_and_jsonl() {
        let dir = tempdir().unwrap();
        let db = dir.path().join("audit.db");
        let jsonl = dir.path().join("audit.jsonl");

        let store = AuditStore::open(&db, Some(jsonl.clone())).unwrap();
        for i in 0..3 {
            store
                .append_event(AuditEventInput {
                    agent_id: "agent-01".into(),
                    action: "ALLOW".into(),
                    method: "POST".into(),
                    host: "api.anthropic.com".into(),
                    path: format!("/v1/messages/{i}"),
                    resolved_ip: Some("160.79.104.10".into()),
                    status_code: 200,
                    secret_injected: true,
                    cost_usd: 0.125,
                    reason: "policy_allow".into(),
                })
                .unwrap();
        }

        // Untampered verification passes for both SQLite and JSONL
        let v_db = store.verify_sqlite_chain().unwrap();
        assert!(v_db.valid);
        assert_eq!(v_db.checked_entries, 3);

        let v_jsonl = verify_jsonl_chain(&jsonl).unwrap();
        assert!(v_jsonl.valid);
        assert_eq!(v_jsonl.checked_entries, 3);

        // Tamper 1 byte in SQLite row 2 (change host by 1 character)
        {
            let conn = Connection::open(&db).unwrap();
            conn.execute(
                "UPDATE audit_events SET host = 'api.anthropic.con' WHERE seq = 2",
                [],
            )
            .unwrap();
        }
        let tampered_db = store.verify_sqlite_chain().unwrap();
        assert!(!tampered_db.valid);
        assert_eq!(tampered_db.first_corrupt_seq, Some(2));

        // Tamper 1 byte in JSONL file
        let mut content = std::fs::read_to_string(&jsonl).unwrap();
        content = content.replacen("agent-01", "agent-02", 1);
        std::fs::write(&jsonl, content).unwrap();
        let tampered_jsonl = verify_jsonl_chain(&jsonl).unwrap();
        assert!(!tampered_jsonl.valid);
        assert_eq!(tampered_jsonl.first_corrupt_seq, Some(1));
    }

    #[test]
    fn billing_event_replay_protection_blocks_duplicate_event_ids() {
        let dir = tempdir().unwrap();
        let db = dir.path().join("audit.db");
        let store = AuditStore::open(&db, None).unwrap();

        let first = store
            .record_billing_event(BillingEventInput {
                event_id: "ls:order_created:ord_12345",
                provider: "lemonsqueezy",
                event_name: "order_created",
                customer_email: "buyer@example.com",
                tier: "pro",
                seats: 1,
                license_id: "lic_001",
            })
            .unwrap();
        assert_eq!(first, BillingRecordOutcome::Recorded);

        let second = store
            .record_billing_event(BillingEventInput {
                event_id: "ls:order_created:ord_12345",
                provider: "lemonsqueezy",
                event_name: "order_created",
                customer_email: "buyer@example.com",
                tier: "pro",
                seats: 1,
                license_id: "lic_002",
            })
            .unwrap();
        assert_eq!(second, BillingRecordOutcome::Duplicate);

        let events = store.recent_billing_events(10).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].license_id, "lic_001");
    }
}
