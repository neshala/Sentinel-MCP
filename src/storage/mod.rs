pub mod schema;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use thiserror::Error;
use tracing::warn;

use crate::models::{
    AlertRecord, CveFinding, DatabaseCheckResult, EndpointCheckResult, EolCheckResult,
    FleetAlertEvent, FleetNodeReport, FleetNodeSummary, ListeningPort, SystemSnapshot,
};

const READ_POOL_SIZE: usize = 3;
const BUSY_TIMEOUT_MS: u64 = 5_000;
pub const MAX_FLEET_NODES: usize = 1_000;

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    #[error("failed to serialize or deserialize stored JSON: {0}")]
    Json(#[from] serde_json::Error),

    #[error("failed to create parent directory or set permissions for database: {0}")]
    Io(#[from] std::io::Error),

    #[error("storage lock poisoned")]
    LockPoisoned,
}

/// Thread-safe embedded SQLite handle with a dedicated writer connection and a bounded
/// read-only connection pool (for file-backed databases) so readers never block on writes.
#[derive(Clone)]
pub struct Storage {
    writer: Arc<Mutex<Connection>>,
    readers: Arc<Vec<Mutex<Connection>>>,
    next_reader: Arc<AtomicUsize>,
}

impl Storage {
    /// Open (or create) an on-disk SQLite database with restrictive permissions
    /// (`0700` directory, `0600` database file on Unix) and apply the schema + migrations.
    ///
    /// When the target path resides on a network filesystem (such as NFS/SMB/CIFS), SQLite WAL
    /// `-shm` mmap locking fails with `disk I/O error` and shared `$HOME` directories collide
    /// across hosts. In that case, storage automatically relocates to a private per-host local
    /// path under `/tmp/sentinel-monitor-<uid>/` (mode `0700`/`0600`), falling back to `DELETE`
    /// journal mode with a single connection if local relocation is unavailable.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StorageError> {
        let requested = path.as_ref();
        if let Some(parent) = requested.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = create_private_dir_all(parent);
            }
        }

        let on_netfs = is_network_filesystem(requested);
        if on_netfs {
            if let Some(local_fallback) = private_local_fallback_path(requested) {
                warn!(
                    configured_path = %requested.display(),
                    local_path = %local_fallback.display(),
                    "sqlite_path resides on a network filesystem (NFS/SMB); using private per-host local SQLite path to avoid WAL/locking I/O errors and cross-host collisions"
                );
                if let Ok(storage) = open_file_db(&local_fallback, true) {
                    return Ok(storage);
                }
            }
            warn!(
                configured_path = %requested.display(),
                "sqlite_path resides on a network filesystem; disabling WAL mode and read pool"
            );
            return open_file_db(requested, false);
        }

        match open_file_db(requested, true) {
            Ok(storage) => Ok(storage),
            Err(StorageError::Sqlite(err)) => {
                warn!(
                    path = %requested.display(),
                    error = %err,
                    "SQLite WAL initialization failed; retrying with DELETE journal mode"
                );
                open_file_db(requested, false)
            }
            Err(other) => Err(other),
        }
    }

    /// Open an ephemeral in-memory SQLite database (useful for tests).
    pub fn open_in_memory() -> Result<Self, StorageError> {
        let conn = Connection::open_in_memory()?;
        configure_connection(&conn, false, true)?;
        apply_schema_and_migrations(&conn)?;
        Ok(Self {
            writer: Arc::new(Mutex::new(conn)),
            readers: Arc::new(Vec::new()),
            next_reader: Arc::new(AtomicUsize::new(0)),
        })
    }

    fn with_reader<T, F>(&self, f: F) -> Result<T, StorageError>
    where
        F: FnOnce(&Connection) -> Result<T, StorageError>,
    {
        if self.readers.is_empty() {
            let conn = self.writer.lock().map_err(|_| StorageError::LockPoisoned)?;
            return f(&conn);
        }
        let idx = self.next_reader.fetch_add(1, Ordering::Relaxed) % self.readers.len();
        let conn = self.readers[idx]
            .lock()
            .map_err(|_| StorageError::LockPoisoned)?;
        f(&conn)
    }

    /// Insert a collected `SystemSnapshot` row (serializing JSON outside the DB lock).
    pub fn insert_snapshot(&self, snapshot: &SystemSnapshot) -> Result<i64, StorageError> {
        let disks_json = serde_json::to_string(&snapshot.disks)?;
        let top_cpu_json = serde_json::to_string(&snapshot.top_cpu_processes)?;
        let top_mem_json = serde_json::to_string(&snapshot.top_memory_processes)?;
        let ports_json = serde_json::to_string(&snapshot.listening_ports)?;
        let top_io_json = serde_json::to_string(&snapshot.top_io_processes)?;

        let conn = self.writer.lock().map_err(|_| StorageError::LockPoisoned)?;
        conn.execute(
            r#"
            INSERT INTO system_snapshots (
                recorded_at, hostname, cpu_usage_percent,
                load_avg_1m, load_avg_5m, load_avg_15m,
                ram_used_bytes, ram_total_bytes,
                swap_used_bytes, swap_total_bytes,
                uptime_secs,
                disks_json, top_cpu_processes_json, top_memory_processes_json, listening_ports_json,
                net_rx_bytes_per_sec, net_tx_bytes_per_sec,
                disk_read_bytes_per_sec, disk_write_bytes_per_sec,
                top_io_processes_json
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20)
            "#,
            params![
                snapshot.recorded_at,
                snapshot.hostname,
                snapshot.cpu_usage_percent as f64,
                snapshot.load_avg_1m,
                snapshot.load_avg_5m,
                snapshot.load_avg_15m,
                snapshot.ram_used_bytes as i64,
                snapshot.ram_total_bytes as i64,
                snapshot.swap_used_bytes as i64,
                snapshot.swap_total_bytes as i64,
                snapshot.uptime_secs as i64,
                disks_json,
                top_cpu_json,
                top_mem_json,
                ports_json,
                snapshot.net_rx_bytes_per_sec,
                snapshot.net_tx_bytes_per_sec,
                snapshot.disk_read_bytes_per_sec,
                snapshot.disk_write_bytes_per_sec,
                top_io_json,
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    /// Fetch the most recently recorded `SystemSnapshot`, deserializing JSON outside the lock.
    pub fn latest_snapshot(&self) -> Result<Option<SystemSnapshot>, StorageError> {
        let row = self.with_reader(|conn| {
            let mut stmt = conn.prepare_cached(
                r#"
                SELECT
                    recorded_at, hostname, cpu_usage_percent,
                    load_avg_1m, load_avg_5m, load_avg_15m,
                    ram_used_bytes, ram_total_bytes,
                    swap_used_bytes, swap_total_bytes,
                    uptime_secs,
                    disks_json, top_cpu_processes_json, top_memory_processes_json, listening_ports_json,
                    net_rx_bytes_per_sec, net_tx_bytes_per_sec,
                    disk_read_bytes_per_sec, disk_write_bytes_per_sec,
                    top_io_processes_json
                FROM system_snapshots
                ORDER BY recorded_at DESC, id DESC
                LIMIT 1
                "#,
            )?;

            Ok(stmt
                .query_row([], |r| {
                    Ok((
                        (
                            r.get::<_, i64>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, f64>(2)?,
                            r.get::<_, f64>(3)?,
                            r.get::<_, f64>(4)?,
                            r.get::<_, f64>(5)?,
                            r.get::<_, i64>(6)?,
                            r.get::<_, i64>(7)?,
                            r.get::<_, i64>(8)?,
                            r.get::<_, i64>(9)?,
                            r.get::<_, i64>(10)?,
                        ),
                        (
                            r.get::<_, String>(11)?,
                            r.get::<_, String>(12)?,
                            r.get::<_, String>(13)?,
                            r.get::<_, String>(14)?,
                            r.get::<_, f64>(15)?,
                            r.get::<_, f64>(16)?,
                            r.get::<_, f64>(17)?,
                            r.get::<_, f64>(18)?,
                            r.get::<_, String>(19)?,
                        ),
                    ))
                })
                .optional()?)
        })?;

        let Some((
            (
                recorded_at,
                hostname,
                cpu_usage_percent,
                load_avg_1m,
                load_avg_5m,
                load_avg_15m,
                ram_used_bytes,
                ram_total_bytes,
                swap_used_bytes,
                swap_total_bytes,
                uptime_secs,
            ),
            (
                disks_json,
                top_cpu_json,
                top_mem_json,
                ports_json,
                net_rx_bytes_per_sec,
                net_tx_bytes_per_sec,
                disk_read_bytes_per_sec,
                disk_write_bytes_per_sec,
                top_io_json,
            ),
        )) = row
        else {
            return Ok(None);
        };

        Ok(Some(SystemSnapshot {
            recorded_at,
            hostname,
            cpu_usage_percent: cpu_usage_percent as f32,
            load_avg_1m,
            load_avg_5m,
            load_avg_15m,
            ram_used_bytes: ram_used_bytes.max(0) as u64,
            ram_total_bytes: ram_total_bytes.max(0) as u64,
            swap_used_bytes: swap_used_bytes.max(0) as u64,
            swap_total_bytes: swap_total_bytes.max(0) as u64,
            uptime_secs: uptime_secs.max(0) as u64,
            disks: serde_json::from_str(&disks_json)?,
            top_cpu_processes: serde_json::from_str(&top_cpu_json)?,
            top_memory_processes: serde_json::from_str(&top_mem_json)?,
            listening_ports: serde_json::from_str(&ports_json)?,
            net_rx_bytes_per_sec,
            net_tx_bytes_per_sec,
            disk_read_bytes_per_sec,
            disk_write_bytes_per_sec,
            top_io_processes: serde_json::from_str(&top_io_json).unwrap_or_default(),
        }))
    }

    /// Fetch only the latest listening ports JSON column, skipping disk/process deserialization.
    pub fn latest_listening_ports(&self) -> Result<Option<Vec<ListeningPort>>, StorageError> {
        let raw: Option<String> = self.with_reader(|conn| {
            let mut stmt = conn.prepare_cached(
                r#"
                SELECT listening_ports_json
                FROM system_snapshots
                ORDER BY recorded_at DESC, id DESC
                LIMIT 1
                "#,
            )?;
            Ok(stmt.query_row([], |r| r.get::<_, String>(0)).optional()?)
        })?;
        match raw {
            Some(json_str) => Ok(Some(serde_json::from_str(&json_str)?)),
            None => Ok(None),
        }
    }

    /// Store a batch of endpoint check outcomes collected at `recorded_at`.
    pub fn insert_endpoint_checks(
        &self,
        recorded_at: i64,
        checks: &[EndpointCheckResult],
    ) -> Result<usize, StorageError> {
        if checks.is_empty() {
            return Ok(0);
        }
        let mut conn = self.writer.lock().map_err(|_| StorageError::LockPoisoned)?;
        let tx = conn.transaction()?;
        {
            let mut stmt = tx.prepare_cached(
                r#"
                INSERT INTO endpoint_checks (
                    recorded_at, name, url, healthy, status_code, latency_ms, error_message, tls_cert_days_remaining
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                "#,
            )?;
            for check in checks {
                stmt.execute(params![
                    recorded_at,
                    check.name,
                    check.url,
                    i32::from(check.healthy),
                    check.status_code.map(i64::from),
                    check.latency_ms as i64,
                    check.error_message,
                    check.tls_cert_days_remaining,
                ])?;
            }
        }
        tx.commit()?;
        Ok(checks.len())
    }

    /// Fetch the most recent check result per endpoint name using a loose index scan
    /// over `idx_endpoint_checks_name_id_desc` (avoids scanning full history).
    pub fn latest_endpoint_checks(&self) -> Result<Vec<EndpointCheckResult>, StorageError> {
        self.with_reader(|conn| {
            let mut stmt = conn.prepare_cached(LATEST_ENDPOINTS_SQL)?;
            let rows = stmt.query_map([], |r| {
                Ok(EndpointCheckResult {
                    name: r.get(0)?,
                    url: r.get(1)?,
                    healthy: r.get::<_, i32>(2)? != 0,
                    status_code: r.get::<_, Option<i64>>(3)?.map(|v| v as u16),
                    latency_ms: r.get::<_, i64>(4)?.max(0) as u64,
                    error_message: r.get(5)?,
                    tls_cert_days_remaining: r.get(6)?,
                })
            })?;

            let mut results = Vec::new();
            for row in rows {
                results.push(row?);
            }
            Ok(results)
        })
    }

    /// Delete metric snapshots, endpoint checks, and database checks older than `cutoff_unix_secs`.
    pub fn prune_before(&self, cutoff_unix_secs: i64) -> Result<PruneSummary, StorageError> {
        let mut conn = self.writer.lock().map_err(|_| StorageError::LockPoisoned)?;
        let tx = conn.transaction()?;
        let snapshots_deleted = tx.execute(
            "DELETE FROM system_snapshots WHERE recorded_at < ?1",
            params![cutoff_unix_secs],
        )?;
        let endpoints_deleted = tx.execute(
            "DELETE FROM endpoint_checks WHERE recorded_at < ?1",
            params![cutoff_unix_secs],
        )?;
        let db_deleted = tx.execute(
            "DELETE FROM database_checks WHERE recorded_at < ?1",
            params![cutoff_unix_secs],
        )?;
        let alerts_deleted = tx.execute(
            "DELETE FROM alert_history WHERE recorded_at < ?1",
            params![cutoff_unix_secs],
        )?;
        let cooldowns_deleted = tx.execute(
            "DELETE FROM alert_cooldowns WHERE last_sent_at < ?1",
            params![cutoff_unix_secs],
        )?;
        let events_deleted = tx.execute(
            "DELETE FROM fleet_events WHERE created_at < ?1",
            params![cutoff_unix_secs],
        )?;
        let stale_seen_cutoff = cutoff_unix_secs.saturating_sub(90 * 86_400);
        let seen_deleted = tx.execute(
            "DELETE FROM fleet_seen_advisories WHERE first_seen_at < ?1",
            params![stale_seen_cutoff],
        )?;
        let oauth_deleted = tx.execute(
            "DELETE FROM oauth_tokens WHERE expires_at < ?1",
            params![chrono::Utc::now().timestamp()],
        )?;
        tx.commit()?;
        if snapshots_deleted > 0
            || endpoints_deleted > 0
            || db_deleted > 0
            || alerts_deleted > 0
            || cooldowns_deleted > 0
            || events_deleted > 0
            || seen_deleted > 0
            || oauth_deleted > 0
        {
            let _ = conn
                .execute_batch("PRAGMA incremental_vacuum(200); PRAGMA wal_checkpoint(TRUNCATE);");
        }
        Ok(PruneSummary {
            snapshots_deleted,
            endpoints_deleted,
        })
    }

    /// Persist a batch of database health check results (serializing JSON outside the lock).
    pub fn insert_database_checks(
        &self,
        recorded_at: i64,
        checks: &[DatabaseCheckResult],
    ) -> Result<usize, StorageError> {
        if checks.is_empty() {
            return Ok(0);
        }
        let serialized: Vec<(&DatabaseCheckResult, String)> = checks
            .iter()
            .map(|c| Ok((c, serde_json::to_string(c)?)))
            .collect::<Result<_, StorageError>>()?;

        let mut conn = self.writer.lock().map_err(|_| StorageError::LockPoisoned)?;
        let tx = conn.transaction()?;
        {
            let mut stmt = tx.prepare_cached(
                r#"
                INSERT INTO database_checks (
                    recorded_at, name, engine, healthy, latency_ms, raw_json
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                "#,
            )?;
            for (check, raw_json) in &serialized {
                stmt.execute(params![
                    recorded_at,
                    check.name,
                    check.engine,
                    i32::from(check.healthy),
                    check.latency_ms as i64,
                    raw_json,
                ])?;
            }
        }
        tx.commit()?;
        Ok(checks.len())
    }

    /// Fetch the most recent database check result per configured database name using a
    /// recursive CTE loose index scan over `idx_database_checks_name_id_desc`.
    pub fn latest_database_checks(&self) -> Result<Vec<DatabaseCheckResult>, StorageError> {
        let raw_rows: Vec<String> = self.with_reader(|conn| {
            let mut stmt = conn.prepare_cached(LATEST_DATABASES_SQL)?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            Ok(out)
        })?;

        raw_rows
            .into_iter()
            .map(|raw| Ok(serde_json::from_str(&raw)?))
            .collect()
    }

    /// Replace cached EOL / outdated software results with the latest scan results.
    pub fn replace_eol_findings(&self, findings: &[EolCheckResult]) -> Result<(), StorageError> {
        let serialized: Vec<(&EolCheckResult, String)> = findings
            .iter()
            .map(|item| Ok((item, serde_json::to_string(item)?)))
            .collect::<Result<_, StorageError>>()?;

        let mut conn = self.writer.lock().map_err(|_| StorageError::LockPoisoned)?;
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM eol_cache", [])?;
        {
            let mut stmt = tx.prepare_cached(
                r#"
                INSERT INTO eol_cache (product, installed_version, status, checked_at, raw_json)
                VALUES (?1, ?2, ?3, ?4, ?5)
                "#,
            )?;
            for (item, raw_json) in &serialized {
                stmt.execute(params![
                    item.product,
                    item.installed_version,
                    item.status.as_str(),
                    item.checked_at,
                    raw_json,
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Query cached EOL / outdated software checks, optionally returning only issues.
    pub fn query_eol_findings(
        &self,
        only_issues: bool,
    ) -> Result<Vec<EolCheckResult>, StorageError> {
        let raw_rows: Vec<String> = self.with_reader(|conn| {
            let sql = if only_issues {
                r#"
                SELECT raw_json
                FROM eol_cache
                WHERE status IN ('EOL', 'EOL_SOON', 'OUTDATED')
                ORDER BY
                    CASE status
                        WHEN 'EOL' THEN 1
                        WHEN 'EOL_SOON' THEN 2
                        WHEN 'OUTDATED' THEN 3
                        ELSE 4
                    END ASC,
                    product ASC
                "#
            } else {
                r#"
                SELECT raw_json
                FROM eol_cache
                ORDER BY
                    CASE status
                        WHEN 'EOL' THEN 1
                        WHEN 'EOL_SOON' THEN 2
                        WHEN 'OUTDATED' THEN 3
                        WHEN 'CURRENT' THEN 4
                        ELSE 5
                    END ASC,
                    product ASC
                "#
            };
            let mut stmt = conn.prepare_cached(sql)?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            Ok(out)
        })?;

        raw_rows
            .into_iter()
            .map(|raw| Ok(serde_json::from_str(&raw)?))
            .collect()
    }

    /// Check whether `(rule_key, channel)` is still inside its cooldown window.
    pub fn is_in_cooldown(
        &self,
        rule_key: &str,
        channel: &str,
        now_secs: i64,
        cooldown_secs: i64,
    ) -> Result<bool, StorageError> {
        if cooldown_secs <= 0 {
            return Ok(false);
        }
        self.with_reader(|conn| {
            let last_sent: Option<i64> = conn
                .query_row(
                    "SELECT last_sent_at FROM alert_cooldowns WHERE rule_key = ?1 AND channel = ?2",
                    params![rule_key, channel],
                    |r| r.get(0),
                )
                .optional()?;

            Ok(match last_sent {
                Some(ts) => now_secs.saturating_sub(ts) < cooldown_secs,
                None => false,
            })
        })
    }

    /// Record or update the last alert send timestamp for `(rule_key, channel)`.
    pub fn record_cooldown(
        &self,
        rule_key: &str,
        channel: &str,
        sent_at: i64,
    ) -> Result<(), StorageError> {
        let conn = self.writer.lock().map_err(|_| StorageError::LockPoisoned)?;
        conn.execute(
            r#"
            INSERT INTO alert_cooldowns (rule_key, channel, last_sent_at)
            VALUES (?1, ?2, ?3)
            ON CONFLICT(rule_key, channel) DO UPDATE SET last_sent_at = excluded.last_sent_at
            "#,
            params![rule_key, channel, sent_at],
        )?;
        Ok(())
    }

    /// Atomically check and claim cooldowns for a batch of `(rule_key, channel, cooldown_secs)`
    /// tuples inside a single SQLite transaction. Returns a parallel `Vec<bool>` indicating
    /// which entries were claimed (not in cooldown) and updated.
    pub fn claim_cooldowns_batch(
        &self,
        candidates: &[(String, String, i64)],
        now_secs: i64,
    ) -> Result<Vec<bool>, StorageError> {
        if candidates.is_empty() {
            return Ok(Vec::new());
        }
        let mut conn = self.writer.lock().map_err(|_| StorageError::LockPoisoned)?;
        let tx = conn.transaction()?;
        let mut claimed = Vec::with_capacity(candidates.len());

        {
            let mut select_stmt = tx.prepare_cached(
                "SELECT last_sent_at FROM alert_cooldowns WHERE rule_key = ?1 AND channel = ?2",
            )?;
            let mut upsert_stmt = tx.prepare_cached(
                r#"
                INSERT INTO alert_cooldowns (rule_key, channel, last_sent_at)
                VALUES (?1, ?2, ?3)
                ON CONFLICT(rule_key, channel) DO UPDATE SET last_sent_at = excluded.last_sent_at
                "#,
            )?;

            for (rule_key, channel, cooldown_secs) in candidates {
                let in_cooldown = if *cooldown_secs <= 0 {
                    false
                } else {
                    let last_sent: Option<i64> = select_stmt
                        .query_row(params![rule_key, channel], |r| r.get(0))
                        .optional()?;
                    last_sent
                        .map(|ts| now_secs.saturating_sub(ts) < *cooldown_secs)
                        .unwrap_or(false)
                };

                if in_cooldown {
                    claimed.push(false);
                } else {
                    upsert_stmt.execute(params![rule_key, channel, now_secs])?;
                    claimed.push(true);
                }
            }
        }

        tx.commit()?;
        Ok(claimed)
    }

    /// Persist a single alert delivery attempt to `alert_history`.
    pub fn insert_alert_history(&self, record: &AlertRecord) -> Result<i64, StorageError> {
        let details_json = serde_json::to_string(&record.details)?;
        let conn = self.writer.lock().map_err(|_| StorageError::LockPoisoned)?;
        conn.execute(
            r#"
            INSERT INTO alert_history (
                event_id, recorded_at, rule_key, channel, category,
                severity, title, summary, details_json, delivered
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
            "#,
            params![
                record.event_id,
                record.recorded_at,
                record.rule_key,
                record.channel,
                record.category,
                record.severity,
                record.title,
                record.summary,
                details_json,
                i32::from(record.delivered),
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    /// Persist a batch of alert history records in one transaction.
    pub fn insert_alert_history_batch(
        &self,
        records: &[AlertRecord],
    ) -> Result<usize, StorageError> {
        if records.is_empty() {
            return Ok(0);
        }
        let serialized: Vec<(&AlertRecord, String)> = records
            .iter()
            .map(|r| Ok((r, serde_json::to_string(&r.details)?)))
            .collect::<Result<_, StorageError>>()?;

        let mut conn = self.writer.lock().map_err(|_| StorageError::LockPoisoned)?;
        let tx = conn.transaction()?;
        {
            let mut stmt = tx.prepare_cached(
                r#"
                INSERT INTO alert_history (
                    event_id, recorded_at, rule_key, channel, category,
                    severity, title, summary, details_json, delivered
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                "#,
            )?;
            for (record, details_json) in &serialized {
                stmt.execute(params![
                    record.event_id,
                    record.recorded_at,
                    record.rule_key,
                    record.channel,
                    record.category,
                    record.severity,
                    record.title,
                    record.summary,
                    details_json,
                    i32::from(record.delivered),
                ])?;
            }
        }
        tx.commit()?;
        Ok(records.len())
    }

    /// Fetch the most recent alert records ordered newest-first.
    pub fn recent_alerts(&self, limit: usize) -> Result<Vec<AlertRecord>, StorageError> {
        let raw_rows = self.with_reader(|conn| {
            let mut stmt = conn.prepare_cached(
                r#"
                SELECT
                    event_id, recorded_at, rule_key, channel, category,
                    severity, title, summary, details_json, delivered
                FROM alert_history
                ORDER BY recorded_at DESC, id DESC
                LIMIT ?1
                "#,
            )?;
            let rows = stmt.query_map(params![limit.max(1) as i64], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, String>(7)?,
                    r.get::<_, String>(8)?,
                    r.get::<_, i32>(9)? != 0,
                ))
            })?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            Ok(out)
        })?;

        let records = raw_rows
            .into_iter()
            .map(
                |(
                    event_id,
                    recorded_at,
                    rule_key,
                    channel,
                    category,
                    severity,
                    title,
                    summary,
                    details_json,
                    delivered,
                )| {
                    let details =
                        serde_json::from_str(&details_json).unwrap_or(serde_json::Value::Null);
                    AlertRecord {
                        event_id,
                        recorded_at,
                        rule_key,
                        channel,
                        category,
                        severity,
                        title,
                        summary,
                        details,
                        delivered,
                    }
                },
            )
            .collect();
        Ok(records)
    }

    /// Upsert CVE findings into `cve_cache` and return the subset of findings
    /// that were newly discovered during this scan.
    pub fn upsert_cve_findings(
        &self,
        findings: &[CveFinding],
        now_secs: i64,
    ) -> Result<Vec<CveFinding>, StorageError> {
        if findings.is_empty() {
            return Ok(Vec::new());
        }

        let prepared: Vec<CveFinding> = findings
            .iter()
            .map(|f| {
                let mut item = f.clone();
                item.severity = item.severity.trim().to_ascii_uppercase();
                item.first_seen_at = now_secs;
                item.last_seen_at = now_secs;
                item
            })
            .collect();

        let mut conn = self.writer.lock().map_err(|_| StorageError::LockPoisoned)?;
        let tx = conn.transaction()?;
        let mut newly_discovered = Vec::new();

        {
            let mut existing_keys: std::collections::HashSet<(String, String, String, String)> = {
                let mut existing_stmt = tx.prepare_cached(
                    "SELECT cve_id, package_name, package_version, ecosystem FROM cve_cache",
                )?;
                let rows = existing_stmt.query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                    ))
                })?;
                rows.filter_map(Result::ok).collect()
            };

            let mut upsert_stmt = tx.prepare_cached(
                r#"
                INSERT INTO cve_cache (
                    cve_id, package_name, package_version, fixed_version, ecosystem,
                    severity, severity_rank, in_kev, ai_watchlist_match, summary,
                    published_at, first_seen_at, last_seen_at, raw_json
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, '{}')
                ON CONFLICT(cve_id, package_name, package_version, ecosystem) DO UPDATE SET
                    severity = excluded.severity,
                    severity_rank = excluded.severity_rank,
                    in_kev = excluded.in_kev,
                    ai_watchlist_match = excluded.ai_watchlist_match,
                    summary = excluded.summary,
                    fixed_version = excluded.fixed_version,
                    published_at = COALESCE(excluded.published_at, cve_cache.published_at),
                    last_seen_at = excluded.last_seen_at
                "#,
            )?;

            for item in prepared {
                let sev_rank = severity_rank_value(&item.severity);
                upsert_stmt.execute(params![
                    item.cve_id,
                    item.package_name,
                    item.package_version,
                    item.fixed_version,
                    item.ecosystem,
                    item.severity,
                    sev_rank,
                    i32::from(item.in_kev),
                    i32::from(item.ai_watchlist_match),
                    item.summary,
                    item.published_at,
                    item.first_seen_at,
                    item.last_seen_at,
                ])?;

                let key = (
                    item.cve_id.clone(),
                    item.package_name.clone(),
                    item.package_version.clone(),
                    item.ecosystem.clone(),
                );
                if existing_keys.insert(key) {
                    newly_discovered.push(item);
                }
            }
        }

        tx.commit()?;
        Ok(newly_discovered)
    }

    /// Remove stale/patched CVE findings whose `last_seen_at < active_scan_ts` after a
    /// complete, error-free security scan so patched packages no longer show old CVEs.
    pub fn purge_stale_cve_findings(&self, active_scan_ts: i64) -> Result<usize, StorageError> {
        let conn = self.writer.lock().map_err(|_| StorageError::LockPoisoned)?;
        let deleted = conn.execute(
            "DELETE FROM cve_cache WHERE last_seen_at < ?1",
            params![active_scan_ts],
        )?;
        Ok(deleted)
    }

    /// Query cached CVEs using distinct, index-backed SQL statements (zero `OR` optional
    /// predicates and zero `CASE` temp sorts) so SQLite satisfies both filtering and ordering
    /// directly via `idx_cve_cache_kev_rank` / `idx_cve_cache_sev_kev_rank`.
    pub fn query_cve_findings(
        &self,
        severity_filter: Option<&str>,
        kev_only: bool,
    ) -> Result<Vec<CveFinding>, StorageError> {
        let sev_param = severity_filter
            .map(|s| s.trim().to_ascii_uppercase())
            .filter(|s| !s.is_empty());

        let map_row = |r: &rusqlite::Row<'_>| -> rusqlite::Result<CveFinding> {
            Ok(CveFinding {
                cve_id: r.get(0)?,
                package_name: r.get(1)?,
                package_version: r.get(2)?,
                fixed_version: r.get(10)?,
                ecosystem: r.get(3)?,
                severity: r.get(4)?,
                in_kev: r.get::<_, i32>(5)? != 0,
                ai_watchlist_match: r.get::<_, i32>(6)? != 0,
                summary: r.get(7)?,
                published_at: r.get(11)?,
                first_seen_at: r.get(8)?,
                last_seen_at: r.get(9)?,
            })
        };

        self.with_reader(|conn| {
            let mut results = Vec::new();
            match (kev_only, sev_param.as_deref()) {
                (false, None) => {
                    let mut stmt = conn.prepare_cached(
                        r#"
                        SELECT cve_id, package_name, package_version, ecosystem,
                               severity, in_kev, ai_watchlist_match, summary,
                               first_seen_at, last_seen_at, fixed_version, published_at
                        FROM cve_cache
                        ORDER BY in_kev DESC, severity_rank ASC, last_seen_at DESC
                        "#,
                    )?;
                    for row in stmt.query_map([], map_row)? {
                        results.push(row?);
                    }
                }
                (true, None) => {
                    let mut stmt = conn.prepare_cached(
                        r#"
                        SELECT cve_id, package_name, package_version, ecosystem,
                               severity, in_kev, ai_watchlist_match, summary,
                               first_seen_at, last_seen_at, fixed_version, published_at
                        FROM cve_cache
                        WHERE in_kev = 1
                        ORDER BY severity_rank ASC, last_seen_at DESC
                        "#,
                    )?;
                    for row in stmt.query_map([], map_row)? {
                        results.push(row?);
                    }
                }
                (false, Some(sev)) => {
                    let mut stmt = conn.prepare_cached(
                        r#"
                        SELECT cve_id, package_name, package_version, ecosystem,
                               severity, in_kev, ai_watchlist_match, summary,
                               first_seen_at, last_seen_at, fixed_version, published_at
                        FROM cve_cache
                        WHERE severity = ?1
                        ORDER BY in_kev DESC, last_seen_at DESC
                        "#,
                    )?;
                    for row in stmt.query_map(params![sev], map_row)? {
                        results.push(row?);
                    }
                }
                (true, Some(sev)) => {
                    let mut stmt = conn.prepare_cached(
                        r#"
                        SELECT cve_id, package_name, package_version, ecosystem,
                               severity, in_kev, ai_watchlist_match, summary,
                               first_seen_at, last_seen_at, fixed_version, published_at
                        FROM cve_cache
                        WHERE severity = ?1 AND in_kev = 1
                        ORDER BY last_seen_at DESC
                        "#,
                    )?;
                    for row in stmt.query_map(params![sev], map_row)? {
                        results.push(row?);
                    }
                }
            }
            Ok(results)
        })
    }

    /// Upsert the latest pushed `FleetNodeReport` for a server hostname on a central Hub.
    ///
    /// Enforces monotonic `last_seen_at` ordering (older replayed reports never overwrite newer
    /// telemetry) and bounds total tracked hosts to `MAX_FLEET_NODES`. Returns `Ok(false)` when
    /// a new unknown hostname cannot be admitted because the Hub node cap is full.
    pub fn upsert_fleet_node(&self, report: &FleetNodeReport) -> Result<bool, StorageError> {
        let (admitted, _) = self.upsert_fleet_node_returning_prev(report)?;
        Ok(admitted)
    }

    /// Upsert a `FleetNodeReport` atomically and return `(admitted, previous_report)` so the Hub
    /// can detect newly introduced CVEs, CISA KEVs, EOL issues, or service outages without races.
    ///
    /// When an older/replayed timestamp is ignored by the monotonic `WHERE` clause, returns
    /// `(true, None)` so duplicate/replayed reports never generate false alerts.
    pub fn upsert_fleet_node_returning_prev(
        &self,
        report: &FleetNodeReport,
    ) -> Result<(bool, Option<FleetNodeReport>), StorageError> {
        self.upsert_fleet_node_with_history(report, None, false)
    }

    /// Upsert a `FleetNodeReport` atomically (merging previous `top_cves`/`eol_findings` when
    /// `report.security_unchanged` is set) and optionally record a per-node history sample in the
    /// same SQLite transaction to avoid multiple writer lock acquisitions per ingest.
    pub fn upsert_fleet_node_with_history(
        &self,
        report: &FleetNodeReport,
        history_now: Option<i64>,
        record_node_history: bool,
    ) -> Result<(bool, Option<FleetNodeReport>), StorageError> {
        let tags_json = serde_json::to_string(&report.tags)?;
        let pre_serialized_payload = if !report.security_unchanged {
            Some(serde_json::to_string(report)?)
        } else {
            None
        };
        let mut conn = self.writer.lock().map_err(|_| StorageError::LockPoisoned)?;
        let tx = conn.transaction()?;

        let existing: Option<(i64, String)> = tx
            .query_row(
                "SELECT last_seen_at, payload_json FROM fleet_nodes WHERE hostname = ?1",
                params![report.hostname],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)),
            )
            .optional()?;

        if existing.is_none() {
            let count: i64 = tx.query_row("SELECT COUNT(*) FROM fleet_nodes", [], |r| r.get(0))?;
            if count as usize >= MAX_FLEET_NODES {
                return Ok((false, None));
            }
        }

        let prev = existing
            .as_ref()
            .and_then(|(_, raw)| serde_json::from_str::<FleetNodeReport>(raw).ok());

        let payload_json = if let Some(pre) = pre_serialized_payload {
            pre
        } else if let Some(ref old) = prev {
            let mut merged = report.clone();
            if merged.top_cves.is_empty() {
                merged.top_cves = old.top_cves.clone();
            }
            if merged.eol_findings.is_empty() {
                merged.eol_findings = old.eol_findings.clone();
            }
            if merged.last_security_scan_at.is_none() {
                merged.last_security_scan_at = old.last_security_scan_at;
            }
            if merged.scan_interval_hours.is_none() {
                merged.scan_interval_hours = old.scan_interval_hours;
            }
            merged.security_unchanged = false;
            serde_json::to_string(&merged)?
        } else {
            serde_json::to_string(report)?
        };

        let updated = tx.execute(
            r#"
            INSERT INTO fleet_nodes (hostname, last_seen_at, tags_json, payload_json)
            VALUES (?1, ?2, ?3, ?4)
            ON CONFLICT(hostname) DO UPDATE SET
                last_seen_at = excluded.last_seen_at,
                tags_json = excluded.tags_json,
                payload_json = excluded.payload_json
            WHERE excluded.last_seen_at >= fleet_nodes.last_seen_at
            "#,
            params![report.hostname, report.reported_at, tags_json, payload_json],
        )?;

        if updated > 0 && record_node_history {
            if let Some(now) = history_now {
                tx.execute(
                    r#"
                    INSERT OR REPLACE INTO fleet_node_history
                        (hostname, ts, cpu, ram, disk, critical_cves, kev_cves)
                    VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                    "#,
                    params![
                        report.hostname,
                        now,
                        report.cpu_usage_percent as f64,
                        report.ram_usage_percent(),
                        report.disk_max_used_percent,
                        report.critical_cves as i64,
                        report.kev_cves as i64,
                    ],
                )?;
            }
        }

        tx.commit()?;

        if updated == 0 {
            return Ok((true, None));
        }

        Ok((true, prev))
    }

    /// Insert newly detected fleet alert events and cap the table to the latest 500 events.
    pub fn insert_fleet_events(&self, events: &[FleetAlertEvent]) -> Result<usize, StorageError> {
        if events.is_empty() {
            return Ok(0);
        }
        let mut conn = self.writer.lock().map_err(|_| StorageError::LockPoisoned)?;
        let tx = conn.transaction()?;
        {
            let mut stmt = tx.prepare_cached(
                r#"
                INSERT INTO fleet_events (created_at, hostname, severity, category, title, summary)
                VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                "#,
            )?;
            for ev in events {
                stmt.execute(params![
                    ev.created_at,
                    ev.hostname,
                    ev.severity,
                    ev.category,
                    ev.title,
                    ev.summary,
                ])?;
            }
        }
        tx.execute(
            r#"
            DELETE FROM fleet_events
            WHERE id NOT IN (SELECT id FROM fleet_events ORDER BY id DESC LIMIT 500)
            "#,
            [],
        )?;
        tx.commit()?;
        Ok(events.len())
    }

    /// Return the most recent `limit` fleet alert events ordered newest-first.
    pub fn recent_fleet_events(&self, limit: usize) -> Result<Vec<FleetAlertEvent>, StorageError> {
        let cap = limit.clamp(1, 200) as i64;
        self.with_reader(|conn| {
            let mut stmt = conn.prepare_cached(
                r#"
                SELECT id, created_at, hostname, severity, category, title, summary
                FROM fleet_events
                ORDER BY id DESC
                LIMIT ?1
                "#,
            )?;
            let rows = stmt.query_map(params![cap], |r| {
                Ok(FleetAlertEvent {
                    id: r.get(0)?,
                    created_at: r.get(1)?,
                    hostname: r.get(2)?,
                    severity: r.get(3)?,
                    category: r.get(4)?,
                    title: r.get(5)?,
                    summary: r.get(6)?,
                })
            })?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            Ok(out)
        })
    }

    /// List lightweight per-node health/security counters without deserializing full `payload_json`.
    pub fn list_fleet_node_summaries(&self) -> Result<Vec<FleetNodeSummary>, StorageError> {
        self.with_reader(|conn| {
            let mut stmt = conn.prepare_cached(
                r#"
                SELECT
                    hostname,
                    last_seen_at,
                    COALESCE(CAST(json_extract(payload_json, '$.endpoints_unhealthy') AS INTEGER), 0),
                    COALESCE(CAST(json_extract(payload_json, '$.databases_unhealthy') AS INTEGER), 0),
                    COALESCE(CAST(json_extract(payload_json, '$.critical_cves') AS INTEGER), 0),
                    COALESCE(CAST(json_extract(payload_json, '$.high_cves') AS INTEGER), 0),
                    COALESCE(CAST(json_extract(payload_json, '$.kev_cves') AS INTEGER), 0),
                    COALESCE(CAST(json_extract(payload_json, '$.eol_issues') AS INTEGER), 0)
                FROM fleet_nodes
                ORDER BY hostname ASC
                "#,
            )?;
            let rows = stmt.query_map([], |r| {
                Ok(FleetNodeSummary {
                    hostname: r.get(0)?,
                    reported_at: r.get(1)?,
                    endpoints_unhealthy: r.get::<_, i64>(2)?.max(0) as usize,
                    databases_unhealthy: r.get::<_, i64>(3)?.max(0) as usize,
                    critical_cves: r.get::<_, i64>(4)?.max(0) as usize,
                    high_cves: r.get::<_, i64>(5)?.max(0) as usize,
                    kev_cves: r.get::<_, i64>(6)?.max(0) as usize,
                    eol_issues: r.get::<_, i64>(7)?.max(0) as usize,
                })
            })?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            Ok(out)
        })
    }

    /// List lightweight fleet node overview records using SQL `json_extract` for scalar fields
    /// without deserializing full `top_cves`, `eol_findings`, `endpoints`, or `databases` arrays.
    pub fn list_fleet_node_overviews(&self) -> Result<Vec<FleetNodeReport>, StorageError> {
        self.with_reader(|conn| {
            let mut stmt = conn.prepare_cached(
                r#"
                SELECT
                    hostname,
                    last_seen_at,
                    tags_json,
                    COALESCE(CAST(json_extract(payload_json, '$.sentinel_version') AS TEXT), ''),
                    COALESCE(CAST(json_extract(payload_json, '$.uptime_secs') AS INTEGER), 0),
                    COALESCE(CAST(json_extract(payload_json, '$.cpu_usage_percent') AS REAL), 0.0),
                    COALESCE(CAST(json_extract(payload_json, '$.load_avg_1m') AS REAL), 0.0),
                    COALESCE(CAST(json_extract(payload_json, '$.ram_used_bytes') AS INTEGER), 0),
                    COALESCE(CAST(json_extract(payload_json, '$.ram_total_bytes') AS INTEGER), 0),
                    COALESCE(CAST(json_extract(payload_json, '$.disk_max_used_percent') AS REAL), 0.0),
                    COALESCE(CAST(json_extract(payload_json, '$.listening_ports_count') AS INTEGER), 0),
                    COALESCE(CAST(json_extract(payload_json, '$.endpoints_total') AS INTEGER), 0),
                    COALESCE(CAST(json_extract(payload_json, '$.endpoints_unhealthy') AS INTEGER), 0),
                    COALESCE(CAST(json_extract(payload_json, '$.databases_total') AS INTEGER), 0),
                    COALESCE(CAST(json_extract(payload_json, '$.databases_unhealthy') AS INTEGER), 0),
                    COALESCE(CAST(json_extract(payload_json, '$.critical_cves') AS INTEGER), 0),
                    COALESCE(CAST(json_extract(payload_json, '$.high_cves') AS INTEGER), 0),
                    COALESCE(CAST(json_extract(payload_json, '$.medium_cves') AS INTEGER), 0),
                    COALESCE(CAST(json_extract(payload_json, '$.low_cves') AS INTEGER), 0),
                    COALESCE(CAST(json_extract(payload_json, '$.kev_cves') AS INTEGER), 0),
                    COALESCE(CAST(json_extract(payload_json, '$.eol_issues') AS INTEGER), 0),
                    COALESCE(CAST(json_extract(payload_json, '$.security_scan_completed') AS INTEGER), 1),
                    CAST(json_extract(payload_json, '$.scan_error') AS TEXT),
                    CAST(json_extract(payload_json, '$.scan_source') AS TEXT),
                    CAST(json_extract(payload_json, '$.last_security_scan_at') AS INTEGER),
                    CAST(json_extract(payload_json, '$.scan_interval_hours') AS INTEGER)
                FROM fleet_nodes
                ORDER BY hostname ASC
                "#,
            )?;
            let rows = stmt.query_map([], |r| {
                let tags_raw: String = r.get(2)?;
                let tags: Vec<String> = serde_json::from_str(&tags_raw).unwrap_or_default();
                Ok(FleetNodeReport {
                    hostname: r.get(0)?,
                    reported_at: r.get(1)?,
                    tags,
                    sentinel_version: r.get(3)?,
                    uptime_secs: r.get::<_, i64>(4)?.max(0) as u64,
                    cpu_usage_percent: r.get::<_, f64>(5)? as f32,
                    load_avg_1m: r.get(6)?,
                    ram_used_bytes: r.get::<_, i64>(7)?.max(0) as u64,
                    ram_total_bytes: r.get::<_, i64>(8)?.max(0) as u64,
                    disk_max_used_percent: r.get(9)?,
                    net_rx_bytes_per_sec: 0.0,
                    net_tx_bytes_per_sec: 0.0,
                    disk_read_bytes_per_sec: 0.0,
                    disk_write_bytes_per_sec: 0.0,
                    listening_ports_count: r.get::<_, i64>(10)?.max(0) as usize,
                    endpoints_total: r.get::<_, i64>(11)?.max(0) as usize,
                    endpoints_unhealthy: r.get::<_, i64>(12)?.max(0) as usize,
                    databases_total: r.get::<_, i64>(13)?.max(0) as usize,
                    databases_unhealthy: r.get::<_, i64>(14)?.max(0) as usize,
                    critical_cves: r.get::<_, i64>(15)?.max(0) as usize,
                    high_cves: r.get::<_, i64>(16)?.max(0) as usize,
                    medium_cves: r.get::<_, i64>(17)?.max(0) as usize,
                    low_cves: r.get::<_, i64>(18)?.max(0) as usize,
                    kev_cves: r.get::<_, i64>(19)?.max(0) as usize,
                    eol_issues: r.get::<_, i64>(20)?.max(0) as usize,
                    top_cves: Vec::new(),
                    eol_findings: Vec::new(),
                    endpoints: Vec::new(),
                    databases: Vec::new(),
                    listening_ports: Vec::new(),
                    top_io_processes: Vec::new(),
                    security_unchanged: false,
                    security_scan_completed: r.get::<_, i64>(21)? != 0,
                    scan_error: r.get::<_, Option<String>>(22)?.filter(|s| !s.is_empty()),
                    scan_source: r.get::<_, Option<String>>(23)?.filter(|s| !s.is_empty()),
                    last_security_scan_at: r.get::<_, Option<i64>>(24)?.filter(|&ts| ts > 0),
                    scan_interval_hours: r
                        .get::<_, Option<i64>>(25)?
                        .filter(|&h| h > 0)
                        .map(|h| h as u64),
                    offline_inventory: Vec::new(),
                    offline_os_target: None,
                })
            })?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            Ok(out)
        })
    }

    /// Extract only `(hostname, tags, top_cves)` for nodes that have cached CVE findings,
    /// avoiding deserialization of EOL/endpoint/database payloads during MCP CVE search.
    pub fn list_fleet_node_cves(&self) -> Result<Vec<FleetNodeCveRow>, StorageError> {
        let raw_rows: Vec<(String, String, Option<String>)> = self.with_reader(|conn| {
            let mut stmt = conn.prepare_cached(
                r#"
                SELECT
                    hostname,
                    tags_json,
                    json_extract(payload_json, '$.top_cves')
                FROM fleet_nodes
                WHERE COALESCE(CAST(json_extract(payload_json, '$.critical_cves') AS INTEGER), 0)
                    + COALESCE(CAST(json_extract(payload_json, '$.high_cves') AS INTEGER), 0)
                    + COALESCE(CAST(json_extract(payload_json, '$.medium_cves') AS INTEGER), 0)
                    + COALESCE(CAST(json_extract(payload_json, '$.low_cves') AS INTEGER), 0) > 0
                   OR COALESCE(CAST(json_extract(payload_json, '$.kev_cves') AS INTEGER), 0) > 0
                ORDER BY hostname ASC
                "#,
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<String>>(2)?,
                ))
            })?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            Ok(out)
        })?;

        let mut out = Vec::with_capacity(raw_rows.len());
        for (hostname, tags_raw, cves_raw) in raw_rows {
            let tags: Vec<String> = serde_json::from_str(&tags_raw).unwrap_or_default();
            let cves: Vec<CveFinding> = cves_raw
                .as_deref()
                .and_then(|raw| serde_json::from_str(raw).ok())
                .unwrap_or_default();
            if !cves.is_empty() {
                out.push((hostname, tags, cves));
            }
        }
        Ok(out)
    }

    /// Extract only `(hostname, tags, eol_findings)` for nodes with EOL/runtime lifecycle records,
    /// avoiding deserialization of CVE/endpoint/database payloads during MCP EOL queries.
    pub fn list_fleet_node_eols(&self) -> Result<Vec<FleetNodeEolRow>, StorageError> {
        let raw_rows: Vec<(String, String, Option<String>)> = self.with_reader(|conn| {
            let mut stmt = conn.prepare_cached(
                r#"
                SELECT
                    hostname,
                    tags_json,
                    json_extract(payload_json, '$.eol_findings')
                FROM fleet_nodes
                ORDER BY hostname ASC
                "#,
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<String>>(2)?,
                ))
            })?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            Ok(out)
        })?;

        let mut out = Vec::with_capacity(raw_rows.len());
        for (hostname, tags_raw, eols_raw) in raw_rows {
            let tags: Vec<String> = serde_json::from_str(&tags_raw).unwrap_or_default();
            let eols: Vec<EolCheckResult> = eols_raw
                .as_deref()
                .and_then(|raw| serde_json::from_str(raw).ok())
                .unwrap_or_default();
            if !eols.is_empty() {
                out.push((hostname, tags, eols));
            }
        }
        Ok(out)
    }

    /// Permanently remove a node and its history/events from this Fleet Hub.
    /// Returns `true` if the node existed and was deleted.
    pub fn delete_fleet_node(&self, hostname: &str) -> Result<bool, StorageError> {
        let mut conn = self.writer.lock().map_err(|_| StorageError::LockPoisoned)?;
        let tx = conn.transaction()?;
        let deleted = tx.execute(
            "DELETE FROM fleet_nodes WHERE hostname = ?1",
            params![hostname],
        )?;
        tx.execute(
            "DELETE FROM fleet_node_history WHERE hostname = ?1",
            params![hostname],
        )?;
        tx.execute(
            "DELETE FROM fleet_events WHERE hostname = ?1",
            params![hostname],
        )?;
        tx.execute(
            "DELETE FROM fleet_seen_advisories WHERE hostname = ?1",
            params![hostname],
        )?;
        tx.commit()?;
        Ok(deleted > 0)
    }

    /// List all fleet nodes known to this Hub ordered by hostname.
    pub fn list_fleet_nodes(&self) -> Result<Vec<FleetNodeReport>, StorageError> {
        let payloads: Vec<String> = self.with_reader(|conn| {
            let mut stmt =
                conn.prepare_cached("SELECT payload_json FROM fleet_nodes ORDER BY hostname ASC")?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            Ok(out)
        })?;

        let mut nodes = Vec::with_capacity(payloads.len());
        for raw in payloads {
            if let Ok(parsed) = serde_json::from_str::<FleetNodeReport>(&raw) {
                nodes.push(parsed);
            }
        }
        Ok(nodes)
    }

    /// Retrieve the latest stored `FleetNodeReport` for a specific hostname.
    pub fn get_fleet_node(&self, hostname: &str) -> Result<Option<FleetNodeReport>, StorageError> {
        let payload: Option<String> = self.with_reader(|conn| {
            let mut stmt =
                conn.prepare_cached("SELECT payload_json FROM fleet_nodes WHERE hostname = ?1")?;
            Ok(stmt
                .query_row(params![hostname], |r| r.get::<_, String>(0))
                .optional()?)
        })?;

        match payload {
            Some(raw) => Ok(Some(serde_json::from_str(&raw)?)),
            None => Ok(None),
        }
    }

    /// Record a fleet-wide aggregate point in `fleet_history` at most once per 60 seconds,
    /// pruning points older than 7 days to keep storage tiny.
    pub fn record_fleet_history_if_due(
        &self,
        now: i64,
        stale_after_secs: i64,
    ) -> Result<(), StorageError> {
        let conn = self.writer.lock().map_err(|_| StorageError::LockPoisoned)?;
        let last_ts: i64 = conn
            .query_row("SELECT COALESCE(MAX(ts), 0) FROM fleet_history", [], |r| {
                r.get(0)
            })
            .unwrap_or(0);
        if now.saturating_sub(last_ts) < 60 {
            return Ok(());
        }

        let online_cutoff = now.saturating_sub(stale_after_secs);
        let (nodes_total, nodes_online, avg_cpu, avg_ram, max_disk, total_critical, total_kev): (
            i64,
            i64,
            f64,
            f64,
            f64,
            i64,
            i64,
        ) = conn.query_row(
            r#"
            SELECT
                COUNT(*),
                COALESCE(SUM(CASE WHEN last_seen_at >= ?1 THEN 1 ELSE 0 END), 0),
                COALESCE(AVG(CAST(json_extract(payload_json, '$.cpu_usage_percent') AS REAL)), 0.0),
                COALESCE(AVG(
                    CASE
                        WHEN CAST(json_extract(payload_json, '$.ram_total_bytes') AS REAL) > 0.0
                        THEN (CAST(json_extract(payload_json, '$.ram_used_bytes') AS REAL) * 100.0)
                             / CAST(json_extract(payload_json, '$.ram_total_bytes') AS REAL)
                        ELSE 0.0
                    END
                ), 0.0),
                COALESCE(MAX(CAST(json_extract(payload_json, '$.disk_max_used_percent') AS REAL)), 0.0),
                COALESCE(SUM(CAST(json_extract(payload_json, '$.critical_cves') AS INTEGER)), 0),
                COALESCE(SUM(CAST(json_extract(payload_json, '$.kev_cves') AS INTEGER)), 0)
            FROM fleet_nodes
            "#,
            params![online_cutoff],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                ))
            },
        )?;

        if nodes_total == 0 {
            return Ok(());
        }

        conn.execute(
            r#"
            INSERT OR REPLACE INTO fleet_history
                (ts, nodes_online, nodes_total, avg_cpu, avg_ram, max_disk, total_critical, total_kev)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
            "#,
            params![
                now,
                nodes_online,
                nodes_total,
                avg_cpu,
                avg_ram,
                max_disk,
                total_critical,
                total_kev
            ],
        )?;

        let prune_cutoff = now.saturating_sub(7 * 86_400);
        conn.execute(
            "DELETE FROM fleet_history WHERE ts < ?1",
            params![prune_cutoff],
        )?;
        static LAST_NODE_PRUNE: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(0);
        let prev_prune = LAST_NODE_PRUNE.load(std::sync::atomic::Ordering::Relaxed);
        if now.saturating_sub(prev_prune) >= 3600
            && LAST_NODE_PRUNE
                .compare_exchange(
                    prev_prune,
                    now,
                    std::sync::atomic::Ordering::Relaxed,
                    std::sync::atomic::Ordering::Relaxed,
                )
                .is_ok()
        {
            let _ = conn.execute(
                "DELETE FROM fleet_node_history WHERE ts < ?1",
                params![prune_cutoff],
            );
        }
        Ok(())
    }

    /// Record a per-node historical telemetry point at most once per 60 seconds per host.
    pub fn record_fleet_node_history_if_due(
        &self,
        report: &FleetNodeReport,
        now: i64,
    ) -> Result<(), StorageError> {
        let conn = self.writer.lock().map_err(|_| StorageError::LockPoisoned)?;
        let last_ts: i64 = conn
            .query_row(
                "SELECT COALESCE(MAX(ts), 0) FROM fleet_node_history WHERE hostname = ?1",
                params![report.hostname],
                |r| r.get(0),
            )
            .unwrap_or(0);
        if now.saturating_sub(last_ts) < 60 {
            return Ok(());
        }

        conn.execute(
            r#"
            INSERT OR REPLACE INTO fleet_node_history
                (hostname, ts, cpu, ram, disk, critical_cves, kev_cves)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
            "#,
            params![
                report.hostname,
                now,
                report.cpu_usage_percent as f64,
                report.ram_usage_percent(),
                report.disk_max_used_percent,
                report.critical_cves as i64,
                report.kev_cves as i64,
            ],
        )?;
        Ok(())
    }

    /// Query per-node historical points since `since_ts`, grouped by hostname and downsampled
    /// to at most `max_points_per_host` points per server. Pushes `hostname IN (...)` directly
    /// into SQL so SQLite uses the `PRIMARY KEY (hostname, ts)` index when filtering hosts.
    pub fn list_fleet_node_history(
        &self,
        since_ts: i64,
        hosts_filter: Option<&[String]>,
        max_points_per_host: usize,
    ) -> Result<std::collections::BTreeMap<String, Vec<FleetNodeHistoryPoint>>, StorageError> {
        use std::collections::BTreeMap;

        if let Some(list) = hosts_filter {
            if list.is_empty() {
                return Ok(BTreeMap::new());
            }
        }

        let now = chrono::Utc::now().timestamp();
        let span_secs = now.saturating_sub(since_ts).max(60);
        let bucket_secs: i64 = if max_points_per_host > 1 {
            (span_secs / (max_points_per_host as i64)).max(1)
        } else {
            1
        };

        let mut grouped: BTreeMap<String, Vec<FleetNodeHistoryPoint>> =
            self.with_reader(|conn| {
                let mut map: BTreeMap<String, Vec<FleetNodeHistoryPoint>> = BTreeMap::new();
                if let Some(list) = hosts_filter {
                    let placeholders: Vec<String> = if bucket_secs > 60 {
                        (0..list.len()).map(|i| format!("?{}", i + 3)).collect()
                    } else {
                        (0..list.len()).map(|i| format!("?{}", i + 2)).collect()
                    };
                    let sql = if bucket_secs > 60 {
                        format!(
                            "SELECT hostname, MAX(ts), AVG(cpu), AVG(ram), AVG(disk), \
                                    MAX(critical_cves), MAX(kev_cves) \
                             FROM fleet_node_history \
                             WHERE ts >= ?1 AND hostname IN ({}) \
                             GROUP BY hostname, (ts / ?2) \
                             ORDER BY hostname ASC, MAX(ts) ASC",
                            placeholders.join(", ")
                        )
                    } else {
                        format!(
                            "SELECT hostname, ts, cpu, ram, disk, critical_cves, kev_cves \
                             FROM fleet_node_history \
                             WHERE ts >= ?1 AND hostname IN ({}) \
                             ORDER BY hostname ASC, ts ASC",
                            placeholders.join(", ")
                        )
                    };
                    let mut stmt = conn.prepare(&sql)?;
                    let mut dyn_params: Vec<&dyn rusqlite::ToSql> =
                        Vec::with_capacity(list.len() + 2);
                    dyn_params.push(&since_ts);
                    if bucket_secs > 60 {
                        dyn_params.push(&bucket_secs);
                    }
                    for h in list {
                        dyn_params.push(h);
                    }
                    let rows = stmt.query_map(dyn_params.as_slice(), |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            FleetNodeHistoryPoint {
                                ts: r.get(1)?,
                                cpu: r.get::<_, f64>(2)? as f32,
                                ram: r.get::<_, f64>(3)? as f32,
                                disk: r.get::<_, f64>(4)? as f32,
                                critical_cves: r.get::<_, i64>(5)?.max(0) as usize,
                                kev_cves: r.get::<_, i64>(6)?.max(0) as usize,
                            },
                        ))
                    })?;
                    for row in rows {
                        let (host, pt) = row?;
                        map.entry(host).or_default().push(pt);
                    }
                } else if bucket_secs > 60 {
                    let mut stmt = conn.prepare_cached(
                        r#"
                        SELECT hostname, MAX(ts), AVG(cpu), AVG(ram), AVG(disk),
                               MAX(critical_cves), MAX(kev_cves)
                        FROM fleet_node_history
                        WHERE ts >= ?1
                        GROUP BY hostname, (ts / ?2)
                        ORDER BY hostname ASC, MAX(ts) ASC
                        "#,
                    )?;
                    let rows = stmt.query_map(params![since_ts, bucket_secs], |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            FleetNodeHistoryPoint {
                                ts: r.get(1)?,
                                cpu: r.get::<_, f64>(2)? as f32,
                                ram: r.get::<_, f64>(3)? as f32,
                                disk: r.get::<_, f64>(4)? as f32,
                                critical_cves: r.get::<_, i64>(5)?.max(0) as usize,
                                kev_cves: r.get::<_, i64>(6)?.max(0) as usize,
                            },
                        ))
                    })?;
                    for row in rows {
                        let (host, pt) = row?;
                        map.entry(host).or_default().push(pt);
                    }
                } else {
                    let mut stmt = conn.prepare_cached(
                        r#"
                        SELECT hostname, ts, cpu, ram, disk, critical_cves, kev_cves
                        FROM fleet_node_history
                        WHERE ts >= ?1
                        ORDER BY hostname ASC, ts ASC
                        "#,
                    )?;
                    let rows = stmt.query_map(params![since_ts], |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            FleetNodeHistoryPoint {
                                ts: r.get(1)?,
                                cpu: r.get::<_, f64>(2)? as f32,
                                ram: r.get::<_, f64>(3)? as f32,
                                disk: r.get::<_, f64>(4)? as f32,
                                critical_cves: r.get::<_, i64>(5)?.max(0) as usize,
                                kev_cves: r.get::<_, i64>(6)?.max(0) as usize,
                            },
                        ))
                    })?;
                    for row in rows {
                        let (host, pt) = row?;
                        map.entry(host).or_default().push(pt);
                    }
                }
                Ok(map)
            })?;

        if max_points_per_host > 1 {
            for pts in grouped.values_mut() {
                if pts.len() > max_points_per_host {
                    let step = (pts.len() as f64) / (max_points_per_host as f64);
                    let mut sampled = Vec::with_capacity(max_points_per_host);
                    for i in 0..max_points_per_host {
                        let idx = ((i as f64) * step).floor() as usize;
                        sampled.push(pts[idx.min(pts.len() - 1)].clone());
                    }
                    if let Some(last) = pts.last() {
                        if sampled.last().map(|p| p.ts) != Some(last.ts) {
                            if let Some(slot) = sampled.last_mut() {
                                *slot = last.clone();
                            }
                        }
                    }
                    *pts = sampled;
                }
            }
        }
        Ok(grouped)
    }

    /// Record the Unix timestamp of the most recently completed security scan.
    pub fn set_last_security_scan_at(&self, ts: i64) -> Result<(), StorageError> {
        let conn = self.writer.lock().map_err(|_| StorageError::LockPoisoned)?;
        conn.execute(
            "INSERT INTO app_meta (key, value) VALUES ('last_security_scan_at', ?1) \
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![ts.to_string()],
        )?;
        Ok(())
    }

    /// Return the Unix timestamp of the last completed security scan, if any.
    pub fn last_security_scan_at(&self) -> Result<Option<i64>, StorageError> {
        self.with_reader(|conn| {
            let raw: Option<String> = conn
                .query_row(
                    "SELECT value FROM app_meta WHERE key = 'last_security_scan_at'",
                    [],
                    |r| r.get(0),
                )
                .optional()?;
            Ok(raw.and_then(|v| v.parse::<i64>().ok()))
        })
    }

    /// Persist a dynamically registered OAuth 2.1 client (capped at 256 clients).
    pub fn insert_oauth_client(
        &self,
        client_id: &str,
        client_name: &str,
        redirect_uris: &[String],
        created_at: i64,
    ) -> Result<(), StorageError> {
        let uris_json = serde_json::to_string(redirect_uris)?;
        let mut conn = self.writer.lock().map_err(|_| StorageError::LockPoisoned)?;
        let tx = conn.transaction()?;
        tx.execute(
            r#"
            INSERT INTO oauth_clients (client_id, client_name, redirect_uris_json, created_at)
            VALUES (?1, ?2, ?3, ?4)
            ON CONFLICT(client_id) DO UPDATE SET
                client_name = excluded.client_name,
                redirect_uris_json = excluded.redirect_uris_json
            "#,
            params![client_id, client_name, uris_json, created_at],
        )?;
        tx.execute(
            r#"
            DELETE FROM oauth_clients
            WHERE client_id NOT IN (
                SELECT client_id FROM oauth_clients ORDER BY created_at DESC LIMIT 256
            )
              AND client_id NOT IN (
                SELECT DISTINCT client_id FROM oauth_tokens WHERE expires_at > ?1
            )
            "#,
            params![created_at],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Look up a registered OAuth 2.1 client by `client_id`.
    pub fn get_oauth_client(
        &self,
        client_id: &str,
    ) -> Result<Option<(String, Vec<String>)>, StorageError> {
        self.with_reader(|conn| {
            let row: Option<(String, String)> = conn
                .query_row(
                    "SELECT client_name, redirect_uris_json FROM oauth_clients WHERE client_id = ?1",
                    params![client_id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            Ok(row.map(|(name, raw)| {
                let uris = serde_json::from_str::<Vec<String>>(&raw).unwrap_or_default();
                (name, uris)
            }))
        })
    }

    /// Persist a SHA-256 hashed OAuth 2.1 access or refresh token (pruning expired rows).
    pub fn insert_oauth_token(
        &self,
        token_hash: &str,
        token_type: &str,
        client_id: &str,
        scope: &str,
        expires_at: i64,
        created_at: i64,
    ) -> Result<(), StorageError> {
        let mut conn = self.writer.lock().map_err(|_| StorageError::LockPoisoned)?;
        let tx = conn.transaction()?;
        tx.execute(
            "DELETE FROM oauth_tokens WHERE expires_at <= ?1",
            params![created_at],
        )?;
        tx.execute(
            r#"
            INSERT INTO oauth_tokens (token_hash, token_type, client_id, scope, expires_at, created_at)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6)
            "#,
            params![token_hash, token_type, client_id, scope, expires_at, created_at],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Validate a SHA-256 hashed OAuth 2.1 access token (returns `true` if unexpired).
    pub fn verify_oauth_access_token(
        &self,
        token_hash: &str,
        now: i64,
    ) -> Result<bool, StorageError> {
        self.with_reader(|conn| {
            let found: Option<i64> = conn
                .query_row(
                    "SELECT 1 FROM oauth_tokens WHERE token_hash = ?1 AND token_type = 'access' AND expires_at > ?2",
                    params![token_hash, now],
                    |r| r.get(0),
                )
                .optional()?;
            Ok(found.is_some())
        })
    }

    /// Atomically consume a SHA-256 hashed refresh token for rotation, returning `(client_id, scope)`
    /// if valid and unexpired.
    pub fn consume_oauth_refresh_token(
        &self,
        token_hash: &str,
        now: i64,
    ) -> Result<Option<(String, String)>, StorageError> {
        let mut conn = self.writer.lock().map_err(|_| StorageError::LockPoisoned)?;
        let tx = conn.transaction()?;
        let row: Option<(String, String)> = tx
            .query_row(
                "SELECT client_id, scope FROM oauth_tokens WHERE token_hash = ?1 AND token_type = 'refresh' AND expires_at > ?2",
                params![token_hash, now],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if row.is_some() {
            tx.execute(
                "DELETE FROM oauth_tokens WHERE token_hash = ?1",
                params![token_hash],
            )?;
        }
        tx.commit()?;
        Ok(row)
    }

    /// List registered OAuth 2.1 clients with active access/refresh token counts.
    #[allow(clippy::type_complexity)]
    pub fn list_oauth_clients(
        &self,
        now: i64,
    ) -> Result<Vec<(String, String, i64, usize, usize)>, StorageError> {
        self.with_reader(|conn| {
            let mut stmt = conn.prepare_cached(
                r#"
                SELECT
                    c.client_id,
                    c.client_name,
                    c.created_at,
                    COALESCE(SUM(CASE WHEN t.token_type = 'access' AND t.expires_at > ?1 THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN t.token_type = 'refresh' AND t.expires_at > ?1 THEN 1 ELSE 0 END), 0)
                FROM oauth_clients c
                LEFT JOIN oauth_tokens t ON t.client_id = c.client_id
                GROUP BY c.client_id, c.client_name, c.created_at
                ORDER BY c.created_at DESC
                "#,
            )?;
            let rows = stmt.query_map(params![now], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, i64>(3)?.max(0) as usize,
                    r.get::<_, i64>(4)?.max(0) as usize,
                ))
            })?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            Ok(out)
        })
    }

    /// Revoke OAuth 2.1 tokens and client registrations (for a specific `client_id` or all clients).
    pub fn revoke_oauth_clients(
        &self,
        client_id: Option<&str>,
    ) -> Result<(usize, usize), StorageError> {
        let mut conn = self.writer.lock().map_err(|_| StorageError::LockPoisoned)?;
        let tx = conn.transaction()?;
        let (tokens_del, clients_del) = match client_id {
            Some(cid) => {
                let t = tx.execute(
                    "DELETE FROM oauth_tokens WHERE client_id = ?1",
                    params![cid],
                )?;
                let c = tx.execute(
                    "DELETE FROM oauth_clients WHERE client_id = ?1",
                    params![cid],
                )?;
                (t, c)
            }
            None => {
                let t = tx.execute("DELETE FROM oauth_tokens", [])?;
                let c = tx.execute("DELETE FROM oauth_clients", [])?;
                (t, c)
            }
        };
        tx.commit()?;
        Ok((tokens_del, clients_del))
    }

    /// Persist or clear the latest security scan feed error in `app_meta` so CLI, TUI,
    /// and HTML reports always surface unreachable external feeds across restarts.
    pub fn set_last_scan_error(&self, err: Option<&str>) -> Result<(), StorageError> {
        let conn = self.writer.lock().map_err(|_| StorageError::LockPoisoned)?;
        match err {
            Some(msg) if !msg.trim().is_empty() => {
                conn.execute(
                    "INSERT INTO app_meta (key, value) VALUES ('last_scan_error', ?1) \
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    params![msg.trim()],
                )?;
            }
            _ => {
                conn.execute("DELETE FROM app_meta WHERE key = 'last_scan_error'", [])?;
            }
        }
        Ok(())
    }

    /// Return the latest persisted security scan feed error, if any.
    pub fn last_scan_error(&self) -> Result<Option<String>, StorageError> {
        self.with_reader(|conn| {
            let raw: Option<String> = conn
                .query_row(
                    "SELECT value FROM app_meta WHERE key = 'last_scan_error'",
                    [],
                    |r| r.get(0),
                )
                .optional()?;
            Ok(raw.filter(|s| !s.trim().is_empty()))
        })
    }

    /// Record all seen CVE/EOL advisory keys for `hostname` in `fleet_seen_advisories` and
    /// return ONLY the keys that had never been recorded before for that host.
    ///
    /// When `seed_only` is true or the host has no prior rows in `fleet_seen_advisories`,
    /// all keys are seeded as the host's baseline and an empty set is returned so existing
    /// findings never trigger an alert storm.
    pub fn filter_new_fleet_advisories(
        &self,
        hostname: &str,
        keys: &[String],
        now: i64,
        seed_only: bool,
    ) -> Result<std::collections::HashSet<String>, StorageError> {
        use std::collections::HashSet;
        if keys.is_empty() {
            return Ok(HashSet::new());
        }
        let mut conn = self.writer.lock().map_err(|_| StorageError::LockPoisoned)?;
        let tx = conn.transaction()?;
        let had_existing: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM fleet_seen_advisories WHERE hostname = ?1 LIMIT 1)",
                params![hostname],
                |r| r.get::<_, i64>(0),
            )
            .map(|v| v != 0)?;

        let mut newly_seen = HashSet::new();
        {
            let mut stmt = tx.prepare_cached(
                "INSERT OR IGNORE INTO fleet_seen_advisories (hostname, advisory_key, first_seen_at) \
                 VALUES (?1, ?2, ?3)",
            )?;
            for key in keys {
                let inserted = stmt.execute(params![hostname, key, now])?;
                if inserted > 0 && had_existing && !seed_only {
                    newly_seen.insert(key.clone());
                }
            }
        }
        tx.commit()?;
        Ok(newly_seen)
    }

    /// Query historical fleet aggregate points since `since_ts` (ascending by timestamp).
    pub fn list_fleet_history(
        &self,
        since_ts: i64,
        max_points: usize,
    ) -> Result<Vec<FleetHistoryPoint>, StorageError> {
        let now = chrono::Utc::now().timestamp();
        let span_secs = now.saturating_sub(since_ts).max(60);
        let bucket_secs: i64 = if max_points > 1 {
            (span_secs / (max_points as i64)).max(1)
        } else {
            1
        };

        let mut points = self.with_reader(|conn| {
            let mut out = Vec::new();
            if bucket_secs > 60 {
                let mut stmt = conn.prepare_cached(
                    r#"
                    SELECT MAX(ts), MAX(nodes_online), MAX(nodes_total),
                           AVG(avg_cpu), AVG(avg_ram), MAX(max_disk),
                           MAX(total_critical), MAX(total_kev)
                    FROM fleet_history
                    WHERE ts >= ?1
                    GROUP BY (ts / ?2)
                    ORDER BY MAX(ts) ASC
                    "#,
                )?;
                let rows = stmt.query_map(params![since_ts, bucket_secs], |r| {
                    Ok(FleetHistoryPoint {
                        ts: r.get(0)?,
                        nodes_online: r.get::<_, i64>(1)?.max(0) as usize,
                        nodes_total: r.get::<_, i64>(2)?.max(0) as usize,
                        avg_cpu: r.get::<_, f64>(3)? as f32,
                        avg_ram: r.get::<_, f64>(4)? as f32,
                        max_disk: r.get::<_, f64>(5)? as f32,
                        total_critical: r.get::<_, i64>(6)?.max(0) as usize,
                        total_kev: r.get::<_, i64>(7)?.max(0) as usize,
                    })
                })?;
                for row in rows {
                    out.push(row?);
                }
            } else {
                let mut stmt = conn.prepare_cached(
                    r#"
                    SELECT ts, nodes_online, nodes_total, avg_cpu, avg_ram, max_disk, total_critical, total_kev
                    FROM fleet_history
                    WHERE ts >= ?1
                    ORDER BY ts ASC
                    "#,
                )?;
                let rows = stmt.query_map(params![since_ts], |r| {
                    Ok(FleetHistoryPoint {
                        ts: r.get(0)?,
                        nodes_online: r.get::<_, i64>(1)?.max(0) as usize,
                        nodes_total: r.get::<_, i64>(2)?.max(0) as usize,
                        avg_cpu: r.get::<_, f64>(3)? as f32,
                        avg_ram: r.get::<_, f64>(4)? as f32,
                        max_disk: r.get::<_, f64>(5)? as f32,
                        total_critical: r.get::<_, i64>(6)?.max(0) as usize,
                        total_kev: r.get::<_, i64>(7)?.max(0) as usize,
                    })
                })?;
                for row in rows {
                    out.push(row?);
                }
            }
            Ok(out)
        })?;

        if max_points > 1 && points.len() > max_points {
            let step = (points.len() as f64) / (max_points as f64);
            let mut sampled = Vec::with_capacity(max_points);
            for i in 0..max_points {
                let idx = ((i as f64) * step).floor() as usize;
                sampled.push(points[idx.min(points.len() - 1)].clone());
            }
            if let Some(last) = points.last() {
                if sampled.last().map(|p| p.ts) != Some(last.ts) {
                    if let Some(slot) = sampled.last_mut() {
                        *slot = last.clone();
                    }
                }
            }
            points = sampled;
        }
        Ok(points)
    }
}

/// Lightweight `(hostname, tags, top_cves)` row returned by `Storage::list_fleet_node_cves`.
pub type FleetNodeCveRow = (String, Vec<String>, Vec<CveFinding>);

/// Lightweight `(hostname, tags, eol_findings)` row returned by `Storage::list_fleet_node_eols`.
pub type FleetNodeEolRow = (String, Vec<String>, Vec<EolCheckResult>);

/// One historical fleet-wide telemetry aggregate point stored in SQLite.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct FleetHistoryPoint {
    pub ts: i64,
    pub nodes_online: usize,
    pub nodes_total: usize,
    pub avg_cpu: f32,
    pub avg_ram: f32,
    pub max_disk: f32,
    pub total_critical: usize,
    pub total_kev: usize,
}

/// One historical per-node telemetry point stored in SQLite.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct FleetNodeHistoryPoint {
    pub ts: i64,
    pub cpu: f32,
    pub ram: f32,
    pub disk: f32,
    pub critical_cves: usize,
    pub kev_cves: usize,
}

/// Recursive CTE loose index scan over `idx_endpoint_checks_name_id_desc`.
const LATEST_ENDPOINTS_SQL: &str = r#"
WITH RECURSIVE names(name) AS (
    SELECT MIN(name) FROM endpoint_checks
    UNION ALL
    SELECT (
        SELECT MIN(e.name) FROM endpoint_checks e WHERE e.name > names.name
    )
    FROM names
    WHERE names.name IS NOT NULL
),
latest_ids(id) AS (
    SELECT (
        SELECT e.id FROM endpoint_checks e
        WHERE e.name = names.name
        ORDER BY e.id DESC
        LIMIT 1
    )
    FROM names
    WHERE names.name IS NOT NULL
)
SELECT e.name, e.url, e.healthy, e.status_code, e.latency_ms, e.error_message, e.tls_cert_days_remaining
FROM latest_ids l
JOIN endpoint_checks e ON e.id = l.id
ORDER BY e.name ASC
"#;

/// Recursive CTE loose index scan over `idx_database_checks_name_id_desc`.
const LATEST_DATABASES_SQL: &str = r#"
WITH RECURSIVE names(name) AS (
    SELECT MIN(name) FROM database_checks
    UNION ALL
    SELECT (
        SELECT MIN(d.name) FROM database_checks d WHERE d.name > names.name
    )
    FROM names
    WHERE names.name IS NOT NULL
),
latest_ids(id) AS (
    SELECT (
        SELECT d.id FROM database_checks d
        WHERE d.name = names.name
        ORDER BY d.id DESC
        LIMIT 1
    )
    FROM names
    WHERE names.name IS NOT NULL
)
SELECT d.raw_json
FROM latest_ids l
JOIN database_checks d ON d.id = l.id
ORDER BY d.name ASC
"#;

fn open_file_db(path: &Path, use_wal: bool) -> Result<Storage, StorageError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            create_private_dir_all(parent)?;
        }
    }
    precreate_private_file(path)?;
    let writer = Connection::open(path)?;
    configure_connection(&writer, false, use_wal)?;
    apply_schema_and_migrations(&writer)?;
    restrict_sqlite_files(path)?;

    let mut reader_conns = Vec::new();
    if use_wal {
        reader_conns.reserve(READ_POOL_SIZE);
        let ro_flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        for _ in 0..READ_POOL_SIZE {
            if let Ok(ro) = Connection::open_with_flags(path, ro_flags) {
                if configure_connection(&ro, true, true).is_ok() {
                    reader_conns.push(Mutex::new(ro));
                }
            }
        }
        let _ = restrict_sqlite_files(path);
    }

    Ok(Storage {
        writer: Arc::new(Mutex::new(writer)),
        readers: Arc::new(reader_conns),
        next_reader: Arc::new(AtomicUsize::new(0)),
    })
}

fn configure_connection(
    conn: &Connection,
    read_only: bool,
    use_wal: bool,
) -> Result<(), StorageError> {
    conn.busy_timeout(Duration::from_millis(BUSY_TIMEOUT_MS))?;
    conn.pragma_update(None, "foreign_keys", "ON")?;
    if !read_only {
        // Enable incremental auto-vacuum so `PRAGMA incremental_vacuum` actually reclaims
        // freelist pages on disk. Existing databases with auto_vacuum=0 (NONE) are migrated once.
        let current_av: i64 = conn
            .pragma_query_value(None, "auto_vacuum", |r| r.get(0))
            .unwrap_or(0);
        if current_av == 0 {
            let _ = conn.execute_batch("PRAGMA auto_vacuum = INCREMENTAL; VACUUM;");
        }
        let journal_mode = if use_wal { "WAL" } else { "DELETE" };
        conn.pragma_update(None, "journal_mode", journal_mode)?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
    }
    Ok(())
}

/// Build a private per-user local SQLite fallback path for hosts whose `$HOME` is mounted on NFS.
///
/// Prefers `$XDG_RUNTIME_DIR/sentinel-monitor` (already per-user `0700` on tmpfs) and falls back
/// to `<temp_dir>/sentinel-monitor-<euid>` ONLY after verifying via `lstat` that the directory is
/// not a symlink, is owned by the current effective UID, and has mode `0700`.
fn private_local_fallback_path(requested: &Path) -> Option<PathBuf> {
    let file_name = requested
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("sentinel.db");
    let safe_name: String = file_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();

    if let Ok(xdg_runtime) = std::env::var("XDG_RUNTIME_DIR") {
        let trimmed = xdg_runtime.trim();
        if !trimmed.is_empty() {
            let xdg_dir = PathBuf::from(trimmed).join("sentinel-monitor");
            if !is_network_filesystem(&xdg_dir) && ensure_verified_private_dir(&xdg_dir).is_ok() {
                return Some(xdg_dir.join(&safe_name));
            }
        }
    }

    #[cfg(unix)]
    let dir_name = format!("sentinel-monitor-{}", unsafe { libc::geteuid() });
    #[cfg(not(unix))]
    let dir_name = "sentinel-monitor".to_string();

    // Prefer persistent `/var/tmp` over RAM-backed `/tmp` (tmpfs) on Unix so NFS fallback
    // databases survive server reboots when local disk storage is available.
    #[cfg(unix)]
    {
        let var_tmp = PathBuf::from("/var/tmp").join(&dir_name);
        if Path::new("/var/tmp").is_dir()
            && !is_network_filesystem(&var_tmp)
            && ensure_verified_private_dir(&var_tmp).is_ok()
        {
            return Some(var_tmp.join(&safe_name));
        }
    }

    let tmp_dir = std::env::temp_dir().join(&dir_name);
    if is_network_filesystem(&tmp_dir) {
        return None;
    }
    if ensure_verified_private_dir(&tmp_dir).is_err() {
        return None;
    }
    Some(tmp_dir.join(safe_name))
}

/// Ensure `dir` exists as a real (non-symlink) directory owned by the current effective UID
/// with strict `0700` permissions on Unix.
pub fn ensure_verified_private_dir(dir: &Path) -> std::io::Result<()> {
    create_private_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let meta = std::fs::symlink_metadata(dir)?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "refusing to use non-directory or symlink path '{}'",
                    dir.display()
                ),
            ));
        }
        let my_uid = unsafe { libc::geteuid() };
        if meta.uid() != my_uid {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "directory '{}' is owned by uid {}, expected {}",
                    dir.display(),
                    meta.uid(),
                    my_uid
                ),
            ));
        }
        if (meta.permissions().mode() & 0o777) != 0o700 {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
            let recheck = std::fs::symlink_metadata(dir)?;
            if recheck.file_type().is_symlink()
                || !recheck.is_dir()
                || recheck.uid() != my_uid
                || (recheck.permissions().mode() & 0o777) != 0o700
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!(
                        "failed to enforce 0700 owner-only permissions on '{}'",
                        dir.display()
                    ),
                ));
            }
        }
    }
    Ok(())
}

/// Detect whether `path` (or its nearest existing parent directory) resides on a network
/// filesystem (NFS, CIFS/SMB, Lustre, Ceph, FUSE) where SQLite WAL `-shm` mmap locking fails.
#[cfg(target_os = "linux")]
pub fn is_network_filesystem(path: &Path) -> bool {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let probe = if path.exists() {
        path
    } else if let Some(parent) = path.parent() {
        if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        }
    } else {
        Path::new(".")
    };

    let Ok(c_path) = CString::new(probe.as_os_str().as_bytes()) else {
        return false;
    };

    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statfs(c_path.as_ptr(), &mut stat) };
    if rc != 0 {
        return false;
    }

    // Kernel filesystem magic constants (linux/magic.h).
    const NFS_SUPER_MAGIC: i64 = 0x6969;
    const SMB_SUPER_MAGIC: i64 = 0x517B;
    const CIFS_SUPER_MAGIC: i64 = 0xFF53_4D42;
    const SMB2_SUPER_MAGIC: i64 = 0xFE53_4D42;
    const LUSTRE_SUPER_MAGIC: i64 = 0x0BD0_0BD0;
    const CEPH_SUPER_MAGIC: i64 = 0x00C3_6400;
    const FUSE_SUPER_MAGIC: i64 = 0x6573_5546;

    matches!(
        stat.f_type as i64,
        NFS_SUPER_MAGIC
            | SMB_SUPER_MAGIC
            | CIFS_SUPER_MAGIC
            | SMB2_SUPER_MAGIC
            | LUSTRE_SUPER_MAGIC
            | CEPH_SUPER_MAGIC
            | FUSE_SUPER_MAGIC
    )
}

#[cfg(not(target_os = "linux"))]
pub fn is_network_filesystem(_path: &Path) -> bool {
    false
}

fn severity_rank_value(sev_upper: &str) -> i32 {
    match sev_upper {
        "CRITICAL" => 1,
        "HIGH" => 2,
        "MEDIUM" => 3,
        "LOW" => 4,
        _ => 5,
    }
}

fn apply_schema_and_migrations(conn: &Connection) -> Result<(), StorageError> {
    conn.execute_batch(schema::SCHEMA_SQL)?;

    // Safe migration for pre-v0.6.29 databases lacking Net/Disk I/O columns on `system_snapshots`.
    let snap_cols: std::collections::HashSet<String> = conn
        .prepare("PRAGMA table_info(system_snapshots)")?
        .query_map([], |r| r.get::<_, String>(1))?
        .filter_map(Result::ok)
        .collect();
    for col in [
        "net_rx_bytes_per_sec",
        "net_tx_bytes_per_sec",
        "disk_read_bytes_per_sec",
        "disk_write_bytes_per_sec",
    ] {
        if !snap_cols.contains(col) {
            conn.execute(
                &format!("ALTER TABLE system_snapshots ADD COLUMN {col} REAL NOT NULL DEFAULT 0.0"),
                [],
            )?;
        }
    }
    if !snap_cols.contains("top_io_processes_json") {
        conn.execute(
            "ALTER TABLE system_snapshots ADD COLUMN top_io_processes_json TEXT NOT NULL DEFAULT '[]'",
            [],
        )?;
    }

    // Safe migration for pre-v0.4.2 databases lacking `ai_watchlist_match` on `cve_cache`.
    let has_ai_col: bool = conn
        .prepare("PRAGMA table_info(cve_cache)")?
        .query_map([], |r| r.get::<_, String>(1))?
        .filter_map(Result::ok)
        .any(|col| col == "ai_watchlist_match");

    if !has_ai_col {
        conn.execute(
            "ALTER TABLE cve_cache ADD COLUMN ai_watchlist_match INTEGER NOT NULL DEFAULT 0",
            [],
        )?;
        let _ = conn.execute(
            "UPDATE cve_cache SET ai_watchlist_match = COALESCE(CAST(json_extract(raw_json, '$.ai_watchlist_match') AS INTEGER), 0)",
            [],
        );
    }

    // Safe migration for pre-v0.5.8 databases lacking `severity_rank` on `cve_cache`.
    let has_rank_col: bool = conn
        .prepare("PRAGMA table_info(cve_cache)")?
        .query_map([], |r| r.get::<_, String>(1))?
        .filter_map(Result::ok)
        .any(|col| col == "severity_rank");
    if !has_rank_col {
        conn.execute(
            "ALTER TABLE cve_cache ADD COLUMN severity_rank INTEGER NOT NULL DEFAULT 5",
            [],
        )?;
        let _ = conn.execute(
            r#"
            UPDATE cve_cache SET
                severity = UPPER(TRIM(severity)),
                severity_rank = CASE UPPER(TRIM(severity))
                    WHEN 'CRITICAL' THEN 1
                    WHEN 'HIGH' THEN 2
                    WHEN 'MEDIUM' THEN 3
                    WHEN 'LOW' THEN 4
                    ELSE 5
                END
            "#,
            [],
        );
    }

    // Safe migration for pre-v0.6.19 databases lacking `fixed_version` on `cve_cache`.
    let has_fixed_version: bool = conn
        .prepare("PRAGMA table_info(cve_cache)")?
        .query_map([], |r| r.get::<_, String>(1))?
        .flatten()
        .any(|col| col == "fixed_version");
    if !has_fixed_version {
        conn.execute("ALTER TABLE cve_cache ADD COLUMN fixed_version TEXT", [])?;
    }
    let has_published_at: bool = conn
        .prepare("PRAGMA table_info(cve_cache)")?
        .query_map([], |r| r.get::<_, String>(1))?
        .flatten()
        .any(|col| col == "published_at");
    if !has_published_at {
        conn.execute("ALTER TABLE cve_cache ADD COLUMN published_at TEXT", [])?;
    }

    // Create composite CVE indexes after `severity_rank` is guaranteed to exist on both fresh
    // and migrated pre-v0.5.8 databases.
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_cve_cache_kev_rank ON cve_cache (in_kev DESC, severity_rank ASC, last_seen_at DESC)",
        [],
    )?;
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_cve_cache_sev_kev_rank ON cve_cache (severity, in_kev DESC, last_seen_at DESC)",
        [],
    )?;

    // Safe migration for pre-v0.5.0 databases lacking `tls_cert_days_remaining` on `endpoint_checks`.
    let has_tls_col: bool = conn
        .prepare("PRAGMA table_info(endpoint_checks)")?
        .query_map([], |r| r.get::<_, String>(1))?
        .filter_map(Result::ok)
        .any(|col| col == "tls_cert_days_remaining");
    if !has_tls_col {
        conn.execute(
            "ALTER TABLE endpoint_checks ADD COLUMN tls_cert_days_remaining INTEGER",
            [],
        )?;
    }

    Ok(())
}

/// Create parent directories with `0700` permissions on Unix.
pub fn create_private_dir_all(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        match std::fs::symlink_metadata(dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        format!(
                            "refusing to use symlink or non-directory '{}'",
                            dir.display()
                        ),
                    ));
                }
                Ok(())
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                let mut builder = std::fs::DirBuilder::new();
                builder.recursive(true).mode(0o700);
                builder.create(dir)
            }
            Err(err) => Err(err),
        }
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(dir)
    }
}

/// Pre-create a regular file with `0600` permissions and `O_NOFOLLOW` on Unix (without truncating)
/// so SQLite never creates a world-readable `.db` file under default umask or follows symlinks.
fn precreate_private_file(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let _file = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

/// Atomically create or overwrite a private file (`0600`, `O_NOFOLLOW`) on Unix so reports
/// are never temporarily exposed with `0644` permissions and symlinks are never followed.
pub fn write_private_file(path: &Path, content: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            create_private_dir_all(parent)?;
        }
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = opts.open(path)?;
    file.write_all(content)?;
    file.sync_data()?;
    restrict_file_permissions(path)?;
    Ok(())
}

/// Restrict an existing regular file to owner read/write (`0600`) on Unix without following symlinks.
pub fn restrict_file_permissions(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        match std::fs::symlink_metadata(path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        format!("refusing to chmod symlink '{}'", path.display()),
                    ));
                }
                if meta.is_file() {
                    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

/// Restrict permissions on the SQLite database file and its `-wal` / `-shm` sidecar files.
fn restrict_sqlite_files(db_path: &Path) -> std::io::Result<()> {
    restrict_file_permissions(db_path)?;
    let mut wal_os = db_path.as_os_str().to_os_string();
    wal_os.push("-wal");
    let _ = restrict_file_permissions(Path::new(&wal_os));

    let mut shm_os = db_path.as_os_str().to_os_string();
    shm_os.push("-shm");
    let _ = restrict_file_permissions(Path::new(&shm_os));
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PruneSummary {
    pub snapshots_deleted: usize,
    pub endpoints_deleted: usize,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};
    use tempfile::TempDir;

    use crate::models::{DiskMetric, ListeningPort, ProcessInfo, SocketProtocol};

    fn sample_snapshot(recorded_at: i64) -> SystemSnapshot {
        SystemSnapshot {
            recorded_at,
            hostname: "node-01".to_string(),
            cpu_usage_percent: 23.5,
            load_avg_1m: 0.42,
            load_avg_5m: 0.35,
            load_avg_15m: 0.28,
            ram_used_bytes: 2_048_000_000,
            ram_total_bytes: 8_192_000_000,
            swap_used_bytes: 0,
            swap_total_bytes: 1_024_000_000,
            uptime_secs: 86_400,
            disks: vec![DiskMetric {
                name: "/dev/vda1".to_string(),
                mount_point: "/".to_string(),
                file_system: "ext4".to_string(),
                total_bytes: 100_000_000_000,
                available_bytes: 60_000_000_000,
                used_bytes: 40_000_000_000,
                used_percent: 40.0,
                inodes_total: Some(6_553_600),
                inodes_free: Some(6_000_000),
            }],
            top_cpu_processes: vec![ProcessInfo {
                pid: 4242,
                name: "sentinel-monitor".to_string(),
                cpu_usage_percent: 1.5,
                memory_bytes: 12_000_000,
            }],
            top_memory_processes: vec![ProcessInfo {
                pid: 4242,
                name: "sentinel-monitor".to_string(),
                cpu_usage_percent: 1.5,
                memory_bytes: 12_000_000,
            }],
            listening_ports: vec![ListeningPort {
                protocol: SocketProtocol::Tcp,
                local_addr: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
                local_port: 8787,
                state: "LISTEN".to_string(),
                uid: 1000,
                inode: 98765,
                pid: Some(4242),
                process_name: Some("sentinel-monitor".to_string()),
            }],
            net_rx_bytes_per_sec: 12_345.5,
            net_tx_bytes_per_sec: 6_789.25,
            disk_read_bytes_per_sec: 98_765.0,
            disk_write_bytes_per_sec: 43_210.0,
            top_io_processes: vec![],
        }
    }

    #[test]
    fn round_trips_snapshots_and_prunes_expired_rows() {
        let storage = Storage::open_in_memory().expect("in-memory sqlite");
        assert!(storage.latest_snapshot().unwrap().is_none());

        let old = sample_snapshot(1_000);
        let recent = sample_snapshot(2_000);
        storage.insert_snapshot(&old).unwrap();
        storage.insert_snapshot(&recent).unwrap();

        let latest = storage.latest_snapshot().unwrap().expect("snapshot exists");
        assert_eq!(latest, recent);

        let checks = vec![EndpointCheckResult {
            name: "api".to_string(),
            url: "http://127.0.0.1:8080/health".to_string(),
            healthy: true,
            status_code: Some(200),
            latency_ms: 12,
            error_message: None,
            tls_cert_days_remaining: Some(45),
        }];
        storage.insert_endpoint_checks(1_000, &checks).unwrap();
        storage.insert_endpoint_checks(2_000, &checks).unwrap();

        let pruned = storage.prune_before(1_500).unwrap();
        assert_eq!(pruned.snapshots_deleted, 1);
        assert_eq!(pruned.endpoints_deleted, 1);

        let latest_checks = storage.latest_endpoint_checks().unwrap();
        assert_eq!(latest_checks.len(), 1);
        assert_eq!(latest_checks[0].name, "api");
        assert!(latest_checks[0].healthy);
    }

    #[test]
    fn enforces_alert_cooldowns_batch_history_and_deduplicates_cves() {
        let storage = Storage::open_in_memory().expect("in-memory sqlite");

        // Batch cooldown claiming
        let batch = vec![
            ("metric:cpu".to_string(), "webhook:ops-bot".to_string(), 900),
            ("metric:cpu".to_string(), "telegram".to_string(), 900),
        ];
        assert_eq!(
            storage.claim_cooldowns_batch(&batch, 1000).unwrap(),
            vec![true, true]
        );
        assert_eq!(
            storage.claim_cooldowns_batch(&batch, 1500).unwrap(),
            vec![false, false]
        );
        assert_eq!(
            storage.claim_cooldowns_batch(&batch, 1900).unwrap(),
            vec![true, true]
        );

        // Alert history
        let record = AlertRecord {
            event_id: "evt-1".to_string(),
            recorded_at: 1000,
            rule_key: "metric:cpu".to_string(),
            channel: "webhook:ops-bot".to_string(),
            category: "metric".to_string(),
            severity: "warning".to_string(),
            title: "High CPU".to_string(),
            summary: "CPU at 90%".to_string(),
            details: serde_json::json!({"cpu_percent": 90.0}),
            delivered: true,
        };
        storage.insert_alert_history(&record).unwrap();
        let history = storage.recent_alerts(10).unwrap();
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].event_id, "evt-1");

        // CVE cache upsert & SQL WHERE filtering
        let cves = vec![
            CveFinding {
                cve_id: "CVE-2026-1111".to_string(),
                package_name: "php".to_string(),
                package_version: "8.3.1".to_string(),
                fixed_version: None,
                ecosystem: "Debian".to_string(),
                severity: "CRITICAL".to_string(),
                in_kev: true,
                ai_watchlist_match: false,
                summary: "Critical RCE".to_string(),
                published_at: None,
                first_seen_at: 0,
                last_seen_at: 0,
            },
            CveFinding {
                cve_id: "CVE-2026-2222".to_string(),
                package_name: "mcp-helper".to_string(),
                package_version: "0.2.0".to_string(),
                fixed_version: None,
                ecosystem: "npm".to_string(),
                severity: "HIGH".to_string(),
                in_kev: false,
                ai_watchlist_match: true,
                summary: "MCP issue".to_string(),
                published_at: None,
                first_seen_at: 0,
                last_seen_at: 0,
            },
        ];

        let first_new = storage.upsert_cve_findings(&cves, 2000).unwrap();
        assert_eq!(first_new.len(), 2);

        let second_new = storage.upsert_cve_findings(&cves, 2500).unwrap();
        assert!(second_new.is_empty());

        let kev_only = storage.query_cve_findings(None, true).unwrap();
        assert_eq!(kev_only.len(), 1);
        assert_eq!(kev_only[0].cve_id, "CVE-2026-1111");

        let high_only = storage.query_cve_findings(Some("HIGH"), false).unwrap();
        assert_eq!(high_only.len(), 1);
        assert_eq!(high_only[0].cve_id, "CVE-2026-2222");
        assert!(high_only[0].ai_watchlist_match);
    }

    #[test]
    fn latest_queries_use_composite_index_loose_scan() {
        let storage = Storage::open_in_memory().unwrap();
        let conn = storage.writer.lock().unwrap();
        let mut stmt = conn
            .prepare(&format!("EXPLAIN QUERY PLAN {LATEST_ENDPOINTS_SQL}"))
            .unwrap();
        let plans: Vec<String> = stmt
            .query_map([], |r| r.get::<_, String>(3))
            .unwrap()
            .filter_map(Result::ok)
            .collect();
        let joined = plans.join("\n");
        assert!(
            joined.contains("idx_endpoint_checks_name_id_desc"),
            "expected composite index in query plan, got:\n{joined}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn sets_restrictive_permissions_on_file_backed_db_and_directory() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempDir::new().unwrap();
        let db_dir = tmp.path().join("private_data");
        let db_path = db_dir.join("sentinel.db");
        let storage = Storage::open(&db_path).unwrap();
        // Force WAL write so -wal and -shm sidecar files exist and verify their modes.
        storage.insert_snapshot(&sample_snapshot(5_000)).unwrap();
        restrict_sqlite_files(&db_path).unwrap();

        let dir_mode = std::fs::metadata(&db_dir).unwrap().permissions().mode() & 0o777;
        let file_mode = std::fs::metadata(&db_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(file_mode, 0o600);

        for suffix in ["-wal", "-shm"] {
            let mut p = db_path.as_os_str().to_os_string();
            p.push(suffix);
            let sidecar = PathBuf::from(p);
            if sidecar.exists() {
                let mode = std::fs::metadata(&sidecar).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o600, "sidecar {suffix} must be 0600");
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_hijacking_in_private_dir_and_file_writes() {
        use std::os::unix::fs::symlink;

        let tmp = TempDir::new().unwrap();
        let real_dir = tmp.path().join("real_dir");
        std::fs::create_dir(&real_dir).unwrap();
        let sym_dir = tmp.path().join("sym_dir");
        symlink(&real_dir, &sym_dir).unwrap();
        assert!(ensure_verified_private_dir(&sym_dir).is_err());

        let target_file = tmp.path().join("victim.txt");
        std::fs::write(&target_file, b"original").unwrap();
        let sym_file = tmp.path().join("report.html");
        symlink(&target_file, &sym_file).unwrap();
        assert!(write_private_file(&sym_file, b"overwritten").is_err());
        assert_eq!(std::fs::read(&target_file).unwrap(), b"original");
    }

    #[test]
    fn upsert_fleet_node_is_monotonic_against_stale_replays() {
        let storage = Storage::open_in_memory().unwrap();
        let mut newer = FleetNodeReport {
            hostname: "node-a".to_string(),
            tags: vec!["prod".to_string()],
            sentinel_version: "0.5.2".to_string(),
            reported_at: 2_000,
            uptime_secs: 100,
            cpu_usage_percent: 12.0,
            load_avg_1m: 0.2,
            ram_used_bytes: 100,
            ram_total_bytes: 1000,
            disk_max_used_percent: 20.0,
            net_rx_bytes_per_sec: 12_345.5,
            net_tx_bytes_per_sec: 6_789.25,
            disk_read_bytes_per_sec: 98_765.0,
            disk_write_bytes_per_sec: 43_210.0,
            listening_ports_count: 2,
            endpoints_total: 0,
            endpoints_unhealthy: 0,
            databases_total: 0,
            databases_unhealthy: 0,
            critical_cves: 1,
            high_cves: 2,
            medium_cves: 0,
            low_cves: 0,
            kev_cves: 0,
            eol_issues: 0,
            top_cves: vec![],
            eol_findings: vec![],
            endpoints: vec![],
            databases: vec![],
            listening_ports: vec![],
            top_io_processes: vec![],
            security_unchanged: false,
            security_scan_completed: true,
            scan_error: None,
            scan_source: None,
            last_security_scan_at: None,
            scan_interval_hours: None,
            offline_inventory: Vec::new(),
            offline_os_target: None,
        };
        assert!(storage.upsert_fleet_node(&newer).unwrap());

        // Older replayed timestamp must NOT overwrite newer CPU/CVE values
        newer.reported_at = 1_500;
        newer.cpu_usage_percent = 99.0;
        assert!(storage.upsert_fleet_node(&newer).unwrap());

        let stored = storage.get_fleet_node("node-a").unwrap().unwrap();
        assert_eq!(stored.reported_at, 2_000);
        assert!((stored.cpu_usage_percent - 12.0).abs() < 0.01);

        let summaries = storage.list_fleet_node_summaries().unwrap();
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].hostname, "node-a");
        assert_eq!(summaries[0].reported_at, 2_000);
        assert_eq!(summaries[0].critical_cves, 1);
        assert_eq!(summaries[0].high_cves, 2);
    }

    #[test]
    fn migrates_legacy_cve_cache_without_severity_rank_column() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            r#"
            CREATE TABLE cve_cache (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                cve_id TEXT NOT NULL,
                package_name TEXT NOT NULL,
                package_version TEXT NOT NULL,
                ecosystem TEXT NOT NULL,
                severity TEXT NOT NULL,
                in_kev INTEGER NOT NULL DEFAULT 0,
                ai_watchlist_match INTEGER NOT NULL DEFAULT 0,
                summary TEXT NOT NULL,
                first_seen_at INTEGER NOT NULL,
                last_seen_at INTEGER NOT NULL,
                raw_json TEXT NOT NULL,
                UNIQUE (cve_id, package_name, package_version, ecosystem)
            );
            INSERT INTO cve_cache
                (cve_id, package_name, package_version, ecosystem, severity, in_kev, ai_watchlist_match, summary, first_seen_at, last_seen_at, raw_json)
            VALUES
                ('CVE-2026-0001', 'openssl', '3.0.1', 'NVD/Runtime', 'critical', 1, 0, 'legacy row', 100, 100, '{}');
            "#,
        )
        .unwrap();

        apply_schema_and_migrations(&conn).unwrap();

        let (sev, rank): (String, i32) = conn
            .query_row(
                "SELECT severity, severity_rank FROM cve_cache WHERE cve_id = 'CVE-2026-0001'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(sev, "CRITICAL");
        assert_eq!(rank, 1);
    }
}
