pub mod schema;

use std::path::Path;
use std::sync::{Arc, Mutex};

use rusqlite::{params, Connection, OptionalExtension};
use thiserror::Error;

use crate::models::{
    AlertRecord, CveFinding, DatabaseCheckResult, EndpointCheckResult, EolCheckResult,
    SystemSnapshot,
};

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    #[error("failed to serialize or deserialize stored JSON: {0}")]
    Json(#[from] serde_json::Error),

    #[error("failed to create parent directory for database: {0}")]
    Io(#[from] std::io::Error),

    #[error("storage lock poisoned")]
    LockPoisoned,
}

/// Thread-safe embedded SQLite handle for metrics, alerts, and CVE caching.
#[derive(Clone)]
pub struct Storage {
    conn: Arc<Mutex<Connection>>,
}

impl Storage {
    /// Open (or create) an on-disk SQLite database and apply the schema.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StorageError> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let conn = Connection::open(path)?;
        Self::init(conn)
    }

    /// Open an ephemeral in-memory SQLite database (useful for tests).
    pub fn open_in_memory() -> Result<Self, StorageError> {
        let conn = Connection::open_in_memory()?;
        Self::init(conn)
    }

    fn init(conn: Connection) -> Result<Self, StorageError> {
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.execute_batch(schema::SCHEMA_SQL)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Insert a collected `SystemSnapshot` row.
    pub fn insert_snapshot(&self, snapshot: &SystemSnapshot) -> Result<i64, StorageError> {
        let disks_json = serde_json::to_string(&snapshot.disks)?;
        let top_cpu_json = serde_json::to_string(&snapshot.top_cpu_processes)?;
        let top_mem_json = serde_json::to_string(&snapshot.top_memory_processes)?;
        let ports_json = serde_json::to_string(&snapshot.listening_ports)?;

        let conn = self.conn.lock().map_err(|_| StorageError::LockPoisoned)?;
        conn.execute(
            r#"
            INSERT INTO system_snapshots (
                recorded_at, hostname, cpu_usage_percent,
                load_avg_1m, load_avg_5m, load_avg_15m,
                ram_used_bytes, ram_total_bytes,
                swap_used_bytes, swap_total_bytes,
                uptime_secs,
                disks_json, top_cpu_processes_json, top_memory_processes_json, listening_ports_json
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)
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
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    /// Fetch the most recently recorded `SystemSnapshot`, if any exists.
    pub fn latest_snapshot(&self) -> Result<Option<SystemSnapshot>, StorageError> {
        let conn = self.conn.lock().map_err(|_| StorageError::LockPoisoned)?;
        let mut stmt = conn.prepare(
            r#"
            SELECT
                recorded_at, hostname, cpu_usage_percent,
                load_avg_1m, load_avg_5m, load_avg_15m,
                ram_used_bytes, ram_total_bytes,
                swap_used_bytes, swap_total_bytes,
                uptime_secs,
                disks_json, top_cpu_processes_json, top_memory_processes_json, listening_ports_json
            FROM system_snapshots
            ORDER BY recorded_at DESC, id DESC
            LIMIT 1
            "#,
        )?;

        let row = stmt
            .query_row([], |r| {
                Ok((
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
                    r.get::<_, String>(11)?,
                    r.get::<_, String>(12)?,
                    r.get::<_, String>(13)?,
                    r.get::<_, String>(14)?,
                ))
            })
            .optional()?;

        let Some((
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
            disks_json,
            top_cpu_json,
            top_mem_json,
            ports_json,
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
        }))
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
        let mut conn = self.conn.lock().map_err(|_| StorageError::LockPoisoned)?;
        let tx = conn.transaction()?;
        {
            let mut stmt = tx.prepare(
                r#"
                INSERT INTO endpoint_checks (
                    recorded_at, name, url, healthy, status_code, latency_ms, error_message
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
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
                ])?;
            }
        }
        tx.commit()?;
        Ok(checks.len())
    }

    /// Fetch the most recent check result per endpoint name.
    pub fn latest_endpoint_checks(&self) -> Result<Vec<EndpointCheckResult>, StorageError> {
        let conn = self.conn.lock().map_err(|_| StorageError::LockPoisoned)?;
        let mut stmt = conn.prepare(
            r#"
            SELECT e.name, e.url, e.healthy, e.status_code, e.latency_ms, e.error_message
            FROM endpoint_checks e
            INNER JOIN (
                SELECT name, MAX(id) AS max_id
                FROM endpoint_checks
                GROUP BY name
            ) latest ON e.id = latest.max_id
            ORDER BY e.name ASC
            "#,
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(EndpointCheckResult {
                name: r.get(0)?,
                url: r.get(1)?,
                healthy: r.get::<_, i32>(2)? != 0,
                status_code: r.get::<_, Option<i64>>(3)?.map(|v| v as u16),
                latency_ms: r.get::<_, i64>(4)?.max(0) as u64,
                error_message: r.get(5)?,
            })
        })?;

        let mut results = Vec::new();
        for row in rows {
            results.push(row?);
        }
        Ok(results)
    }

    /// Delete metric snapshots and endpoint checks older than `cutoff_unix_secs`.
    pub fn prune_before(&self, cutoff_unix_secs: i64) -> Result<PruneSummary, StorageError> {
        let conn = self.conn.lock().map_err(|_| StorageError::LockPoisoned)?;
        let snapshots_deleted = conn.execute(
            "DELETE FROM system_snapshots WHERE recorded_at < ?1",
            params![cutoff_unix_secs],
        )?;
        let endpoints_deleted = conn.execute(
            "DELETE FROM endpoint_checks WHERE recorded_at < ?1",
            params![cutoff_unix_secs],
        )?;
        let _ = conn.execute(
            "DELETE FROM database_checks WHERE recorded_at < ?1",
            params![cutoff_unix_secs],
        )?;
        Ok(PruneSummary {
            snapshots_deleted,
            endpoints_deleted,
        })
    }

    /// Persist a batch of database health check results collected at `recorded_at`.
    pub fn insert_database_checks(
        &self,
        recorded_at: i64,
        checks: &[DatabaseCheckResult],
    ) -> Result<usize, StorageError> {
        if checks.is_empty() {
            return Ok(0);
        }
        let mut conn = self.conn.lock().map_err(|_| StorageError::LockPoisoned)?;
        let tx = conn.transaction()?;
        {
            let mut stmt = tx.prepare(
                r#"
                INSERT INTO database_checks (
                    recorded_at, name, engine, healthy, latency_ms, raw_json
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                "#,
            )?;
            for check in checks {
                let raw_json = serde_json::to_string(check)?;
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

    /// Fetch the most recent database check result per configured database name.
    pub fn latest_database_checks(&self) -> Result<Vec<DatabaseCheckResult>, StorageError> {
        let conn = self.conn.lock().map_err(|_| StorageError::LockPoisoned)?;
        let mut stmt = conn.prepare(
            r#"
            SELECT d.raw_json
            FROM database_checks d
            INNER JOIN (
                SELECT name, MAX(id) AS max_id
                FROM database_checks
                GROUP BY name
            ) latest ON d.id = latest.max_id
            ORDER BY d.name ASC
            "#,
        )?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut results = Vec::new();
        for row in rows {
            let raw = row?;
            results.push(serde_json::from_str(&raw)?);
        }
        Ok(results)
    }

    /// Replace cached EOL / outdated software results with the latest scan results.
    pub fn replace_eol_findings(&self, findings: &[EolCheckResult]) -> Result<(), StorageError> {
        let mut conn = self.conn.lock().map_err(|_| StorageError::LockPoisoned)?;
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM eol_cache", [])?;
        {
            let mut stmt = tx.prepare(
                r#"
                INSERT INTO eol_cache (product, installed_version, status, checked_at, raw_json)
                VALUES (?1, ?2, ?3, ?4, ?5)
                "#,
            )?;
            for item in findings {
                let raw_json = serde_json::to_string(item)?;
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
        let conn = self.conn.lock().map_err(|_| StorageError::LockPoisoned)?;
        let mut stmt = conn.prepare(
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
            "#,
        )?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut results = Vec::new();
        for row in rows {
            let item: EolCheckResult = serde_json::from_str(&row?)?;
            if only_issues && !item.status.is_issue() {
                continue;
            }
            results.push(item);
        }
        Ok(results)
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
        let conn = self.conn.lock().map_err(|_| StorageError::LockPoisoned)?;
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
    }

    /// Record or update the last alert send timestamp for `(rule_key, channel)`.
    pub fn record_cooldown(
        &self,
        rule_key: &str,
        channel: &str,
        sent_at: i64,
    ) -> Result<(), StorageError> {
        let conn = self.conn.lock().map_err(|_| StorageError::LockPoisoned)?;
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

    /// Persist an alert delivery attempt to `alert_history`.
    pub fn insert_alert_history(&self, record: &AlertRecord) -> Result<i64, StorageError> {
        let details_json = serde_json::to_string(&record.details)?;
        let conn = self.conn.lock().map_err(|_| StorageError::LockPoisoned)?;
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

    /// Fetch the most recent alert records ordered newest-first.
    pub fn recent_alerts(&self, limit: usize) -> Result<Vec<AlertRecord>, StorageError> {
        let conn = self.conn.lock().map_err(|_| StorageError::LockPoisoned)?;
        let mut stmt = conn.prepare(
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

        let mut records = Vec::new();
        for row in rows {
            let (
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
            ) = row?;
            let details = serde_json::from_str(&details_json).unwrap_or(serde_json::Value::Null);
            records.push(AlertRecord {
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
            });
        }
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
        let mut conn = self.conn.lock().map_err(|_| StorageError::LockPoisoned)?;
        let tx = conn.transaction()?;
        let mut newly_discovered = Vec::new();

        for finding in findings {
            let existing: Option<i64> = tx
                .query_row(
                    r#"
                    SELECT first_seen_at FROM cve_cache
                    WHERE cve_id = ?1 AND package_name = ?2 AND package_version = ?3 AND ecosystem = ?4
                    "#,
                    params![
                        finding.cve_id,
                        finding.package_name,
                        finding.package_version,
                        finding.ecosystem
                    ],
                    |r| r.get(0),
                )
                .optional()?;

            let raw_json = serde_json::to_string(finding)?;
            if let Some(first_seen) = existing {
                tx.execute(
                    r#"
                    UPDATE cve_cache
                    SET severity = ?1, in_kev = ?2, summary = ?3, last_seen_at = ?4, raw_json = ?5
                    WHERE cve_id = ?6 AND package_name = ?7 AND package_version = ?8 AND ecosystem = ?9
                    "#,
                    params![
                        finding.severity,
                        i32::from(finding.in_kev),
                        finding.summary,
                        now_secs,
                        raw_json,
                        finding.cve_id,
                        finding.package_name,
                        finding.package_version,
                        finding.ecosystem,
                    ],
                )?;
                let _ = first_seen;
            } else {
                let mut inserted = finding.clone();
                inserted.first_seen_at = now_secs;
                inserted.last_seen_at = now_secs;
                let inserted_json = serde_json::to_string(&inserted)?;
                tx.execute(
                    r#"
                    INSERT INTO cve_cache (
                        cve_id, package_name, package_version, ecosystem,
                        severity, in_kev, summary, first_seen_at, last_seen_at, raw_json
                    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                    "#,
                    params![
                        inserted.cve_id,
                        inserted.package_name,
                        inserted.package_version,
                        inserted.ecosystem,
                        inserted.severity,
                        i32::from(inserted.in_kev),
                        inserted.summary,
                        inserted.first_seen_at,
                        inserted.last_seen_at,
                        inserted_json,
                    ],
                )?;
                newly_discovered.push(inserted);
            }
        }

        tx.commit()?;
        Ok(newly_discovered)
    }

    /// Query cached CVEs, optionally filtered by severity level and/or KEV membership.
    pub fn query_cve_findings(
        &self,
        severity_filter: Option<&str>,
        kev_only: bool,
    ) -> Result<Vec<CveFinding>, StorageError> {
        let conn = self.conn.lock().map_err(|_| StorageError::LockPoisoned)?;
        let mut stmt = conn.prepare(
            r#"
            SELECT
                cve_id, package_name, package_version, ecosystem,
                severity, in_kev, summary, first_seen_at, last_seen_at, raw_json
            FROM cve_cache
            ORDER BY in_kev DESC,
                CASE UPPER(severity)
                    WHEN 'CRITICAL' THEN 1
                    WHEN 'HIGH' THEN 2
                    WHEN 'MEDIUM' THEN 3
                    WHEN 'LOW' THEN 4
                    ELSE 5
                END ASC,
                last_seen_at DESC
            "#,
        )?;

        let sev_upper = severity_filter.map(|s| s.trim().to_ascii_uppercase());
        let rows = stmt.query_map([], |r| {
            let raw_json: String = r.get(9)?;
            let ai_watchlist_match = serde_json::from_str::<CveFinding>(&raw_json)
                .map(|f| f.ai_watchlist_match)
                .unwrap_or(false);
            Ok(CveFinding {
                cve_id: r.get(0)?,
                package_name: r.get(1)?,
                package_version: r.get(2)?,
                ecosystem: r.get(3)?,
                severity: r.get(4)?,
                in_kev: r.get::<_, i32>(5)? != 0,
                ai_watchlist_match,
                summary: r.get(6)?,
                first_seen_at: r.get(7)?,
                last_seen_at: r.get(8)?,
            })
        })?;

        let mut results = Vec::new();
        for row in rows {
            let item = row?;
            if kev_only && !item.in_kev {
                continue;
            }
            if let Some(ref target_sev) = sev_upper {
                if !target_sev.is_empty() && item.severity.to_ascii_uppercase() != *target_sev {
                    continue;
                }
            }
            results.push(item);
        }
        Ok(results)
    }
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
    fn enforces_alert_cooldowns_records_history_and_deduplicates_cves() {
        let storage = Storage::open_in_memory().expect("in-memory sqlite");

        // Cooldown behavior
        assert!(!storage
            .is_in_cooldown("metric:cpu", "webhook:ops-bot", 1000, 900)
            .unwrap());
        storage
            .record_cooldown("metric:cpu", "webhook:ops-bot", 1000)
            .unwrap();
        assert!(storage
            .is_in_cooldown("metric:cpu", "webhook:ops-bot", 1500, 900)
            .unwrap());
        assert!(!storage
            .is_in_cooldown("metric:cpu", "webhook:ops-bot", 1900, 900)
            .unwrap());
        assert!(!storage
            .is_in_cooldown("metric:cpu", "telegram", 1500, 900)
            .unwrap());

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

        // CVE cache upsert & filtering
        let cves = vec![
            CveFinding {
                cve_id: "CVE-2026-1111".to_string(),
                package_name: "php".to_string(),
                package_version: "8.3.1".to_string(),
                ecosystem: "Debian".to_string(),
                severity: "CRITICAL".to_string(),
                in_kev: true,
                ai_watchlist_match: false,
                summary: "Critical RCE".to_string(),
                first_seen_at: 0,
                last_seen_at: 0,
            },
            CveFinding {
                cve_id: "CVE-2026-2222".to_string(),
                package_name: "mcp-helper".to_string(),
                package_version: "0.2.0".to_string(),
                ecosystem: "npm".to_string(),
                severity: "HIGH".to_string(),
                in_kev: false,
                ai_watchlist_match: true,
                summary: "MCP issue".to_string(),
                first_seen_at: 0,
                last_seen_at: 0,
            },
        ];

        let first_new = storage.upsert_cve_findings(&cves, 2000).unwrap();
        assert_eq!(first_new.len(), 2);

        // Re-scanning same CVEs must return 0 newly discovered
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
}
