use std::collections::HashMap;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use tokio::process::Command;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::timeout;

use crate::config::{
    validate_readonly_sql, DatabaseConfig, DatabaseEngine, DatabaseQueryCheckConfig,
};
use crate::logs::redact_text;
use crate::models::{DatabaseCheckResult, DatabaseCustomCheckResult};

const MAX_CONCURRENT_CUSTOM_CHECKS: usize = 4;

static MARIADB_BIN: OnceLock<Option<&'static str>> = OnceLock::new();
static MYSQL_BIN: OnceLock<Option<&'static str>> = OnceLock::new();

fn resolve_mysql_binary(engine: DatabaseEngine) -> Option<&'static str> {
    let cell = match engine {
        DatabaseEngine::Mariadb => &MARIADB_BIN,
        DatabaseEngine::Mysql => &MYSQL_BIN,
        DatabaseEngine::Postgres => return Some("psql"),
    };
    *cell.get_or_init(|| {
        let candidates = match engine {
            DatabaseEngine::Mariadb => ["mariadb", "mysql"],
            DatabaseEngine::Mysql => ["mysql", "mariadb"],
            DatabaseEngine::Postgres => ["psql", "psql"],
        };
        candidates.into_iter().find(|bin| binary_in_path(bin))
    })
}

fn binary_in_path(bin: &str) -> bool {
    let Some(path_env) = std::env::var_os("PATH") else {
        return false;
    };
    for dir in std::env::split_paths(&path_env) {
        let candidate = dir.join(bin);
        if candidate.is_file() {
            return true;
        }
    }
    false
}

/// Strictly read-only, non-root database health collector supporting MariaDB, MySQL, and PostgreSQL.
///
/// Uses local client binaries (`mariadb`/`mysql`/`psql`) executed directly without a shell,
/// honoring user option files like `~/.my.cnf` or env-var credentials without exposing passwords
/// in process arguments or logs.
#[derive(Clone, Default)]
pub struct DatabaseChecker;

impl DatabaseChecker {
    pub fn new() -> Self {
        Self
    }

    pub async fn check_all(&self, configs: &[DatabaseConfig]) -> Vec<DatabaseCheckResult> {
        if configs.is_empty() {
            return Vec::new();
        }

        let mut join_set = JoinSet::new();
        for (idx, cfg) in configs.iter().cloned().enumerate() {
            join_set.spawn(async move { (idx, check_one(&cfg).await) });
        }

        let mut indexed = Vec::with_capacity(configs.len());
        while let Some(res) = join_set.join_next().await {
            if let Ok(item) = res {
                indexed.push(item);
            }
        }
        indexed.sort_by_key(|(idx, _)| *idx);
        indexed.into_iter().map(|(_, r)| r).collect()
    }
}

pub async fn check_one(cfg: &DatabaseConfig) -> DatabaseCheckResult {
    match cfg.engine {
        DatabaseEngine::Mariadb | DatabaseEngine::Mysql => check_mysql_family(cfg).await,
        DatabaseEngine::Postgres => check_postgres(cfg).await,
    }
}

async fn check_mysql_family(cfg: &DatabaseConfig) -> DatabaseCheckResult {
    let start = Instant::now();
    let timeout_dur = Duration::from_secs(cfg.timeout_secs);

    // Combine version, active database, global status, max_connections, and database size
    // into a single batch invocation to avoid spawning multiple client subprocesses per tick.
    let size_clause = match cfg.database.as_deref() {
        Some(db_name)
            if !db_name.is_empty()
                && db_name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') =>
        {
            format!(
                "SELECT 'sentinel_db_size_bytes', COALESCE(SUM(data_length + index_length), 0) \
                 FROM information_schema.TABLES WHERE table_schema = '{db_name}';"
            )
        }
        None => "SELECT 'sentinel_db_size_bytes', COALESCE(SUM(data_length + index_length), 0) \
                 FROM information_schema.TABLES WHERE table_schema = DATABASE();"
            .to_string(),
        _ => String::new(),
    };

    let meta_sql = format!(
        "SELECT VERSION(), COALESCE(DATABASE(), ''); \
         SHOW GLOBAL STATUS WHERE Variable_name IN ('Threads_connected','Threads_running','Slow_queries','Uptime','Aborted_connects'); \
         SHOW VARIABLES LIKE 'max_connections'; \
         {size_clause}"
    );

    let raw = match run_mysql_query(cfg, &meta_sql, timeout_dur).await {
        Ok(out) => out,
        Err(err) => {
            return unhealthy_result(cfg, start.elapsed().as_millis() as u64, err);
        }
    };

    let latency_ms = start.elapsed().as_millis() as u64;
    let parsed = parse_mysql_metrics(&raw);

    let active_db = cfg
        .database
        .clone()
        .or(parsed.database_name.clone())
        .filter(|s| !s.is_empty());

    let database_size_bytes = if active_db.is_some() {
        parsed.database_size_bytes
    } else {
        None
    };

    let connection_usage_percent = match (parsed.threads_connected, parsed.max_connections) {
        (Some(conn), Some(max)) if max > 0 => Some((conn as f64 / max as f64) * 100.0),
        _ => None,
    };

    let custom_checks = run_custom_checks_concurrent(cfg, timeout_dur, true).await;

    DatabaseCheckResult {
        name: cfg.name.clone(),
        engine: cfg.engine.as_str().to_string(),
        healthy: true,
        latency_ms,
        server_version: parsed.server_version,
        database_name: active_db,
        uptime_secs: parsed.uptime_secs,
        threads_connected: parsed.threads_connected,
        max_connections: parsed.max_connections,
        connection_usage_percent,
        threads_running: parsed.threads_running,
        slow_queries: parsed.slow_queries,
        aborted_connects: parsed.aborted_connects,
        database_size_bytes,
        custom_checks,
        error_message: None,
    }
}

async fn run_custom_checks_concurrent(
    cfg: &DatabaseConfig,
    timeout_dur: Duration,
    is_mysql: bool,
) -> Vec<DatabaseCustomCheckResult> {
    if cfg.checks.is_empty() {
        return Vec::new();
    }

    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CUSTOM_CHECKS));
    let mut join_set = JoinSet::new();

    for (idx, check) in cfg.checks.iter().cloned().enumerate() {
        let cfg = cfg.clone();
        let sem = sem.clone();
        join_set.spawn(async move {
            let _permit = sem.acquire_owned().await.ok();
            let result = if is_mysql {
                run_custom_mysql_check(&cfg, &check, timeout_dur).await
            } else {
                run_custom_psql_check(&cfg, &check, timeout_dur).await
            };
            (idx, result)
        });
    }

    let mut indexed = Vec::with_capacity(cfg.checks.len());
    while let Some(res) = join_set.join_next().await {
        if let Ok(item) = res {
            indexed.push(item);
        }
    }
    indexed.sort_by_key(|(idx, _)| *idx);
    indexed.into_iter().map(|(_, r)| r).collect()
}

async fn run_custom_psql_check(
    cfg: &DatabaseConfig,
    check: &DatabaseQueryCheckConfig,
    timeout_dur: Duration,
) -> DatabaseCustomCheckResult {
    if let Err(reason) = validate_readonly_sql(&check.query) {
        return DatabaseCustomCheckResult {
            name: check.name.clone(),
            value: None,
            status: "error".to_string(),
            error_message: Some(reason),
        };
    }

    match run_psql_query(cfg, &check.query, timeout_dur).await {
        Ok(out) => evaluate_scalar_check(check, &out),
        Err(err) => DatabaseCustomCheckResult {
            name: check.name.clone(),
            value: None,
            status: "error".to_string(),
            error_message: Some(redact_text(&err)),
        },
    }
}

async fn run_custom_mysql_check(
    cfg: &DatabaseConfig,
    check: &DatabaseQueryCheckConfig,
    timeout_dur: Duration,
) -> DatabaseCustomCheckResult {
    if let Err(reason) = validate_readonly_sql(&check.query) {
        return DatabaseCustomCheckResult {
            name: check.name.clone(),
            value: None,
            status: "error".to_string(),
            error_message: Some(reason),
        };
    }

    match run_mysql_query(cfg, &check.query, timeout_dur).await {
        Ok(out) => evaluate_scalar_check(check, &out),
        Err(err) => DatabaseCustomCheckResult {
            name: check.name.clone(),
            value: None,
            status: "error".to_string(),
            error_message: Some(redact_text(&err)),
        },
    }
}

async fn run_mysql_query(
    cfg: &DatabaseConfig,
    sql: &str,
    timeout_dur: Duration,
) -> Result<String, String> {
    let bin = resolve_mysql_binary(cfg.engine).ok_or_else(|| {
        "database client binary ('mariadb' or 'mysql') not found in PATH".to_string()
    })?;

    // Enforce a read-only transaction session at the database server layer.
    let readonly_sql = format!("SET SESSION TRANSACTION READ ONLY; {sql}");

    let mut cmd = Command::new(bin);
    cmd.kill_on_drop(true);
    if let Some(ref defaults_file) = cfg.defaults_file {
        cmd.arg(format!("--defaults-file={}", defaults_file.display()));
    }
    cmd.args(["--batch", "--raw", "--skip-column-names"]);
    cmd.arg(format!("--connect-timeout={}", cfg.timeout_secs.max(1)));

    if let Some(ref host) = cfg.host {
        cmd.args(["--host", host]);
    }
    if let Some(port) = cfg.port {
        cmd.args(["--port", &port.to_string()]);
    }
    if let Some(ref user) = cfg.user {
        cmd.args(["--user", user]);
    }
    if let Some(ref db) = cfg.database {
        cmd.args(["--database", db]);
    }
    if let Some(ref env_var) = cfg.password_env {
        if let Ok(secret) = std::env::var(env_var) {
            cmd.env("MYSQL_PWD", secret);
        }
    }
    cmd.args(["--execute", &readonly_sql]);

    match timeout(timeout_dur, cmd.output()).await {
        Ok(Ok(output)) if output.status.success() => {
            Ok(String::from_utf8_lossy(&output.stdout).into_owned())
        }
        Ok(Ok(output)) => {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            Err(redact_text(&if stderr.is_empty() {
                format!("{bin} exited with status {}", output.status)
            } else {
                stderr
            }))
        }
        Ok(Err(io_err)) => Err(redact_text(&io_err.to_string())),
        Err(_) => Err(format!(
            "database query timed out after {}s",
            cfg.timeout_secs
        )),
    }
}

async fn check_postgres(cfg: &DatabaseConfig) -> DatabaseCheckResult {
    let start = Instant::now();
    let timeout_dur = Duration::from_secs(cfg.timeout_secs);

    let meta_sql = "SELECT version(), current_database(), \
        (SELECT count(*) FROM pg_stat_activity), \
        (SELECT setting::bigint FROM pg_settings WHERE name = 'max_connections'), \
        (SELECT count(*) FROM pg_stat_activity WHERE state = 'active'), \
        EXTRACT(EPOCH FROM (now() - pg_postmaster_start_time()))::bigint, \
        pg_database_size(current_database())";

    let raw = match run_psql_query(cfg, meta_sql, timeout_dur).await {
        Ok(out) => out,
        Err(err) => return unhealthy_result(cfg, start.elapsed().as_millis() as u64, err),
    };

    let latency_ms = start.elapsed().as_millis() as u64;
    let cols: Vec<&str> = raw.trim().split('\t').collect();
    let server_version = cols
        .first()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let database_name = cols
        .get(1)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let threads_connected = cols.get(2).and_then(|s| s.trim().parse::<u64>().ok());
    let max_connections = cols.get(3).and_then(|s| s.trim().parse::<u64>().ok());
    let threads_running = cols.get(4).and_then(|s| s.trim().parse::<u64>().ok());
    let uptime_secs = cols.get(5).and_then(|s| s.trim().parse::<u64>().ok());
    let database_size_bytes = cols.get(6).and_then(|s| s.trim().parse::<u64>().ok());

    let connection_usage_percent = match (threads_connected, max_connections) {
        (Some(conn), Some(max)) if max > 0 => Some((conn as f64 / max as f64) * 100.0),
        _ => None,
    };

    let custom_checks = run_custom_checks_concurrent(cfg, timeout_dur, false).await;

    DatabaseCheckResult {
        name: cfg.name.clone(),
        engine: cfg.engine.as_str().to_string(),
        healthy: true,
        latency_ms,
        server_version,
        database_name,
        uptime_secs,
        threads_connected,
        max_connections,
        connection_usage_percent,
        threads_running,
        slow_queries: None,
        aborted_connects: None,
        database_size_bytes,
        custom_checks,
        error_message: None,
    }
}

async fn run_psql_query(
    cfg: &DatabaseConfig,
    sql: &str,
    timeout_dur: Duration,
) -> Result<String, String> {
    let mut cmd = Command::new("psql");
    cmd.args(["-X", "-A", "-t", "-F", "\t", "-v", "ON_ERROR_STOP=1"]);
    if let Some(ref host) = cfg.host {
        cmd.args(["-h", host]);
    }
    if let Some(port) = cfg.port {
        cmd.args(["-p", &port.to_string()]);
    }
    if let Some(ref user) = cfg.user {
        cmd.args(["-U", user]);
    }
    if let Some(ref db) = cfg.database {
        cmd.args(["-d", db]);
    }
    if let Some(ref defaults_file) = cfg.defaults_file {
        cmd.env("PGPASSFILE", defaults_file);
    }
    if let Some(ref env_var) = cfg.password_env {
        if let Ok(secret) = std::env::var(env_var) {
            cmd.env("PGPASSWORD", secret);
        }
    }
    cmd.env("PGCONNECT_TIMEOUT", cfg.timeout_secs.max(1).to_string());
    cmd.kill_on_drop(true);
    // Enforce read-only transactions on the PostgreSQL server session.
    cmd.env("PGOPTIONS", "-c default_transaction_read_only=on");
    cmd.args(["-c", sql]);

    match timeout(timeout_dur, cmd.output()).await {
        Ok(Ok(output)) if output.status.success() => {
            Ok(String::from_utf8_lossy(&output.stdout).into_owned())
        }
        Ok(Ok(output)) => {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            Err(redact_text(&if stderr.is_empty() {
                format!("psql exited with status {}", output.status)
            } else {
                stderr
            }))
        }
        Ok(Err(io_err)) => Err(redact_text(&io_err.to_string())),
        Err(_) => Err(format!("psql query timed out after {}s", cfg.timeout_secs)),
    }
}

fn unhealthy_result(cfg: &DatabaseConfig, latency_ms: u64, err: String) -> DatabaseCheckResult {
    DatabaseCheckResult {
        name: cfg.name.clone(),
        engine: cfg.engine.as_str().to_string(),
        healthy: false,
        latency_ms,
        server_version: None,
        database_name: cfg.database.clone(),
        uptime_secs: None,
        threads_connected: None,
        max_connections: None,
        connection_usage_percent: None,
        threads_running: None,
        slow_queries: None,
        aborted_connects: None,
        database_size_bytes: None,
        custom_checks: Vec::new(),
        error_message: Some(redact_text(&err)),
    }
}

#[derive(Default)]
pub struct ParsedMysqlMetrics {
    server_version: Option<String>,
    database_name: Option<String>,
    uptime_secs: Option<u64>,
    threads_connected: Option<u64>,
    max_connections: Option<u64>,
    threads_running: Option<u64>,
    slow_queries: Option<u64>,
    aborted_connects: Option<u64>,
    database_size_bytes: Option<u64>,
}

/// Parse batch tab-separated output from MariaDB/MySQL status & version queries.
pub fn parse_mysql_metrics(raw: &str) -> ParsedMysqlMetrics {
    let mut parsed = ParsedMysqlMetrics::default();
    let mut kv = HashMap::new();

    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if idx == 0 {
            if let Some((ver, db)) = trimmed.split_once('\t') {
                parsed.server_version = Some(ver.trim().to_string());
                let db = db.trim();
                if !db.is_empty() {
                    parsed.database_name = Some(db.to_string());
                }
            } else {
                parsed.server_version = Some(trimmed.to_string());
            }
            continue;
        }
        if let Some((key, val)) = trimmed.split_once('\t') {
            kv.insert(key.trim().to_ascii_lowercase(), val.trim().to_string());
        }
    }

    parsed.uptime_secs = kv.get("uptime").and_then(|v| v.parse().ok());
    parsed.threads_connected = kv.get("threads_connected").and_then(|v| v.parse().ok());
    parsed.max_connections = kv.get("max_connections").and_then(|v| v.parse().ok());
    parsed.threads_running = kv.get("threads_running").and_then(|v| v.parse().ok());
    parsed.slow_queries = kv.get("slow_queries").and_then(|v| v.parse().ok());
    parsed.aborted_connects = kv.get("aborted_connects").and_then(|v| v.parse().ok());
    parsed.database_size_bytes = kv
        .get("sentinel_db_size_bytes")
        .and_then(|v| v.parse().ok());
    parsed
}

pub fn evaluate_scalar_check(
    check: &DatabaseQueryCheckConfig,
    raw_output: &str,
) -> DatabaseCustomCheckResult {
    let first_token = raw_output
        .lines()
        .find(|l| !l.trim().is_empty())
        .and_then(|l| l.split('\t').next())
        .map(str::trim);

    let Some(val) = first_token.and_then(|t| t.parse::<f64>().ok()) else {
        return DatabaseCustomCheckResult {
            name: check.name.clone(),
            value: None,
            status: "error".to_string(),
            error_message: Some("query did not return a numeric scalar value".to_string()),
        };
    };

    let status = if check.critical_above.map(|c| val > c).unwrap_or(false) {
        "critical"
    } else if check.warn_above.map(|w| val > w).unwrap_or(false) {
        "warning"
    } else {
        "ok"
    };

    DatabaseCustomCheckResult {
        name: check.name.clone(),
        value: Some(val),
        status: status.to_string(),
        error_message: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_mariadb_batch_metrics_cleanly() {
        let sample = "12.3.4-MariaDB\tapp_db\n\
Aborted_connects\t19\n\
Slow_queries\t2\n\
Threads_connected\t12\n\
Threads_running\t3\n\
Uptime\t1974775\n\
max_connections\t151\n\
sentinel_db_size_bytes\t1048576\n";

        let m = parse_mysql_metrics(sample);
        assert_eq!(m.server_version.as_deref(), Some("12.3.4-MariaDB"));
        assert_eq!(m.database_name.as_deref(), Some("app_db"));
        assert_eq!(m.threads_connected, Some(12));
        assert_eq!(m.max_connections, Some(151));
        assert_eq!(m.threads_running, Some(3));
        assert_eq!(m.slow_queries, Some(2));
        assert_eq!(m.aborted_connects, Some(19));
        assert_eq!(m.uptime_secs, Some(1974775));
        assert_eq!(m.database_size_bytes, Some(1_048_576));
    }

    #[test]
    fn evaluates_scalar_threshold_checks_and_blocks_mutating_sql() {
        let check = DatabaseQueryCheckConfig {
            name: "failed-jobs".to_string(),
            query: "SELECT COUNT(*) FROM failed_jobs".to_string(),
            warn_above: Some(5.0),
            critical_above: Some(20.0),
        };

        assert_eq!(evaluate_scalar_check(&check, "0\n").status, "ok");
        assert_eq!(evaluate_scalar_check(&check, "12\n").status, "warning");
        assert_eq!(evaluate_scalar_check(&check, "42\n").status, "critical");

        // SQL safety checks
        assert!(validate_readonly_sql("SELECT COUNT(*) FROM orders WHERE status = 'open'").is_ok());
        assert!(validate_readonly_sql("DELETE FROM orders").is_err());
        assert!(validate_readonly_sql("SELECT 1; DROP TABLE orders").is_err());
        assert!(validate_readonly_sql("SELECT 1 INTO OUTFILE '/tmp/x'").is_err());
        assert!(validate_readonly_sql("SELECT 1 -- comment").is_err());
        assert!(validate_readonly_sql("SELECT 1 # mysql comment").is_err());
        assert!(validate_readonly_sql("SELECT pg_read_file('/etc/passwd')").is_err());
        assert!(validate_readonly_sql("SELECT pg_terminate_backend(123)").is_err());
        assert!(validate_readonly_sql("SELECT SLEEP(10)").is_err());
        assert!(validate_readonly_sql("SELECT dblink_exec('conn', 'DROP TABLE t')").is_err());
    }
}
