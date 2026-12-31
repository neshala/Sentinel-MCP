/// Initial SQLite schema for Sentinel-Monitor.
///
/// Includes metric & endpoint history, read-only DB checks, alert history & cooldowns,
/// CVE cache with KEV-first indexing, and EOL cache.
pub const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS schema_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

INSERT OR IGNORE INTO schema_meta (key, value) VALUES ('schema_version', '2');

CREATE TABLE IF NOT EXISTS system_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    recorded_at INTEGER NOT NULL,
    hostname TEXT NOT NULL,
    cpu_usage_percent REAL NOT NULL,
    load_avg_1m REAL NOT NULL,
    load_avg_5m REAL NOT NULL,
    load_avg_15m REAL NOT NULL,
    ram_used_bytes INTEGER NOT NULL,
    ram_total_bytes INTEGER NOT NULL,
    swap_used_bytes INTEGER NOT NULL,
    swap_total_bytes INTEGER NOT NULL,
    uptime_secs INTEGER NOT NULL,
    disks_json TEXT NOT NULL,
    top_cpu_processes_json TEXT NOT NULL,
    top_memory_processes_json TEXT NOT NULL,
    listening_ports_json TEXT NOT NULL,
    net_rx_bytes_per_sec REAL NOT NULL DEFAULT 0.0,
    net_tx_bytes_per_sec REAL NOT NULL DEFAULT 0.0,
    disk_read_bytes_per_sec REAL NOT NULL DEFAULT 0.0,
    disk_write_bytes_per_sec REAL NOT NULL DEFAULT 0.0,
    top_io_processes_json TEXT NOT NULL DEFAULT '[]'
);

CREATE INDEX IF NOT EXISTS idx_system_snapshots_recorded_at
    ON system_snapshots (recorded_at);

CREATE TABLE IF NOT EXISTS endpoint_checks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    recorded_at INTEGER NOT NULL,
    name TEXT NOT NULL,
    url TEXT NOT NULL,
    healthy INTEGER NOT NULL,
    status_code INTEGER,
    latency_ms INTEGER NOT NULL,
    error_message TEXT,
    tls_cert_days_remaining INTEGER
);

CREATE INDEX IF NOT EXISTS idx_endpoint_checks_recorded_at
    ON endpoint_checks (recorded_at);

CREATE INDEX IF NOT EXISTS idx_endpoint_checks_name_id_desc
    ON endpoint_checks (name, id DESC);

CREATE TABLE IF NOT EXISTS alert_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL,
    recorded_at INTEGER NOT NULL,
    rule_key TEXT NOT NULL,
    channel TEXT NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    summary TEXT NOT NULL,
    details_json TEXT NOT NULL,
    delivered INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_alert_history_recorded_at
    ON alert_history (recorded_at);

CREATE TABLE IF NOT EXISTS alert_cooldowns (
    rule_key TEXT NOT NULL,
    channel TEXT NOT NULL,
    last_sent_at INTEGER NOT NULL,
    PRIMARY KEY (rule_key, channel)
);

CREATE TABLE IF NOT EXISTS cve_cache (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    cve_id TEXT NOT NULL,
    package_name TEXT NOT NULL,
    package_version TEXT NOT NULL,
    fixed_version TEXT,
    ecosystem TEXT NOT NULL,
    severity TEXT NOT NULL,
    severity_rank INTEGER NOT NULL DEFAULT 5,
    in_kev INTEGER NOT NULL DEFAULT 0,
    ai_watchlist_match INTEGER NOT NULL DEFAULT 0,
    summary TEXT NOT NULL,
    published_at TEXT,
    first_seen_at INTEGER NOT NULL,
    last_seen_at INTEGER NOT NULL,
    raw_json TEXT NOT NULL,
    UNIQUE (cve_id, package_name, package_version, ecosystem)
);

CREATE TABLE IF NOT EXISTS database_checks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    recorded_at INTEGER NOT NULL,
    name TEXT NOT NULL,
    engine TEXT NOT NULL,
    healthy INTEGER NOT NULL,
    latency_ms INTEGER NOT NULL,
    raw_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_database_checks_recorded_at
    ON database_checks (recorded_at);

CREATE INDEX IF NOT EXISTS idx_database_checks_name_id_desc
    ON database_checks (name, id DESC);

CREATE TABLE IF NOT EXISTS eol_cache (
    product TEXT PRIMARY KEY,
    installed_version TEXT NOT NULL,
    status TEXT NOT NULL,
    checked_at INTEGER NOT NULL,
    raw_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS fleet_nodes (
    hostname TEXT PRIMARY KEY,
    last_seen_at INTEGER NOT NULL,
    tags_json TEXT NOT NULL,
    payload_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_fleet_nodes_last_seen
    ON fleet_nodes (last_seen_at DESC);

CREATE TABLE IF NOT EXISTS fleet_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at INTEGER NOT NULL,
    hostname TEXT NOT NULL,
    severity TEXT NOT NULL,
    category TEXT NOT NULL,
    title TEXT NOT NULL,
    summary TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_fleet_events_created_at
    ON fleet_events (created_at DESC, id DESC);

CREATE TABLE IF NOT EXISTS fleet_history (
    ts INTEGER PRIMARY KEY,
    nodes_online INTEGER NOT NULL,
    nodes_total INTEGER NOT NULL,
    avg_cpu REAL NOT NULL,
    avg_ram REAL NOT NULL,
    max_disk REAL NOT NULL,
    total_critical INTEGER NOT NULL,
    total_kev INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS fleet_node_history (
    hostname TEXT NOT NULL,
    ts INTEGER NOT NULL,
    cpu REAL NOT NULL,
    ram REAL NOT NULL,
    disk REAL NOT NULL,
    critical_cves INTEGER NOT NULL,
    kev_cves INTEGER NOT NULL,
    PRIMARY KEY (hostname, ts)
);

CREATE INDEX IF NOT EXISTS idx_fleet_node_history_ts
    ON fleet_node_history (ts);

CREATE TABLE IF NOT EXISTS fleet_seen_advisories (
    hostname TEXT NOT NULL,
    advisory_key TEXT NOT NULL,
    first_seen_at INTEGER NOT NULL,
    PRIMARY KEY (hostname, advisory_key)
);

CREATE TABLE IF NOT EXISTS app_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS oauth_clients (
    client_id TEXT PRIMARY KEY,
    client_name TEXT NOT NULL,
    redirect_uris_json TEXT NOT NULL,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS oauth_tokens (
    token_hash TEXT PRIMARY KEY,
    token_type TEXT NOT NULL,
    client_id TEXT NOT NULL,
    scope TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_oauth_tokens_expires_at
    ON oauth_tokens (expires_at);
"#;
