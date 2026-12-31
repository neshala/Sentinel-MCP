use std::net::IpAddr;

use serde::{Deserialize, Serialize};

/// Full point-in-time snapshot collected from the host without root privileges.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SystemSnapshot {
    /// Unix timestamp in seconds (UTC).
    pub recorded_at: i64,
    pub hostname: String,
    pub cpu_usage_percent: f32,
    pub load_avg_1m: f64,
    pub load_avg_5m: f64,
    pub load_avg_15m: f64,
    pub ram_used_bytes: u64,
    pub ram_total_bytes: u64,
    pub swap_used_bytes: u64,
    pub swap_total_bytes: u64,
    pub uptime_secs: u64,
    pub disks: Vec<DiskMetric>,
    pub top_cpu_processes: Vec<ProcessInfo>,
    pub top_memory_processes: Vec<ProcessInfo>,
    pub listening_ports: Vec<ListeningPort>,
    #[serde(default)]
    pub net_rx_bytes_per_sec: f64,
    #[serde(default)]
    pub net_tx_bytes_per_sec: f64,
    #[serde(default)]
    pub disk_read_bytes_per_sec: f64,
    #[serde(default)]
    pub disk_write_bytes_per_sec: f64,
    #[serde(default)]
    pub top_io_processes: Vec<ProcessIoMetric>,
}

impl SystemSnapshot {
    /// RAM utilization percentage in the range `0.0..=100.0`.
    pub fn ram_usage_percent(&self) -> f64 {
        if self.ram_total_bytes == 0 {
            0.0
        } else {
            (self.ram_used_bytes as f64 / self.ram_total_bytes as f64) * 100.0
        }
    }
}

/// Usage metrics for a single mounted filesystem.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DiskMetric {
    pub name: String,
    pub mount_point: String,
    pub file_system: String,
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub used_bytes: u64,
    pub used_percent: f64,
    pub inodes_total: Option<u64>,
    pub inodes_free: Option<u64>,
}

/// Summary of an individual OS process visible to the current non-root user.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
    pub cpu_usage_percent: f32,
    pub memory_bytes: u64,
}

/// Per-process disk I/O throughput and cumulative totals read from `/proc/<pid>/io`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProcessIoMetric {
    pub pid: u32,
    pub name: String,
    pub read_bytes_per_sec: f64,
    pub write_bytes_per_sec: f64,
    pub total_read_bytes: u64,
    pub total_write_bytes: u64,
}

/// Transport protocol for a socket entry parsed from `/proc/net/*`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "lowercase")]
pub enum SocketProtocol {
    Tcp,
    Tcp6,
    Udp,
    Udp6,
}

impl SocketProtocol {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Tcp6 => "tcp6",
            Self::Udp => "udp",
            Self::Udp6 => "udp6",
        }
    }
}

/// A listening (or bound) network socket parsed from `/proc/net/{tcp,tcp6,udp,udp6}`.
///
/// Process attribution (`pid`, `process_name`) is populated on a best-effort basis
/// for processes owned by the current unprivileged user and remains `None` when
/// `/proc/<pid>/fd` is not readable.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ListeningPort {
    pub protocol: SocketProtocol,
    pub local_addr: IpAddr,
    pub local_port: u16,
    pub state: String,
    pub uid: u32,
    pub inode: u64,
    pub pid: Option<u32>,
    pub process_name: Option<String>,
}

/// Outcome of a single HTTP/HTTPS or TCP health check against a configured endpoint.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EndpointCheckResult {
    pub name: String,
    pub url: String,
    pub healthy: bool,
    pub status_code: Option<u16>,
    pub latency_ms: u64,
    pub error_message: Option<String>,
    /// Days remaining until the TLS leaf certificate expires (populated for `https://` endpoints).
    #[serde(default)]
    pub tls_cert_days_remaining: Option<i64>,
}

/// High-level alert category matching the webhook JSON schema.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum AlertCategory {
    Metric,
    Endpoint,
    Log,
    Cve,
}

impl AlertCategory {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Metric => "metric",
            Self::Endpoint => "endpoint",
            Self::Log => "log",
            Self::Cve => "cve",
        }
    }
}

/// Standardized JSON payload sent to webhook targets (and summarized for Telegram).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AlertPayload {
    pub event_id: String,
    pub timestamp: String,
    pub server: String,
    pub category: AlertCategory,
    pub severity: crate::config::AlertSeverity,
    pub title: String,
    pub summary: String,
    pub details: serde_json::Value,
}

/// Persisted alert delivery record stored in SQLite `alert_history`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AlertRecord {
    pub event_id: String,
    pub recorded_at: i64,
    pub rule_key: String,
    pub channel: String,
    pub category: String,
    pub severity: String,
    pub title: String,
    pub summary: String,
    pub details: serde_json::Value,
    pub delivered: bool,
}

/// Local software package or runtime discovered without root privileges.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct InventoryPackage {
    pub name: String,
    pub version: String,
    /// OSV ecosystem name (e.g., `Debian`, `Ubuntu`, `crates.io`, `npm`, `Packagist`, `Runtime`).
    pub ecosystem: String,
    /// Where this item was discovered (e.g., `/var/lib/dpkg/status`, `Cargo.lock`, `php -v`).
    pub source: String,
}

/// Vulnerability record cached in SQLite `cve_cache`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CveFinding {
    pub cve_id: String,
    pub package_name: String,
    pub package_version: String,
    #[serde(default)]
    pub fixed_version: Option<String>,
    pub ecosystem: String,
    /// Normalized severity: `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, or `UNKNOWN`.
    pub severity: String,
    pub in_kev: bool,
    pub ai_watchlist_match: bool,
    pub summary: String,
    /// Optional upstream publication date (`YYYY-MM-DD`, from NVD 2.0 or OSV.dev).
    #[serde(default)]
    pub published_at: Option<String>,
    pub first_seen_at: i64,
    pub last_seen_at: i64,
}

/// Lifecycle / patch freshness status for an installed OS or runtime component.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EolStatus {
    Eol,
    EolSoon,
    Outdated,
    Current,
    Unknown,
}

impl EolStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Eol => "EOL",
            Self::EolSoon => "EOL_SOON",
            Self::Outdated => "OUTDATED",
            Self::Current => "CURRENT",
            Self::Unknown => "UNKNOWN",
        }
    }

    pub fn is_issue(&self) -> bool {
        matches!(self, Self::Eol | Self::EolSoon | Self::Outdated)
    }
}

/// Result of checking a local OS distro or runtime version against endoflife.date.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EolCheckResult {
    pub product: String,
    pub installed_version: String,
    pub cycle: Option<String>,
    pub latest_in_cycle: Option<String>,
    pub latest_overall: Option<String>,
    pub eol_date: Option<String>,
    pub days_until_eol: Option<i64>,
    pub status: EolStatus,
    pub summary: String,
    pub checked_at: i64,
}

/// Result of a single strictly read-only custom numeric SQL threshold check.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DatabaseCustomCheckResult {
    pub name: String,
    pub value: Option<f64>,
    /// One of "ok", "warning", "critical", "error".
    pub status: String,
    pub error_message: Option<String>,
}

/// Point-in-time read-only health report for a configured database instance.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DatabaseCheckResult {
    pub name: String,
    pub engine: String,
    pub healthy: bool,
    pub latency_ms: u64,
    pub server_version: Option<String>,
    pub database_name: Option<String>,
    pub uptime_secs: Option<u64>,
    pub threads_connected: Option<u64>,
    pub max_connections: Option<u64>,
    pub connection_usage_percent: Option<f64>,
    pub threads_running: Option<u64>,
    pub slow_queries: Option<u64>,
    pub aborted_connects: Option<u64>,
    pub database_size_bytes: Option<u64>,
    pub custom_checks: Vec<DatabaseCustomCheckResult>,
    pub error_message: Option<String>,
}

/// Compact node telemetry & security report pushed by an agent to a central `sentinel-monitor hub`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FleetNodeReport {
    pub hostname: String,
    #[serde(default)]
    pub tags: Vec<String>,
    pub sentinel_version: String,
    pub reported_at: i64,
    pub uptime_secs: u64,
    pub cpu_usage_percent: f32,
    pub load_avg_1m: f64,
    pub ram_used_bytes: u64,
    pub ram_total_bytes: u64,
    pub disk_max_used_percent: f64,
    #[serde(default)]
    pub net_rx_bytes_per_sec: f64,
    #[serde(default)]
    pub net_tx_bytes_per_sec: f64,
    #[serde(default)]
    pub disk_read_bytes_per_sec: f64,
    #[serde(default)]
    pub disk_write_bytes_per_sec: f64,
    pub listening_ports_count: usize,
    pub endpoints_total: usize,
    pub endpoints_unhealthy: usize,
    pub databases_total: usize,
    pub databases_unhealthy: usize,
    pub critical_cves: usize,
    pub high_cves: usize,
    pub medium_cves: usize,
    pub low_cves: usize,
    pub kev_cves: usize,
    pub eol_issues: usize,
    #[serde(default)]
    pub top_cves: Vec<CveFinding>,
    #[serde(default)]
    pub eol_findings: Vec<EolCheckResult>,
    #[serde(default)]
    pub endpoints: Vec<EndpointCheckResult>,
    #[serde(default)]
    pub databases: Vec<DatabaseCheckResult>,
    #[serde(default)]
    pub listening_ports: Vec<ListeningPort>,
    #[serde(default)]
    pub top_io_processes: Vec<ProcessIoMetric>,
    /// When true, `top_cves` and `eol_findings` were omitted from this heartbeat because they
    /// are unchanged since the previous push; the Hub preserves the previously stored lists.
    #[serde(default)]
    pub security_unchanged: bool,
    /// True once at least one CVE/EOL security scan has finished on this server.
    #[serde(default = "default_true_compat")]
    pub security_scan_completed: bool,
    /// Non-empty when the agent could not reach external CVE/EOL feeds (e.g. air-gapped / no DNS).
    /// UI never shows false-zero CVEs while this is set; Hub auto-scans using `offline_inventory`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scan_error: Option<String>,
    /// Indicates where the latest CVE/EOL results came from (e.g. `"hub"` for Hub-scanned offline nodes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scan_source: Option<String>,
    /// Unix timestamp of the most recent completed security scan (CVE/EOL) for this node.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_security_scan_at: Option<i64>,
    /// Configured security scan cadence in hours (used by Hub UI to flag overdue/delayed scans).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scan_interval_hours: Option<u64>,
    /// Compact software inventory forwarded ONLY when `scan_error` is set so the Hub can scan
    /// this air-gapped node on its behalf. Cleared before persisting in Hub SQLite.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub offline_inventory: Vec<InventoryPackage>,
    /// OS `(product, installed_version)` forwarded ONLY when `scan_error` is set for Hub-side EOL checks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offline_os_target: Option<(String, String)>,
}

fn default_true_compat() -> bool {
    true
}

/// Lightweight fleet node counter summary fetched without deserializing full CVE/EOL JSON payloads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FleetNodeSummary {
    pub hostname: String,
    pub reported_at: i64,
    pub endpoints_unhealthy: usize,
    pub databases_unhealthy: usize,
    pub critical_cves: usize,
    pub high_cves: usize,
    pub kev_cves: usize,
    pub eol_issues: usize,
}

/// Persisted fleet-level change or alert event generated on a central Hub (e.g. new KEV/CVE/EOL/outage).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FleetAlertEvent {
    pub id: i64,
    pub created_at: i64,
    pub hostname: String,
    /// One of `"critical"`, `"high"`, `"warning"`, `"info"`.
    pub severity: String,
    /// One of `"kev"`, `"cve"`, `"eol"`, `"endpoint"`, `"database"`, `"node"`.
    pub category: String,
    pub title: String,
    pub summary: String,
}

impl FleetNodeReport {
    pub fn ram_usage_percent(&self) -> f64 {
        if self.ram_total_bytes == 0 {
            0.0
        } else {
            (self.ram_used_bytes as f64 / self.ram_total_bytes as f64) * 100.0
        }
    }
}

/// Format a byte count concisely (e.g. `"0 B"`, `"42.1 MB"`, `"3.4 GB"`).
pub fn format_bytes_compact(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    const TIB: f64 = 1024.0 * 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= TIB {
        format!("{:.1} TB", b / TIB)
    } else if b >= GIB {
        format!("{:.1} GB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

/// Format a byte-per-second throughput rate concisely (e.g. `"0 B/s"`, `"12.4 KB/s"`, `"3.2 MB/s"`).
pub fn format_rate_bytes_per_sec(bps: f64) -> String {
    if !bps.is_finite() || bps <= 0.5 {
        return "0 B/s".to_string();
    }
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    if bps >= GIB {
        format!("{:.1} GB/s", bps / GIB)
    } else if bps >= MIB {
        format!("{:.1} MB/s", bps / MIB)
    } else if bps >= KIB {
        format!("{:.1} KB/s", bps / KIB)
    } else {
        format!("{:.0} B/s", bps)
    }
}

/// Format an uptime duration in seconds into a compact human-readable string
/// including years when uptime reaches 365 days or more (e.g. `3y 287d 22h 26m`).
pub fn format_uptime(secs: u64) -> String {
    const SECS_PER_MIN: u64 = 60;
    const SECS_PER_HOUR: u64 = 3_600;
    const SECS_PER_DAY: u64 = 86_400;
    const SECS_PER_YEAR: u64 = 365 * SECS_PER_DAY;

    let years = secs / SECS_PER_YEAR;
    let rem_after_years = secs % SECS_PER_YEAR;
    let days = rem_after_years / SECS_PER_DAY;
    let hours = (rem_after_years % SECS_PER_DAY) / SECS_PER_HOUR;
    let mins = (rem_after_years % SECS_PER_HOUR) / SECS_PER_MIN;

    if years > 0 {
        format!("{years}y {days}d {hours}h {mins}m")
    } else if days > 0 {
        format!("{days}d {hours}h {mins}m")
    } else if hours > 0 {
        format!("{hours}h {mins}m")
    } else {
        format!("{mins}m")
    }
}

/// Format a used/total byte pair using a consistent binary unit (`MiB`, `GiB`, or `TiB`)
/// chosen from the total capacity (e.g. `58.5 / 503.5 GiB`).
pub fn format_memory_pair(used_bytes: u64, total_bytes: u64) -> String {
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    const TIB: f64 = 1024.0 * 1024.0 * 1024.0 * 1024.0;

    let max_bytes = total_bytes.max(used_bytes) as f64;
    if max_bytes >= TIB {
        format!(
            "{:.2} / {:.2} TiB",
            used_bytes as f64 / TIB,
            total_bytes as f64 / TIB
        )
    } else if max_bytes >= GIB {
        format!(
            "{:.1} / {:.1} GiB",
            used_bytes as f64 / GIB,
            total_bytes as f64 / GIB
        )
    } else {
        format!(
            "{:.0} / {:.0} MiB",
            used_bytes as f64 / MIB,
            total_bytes as f64 / MIB
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_uptime_with_years_days_hours_minutes() {
        assert_eq!(format_uptime(45 * 60), "45m");
        assert_eq!(format_uptime(2 * 3600 + 15 * 60), "2h 15m");
        assert_eq!(format_uptime(12 * 86_400 + 4 * 3600 + 5 * 60), "12d 4h 5m");
        // 1382d 22h 26m == 3y 287d 22h 26m
        let secs = 1382 * 86_400 + 22 * 3600 + 26 * 60;
        assert_eq!(format_uptime(secs), "3y 287d 22h 26m");
    }

    #[test]
    fn formats_memory_pairs_in_mib_gib_and_tib() {
        let mib = 1024 * 1024;
        let gib = 1024 * mib;
        let tib = 1024 * gib;

        assert_eq!(format_memory_pair(256 * mib, 512 * mib), "256 / 512 MiB");
        assert_eq!(
            format_memory_pair(59_949 * mib, 515_581 * mib),
            "58.5 / 503.5 GiB"
        );
        assert_eq!(format_memory_pair(512 * gib, 2 * tib), "0.50 / 2.00 TiB");
    }
}
