pub mod hub;

use std::time::Duration;

use chrono::Utc;
use reqwest::Client;

use crate::alerts::channels::compute_hmac_signature;
use crate::config::{Config, FleetConfig};
use crate::models::{
    CveFinding, DatabaseCheckResult, EndpointCheckResult, EolCheckResult, FleetNodeReport,
    SystemSnapshot,
};

const MAX_FLEET_CVES_PER_NODE: usize = 500;

/// Build a compact `FleetNodeReport` suitable for pushing to a central `sentinel-monitor hub`.
pub fn build_node_report(
    config: &Config,
    snapshot: &SystemSnapshot,
    endpoints: &[EndpointCheckResult],
    databases: &[DatabaseCheckResult],
    cves: &[CveFinding],
    eol_findings: &[EolCheckResult],
) -> FleetNodeReport {
    build_node_report_with_scan_state(
        config,
        snapshot,
        endpoints,
        databases,
        cves,
        eol_findings,
        true,
    )
}

/// Build a compact `FleetNodeReport` with explicit `security_scan_completed` flag.
pub fn build_node_report_with_scan_state(
    config: &Config,
    snapshot: &SystemSnapshot,
    endpoints: &[EndpointCheckResult],
    databases: &[DatabaseCheckResult],
    cves: &[CveFinding],
    eol_findings: &[EolCheckResult],
    security_scan_completed: bool,
) -> FleetNodeReport {
    let mut critical_cves = 0;
    let mut high_cves = 0;
    let mut medium_cves = 0;
    let mut low_cves = 0;
    let mut kev_cves = 0;

    for f in cves {
        if f.in_kev {
            kev_cves += 1;
        }
        match f.severity.to_ascii_uppercase().as_str() {
            "CRITICAL" => critical_cves += 1,
            "HIGH" => high_cves += 1,
            "MEDIUM" => medium_cves += 1,
            "LOW" => low_cves += 1,
            _ => {}
        }
    }

    let disk_max_used_percent = snapshot
        .disks
        .iter()
        .map(|d| d.used_percent)
        .fold(0.0_f64, f64::max);

    let last_security_scan_at = cves
        .iter()
        .map(|c| c.last_seen_at)
        .chain(eol_findings.iter().map(|e| e.checked_at))
        .max()
        .filter(|&ts| ts > 0);

    FleetNodeReport {
        hostname: config.effective_hostname(),
        tags: config.server.tags.clone(),
        sentinel_version: env!("CARGO_PKG_VERSION").to_string(),
        reported_at: Utc::now().timestamp(),
        uptime_secs: snapshot.uptime_secs,
        cpu_usage_percent: snapshot.cpu_usage_percent,
        load_avg_1m: snapshot.load_avg_1m,
        ram_used_bytes: snapshot.ram_used_bytes,
        ram_total_bytes: snapshot.ram_total_bytes,
        disk_max_used_percent,
        net_rx_bytes_per_sec: snapshot.net_rx_bytes_per_sec,
        net_tx_bytes_per_sec: snapshot.net_tx_bytes_per_sec,
        disk_read_bytes_per_sec: snapshot.disk_read_bytes_per_sec,
        disk_write_bytes_per_sec: snapshot.disk_write_bytes_per_sec,
        listening_ports_count: snapshot.listening_ports.len(),
        endpoints_total: endpoints.len(),
        endpoints_unhealthy: endpoints.iter().filter(|e| !e.healthy).count(),
        databases_total: databases.len(),
        databases_unhealthy: databases.iter().filter(|d| !d.healthy).count(),
        critical_cves,
        high_cves,
        medium_cves,
        low_cves,
        kev_cves,
        eol_issues: eol_findings.iter().filter(|e| e.status.is_issue()).count(),
        top_cves: cves.iter().take(MAX_FLEET_CVES_PER_NODE).cloned().collect(),
        eol_findings: eol_findings.to_vec(),
        endpoints: endpoints.to_vec(),
        databases: databases.to_vec(),
        listening_ports: snapshot.listening_ports.iter().take(100).cloned().collect(),
        top_io_processes: snapshot.top_io_processes.iter().take(10).cloned().collect(),
        security_unchanged: false,
        security_scan_completed,
        scan_error: None,
        scan_source: None,
        last_security_scan_at,
        scan_interval_hours: Some(config.security.scan_interval_hours.max(1)),
        offline_inventory: Vec::new(),
        offline_os_target: None,
    }
}

/// Compute a lightweight deterministic fingerprint of the CVE + EOL security lists so agents
/// can omit unchanged security payloads on 60s metric heartbeats.
pub fn compute_security_fingerprint(cves: &[CveFinding], eol_findings: &[EolCheckResult]) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    cves.len().hash(&mut hasher);
    for c in cves.iter().take(MAX_FLEET_CVES_PER_NODE) {
        c.cve_id.hash(&mut hasher);
        c.package_name.hash(&mut hasher);
        c.package_version.hash(&mut hasher);
        c.severity.hash(&mut hasher);
        c.in_kev.hash(&mut hasher);
    }
    eol_findings.len().hash(&mut hasher);
    for e in eol_findings {
        e.product.hash(&mut hasher);
        e.installed_version.hash(&mut hasher);
        e.status.as_str().hash(&mut hasher);
        e.eol_date.hash(&mut hasher);
    }
    hasher.finish()
}

/// Build an HTTP client for pushing fleet reports with redirects disabled (`Policy::none()`)
/// so Bearer tokens and node telemetry can never be forwarded on 3xx redirects.
pub fn build_fleet_http_client() -> Result<Client, reqwest::Error> {
    Client::builder()
        .use_preconfigured_tls(crate::tls_client_config())
        .user_agent(concat!("sentinel-monitor/", env!("CARGO_PKG_VERSION")))
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
        .build()
}

/// Push a `FleetNodeReport` to a central Hub ingest endpoint over HTTP/HTTPS with Bearer auth,
/// optional HMAC-SHA256 body signature, zero redirects, and bounded retry on transient errors.
pub async fn push_node_report(
    client: &Client,
    cfg: &FleetConfig,
    report: &FleetNodeReport,
) -> Result<(), String> {
    let url = cfg
        .hub_url
        .as_deref()
        .filter(|u| !u.is_empty())
        .ok_or_else(|| "fleet.hub_url is not configured".to_string())?;
    let token = cfg
        .hub_token
        .as_deref()
        .filter(|t| !t.is_empty())
        .ok_or_else(|| "fleet.hub_token is not configured".to_string())?;

    let raw_body =
        serde_json::to_vec(report).map_err(|e| format!("failed to serialize fleet report: {e}"))?;
    let signature = cfg
        .hmac_secret
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(|secret| compute_hmac_signature(secret, &raw_body));

    let mut last_err = String::new();
    for attempt in 0..3 {
        let mut req = client
            .post(url)
            .timeout(Duration::from_secs(10))
            .header("Authorization", format!("Bearer {token}"))
            .header("Content-Type", "application/json")
            .body(raw_body.clone());

        if let Some(ref sig) = signature {
            req = req.header("X-Sentinel-Signature-256", sig.as_str());
        }

        match req.send().await {
            Ok(resp) if resp.status().is_success() => return Ok(()),
            Ok(resp) if resp.status().is_server_error() || resp.status().as_u16() == 429 => {
                last_err = format!("hub returned HTTP {}", resp.status().as_u16());
            }
            Ok(resp) => {
                return Err(format!(
                    "hub rejected report with HTTP {}",
                    resp.status().as_u16()
                ));
            }
            Err(err) => {
                last_err = err.without_url().to_string();
            }
        }

        if attempt < 2 {
            tokio::time::sleep(Duration::from_millis(300 * (attempt + 1))).await;
        }
    }

    Err(format!("failed to push fleet report: {last_err}"))
}
