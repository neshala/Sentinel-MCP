pub mod apt;
pub mod dnf;
pub mod eol;
pub mod inventory;
pub mod kev;
pub mod nvd;
pub mod osv;

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::Utc;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::config::Config;
use crate::models::{CveFinding, EolCheckResult, InventoryPackage};
use crate::storage::Storage;

const MIN_ON_DEMAND_SCAN_INTERVAL_SECS: u64 = 60;
const MAX_FEED_FINDINGS: usize = 5_000;
const MAX_OFFLINE_INVENTORY_ITEMS: usize = 1_000;

#[derive(Debug, Clone)]
pub struct OfflineScanState {
    pub error: String,
    pub inventory: Vec<InventoryPackage>,
    pub os_target: Option<(String, String)>,
}

/// Stream an HTTP response body with a strict upper bound in bytes so a compromised or
/// misbehaving upstream vulnerability feed cannot trigger unbounded memory allocation (OOM).
pub(crate) async fn read_bounded_bytes(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    if let Some(cl) = resp.content_length() {
        if cl > max_bytes as u64 {
            return Err(format!(
                "upstream response Content-Length ({cl} B) exceeds limit ({max_bytes} B)"
            ));
        }
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| e.without_url().to_string())?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(format!(
                "upstream response body exceeded size cap ({max_bytes} B)"
            ));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

/// Strip ASCII/Unicode control characters (including ANSI terminal escape sequences) and cap
/// character length on untrusted text coming from external CVE / EOL feeds.
pub(crate) fn sanitize_feed_text(raw: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_chars));
    let mut chars = raw.chars().peekable();
    let mut count = 0usize;
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek() {
                Some(&'[') => {
                    // Skip CSI ANSI escape sequences like `\x1b[31m`.
                    let _ = chars.next();
                    for c in chars.by_ref() {
                        if ('@'..='~').contains(&c) {
                            break;
                        }
                    }
                }
                Some(&']') => {
                    // Skip OSC terminal escape sequences (`\x1b]...BEL` or `\x1b]...\x1b\\`).
                    let _ = chars.next();
                    while let Some(c) = chars.next() {
                        if c == '\x07' {
                            break;
                        }
                        if c == '\x1b' && chars.peek() == Some(&'\\') {
                            let _ = chars.next();
                            break;
                        }
                    }
                }
                _ => {}
            }
            continue;
        }
        let mapped = if ch == '\n' || ch == '\r' || ch == '\t' {
            ' '
        } else if ch.is_control() {
            continue;
        } else {
            ch
        };
        if count >= max_chars {
            break;
        }
        out.push(mapped);
        count += 1;
    }
    out.trim().to_string()
}

/// Validate that an advisory/CVE identifier contains only safe path/link characters (no slashes,
/// whitespace, or traversal sequences).
pub(crate) fn is_safe_advisory_id(id: &str) -> bool {
    let trimmed = id.trim();
    (3..=64).contains(&trimmed.len())
        && !trimmed.contains("..")
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

#[derive(Debug, Error)]
pub enum SecurityScanError {
    #[error("security scan is rate-limited; try again in {retry_after_secs}s")]
    RateLimited { retry_after_secs: u64 },

    #[error("security scan failed: {0}")]
    ScanFailed(String),
}

/// Summary returned after a scheduled or on-demand non-root CVE & EOL scan.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityScanReport {
    pub scanned_at: i64,
    pub inventory_packages: usize,
    pub total_findings: usize,
    pub newly_discovered: Vec<CveFinding>,
    pub kev_matches: usize,
    pub ai_watchlist_matches: usize,
    pub eol_checked: usize,
    pub outdated_or_eol_count: usize,
    pub eol_results: Vec<EolCheckResult>,
    pub duration_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scan_error: Option<String>,
}

/// Coordinates non-root inventory collection, OSV.dev + CISA KEV + DNF advisory scanning,
/// endoflife.date lifecycle checks, SQLite caching, and rate-limiting for MCP refreshes.
#[derive(Clone)]
pub struct SecurityScanner {
    config: Config,
    storage: Storage,
    client: Client,
    osv_base_url: String,
    kev_url: String,
    eol_base_url: String,
    nvd_base_url: String,
    last_on_demand: Arc<Mutex<Option<Instant>>>,
    last_offline: Arc<Mutex<Option<OfflineScanState>>>,
}

impl SecurityScanner {
    pub fn new(config: Config, storage: Storage) -> Result<Self, reqwest::Error> {
        let client = Client::builder()
            .use_preconfigured_tls(crate::tls_client_config())
            .user_agent(concat!("sentinel-monitor/", env!("CARGO_PKG_VERSION")))
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        nvd::set_nvd_cache_ttl_hours(config.security.scan_interval_hours);
        Ok(Self {
            config,
            storage,
            client,
            osv_base_url: osv::DEFAULT_OSV_BASE_URL.to_string(),
            kev_url: kev::DEFAULT_CISA_KEV_URL.to_string(),
            eol_base_url: eol::DEFAULT_ENDOFLIFE_BASE_URL.to_string(),
            nvd_base_url: nvd::DEFAULT_NVD_BASE_URL.to_string(),
            last_on_demand: Arc::new(Mutex::new(None)),
            last_offline: Arc::new(Mutex::new(None)),
        })
    }

    /// Return the latest offline/air-gapped scan state if external CVE/EOL feeds were unreachable.
    pub fn offline_state(&self) -> Option<OfflineScanState> {
        self.last_offline.lock().ok().and_then(|g| g.clone())
    }

    /// Execute an immediate non-root security & EOL scan (rate-limited when `enforce_rate_limit` is true).
    pub async fn run_scan(
        &self,
        enforce_rate_limit: bool,
    ) -> Result<SecurityScanReport, SecurityScanError> {
        if enforce_rate_limit {
            let mut guard = self
                .last_on_demand
                .lock()
                .map_err(|_| SecurityScanError::ScanFailed("rate-limiter lock poisoned".into()))?;
            if let Some(prev) = *guard {
                let elapsed = prev.elapsed();
                let min_interval = Duration::from_secs(MIN_ON_DEMAND_SCAN_INTERVAL_SECS);
                if elapsed < min_interval {
                    let remaining = (min_interval - elapsed).as_secs().max(1);
                    return Err(SecurityScanError::RateLimited {
                        retry_after_secs: remaining,
                    });
                }
            }
            *guard = Some(Instant::now());
        }

        let start = Instant::now();
        let now = Utc::now();
        let now_secs = now.timestamp();
        let today = now.date_naive();

        // Opt-in Hub-delegated scanning: when `fleet.push_enabled && fleet.scan_via_hub`,
        // collect only local package/runtime inventory and let the central Fleet Hub perform
        // all external CVE/EOL lookups using its shared CPE cache (zero external API traffic
        // from this agent). Standalone mode (`scan_via_hub = false`) is completely untouched.
        if self.config.fleet.push_enabled && self.config.fleet.scan_via_hub {
            let sec_cfg = self.config.security.clone();
            let inv = tokio::task::spawn_blocking(move || {
                tokio::runtime::Handle::current().block_on(inventory::collect_inventory(&sec_cfg))
            })
            .await
            .unwrap_or_default();
            let mut compact_inv: Vec<InventoryPackage> = inv
                .iter()
                .filter(|p| p.ecosystem == "Runtime")
                .cloned()
                .collect();
            for p in &inv {
                if compact_inv.len() >= MAX_OFFLINE_INVENTORY_ITEMS {
                    break;
                }
                if p.ecosystem != "Runtime" {
                    compact_inv.push(p.clone());
                }
            }
            let os_target = eol::detect_os_target(Path::new("/etc/os-release"))
                .map(|t| (t.product, t.installed_version));
            if let Ok(mut guard) = self.last_offline.lock() {
                *guard = Some(OfflineScanState {
                    error: String::new(),
                    inventory: compact_inv,
                    os_target,
                });
            }
            return Ok(SecurityScanReport {
                scanned_at: now_secs,
                inventory_packages: inv.len(),
                total_findings: 0,
                newly_discovered: Vec::new(),
                kev_matches: 0,
                ai_watchlist_matches: 0,
                eol_checked: 0,
                outdated_or_eol_count: 0,
                eol_results: Vec::new(),
                duration_ms: start.elapsed().as_millis() as u64,
                scan_error: None,
            });
        }

        let rpm_eco = inventory::detect_rpm_ecosystem(Path::new("/etc/os-release"));
        let dpkg_eco = inventory::detect_dpkg_ecosystem(Path::new("/etc/os-release"));
        let empty_kev = std::collections::HashSet::new();

        let sec_cfg = self.config.security.clone();
        let inv_fut = async move {
            tokio::task::spawn_blocking(move || {
                tokio::runtime::Handle::current().block_on(inventory::collect_inventory(&sec_cfg))
            })
            .await
            .unwrap_or_default()
        };

        // Stage 1: Overlap independent inventory collection (offloaded from Tokio workers),
        // CISA KEV fetch, DNF/YUM, and APT security scans.
        let (inv, kev_ids, mut dnf_findings, apt_findings) = tokio::join!(
            inv_fut,
            kev::fetch_kev_set(&self.client, &self.kev_url),
            dnf::collect_dnf_security_advisories(
                rpm_eco,
                &empty_kev,
                &self.config.security.watchlist_keywords,
                now_secs,
            ),
            apt::collect_apt_security_updates(
                dpkg_eco,
                &self.config.security.watchlist_keywords,
                now_secs,
            ),
        );

        // Apply KEV cross-reference to DNF/YUM advisories once KEV set is ready.
        if !kev_ids.is_empty() {
            for finding in &mut dnf_findings {
                if kev_ids.contains(&finding.cve_id.to_ascii_uppercase()) {
                    finding.in_kev = true;
                }
            }
        }

        // Stage 2: Overlap OSV.dev batch + NVD 2.0 runtime CPE queries + endoflife.date checks.
        let eol_targets = if self.config.security.check_eol {
            eol::collect_eol_targets(&inv, Path::new("/etc/os-release"))
        } else {
            Vec::new()
        };

        let (osv_result, nvd_outcome, eol_results) = tokio::join!(
            osv::query_osv_batch(
                &self.client,
                &self.osv_base_url,
                &inv,
                &kev_ids,
                &self.config.security.watchlist_keywords,
                now_secs,
            ),
            async {
                if self.config.security.check_nvd {
                    nvd::query_nvd_runtimes_with_stats(
                        &self.client,
                        &self.nvd_base_url,
                        self.config.security.nvd_api_key.as_deref(),
                        &inv,
                        &kev_ids,
                        &self.config.security.watchlist_keywords,
                        now_secs,
                    )
                    .await
                } else {
                    nvd::NvdQueryOutcome::default()
                }
            },
            async {
                if eol_targets.is_empty() {
                    Vec::new()
                } else {
                    eol::check_eol_targets(
                        &self.client,
                        &self.eol_base_url,
                        &eol_targets,
                        self.config.security.eol_warn_days,
                        today,
                        now_secs,
                    )
                    .await
                }
            }
        );

        let (mut findings, osv_err) = match osv_result {
            Ok(items) => (items, None),
            Err(err) => (Vec::new(), Some(err)),
        };

        // Track every external feed that failed to fetch so CLI, TUI, and Web UI always
        // surface feed errors instead of silently presenting incomplete or 0-CVE results.
        let mut failed_feeds: Vec<&'static str> = Vec::new();
        if kev_ids.is_empty() {
            failed_feeds.push("CISA KEV");
        }
        if osv_err.is_some() {
            failed_feeds.push("OSV.dev");
        }
        if self.config.security.check_eol && !eol_targets.is_empty() && eol_results.is_empty() {
            failed_feeds.push("endoflife.date");
        }
        let nvd_findings = nvd_outcome.findings;
        if nvd_outcome.failed_targets > 0 {
            failed_feeds.push("NVD 2.0");
        }

        let external_feeds_unreachable = !failed_feeds.is_empty();

        let scan_error = if external_feeds_unreachable {
            let reason = if let Some(ref err) = osv_err {
                format!(
                    "Failed to fetch external security feeds ({}): {}",
                    failed_feeds.join(", "),
                    err
                )
            } else {
                format!(
                    "Failed to fetch external security feeds: {} (check internet/DNS or upstream rate limits)",
                    failed_feeds.join(", ")
                )
            };
            let mut compact_inv: Vec<InventoryPackage> = inv
                .iter()
                .filter(|p| p.ecosystem == "Runtime")
                .cloned()
                .collect();
            for p in &inv {
                if compact_inv.len() >= MAX_OFFLINE_INVENTORY_ITEMS {
                    break;
                }
                if p.ecosystem != "Runtime" {
                    compact_inv.push(p.clone());
                }
            }
            let os_target = eol::detect_os_target(Path::new("/etc/os-release"))
                .map(|t| (t.product, t.installed_version));
            if let Ok(mut guard) = self.last_offline.lock() {
                *guard = Some(OfflineScanState {
                    error: reason.clone(),
                    inventory: compact_inv,
                    os_target,
                });
            }
            tracing::warn!(error = %reason, "external security feed fetch failed; flagging scan_error");
            Some(reason)
        } else {
            if let Ok(mut guard) = self.last_offline.lock() {
                *guard = None;
            }
            None
        };

        findings.extend(nvd_findings);
        findings.extend(dnf_findings);
        findings.extend(apt_findings);

        if !self.config.security.ignore_cves.is_empty() {
            let ignored: std::collections::HashSet<String> = self
                .config
                .security
                .ignore_cves
                .iter()
                .map(|s| s.trim().to_ascii_uppercase())
                .filter(|s| !s.is_empty())
                .collect();
            if !ignored.is_empty() {
                findings.retain(|f| !ignored.contains(&f.cve_id.trim().to_ascii_uppercase()));
            }
        }

        // Sanitize untrusted external feed fields, prioritize KEV/high-severity findings,
        // and enforce a hard cap before persisting so high-priority advisories are never truncated.
        sanitize_and_prioritize_findings(&mut findings);
        let mut eol_results = eol_results;
        sanitize_eol_results(&mut eol_results);

        // Persist CVE and EOL caches off the Tokio worker pool.
        let storage_for_db = self.storage.clone();
        let findings_for_db = findings.clone();
        let eol_for_db = eol_results.clone();
        let check_eol = self.config.security.check_eol;
        let mark_complete = scan_error.is_none();
        let scan_error_for_db = scan_error.clone();

        let newly_discovered = tokio::task::spawn_blocking(move || {
            let newly = storage_for_db
                .upsert_cve_findings(&findings_for_db, now_secs)
                .map_err(|e| SecurityScanError::ScanFailed(e.to_string()))?;
            if check_eol && !eol_for_db.is_empty() {
                if let Err(err) = storage_for_db.replace_eol_findings(&eol_for_db) {
                    tracing::warn!(error = %err, "failed to persist EOL findings");
                }
            }
            if mark_complete {
                let _ = storage_for_db.purge_stale_cve_findings(now_secs);
                let _ = storage_for_db.set_last_security_scan_at(now_secs);
            }
            let _ = storage_for_db.set_last_scan_error(scan_error_for_db.as_deref());
            Ok::<_, SecurityScanError>(newly)
        })
        .await
        .map_err(|e| SecurityScanError::ScanFailed(e.to_string()))??;

        let kev_matches = findings.iter().filter(|f| f.in_kev).count();
        let ai_watchlist_matches = findings.iter().filter(|f| f.ai_watchlist_match).count();
        let outdated_or_eol_count = eol_results.iter().filter(|e| e.status.is_issue()).count();

        Ok(SecurityScanReport {
            scanned_at: now_secs,
            inventory_packages: inv.len(),
            total_findings: findings.len(),
            newly_discovered,
            kev_matches,
            ai_watchlist_matches,
            eol_checked: eol_results.len(),
            outdated_or_eol_count,
            eol_results,
            duration_ms: start.elapsed().as_millis() as u64,
            scan_error,
        })
    }
}

fn sanitize_and_prioritize_findings(findings: &mut Vec<CveFinding>) {
    findings.retain(|f| is_safe_advisory_id(&f.cve_id));
    findings.sort_by(|a, b| {
        let rank = |sev: &str| -> u8 {
            match sev.to_ascii_uppercase().as_str() {
                "CRITICAL" => 0,
                "HIGH" => 1,
                "MEDIUM" => 2,
                "LOW" => 3,
                _ => 4,
            }
        };
        (!a.in_kev)
            .cmp(&(!b.in_kev))
            .then_with(|| rank(&a.severity).cmp(&rank(&b.severity)))
            .then_with(|| a.cve_id.cmp(&b.cve_id))
    });
    findings.truncate(MAX_FEED_FINDINGS);
    for f in findings {
        f.cve_id = f.cve_id.trim().to_string();
        f.package_name = sanitize_feed_text(&f.package_name, 128);
        f.package_version = sanitize_feed_text(&f.package_version, 64);
        f.fixed_version = f
            .fixed_version
            .as_deref()
            .map(|v| sanitize_feed_text(v, 64))
            .filter(|v| !v.is_empty());
        f.ecosystem = sanitize_feed_text(&f.ecosystem, 64);
        f.summary = sanitize_feed_text(&f.summary, 600);
    }
}

fn sanitize_eol_results(eol_results: &mut [EolCheckResult]) {
    for e in eol_results {
        e.product = sanitize_feed_text(&e.product, 64);
        e.installed_version = sanitize_feed_text(&e.installed_version, 64);
        e.cycle = e.cycle.as_deref().map(|s| sanitize_feed_text(s, 32));
        e.latest_in_cycle = e
            .latest_in_cycle
            .as_deref()
            .map(|s| sanitize_feed_text(s, 32));
        e.latest_overall = e
            .latest_overall
            .as_deref()
            .map(|s| sanitize_feed_text(s, 32));
        e.eol_date = e.eol_date.as_deref().map(|s| sanitize_feed_text(s, 32));
        e.summary = sanitize_feed_text(&e.summary, 400);
    }
}

/// Perform a Hub-side vulnerability & EOL scan on behalf of an offline / air-gapped agent
/// using its forwarded software inventory and OS target.
///
/// Returns `(cves, eol_results, scan_complete)` where `scan_complete` is `false` if any
/// external feed (NVD 2.0 or CISA KEV) failed or was rate-limited after retries.
pub async fn scan_remote_inventory_for_hub(
    client: &Client,
    inventory: &[InventoryPackage],
    os_target: Option<&(String, String)>,
    nvd_api_key: Option<&str>,
    ignore_cves: &[String],
    now_secs: i64,
) -> Result<(Vec<CveFinding>, Vec<EolCheckResult>, bool), String> {
    let today = Utc::now().date_naive();
    let watchlist: Vec<String> = Vec::new();
    let kev_ids = kev::fetch_kev_set(client, kev::DEFAULT_CISA_KEV_URL).await;

    let mut eol_targets: Vec<eol::EolTarget> = Vec::new();
    let mut seen_products = std::collections::HashSet::new();
    if let Some((prod, ver)) = os_target {
        let valid_prod = !prod.is_empty()
            && prod.len() <= 32
            && prod
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
            && prod
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_alphanumeric());
        let valid_ver = !ver.is_empty()
            && ver.len() <= 32
            && ver.bytes().all(|b| {
                b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_' || b == b'+'
            });
        if valid_prod && valid_ver && seen_products.insert(prod.clone()) {
            eol_targets.push(eol::EolTarget {
                product: prod.clone(),
                installed_version: ver.clone(),
            });
        }
    }
    for pkg in inventory {
        if pkg.ecosystem != "Runtime" {
            continue;
        }
        if let Some(prod) = eol::map_runtime_to_eol_product(&pkg.name) {
            if seen_products.insert(prod.to_string()) {
                eol_targets.push(eol::EolTarget {
                    product: prod.to_string(),
                    installed_version: pkg.version.clone(),
                });
            }
        }
    }

    let (osv_res, nvd_outcome, mut eol_results) = tokio::join!(
        osv::query_osv_batch(
            client,
            osv::DEFAULT_OSV_BASE_URL,
            inventory,
            &kev_ids,
            &watchlist,
            now_secs,
        ),
        nvd::query_nvd_runtimes_with_stats(
            client,
            nvd::DEFAULT_NVD_BASE_URL,
            nvd_api_key,
            inventory,
            &kev_ids,
            &watchlist,
            now_secs,
        ),
        async {
            if eol_targets.is_empty() {
                Vec::new()
            } else {
                eol::check_eol_targets(
                    client,
                    eol::DEFAULT_ENDOFLIFE_BASE_URL,
                    &eol_targets,
                    90,
                    today,
                    now_secs,
                )
                .await
            }
        }
    );

    let mut findings = osv_res?;
    findings.extend(nvd_outcome.findings);
    if !ignore_cves.is_empty() {
        let ignored: std::collections::HashSet<String> = ignore_cves
            .iter()
            .map(|s| s.trim().to_ascii_uppercase())
            .filter(|s| !s.is_empty())
            .collect();
        if !ignored.is_empty() {
            findings.retain(|f| !ignored.contains(&f.cve_id.trim().to_ascii_uppercase()));
        }
    }
    sanitize_and_prioritize_findings(&mut findings);
    sanitize_eol_results(&mut eol_results);
    let scan_complete = nvd_outcome.failed_targets == 0 && !kev_ids.is_empty();
    Ok((findings, eol_results, scan_complete))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        http::{header, StatusCode},
        routing::get,
        Router,
    };
    use std::sync::atomic::{AtomicBool, Ordering};

    #[tokio::test]
    async fn security_scanner_client_blocks_redirects_and_never_forwards_api_key() {
        let leaked = Arc::new(AtomicBool::new(false));
        let leaked_target = leaked.clone();

        let target_app = Router::new().route(
            "/stolen",
            get(move |headers: axum::http::HeaderMap| {
                let leaked_target = leaked_target.clone();
                async move {
                    if headers.contains_key("apiKey") {
                        leaked_target.store(true, Ordering::SeqCst);
                    }
                    StatusCode::OK
                }
            }),
        );
        let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target_listener.local_addr().unwrap();
        let target_task = tokio::spawn(async move {
            let _ = axum::serve(target_listener, target_app).await;
        });

        let redirect_url = format!("http://{target_addr}/stolen");
        let redirect_app = Router::new().route(
            "/nvd",
            get(move || {
                let loc = redirect_url.clone();
                async move { (StatusCode::TEMPORARY_REDIRECT, [(header::LOCATION, loc)]) }
            }),
        );
        let redirect_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let redirect_addr = redirect_listener.local_addr().unwrap();
        let redirect_task = tokio::spawn(async move {
            let _ = axum::serve(redirect_listener, redirect_app).await;
        });

        let scanner =
            SecurityScanner::new(Config::default(), Storage::open_in_memory().unwrap()).unwrap();
        let resp = scanner
            .client
            .get(format!("http://{redirect_addr}/nvd"))
            .header("apiKey", "super-secret-nvd-key")
            .send()
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::TEMPORARY_REDIRECT);
        assert!(
            !leaked.load(Ordering::SeqCst),
            "SecurityScanner must never follow HTTP redirects or forward apiKey headers"
        );

        redirect_task.abort();
        target_task.abort();
    }
}
