use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use reqwest::Client;
use serde::Deserialize;
use tokio::sync::{Mutex as AsyncMutex, Semaphore};
use tokio::task::JoinSet;
use tracing::warn;

use crate::models::{CveFinding, InventoryPackage};

pub const DEFAULT_NVD_BASE_URL: &str = "https://services.nvd.nist.gov";
const MAX_CONCURRENT_NO_KEY: usize = 1;
const MAX_CONCURRENT_WITH_KEY: usize = 5;
const NVD_RESULTS_PER_PAGE: usize = 100;
const NVD_CACHE_MAX_ENTRIES: usize = 512;

static NVD_CACHE_TTL_SECS: AtomicU64 = AtomicU64::new(6 * 3600);

/// Configure the NVD CPE in-memory cache TTL from `security.scan_interval_hours` (minimum 1h).
pub fn set_nvd_cache_ttl_hours(hours: u64) {
    let secs = hours.max(1).saturating_mul(3600);
    NVD_CACHE_TTL_SECS.store(secs, Ordering::Relaxed);
}

/// Return the currently configured NVD cache / Hub scan interval in seconds.
pub fn nvd_cache_ttl_secs() -> u64 {
    NVD_CACHE_TTL_SECS.load(Ordering::Relaxed).max(3600)
}

type NvdCacheMap = HashMap<(String, String), (Instant, Vec<CveFinding>)>;
static NVD_CPE_CACHE: LazyLock<Mutex<NvdCacheMap>> = LazyLock::new(|| Mutex::new(HashMap::new()));

/// Process-global NVD 2.0 rolling-window rate limiter shared across concurrent and consecutive
/// scans (5 req / 30.5s without API key; 45 req / 30.5s with API key).
static NVD_RATE_LIMITER: LazyLock<AsyncMutex<VecDeque<Instant>>> =
    LazyLock::new(|| AsyncMutex::new(VecDeque::new()));

async fn await_nvd_rate_slot(has_api_key: bool) {
    let window = Duration::from_millis(30_500);
    let max_requests = if has_api_key { 45 } else { 5 };
    let min_spacing = if has_api_key {
        Duration::from_millis(120)
    } else {
        Duration::from_millis(350)
    };

    loop {
        let sleep_dur = {
            let mut timestamps = NVD_RATE_LIMITER.lock().await;
            let now = Instant::now();
            while let Some(&front) = timestamps.front() {
                if now.duration_since(front) >= window {
                    timestamps.pop_front();
                } else {
                    break;
                }
            }
            if timestamps.len() < max_requests {
                if let Some(&last) = timestamps.back() {
                    let elapsed = now.duration_since(last);
                    if elapsed < min_spacing {
                        Some(min_spacing - elapsed)
                    } else {
                        timestamps.push_back(now);
                        None
                    }
                } else {
                    timestamps.push_back(now);
                    None
                }
            } else if let Some(&oldest) = timestamps.front() {
                let wait = window.saturating_sub(now.duration_since(oldest));
                Some(wait.max(Duration::from_millis(100)))
            } else {
                None
            }
        };
        match sleep_dur {
            Some(dur) => tokio::time::sleep(dur).await,
            None => return,
        }
    }
}

/// Result of querying NVD 2.0 across all discovered runtimes, including how many
/// runtime queries failed or were rate-limited after retries.
#[derive(Debug, Default)]
pub struct NvdQueryOutcome {
    pub findings: Vec<CveFinding>,
    pub failed_targets: usize,
}

/// Target runtime mapped to its official NVD CPE 2.3 `(vendor, product)` tuple.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NvdRuntimeTarget {
    pub runtime_name: String,
    pub vendor: &'static str,
    pub product: &'static str,
    pub version: String,
}

impl NvdRuntimeTarget {
    pub fn cpe_name(&self) -> String {
        format!(
            "cpe:2.3:a:{}:{}:{}:*:*:*:*:*:*:*",
            self.vendor, self.product, self.version
        )
    }
}

/// Map a detected user-space runtime binary name to its official NVD CPE `(vendor, product)`.
pub fn map_runtime_to_cpe(runtime_name: &str) -> Option<(&'static str, &'static str)> {
    match runtime_name.trim().to_ascii_lowercase().as_str() {
        "php" | "php-fpm" | "php-cli" => Some(("php", "php")),
        "openssl" => Some(("openssl", "openssl")),
        "openssh" | "ssh" | "sshd" => Some(("openbsd", "openssh")),
        "curl" => Some(("haxx", "curl")),
        "httpd" | "apache2" | "apache" => Some(("apache", "http_server")),
        "nginx" => Some(("f5", "nginx")),
        "lighttpd" => Some(("lighttpd", "lighttpd")),
        "haproxy" => Some(("haproxy", "haproxy")),
        "caddy" => Some(("caddyserver", "caddy")),
        "varnish" | "varnishd" => Some(("varnish_cache_project", "varnish_cache")),
        "mariadb" | "mariadbd" => Some(("mariadb", "mariadb")),
        "mysql" | "mysqld" => Some(("oracle", "mysql")),
        "psql" | "postgresql" | "postgres" => Some(("postgresql", "postgresql")),
        "python" | "python3" => Some(("python", "python")),
        "node" | "nodejs" => Some(("nodejs", "node.js")),
        "npm" => Some(("npmjs", "npm")),
        "go" => Some(("golang", "go")),
        "java" | "openjdk" => Some(("oracle", "jdk")),
        "perl" => Some(("perl", "perl")),
        "ruby" => Some(("ruby-lang", "ruby")),
        "git" => Some(("git-scm", "git")),
        "svn" | "subversion" => Some(("apache", "subversion")),
        "composer" => Some(("getcomposer", "composer")),
        "sqlite" | "sqlite3" => Some(("sqlite", "sqlite")),
        "postfix" | "postconf" => Some(("postfix", "postfix")),
        "redis" | "redis-server" | "redis-cli" => Some(("redis", "redis")),
        "memcached" => Some(("memcached", "memcached")),
        "clickhouse" | "clickhouse-server" => Some(("clickhouse", "clickhouse")),
        "docker" | "dockerd" => Some(("docker", "docker")),
        _ => None,
    }
}

fn runtime_priority(vendor: &str, product: &str) -> u8 {
    match (vendor, product) {
        ("php", _) | ("openssl", _) | ("apache", "http_server") | ("f5", "nginx") => 0,
        ("mariadb", _) | ("oracle", "mysql") | ("postgresql", _) | ("openbsd", "openssh") => 1,
        ("nodejs", _) | ("python", _) | ("golang", _) | ("oracle", "jdk") | ("redis", _) => 2,
        ("git-scm", _) | ("apache", "subversion") | ("haxx", "curl") | ("docker", _) => 3,
        _ => 4,
    }
}

/// Extract clean numeric base version suitable for CPE matching (e.g. `8.1.18-1` -> `8.1.18`).
fn normalize_cpe_version(version: &str) -> Option<String> {
    let core = version
        .trim()
        .trim_start_matches('v')
        .split(['-', '+', ' '])
        .next()?
        .trim();
    if core.is_empty()
        || !core.chars().all(|c| c.is_ascii_alphanumeric() || c == '.')
        || !core.contains('.')
    {
        return None;
    }
    Some(core.to_string())
}

/// Build the deduplicated list of NVD CPE targets from discovered `Runtime` packages.
///
/// When distro OS packages with active backport-aware OSV ecosystems (`Debian`, `Ubuntu`,
/// `Alpine`) are present in the inventory, distro-managed runtime binaries
/// (`source.starts_with("distro-runtime:")`) are skipped here so backported distro security
/// patches do not trigger raw upstream NVD false positives.
///
/// RPM-based distros (`Fedora`, `CentOS`, `RHEL`, `Rocky`, `AlmaLinux`) are intentionally NOT
/// skipped here because OSV does not cover Fedora/CentOS/RHEL RPM packages and EOL releases
/// (e.g. Fedora 37, CentOS 7) no longer receive `dnf updateinfo` security metadata.
pub fn collect_nvd_targets(inventory: &[InventoryPackage]) -> Vec<NvdRuntimeTarget> {
    let has_osv_distro_feed = inventory
        .iter()
        .any(|p| matches!(p.ecosystem.as_str(), "Debian" | "Ubuntu" | "Alpine"));

    let mut targets = Vec::new();
    let mut seen = HashSet::new();

    for pkg in inventory {
        if pkg.ecosystem != "Runtime" {
            continue;
        }
        if has_osv_distro_feed && pkg.source.starts_with("distro-runtime:") {
            continue;
        }
        let Some((vendor, product)) = map_runtime_to_cpe(&pkg.name) else {
            continue;
        };
        let Some(version) = normalize_cpe_version(&pkg.version) else {
            continue;
        };
        if seen.insert((vendor, product, version.clone())) {
            targets.push(NvdRuntimeTarget {
                runtime_name: pkg.name.clone(),
                vendor,
                product,
                version,
            });
        }
    }

    targets.sort_by_key(|t| runtime_priority(t.vendor, t.product));
    targets
}

#[derive(Deserialize)]
struct NvdResponse {
    #[serde(default)]
    vulnerabilities: Vec<NvdVulnerabilityWrapper>,
}

#[derive(Deserialize)]
struct NvdVulnerabilityWrapper {
    cve: NvdCveItem,
}

#[derive(Deserialize)]
struct NvdCveItem {
    id: String,
    #[serde(default)]
    published: Option<String>,
    #[serde(default, rename = "vulnStatus")]
    vuln_status: Option<String>,
    #[serde(default)]
    descriptions: Vec<NvdDescription>,
    #[serde(default)]
    metrics: NvdMetrics,
    #[serde(default)]
    configurations: Vec<NvdConfiguration>,
}

#[derive(Deserialize)]
struct NvdConfiguration {
    #[serde(default)]
    nodes: Vec<NvdConfigNode>,
}

#[derive(Deserialize)]
struct NvdConfigNode {
    #[serde(default, rename = "cpeMatch")]
    cpe_match: Vec<NvdCpeMatch>,
}

#[derive(Deserialize)]
struct NvdCpeMatch {
    #[serde(default)]
    criteria: String,
}

#[derive(Deserialize)]
struct NvdDescription {
    lang: String,
    value: String,
}

#[derive(Default, Deserialize)]
struct NvdMetrics {
    #[serde(default, rename = "cvssMetricV40")]
    cvss_v40: Vec<NvdCvssMetric>,
    #[serde(default, rename = "cvssMetricV31")]
    cvss_v31: Vec<NvdCvssMetric>,
    #[serde(default, rename = "cvssMetricV30")]
    cvss_v30: Vec<NvdCvssMetric>,
}

#[derive(Deserialize)]
struct NvdCvssMetric {
    #[serde(rename = "cvssData")]
    cvss_data: NvdCvssData,
}

#[derive(Deserialize)]
struct NvdCvssData {
    #[serde(default, rename = "baseSeverity")]
    base_severity: Option<String>,
    #[serde(default, rename = "baseScore")]
    base_score: Option<f32>,
}

/// Query the NVD 2.0 CVE API by CPE for all discovered user-space runtimes.
///
/// Uses an in-memory 6-hour CPE cache, paces unauthenticated requests within NVD's
/// 5 req / 30s public window, and retries 429/403/5xx with backoff.
pub async fn query_nvd_runtimes(
    client: &Client,
    base_url: &str,
    api_key: Option<&str>,
    inventory: &[InventoryPackage],
    kev_ids: &HashSet<String>,
    watchlist_keywords: &[String],
    now_secs: i64,
) -> Vec<CveFinding> {
    query_nvd_runtimes_with_stats(
        client,
        base_url,
        api_key,
        inventory,
        kev_ids,
        watchlist_keywords,
        now_secs,
    )
    .await
    .findings
}

/// Like `query_nvd_runtimes`, but also returns `failed_targets` so callers can surface
/// partial NVD rate-limit or network failures instead of silently treating them as 0 CVEs.
pub async fn query_nvd_runtimes_with_stats(
    client: &Client,
    base_url: &str,
    api_key: Option<&str>,
    inventory: &[InventoryPackage],
    kev_ids: &HashSet<String>,
    watchlist_keywords: &[String],
    now_secs: i64,
) -> NvdQueryOutcome {
    let targets = collect_nvd_targets(inventory);
    if targets.is_empty() {
        return NvdQueryOutcome::default();
    }

    let base = base_url.trim_end_matches('/').to_string();
    let is_local_mock = base.contains("127.0.0.1") || base.contains("localhost");
    let api_key_owned = api_key
        .map(str::trim)
        .filter(|k| !k.is_empty())
        .map(ToOwned::to_owned);
    let max_conc = if api_key_owned.is_some() || is_local_mock {
        MAX_CONCURRENT_WITH_KEY
    } else {
        MAX_CONCURRENT_NO_KEY
    };

    let normalized_keywords: Arc<Vec<String>> = Arc::new(
        watchlist_keywords
            .iter()
            .map(|k| k.trim().to_ascii_lowercase())
            .filter(|k| !k.is_empty())
            .collect(),
    );
    let kev_arc = Arc::new(kev_ids.clone());

    let mut all_findings = Vec::new();
    let mut seen = HashSet::new();
    let mut failed_targets = 0usize;

    // 1. Serve fresh CPE hits directly from the 6-hour in-memory cache (0 NVD API calls).
    let mut uncached_targets = Vec::new();
    for target in targets {
        let cache_key = (base.clone(), target.cpe_name());
        let ttl = Duration::from_secs(nvd_cache_ttl_secs());
        let cached = if is_local_mock {
            None
        } else {
            NVD_CPE_CACHE.lock().ok().and_then(|map| {
                map.get(&cache_key)
                    .filter(|(ts, _)| ts.elapsed() < ttl)
                    .map(|(_, items)| items.clone())
            })
        };
        if let Some(items) = cached {
            for mut f in items {
                if kev_ids.contains(&f.cve_id.to_ascii_uppercase()) {
                    f.in_kev = true;
                }
                f.last_seen_at = now_secs;
                let key = (
                    f.cve_id.clone(),
                    f.package_name.clone(),
                    f.package_version.clone(),
                );
                if seen.insert(key) {
                    all_findings.push(f);
                }
            }
        } else {
            uncached_targets.push(target);
        }
    }

    if uncached_targets.is_empty() {
        return NvdQueryOutcome {
            findings: all_findings,
            failed_targets: 0,
        };
    }

    let sem = Arc::new(Semaphore::new(max_conc));
    let mut join_set = JoinSet::new();
    let has_api_key = api_key_owned.is_some();

    for target in uncached_targets {
        let client = client.clone();
        let base = base.clone();
        let api_key = api_key_owned.clone();
        let kev = kev_arc.clone();
        let keywords = normalized_keywords.clone();
        let sem = sem.clone();

        join_set.spawn(async move {
            let _permit = sem.acquire_owned().await.ok();
            if !is_local_mock {
                await_nvd_rate_slot(has_api_key).await;
            }
            let cpe_key = (base.clone(), target.cpe_name());
            let res = fetch_nvd_for_target(
                &client,
                &base,
                api_key.as_deref(),
                &target,
                &kev,
                &keywords,
                now_secs,
                is_local_mock,
            )
            .await;
            if let Ok(ref items) = res {
                if !is_local_mock {
                    if let Ok(mut map) = NVD_CPE_CACHE.lock() {
                        if map.len() >= NVD_CACHE_MAX_ENTRIES && !map.contains_key(&cpe_key) {
                            if let Some(oldest) = map
                                .iter()
                                .min_by_key(|(_, (ts, _))| *ts)
                                .map(|(k, _)| k.clone())
                            {
                                map.remove(&oldest);
                            }
                        }
                        map.insert(cpe_key, (Instant::now(), items.clone()));
                    }
                }
            }
            res
        });
    }

    while let Some(res) = join_set.join_next().await {
        match res {
            Ok(Ok(items)) => {
                for f in items {
                    let key = (
                        f.cve_id.clone(),
                        f.package_name.clone(),
                        f.package_version.clone(),
                    );
                    if seen.insert(key) {
                        all_findings.push(f);
                    }
                }
            }
            Ok(Err(())) | Err(_) => {
                failed_targets += 1;
            }
        }
    }

    NvdQueryOutcome {
        findings: all_findings,
        failed_targets,
    }
}

#[allow(clippy::too_many_arguments)]
async fn fetch_nvd_for_target(
    client: &Client,
    base_url: &str,
    api_key: Option<&str>,
    target: &NvdRuntimeTarget,
    kev_ids: &HashSet<String>,
    normalized_keywords: &[String],
    now_secs: i64,
    is_local_mock: bool,
) -> Result<Vec<CveFinding>, ()> {
    let url = format!("{base_url}/rest/json/cves/2.0");
    let cpe = target.cpe_name();
    let max_attempts = if is_local_mock { 2 } else { 4 };

    for attempt in 0..max_attempts {
        let mut req = client
            .get(&url)
            .query(&[
                ("cpeName", cpe.as_str()),
                ("isVulnerable", ""),
                ("resultsPerPage", &NVD_RESULTS_PER_PAGE.to_string()),
            ])
            .timeout(Duration::from_secs(15));

        if let Some(key) = api_key {
            req = req.header("apiKey", key);
        }

        match req.send().await {
            Ok(resp) if resp.status().is_success() => {
                match super::read_bounded_bytes(resp, 8 * 1024 * 1024).await {
                    Ok(bytes) => match serde_json::from_slice::<NvdResponse>(&bytes) {
                        Ok(parsed) => {
                            return Ok(parse_nvd_response(
                                parsed,
                                target,
                                kev_ids,
                                normalized_keywords,
                                now_secs,
                            ));
                        }
                        Err(err) => {
                            warn!(runtime = %target.runtime_name, error = %err, "failed to decode NVD 2.0 response");
                            return Err(());
                        }
                    },
                    Err(err) => {
                        warn!(runtime = %target.runtime_name, error = %err, "NVD 2.0 response exceeded size cap");
                        return Err(());
                    }
                }
            }
            Ok(resp)
                if (resp.status().as_u16() == 429
                    || resp.status().as_u16() == 403
                    || resp.status().is_server_error())
                    && attempt + 1 < max_attempts =>
            {
                let retry_ms = if is_local_mock {
                    50
                } else {
                    resp.headers()
                        .get(reqwest::header::RETRY_AFTER)
                        .and_then(|v| v.to_str().ok())
                        .and_then(|s| s.trim().parse::<u64>().ok())
                        .map(|secs| secs.clamp(5, 30) * 1000)
                        .unwrap_or_else(|| match attempt {
                            0 => 7_000,
                            1 => 14_000,
                            _ => 22_000,
                        })
                };
                warn!(
                    runtime = %target.runtime_name,
                    status = %resp.status(),
                    retry_ms = retry_ms,
                    attempt = attempt + 1,
                    "NVD 2.0 rate-limited or transient error; backing off before retry"
                );
                tokio::time::sleep(Duration::from_millis(retry_ms)).await;
                continue;
            }
            Ok(resp) => {
                warn!(
                    runtime = %target.runtime_name,
                    status = %resp.status(),
                    "NVD 2.0 API returned non-200 status"
                );
                return Err(());
            }
            Err(err) => {
                warn!(
                    runtime = %target.runtime_name,
                    error = %err.without_url(),
                    "failed to reach NVD 2.0 API"
                );
                return Err(());
            }
        }
    }

    Err(())
}

fn parse_nvd_response(
    parsed: NvdResponse,
    target: &NvdRuntimeTarget,
    kev_ids: &HashSet<String>,
    normalized_keywords: &[String],
    now_secs: i64,
) -> Vec<CveFinding> {
    let mut findings = Vec::new();

    for wrapper in parsed.vulnerabilities {
        let cve = wrapper.cve;
        if let Some(ref status) = cve.vuln_status {
            if status.eq_ignore_ascii_case("Rejected") || status.eq_ignore_ascii_case("Disputed") {
                continue;
            }
        }

        let cve_id = cve.id.trim().to_ascii_uppercase();
        if cve_id.is_empty() {
            continue;
        }
        let in_kev = kev_ids.contains(&cve_id);

        let severity = extract_nvd_severity(&cve.metrics);
        // Keep CVSS v3/v4 CRITICAL, HIGH, MEDIUM findings (or any CISA KEV match).
        // This filters out ancient CVSS v2-only wildcard records with no modern severity.
        let keep = in_kev || matches!(severity.as_str(), "CRITICAL" | "HIGH" | "MEDIUM");
        if !keep {
            continue;
        }

        let raw_desc = cve
            .descriptions
            .iter()
            .find(|d| d.lang.eq_ignore_ascii_case("en"))
            .or_else(|| cve.descriptions.first())
            .map(|d| d.value.as_str())
            .unwrap_or("Upstream runtime vulnerability reported by NVD");

        // Skip Windows-only / macOS-only CVEs on Linux hosts to prevent platform false positives
        // (e.g. PHP-CGI Windows code-page CVEs like CVE-2024-4577).
        if is_non_linux_only_cve(&cve.configurations, raw_desc) {
            continue;
        }

        let summary = truncate_summary(raw_desc, 1200);
        let haystack = format!(
            "{} {} {} {}",
            cve_id, target.runtime_name, target.product, summary
        )
        .to_ascii_lowercase();
        let ai_watchlist_match = normalized_keywords
            .iter()
            .any(|kw| haystack.contains(kw.as_str()));

        let published_at = cve
            .published
            .as_deref()
            .and_then(|s| s.get(..10))
            .filter(|d| d.len() == 10 && d.as_bytes()[4] == b'-' && d.as_bytes()[7] == b'-')
            .map(str::to_string);

        findings.push(CveFinding {
            cve_id,
            package_name: target.runtime_name.clone(),
            package_version: target.version.clone(),
            fixed_version: None,
            ecosystem: "NVD/Runtime".to_string(),
            severity,
            in_kev,
            ai_watchlist_match,
            summary,
            published_at,
            first_seen_at: now_secs,
            last_seen_at: now_secs,
        });
    }

    findings
}

fn extract_nvd_severity(metrics: &NvdMetrics) -> String {
    let first = metrics
        .cvss_v40
        .first()
        .or_else(|| metrics.cvss_v31.first())
        .or_else(|| metrics.cvss_v30.first());

    let Some(metric) = first else {
        return "UNKNOWN".to_string();
    };

    if let Some(ref sev) = metric.cvss_data.base_severity {
        match sev.trim().to_ascii_uppercase().as_str() {
            "CRITICAL" => return "CRITICAL".to_string(),
            "HIGH" => return "HIGH".to_string(),
            "MEDIUM" | "MODERATE" => return "MEDIUM".to_string(),
            "LOW" => return "LOW".to_string(),
            _ => {}
        }
    }

    if let Some(score) = metric.cvss_data.base_score {
        if score >= 9.0 {
            return "CRITICAL".to_string();
        } else if score >= 7.0 {
            return "HIGH".to_string();
        } else if score >= 4.0 {
            return "MEDIUM".to_string();
        } else if score > 0.0 {
            return "LOW".to_string();
        }
    }

    "UNKNOWN".to_string()
}

/// Returns true when NVD metadata or description clearly scopes a CVE exclusively to
/// Windows or macOS (not Linux), avoiding false positives on Linux hosts.
fn is_non_linux_only_cve(configurations: &[NvdConfiguration], description: &str) -> bool {
    let mut saw_os_cpe = false;
    let mut saw_non_win_mac_os = false;

    for cfg in configurations {
        for node in &cfg.nodes {
            for m in &node.cpe_match {
                let crit = m.criteria.to_ascii_lowercase();
                if crit.starts_with("cpe:2.3:o:") {
                    saw_os_cpe = true;
                    if !(crit.starts_with("cpe:2.3:o:microsoft:")
                        || crit.starts_with("cpe:2.3:o:apple:"))
                    {
                        saw_non_win_mac_os = true;
                    }
                }
            }
        }
    }

    if saw_os_cpe && !saw_non_win_mac_os {
        return true;
    }

    let lower = description.to_ascii_lowercase();
    let mentions_linux_or_unix = lower.contains("linux")
        || lower.contains("unix")
        || lower.contains("posix")
        || lower.contains("freebsd");
    !mentions_linux_or_unix
        && (lower.contains("on windows")
            || lower.contains("windows-only")
            || lower.contains("windows only")
            || lower.contains("win32 api")
            || lower.contains("mariadb on windows"))
}

fn truncate_summary(input: &str, max_chars: usize) -> String {
    let collapsed: String = input.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.chars().count() <= max_chars {
        collapsed
    } else {
        let prefix: String = collapsed
            .chars()
            .take(max_chars.saturating_sub(3))
            .collect();
        format!("{prefix}...")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{routing::get, Json, Router};
    use serde_json::json;

    #[test]
    fn maps_runtimes_to_official_cpe_names() {
        let inv = vec![
            InventoryPackage {
                name: "php".to_string(),
                version: "8.1.18".to_string(),
                ecosystem: "Runtime".to_string(),
                source: "php -v".to_string(),
            },
            InventoryPackage {
                name: "httpd".to_string(),
                version: "2.4.55".to_string(),
                ecosystem: "Runtime".to_string(),
                source: "httpd -v".to_string(),
            },
            InventoryPackage {
                name: "openssl".to_string(),
                version: "3.0.5".to_string(),
                ecosystem: "Runtime".to_string(),
                source: "openssl version".to_string(),
            },
        ];

        let targets = collect_nvd_targets(&inv);
        assert_eq!(targets.len(), 3);
        assert_eq!(
            targets[0].cpe_name(),
            "cpe:2.3:a:php:php:8.1.18:*:*:*:*:*:*:*"
        );
        assert_eq!(
            targets[1].cpe_name(),
            "cpe:2.3:a:apache:http_server:2.4.55:*:*:*:*:*:*:*"
        );
        assert_eq!(
            targets[2].cpe_name(),
            "cpe:2.3:a:openssl:openssl:3.0.5:*:*:*:*:*:*:*"
        );
    }

    #[tokio::test]
    async fn queries_nvd_filters_rejected_and_tags_kev_and_critical_cves() {
        let app = Router::new().route(
            "/rest/json/cves/2.0",
            get(|| async {
                Json(json!({
                    "totalResults": 3,
                    "vulnerabilities": [
                        {
                            "cve": {
                                "id": "CVE-2024-38474",
                                "vulnStatus": "Analyzed",
                                "descriptions": [
                                    {"lang": "en", "value": "Critical Apache mod_rewrite substitution issue affecting MCP gateway"}
                                ],
                                "metrics": {
                                    "cvssMetricV31": [
                                        {"cvssData": {"baseSeverity": "CRITICAL", "baseScore": 9.8}}
                                    ]
                                }
                            }
                        },
                        {
                            "cve": {
                                "id": "CVE-2024-4577",
                                "vulnStatus": "Analyzed",
                                "descriptions": [
                                    {"lang": "en", "value": "When using Apache and PHP-CGI on Windows, Win32 API Best-Fit mapping allows argument injection"}
                                ],
                                "metrics": {
                                    "cvssMetricV31": [
                                        {"cvssData": {"baseSeverity": "CRITICAL", "baseScore": 9.8}}
                                    ]
                                },
                                "configurations": [
                                    {
                                        "nodes": [
                                            {"cpeMatch": [{"criteria": "cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*"}]}
                                        ]
                                    }
                                ]
                            }
                        },
                        {
                            "cve": {
                                "id": "CVE-2007-3205",
                                "vulnStatus": "Modified",
                                "descriptions": [
                                    {"lang": "en", "value": "Legacy CVSS v2-only issue"}
                                ],
                                "metrics": {}
                            }
                        },
                        {
                            "cve": {
                                "id": "CVE-2024-0000",
                                "vulnStatus": "Rejected",
                                "descriptions": [
                                    {"lang": "en", "value": "Rejected CVE"}
                                ],
                                "metrics": {
                                    "cvssMetricV31": [
                                        {"cvssData": {"baseSeverity": "CRITICAL", "baseScore": 9.8}}
                                    ]
                                }
                            }
                        }
                    ]
                }))
            }),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let inv = vec![InventoryPackage {
            name: "php".to_string(),
            version: "8.1.18".to_string(),
            ecosystem: "Runtime".to_string(),
            source: "php -v".to_string(),
        }];
        let mut kev = HashSet::new();
        kev.insert("CVE-2024-38474".to_string());

        let client = Client::new();
        let findings = query_nvd_runtimes(
            &client,
            &format!("http://{addr}"),
            None,
            &inv,
            &kev,
            &["mcp".to_string()],
            1_700_000_000,
        )
        .await;

        // Windows-only CVE-2024-4577, Rejected CVE-2024-0000, and legacy CVSS v2 CVE-2007-3205
        // must all be excluded, leaving only Linux-relevant CVE-2024-38474.
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].cve_id, "CVE-2024-38474");
        assert_eq!(findings[0].severity, "CRITICAL");
        assert_eq!(findings[0].ecosystem, "NVD/Runtime");
        assert!(findings[0].in_kev);
        assert!(findings[0].ai_watchlist_match);

        server.abort();
    }

    #[test]
    fn skips_distro_managed_runtimes_only_when_osv_distro_feed_exists() {
        let deb_inv = vec![
            InventoryPackage {
                name: "curl".to_string(),
                version: "8.14.1-2+deb13u7".to_string(),
                ecosystem: "Debian".to_string(),
                source: "/var/lib/dpkg/status".to_string(),
            },
            InventoryPackage {
                name: "curl".to_string(),
                version: "8.14.1".to_string(),
                ecosystem: "Runtime".to_string(),
                source: "distro-runtime:curl --version".to_string(),
            },
            InventoryPackage {
                name: "go".to_string(),
                version: "1.24.1".to_string(),
                ecosystem: "Runtime".to_string(),
                source: "runtime:go version".to_string(),
            },
        ];
        let deb_targets = collect_nvd_targets(&deb_inv);
        assert_eq!(deb_targets.len(), 1);
        assert_eq!(deb_targets[0].runtime_name, "go");

        // Fedora/RPM has no OSV distro feed, so distro-managed runtimes must still be scanned.
        let fedora_inv = vec![
            InventoryPackage {
                name: "php".to_string(),
                version: "8.1.18-1.fc37".to_string(),
                ecosystem: "Fedora".to_string(),
                source: "rpm -qa".to_string(),
            },
            InventoryPackage {
                name: "php".to_string(),
                version: "8.1.18".to_string(),
                ecosystem: "Runtime".to_string(),
                source: "distro-runtime:php -v".to_string(),
            },
        ];
        let fedora_targets = collect_nvd_targets(&fedora_inv);
        assert_eq!(fedora_targets.len(), 1);
        assert_eq!(fedora_targets[0].runtime_name, "php");
    }
}
