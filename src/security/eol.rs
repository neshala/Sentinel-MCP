use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use chrono::NaiveDate;
use reqwest::Client;
use serde::Deserialize;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tracing::warn;

use crate::models::{EolCheckResult, EolStatus, InventoryPackage};

pub const DEFAULT_ENDOFLIFE_BASE_URL: &str = "https://endoflife.date";
const MAX_CONCURRENT_EOL_FETCHES: usize = 8;
const EOL_CACHE_MAX_ENTRIES: usize = 128;

type EolCacheMap = HashMap<(String, String), (Instant, Vec<EolCycle>)>;
static EOL_CACHE: LazyLock<Mutex<EolCacheMap>> = LazyLock::new(|| Mutex::new(HashMap::new()));

/// Target product + installed version pair to evaluate against `endoflife.date`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EolTarget {
    pub product: String,
    pub installed_version: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct EolCycle {
    #[serde(deserialize_with = "deserialize_string_or_number")]
    pub cycle: String,
    #[serde(default)]
    pub eol: Option<EolValue>,
    #[serde(default, deserialize_with = "deserialize_opt_string_or_number")]
    pub latest: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum EolValue {
    Bool(bool),
    Date(String),
}

fn deserialize_string_or_number<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let val = serde_json::Value::deserialize(deserializer)?;
    match val {
        serde_json::Value::String(s) => Ok(s),
        serde_json::Value::Number(n) => Ok(n.to_string()),
        other => Ok(other.to_string()),
    }
}

fn deserialize_opt_string_or_number<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let val = Option::<serde_json::Value>::deserialize(deserializer)?;
    Ok(val.and_then(|v| match v {
        serde_json::Value::String(s) => Some(s),
        serde_json::Value::Number(n) => Some(n.to_string()),
        _ => None,
    }))
}

/// Detect the local Linux OS distribution product and version from `/etc/os-release`.
///
/// On Debian systems, `/etc/os-release` only lists the major release (`VERSION_ID="13"`), so we
/// also check the sibling `debian_version` file (e.g. `/etc/debian_version` -> `13.8`) to avoid
/// false-positive `OUTDATED` alerts against point releases on `endoflife.date`.
pub fn detect_os_target(os_release_path: &Path) -> Option<EolTarget> {
    let content = fs::read_to_string(os_release_path).ok()?;
    let mut target = parse_os_release_target(&content)?;
    if target.product == "debian" && !target.installed_version.contains('.') {
        if let Some(parent) = os_release_path.parent() {
            if let Ok(deb_ver) = fs::read_to_string(parent.join("debian_version")) {
                if let Some(point_ver) =
                    parse_debian_point_version(&deb_ver, &target.installed_version)
                {
                    target.installed_version = point_ver;
                }
            }
        }
    }
    Some(target)
}

fn parse_debian_point_version(debian_version: &str, major: &str) -> Option<String> {
    let trimmed = debian_version.trim();
    if trimmed.is_empty() || !trimmed.starts_with(major) {
        return None;
    }
    let rest = trimmed.strip_prefix(major)?;
    if !rest.starts_with('.') {
        return None;
    }
    if trimmed
        .split('.')
        .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
    {
        Some(trimmed.to_string())
    } else {
        None
    }
}

pub fn parse_os_release_target(content: &str) -> Option<EolTarget> {
    let mut id = None;
    let mut version_id = None;

    for line in content.lines() {
        let trimmed = line.trim();
        if let Some(val) = trimmed.strip_prefix("ID=") {
            id = Some(
                val.trim_matches('"')
                    .trim_matches('\'')
                    .to_ascii_lowercase(),
            );
        } else if let Some(val) = trimmed.strip_prefix("VERSION_ID=") {
            version_id = Some(val.trim_matches('"').trim_matches('\'').to_string());
        }
    }

    let raw_id = id?;
    let version = version_id.filter(|v| !v.is_empty())?;
    let product = match raw_id.as_str() {
        "fedora" => "fedora",
        "debian" => "debian",
        "ubuntu" => "ubuntu",
        "rhel" => "rhel",
        "centos" => "centos",
        "centos-stream" => "centos-stream",
        "almalinux" => "almalinux",
        "rocky" => "rocky-linux",
        "alpine" => "alpine-linux",
        "opensuse-leap" => "opensuse",
        _ => return None,
    };

    Some(EolTarget {
        product: product.to_string(),
        installed_version: version,
    })
}

/// Map a runtime binary name (e.g. `php`, `mariadb`, `python3`, `node`) to its `endoflife.date` slug.
pub fn map_runtime_to_eol_product(runtime_name: &str) -> Option<&'static str> {
    match runtime_name.trim().to_ascii_lowercase().as_str() {
        "php" | "php-fpm" | "php-cli" => Some("php"),
        "mariadb" | "mariadbd" => Some("mariadb"),
        "mysql" | "mysqld" => Some("mysql"),
        "postgres" | "postgresql" | "psql" => Some("postgresql"),
        "nginx" => Some("nginx"),
        "node" | "nodejs" => Some("nodejs"),
        "python" | "python3" => Some("python"),
        "openssl" => Some("openssl"),
        "docker" | "dockerd" => Some("docker-engine"),
        "redis" | "redis-server" | "redis-cli" => Some("redis"),
        "httpd" | "apache2" => Some("apache-http-server"),
        "haproxy" => Some("haproxy"),
        "caddy" => Some("caddy"),
        "varnish" | "varnishd" => Some("varnish"),
        "memcached" => Some("memcached"),
        "clickhouse" | "clickhouse-server" => Some("clickhouse"),
        "go" => Some("go"),
        "ruby" => Some("ruby"),
        "perl" => Some("perl"),
        "git" => Some("git"),
        "sqlite" | "sqlite3" => Some("sqlite"),
        _ => None,
    }
}

/// Build the deduplicated list of EOL targets from `/etc/os-release` and discovered runtimes.
pub fn collect_eol_targets(
    inventory: &[InventoryPackage],
    os_release_path: &Path,
) -> Vec<EolTarget> {
    let mut targets = Vec::new();
    let mut seen_products = HashSet::new();

    if let Some(os_target) = detect_os_target(os_release_path) {
        if seen_products.insert(os_target.product.clone()) {
            targets.push(os_target);
        }
    }

    for pkg in inventory {
        if pkg.ecosystem != "Runtime" {
            continue;
        }
        if let Some(slug) = map_runtime_to_eol_product(&pkg.name) {
            if seen_products.insert(slug.to_string()) {
                targets.push(EolTarget {
                    product: slug.to_string(),
                    installed_version: pkg.version.clone(),
                });
            }
        }
    }

    targets
}

/// Query `endoflife.date` concurrently for all discovered OS/runtime targets and return
/// lifecycle results in the same order as `targets`.
pub async fn check_eol_targets(
    client: &Client,
    base_url: &str,
    targets: &[EolTarget],
    warn_days: u64,
    today: NaiveDate,
    checked_at: i64,
) -> Vec<EolCheckResult> {
    if targets.is_empty() {
        return Vec::new();
    }

    let base = base_url.trim_end_matches('/').to_string();
    let is_local_mock =
        base.starts_with("http://127.0.0.1") || base.starts_with("http://localhost");
    let ttl = Duration::from_secs(super::nvd::nvd_cache_ttl_secs());
    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_EOL_FETCHES));
    let mut join_set = JoinSet::new();

    for (idx, target) in targets.iter().cloned().enumerate() {
        let client = client.clone();
        let base_clone = base.clone();
        let url = format!("{base}/api/{}.json", target.product);
        let sem = sem.clone();
        join_set.spawn(async move {
            let cache_key = (base_clone, target.product.clone());
            if !is_local_mock {
                if let Ok(guard) = EOL_CACHE.lock() {
                    if let Some((ts, cycles)) = guard.get(&cache_key) {
                        if ts.elapsed() < ttl {
                            return Some((
                                idx,
                                evaluate_cycles(
                                    &target.product,
                                    &target.installed_version,
                                    cycles,
                                    warn_days as i64,
                                    today,
                                    checked_at,
                                ),
                            ));
                        }
                    }
                }
            }
            let _permit = sem.acquire_owned().await.ok();
            match client
                .get(&url)
                .timeout(Duration::from_secs(10))
                .send()
                .await
            {
                Ok(resp) if resp.status().is_success() => {
                    match super::read_bounded_bytes(resp, 2 * 1024 * 1024).await {
                        Ok(bytes) => match serde_json::from_slice::<Vec<EolCycle>>(&bytes) {
                            Ok(cycles) => {
                                if !is_local_mock && !cycles.is_empty() {
                                    if let Ok(mut guard) = EOL_CACHE.lock() {
                                        if guard.len() >= EOL_CACHE_MAX_ENTRIES
                                            && !guard.contains_key(&cache_key)
                                        {
                                            if let Some(oldest) = guard
                                                .iter()
                                                .min_by_key(|(_, (ts, _))| *ts)
                                                .map(|(k, _)| k.clone())
                                            {
                                                guard.remove(&oldest);
                                            }
                                        }
                                        guard.insert(cache_key, (Instant::now(), cycles.clone()));
                                    }
                                }
                                Some((
                                    idx,
                                    evaluate_cycles(
                                        &target.product,
                                        &target.installed_version,
                                        &cycles,
                                        warn_days as i64,
                                        today,
                                        checked_at,
                                    ),
                                ))
                            }
                            Err(err) => {
                                warn!(product = %target.product, error = %err, "failed to decode endoflife.date response");
                                None
                            }
                        },
                        Err(err) => {
                            warn!(product = %target.product, error = %err, "endoflife.date response exceeded size cap");
                            None
                        }
                    }
                }
                Ok(resp) => {
                    warn!(product = %target.product, status = %resp.status(), "endoflife.date returned non-200");
                    None
                }
                Err(err) => {
                    warn!(product = %target.product, error = %err.without_url(), "failed to reach endoflife.date");
                    None
                }
            }
        });
    }

    let mut indexed = Vec::with_capacity(targets.len());
    while let Some(res) = join_set.join_next().await {
        if let Ok(Some(item)) = res {
            indexed.push(item);
        }
    }
    indexed.sort_by_key(|(idx, _)| *idx);
    indexed.into_iter().map(|(_, r)| r).collect()
}

/// Pure lifecycle evaluator comparing an installed version against `endoflife.date` release cycles.
pub fn evaluate_cycles(
    product: &str,
    installed_version: &str,
    cycles: &[EolCycle],
    warn_days: i64,
    today: NaiveDate,
    checked_at: i64,
) -> EolCheckResult {
    let mut latest_overall: Option<String> = None;
    for c in cycles {
        let candidate = c.latest.as_deref().unwrap_or(c.cycle.as_str()).trim();
        if candidate.is_empty() {
            continue;
        }
        let is_better = match latest_overall.as_deref() {
            None => true,
            Some(cur) => compare_versions(candidate, cur) == Ordering::Greater,
        };
        if is_better {
            latest_overall = Some(candidate.to_string());
        }
    }

    let matched = find_matching_cycle(installed_version, cycles);

    let Some(cycle) = matched else {
        return EolCheckResult {
            product: product.to_string(),
            installed_version: installed_version.to_string(),
            cycle: None,
            latest_in_cycle: None,
            latest_overall,
            eol_date: None,
            days_until_eol: None,
            status: EolStatus::Unknown,
            summary: format!("{product} {installed_version} did not match a known release cycle"),
            checked_at,
        };
    };

    // Guarantee latest_overall is never lower than latest_in_cycle.
    if let Some(ref in_cycle) = cycle.latest {
        if latest_overall
            .as_deref()
            .is_none_or(|ov| compare_versions(in_cycle, ov) == Ordering::Greater)
        {
            latest_overall = Some(in_cycle.clone());
        }
    }

    let (is_eol, eol_date_str, days_until_eol) = match &cycle.eol {
        Some(EolValue::Bool(true)) => (true, Some("EOL".to_string()), Some(-1)),
        Some(EolValue::Bool(false)) | None => (false, None, None),
        Some(EolValue::Date(date_str)) => {
            if let Ok(eol_date) = NaiveDate::parse_from_str(date_str, "%Y-%m-%d") {
                let days = (eol_date - today).num_days();
                (days < 0, Some(date_str.clone()), Some(days))
            } else {
                (false, Some(date_str.clone()), None)
            }
        }
    };

    let is_outdated_patch = cycle
        .latest
        .as_deref()
        .map(|latest| compare_versions(installed_version, latest) == std::cmp::Ordering::Less)
        .unwrap_or(false);

    let status = if is_eol {
        EolStatus::Eol
    } else if days_until_eol.map(|d| d <= warn_days).unwrap_or(false) {
        EolStatus::EolSoon
    } else if is_outdated_patch {
        EolStatus::Outdated
    } else {
        EolStatus::Current
    };

    let summary = match status {
        EolStatus::Eol => format!(
            "{product} {installed_version} (cycle {}) is END-OF-LIFE (eol={}, latest overall={})",
            cycle.cycle,
            eol_date_str.as_deref().unwrap_or("past"),
            latest_overall.as_deref().unwrap_or("unknown")
        ),
        EolStatus::EolSoon => format!(
            "{product} {installed_version} (cycle {}) reaches EOL in {} days ({})",
            cycle.cycle,
            days_until_eol.unwrap_or(0),
            eol_date_str.as_deref().unwrap_or("soon")
        ),
        EolStatus::Outdated => format!(
            "{product} {installed_version} is behind latest patch {} in cycle {}",
            cycle.latest.as_deref().unwrap_or("unknown"),
            cycle.cycle
        ),
        EolStatus::Current => format!(
            "{product} {installed_version} is up-to-date in cycle {} (eol={})",
            cycle.cycle,
            eol_date_str.as_deref().unwrap_or("active")
        ),
        EolStatus::Unknown => format!("{product} {installed_version} lifecycle unknown"),
    };

    EolCheckResult {
        product: product.to_string(),
        installed_version: installed_version.to_string(),
        cycle: Some(cycle.cycle.clone()),
        latest_in_cycle: cycle.latest.clone(),
        latest_overall,
        eol_date: eol_date_str,
        days_until_eol,
        status,
        summary,
        checked_at,
    }
}

fn find_matching_cycle<'a>(installed: &str, cycles: &'a [EolCycle]) -> Option<&'a EolCycle> {
    let norm = installed.trim().trim_start_matches('v');
    // Prefer exact match, then longest dotted prefix match (e.g., "8.5.13" matches "8.5" over "8").
    cycles
        .iter()
        .filter(|c| {
            let cyc = c.cycle.trim().trim_start_matches('v');
            norm == cyc
                || norm
                    .strip_prefix(cyc)
                    .map(|rest| rest.starts_with('.') || rest.starts_with('-'))
                    .unwrap_or(false)
        })
        .max_by_key(|c| c.cycle.len())
}

/// Compare dotted numeric versions (e.g. `8.5.13` < `8.5.14`, `12.3.4` == `12.3.4`).
pub fn compare_versions(a: &str, b: &str) -> std::cmp::Ordering {
    let parse_parts = |s: &str| -> Vec<u64> {
        let core = s
            .trim()
            .trim_start_matches('v')
            .split(['-', '+'])
            .next()
            .unwrap_or("");
        core.split('.')
            .filter_map(|part| part.parse::<u64>().ok())
            .collect()
    };

    let pa = parse_parts(a);
    let pb = parse_parts(b);
    let max_len = pa.len().max(pb.len());

    for i in 0..max_len {
        let va = pa.get(i).copied().unwrap_or(0);
        let vb = pb.get(i).copied().unwrap_or(0);
        match va.cmp(&vb) {
            std::cmp::Ordering::Equal => continue,
            other => return other,
        }
    }
    std::cmp::Ordering::Equal
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evaluates_outdated_eol_and_current_cycles() {
        let cycles: Vec<EolCycle> = serde_json::from_str(
            r#"[
              {"cycle":"8.5","eol":"2029-12-31","latest":"8.5.14"},
              {"cycle":"8.3","eol":"2027-02-01","latest":"8.3.20"},
              {"cycle":"8.1","eol":"2025-12-31","latest":"8.1.33"}
            ]"#,
        )
        .unwrap();

        let today = NaiveDate::from_ymd_opt(2026, 12, 26).unwrap();

        // Behind latest patch -> Outdated
        let outdated = evaluate_cycles("php", "8.5.13", &cycles, 90, today, 1000);
        assert_eq!(outdated.status, EolStatus::Outdated);
        assert_eq!(outdated.latest_in_cycle.as_deref(), Some("8.5.14"));

        // Up to date -> Current
        let current = evaluate_cycles("php", "8.5.14", &cycles, 90, today, 1000);
        assert_eq!(current.status, EolStatus::Current);

        // Within 90 days of EOL -> EolSoon
        let soon = evaluate_cycles("php", "8.3.20", &cycles, 90, today, 1000);
        assert_eq!(soon.status, EolStatus::EolSoon);
        assert!(soon.days_until_eol.unwrap() > 0 && soon.days_until_eol.unwrap() <= 90);

        // Past EOL date -> Eol
        let eol = evaluate_cycles("php", "8.1.33", &cycles, 90, today, 1000);
        assert_eq!(eol.status, EolStatus::Eol);
    }

    #[test]
    fn parses_fedora_and_ubuntu_os_release() {
        let fedora = parse_os_release_target("ID=fedora\nVERSION_ID=45\n").unwrap();
        assert_eq!(fedora.product, "fedora");
        assert_eq!(fedora.installed_version, "45");

        let ubuntu = parse_os_release_target("ID=\"ubuntu\"\nVERSION_ID=\"24.04\"\n").unwrap();
        assert_eq!(ubuntu.product, "ubuntu");
        assert_eq!(ubuntu.installed_version, "24.04");
    }

    #[test]
    fn compares_semantic_versions_correctly() {
        use std::cmp::Ordering;
        assert_eq!(compare_versions("8.5.13", "8.5.14"), Ordering::Less);
        assert_eq!(compare_versions("8.5.14", "8.5.14"), Ordering::Equal);
        assert_eq!(compare_versions("12.3.4", "12.3.10"), Ordering::Less);
        assert_eq!(compare_versions("4.0.3", "4.0.2"), Ordering::Greater);
    }

    #[test]
    fn detects_debian_point_release_and_alpine_slug() {
        let dir = tempfile::tempdir().unwrap();
        let os_rel = dir.path().join("os-release");
        fs::write(&os_rel, "ID=debian\nVERSION_ID=\"13\"\n").unwrap();
        fs::write(dir.path().join("debian_version"), "13.8\n").unwrap();
        let deb = detect_os_target(&os_rel).unwrap();
        assert_eq!(deb.product, "debian");
        assert_eq!(deb.installed_version, "13.8");

        let alpine = parse_os_release_target("ID=alpine\nVERSION_ID=3.23.0\n").unwrap();
        assert_eq!(alpine.product, "alpine-linux");
    }
}
