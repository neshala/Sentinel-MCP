use std::collections::{HashMap, HashSet};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use reqwest::Client;
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tracing::warn;

use crate::models::{CveFinding, InventoryPackage};

pub const DEFAULT_OSV_BASE_URL: &str = "https://api.osv.dev";
const BATCH_CHUNK_SIZE: usize = 500;
const MAX_CONCURRENT_BATCH_CHUNKS: usize = 4;
const MAX_DETAIL_FETCHES: usize = 60;
const MAX_CONCURRENT_DETAIL_FETCHES: usize = 8;
const MAX_OSV_DETAIL_CACHE_ENTRIES: usize = 1024;

type OsvDetailCacheMap = HashMap<(String, String), (Instant, OsvVulnDetail)>;

static OSV_DETAIL_CACHE: LazyLock<Mutex<OsvDetailCacheMap>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

#[derive(Serialize)]
struct OsvBatchRequest {
    queries: Vec<OsvQuery>,
}

#[derive(Serialize)]
struct OsvQuery {
    version: String,
    package: OsvPackage,
}

#[derive(Serialize)]
struct OsvPackage {
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    ecosystem: Option<String>,
}

#[derive(Deserialize)]
struct OsvBatchResponse {
    #[serde(default)]
    results: Vec<OsvBatchResultItem>,
}

#[derive(Deserialize)]
struct OsvBatchResultItem {
    #[serde(default)]
    vulns: Vec<OsvVulnStub>,
}

#[derive(Deserialize)]
struct OsvVulnStub {
    id: String,
}

#[derive(Deserialize, Debug, Clone)]
pub struct OsvVulnDetail {
    pub id: String,
    #[serde(default)]
    pub published: Option<String>,
    #[serde(default)]
    pub aliases: Vec<String>,
    #[serde(default)]
    pub summary: Option<String>,
    #[serde(default)]
    pub details: Option<String>,
    #[serde(default)]
    pub database_specific: Option<serde_json::Value>,
    #[serde(default)]
    pub severity: Vec<OsvSeverityEntry>,
    #[serde(default)]
    pub affected: Vec<OsvAffectedEntry>,
}

#[derive(Deserialize, Debug, Clone)]
pub struct OsvAffectedEntry {
    #[serde(default)]
    pub package: Option<OsvAffectedPackage>,
    #[serde(default)]
    pub ranges: Vec<OsvRangeEntry>,
}

#[derive(Deserialize, Debug, Clone)]
pub struct OsvAffectedPackage {
    #[serde(default)]
    pub name: Option<String>,
}

#[derive(Deserialize, Debug, Clone)]
pub struct OsvRangeEntry {
    #[serde(default)]
    pub events: Vec<OsvRangeEvent>,
}

#[derive(Deserialize, Debug, Clone)]
pub struct OsvRangeEvent {
    #[serde(default)]
    pub fixed: Option<String>,
}

#[derive(Deserialize, Debug, Clone)]
pub struct OsvSeverityEntry {
    #[serde(rename = "type")]
    pub kind: Option<String>,
    pub score: Option<String>,
}

/// Query OSV.dev batch API for the discovered inventory, hydrate matched vulnerabilities,
/// cross-reference CISA KEV IDs, and tag AI/MCP watchlist keyword hits.
pub async fn query_osv_batch(
    client: &Client,
    base_url: &str,
    inventory: &[InventoryPackage],
    kev_ids: &HashSet<String>,
    watchlist_keywords: &[String],
    now_secs: i64,
) -> Result<Vec<CveFinding>, String> {
    let queryable: Vec<&InventoryPackage> = inventory
        .iter()
        .filter(|p| {
            !matches!(p.ecosystem.as_str(), "Runtime" | "Fedora" | "Linux")
                && !p.name.is_empty()
                && !p.version.is_empty()
        })
        .collect();

    if queryable.is_empty() {
        return Ok(Vec::new());
    }

    let base = base_url.trim_end_matches('/');
    let batch_url = format!("{base}/v1/querybatch");

    // Collect (package_index, osv_id) pairs across chunks with bounded concurrency & 429/5xx retry
    let mut matched_pairs: Vec<(&InventoryPackage, String)> = Vec::new();
    let mut unique_vuln_ids: Vec<String> = Vec::new();
    let mut seen_ids: HashSet<String> = HashSet::new();

    let chunk_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_BATCH_CHUNKS));
    let mut chunk_set = JoinSet::new();

    for (chunk_idx, chunk) in queryable.chunks(BATCH_CHUNK_SIZE).enumerate() {
        let req_body = OsvBatchRequest {
            queries: chunk
                .iter()
                .map(|p| OsvQuery {
                    version: p.version.clone(),
                    package: OsvPackage {
                        name: p.name.clone(),
                        ecosystem: Some(p.ecosystem.clone()),
                    },
                })
                .collect(),
        };
        let client = client.clone();
        let batch_url = batch_url.clone();
        let sem = chunk_sem.clone();

        chunk_set.spawn(async move {
            let _permit = sem.acquire_owned().await.ok();
            let mut last_err = String::new();
            for attempt in 0..3 {
                let resp = match client
                    .post(&batch_url)
                    .timeout(Duration::from_secs(20))
                    .json(&req_body)
                    .send()
                    .await
                {
                    Ok(r) => r,
                    Err(e) => {
                        last_err = format!("OSV batch request failed: {}", e.without_url());
                        if attempt < 2 {
                            tokio::time::sleep(Duration::from_millis(800 * (1u64 << attempt)))
                                .await;
                            continue;
                        }
                        return Err(last_err);
                    }
                };

                if resp.status().as_u16() == 429 || resp.status().is_server_error() {
                    last_err = format!("OSV batch API returned HTTP {}", resp.status());
                    if attempt < 2 {
                        tokio::time::sleep(Duration::from_millis(1000 * (1u64 << attempt))).await;
                        continue;
                    }
                    return Err(last_err);
                }

                if !resp.status().is_success() {
                    return Err(format!("OSV batch API returned HTTP {}", resp.status()));
                }

                let raw_batch = super::read_bounded_bytes(resp, 8 * 1024 * 1024)
                    .await
                    .map_err(|e| format!("OSV batch body rejected: {e}"))?;
                let batch: OsvBatchResponse = serde_json::from_slice(&raw_batch)
                    .map_err(|e| format!("failed to decode OSV batch response: {e}"))?;
                return Ok((chunk_idx, batch.results));
            }
            Err(last_err)
        });
    }

    let mut chunk_results: Vec<(usize, Vec<OsvBatchResultItem>)> = Vec::new();
    while let Some(res) = chunk_set.join_next().await {
        let pair = res.map_err(|e| format!("OSV batch task panicked: {e}"))??;
        chunk_results.push(pair);
    }
    chunk_results.sort_by_key(|(idx, _)| *idx);

    for (chunk_idx, results) in chunk_results {
        let start = chunk_idx * BATCH_CHUNK_SIZE;
        let end = (start + BATCH_CHUNK_SIZE).min(queryable.len());
        for (pkg, res_item) in queryable[start..end].iter().zip(results) {
            for stub in res_item.vulns {
                if !super::is_safe_advisory_id(&stub.id) {
                    continue;
                }
                if seen_ids.insert(stub.id.clone()) {
                    unique_vuln_ids.push(stub.id.clone());
                }
                matched_pairs.push((*pkg, stub.id));
            }
        }
    }

    if matched_pairs.is_empty() {
        return Ok(Vec::new());
    }

    // Hydrate details for up to MAX_DETAIL_FETCHES unique vulnerability IDs concurrently,
    // reusing cached details across Hub multi-node scans (bypassed for local test mocks).
    let mut details_map: HashMap<String, OsvVulnDetail> = HashMap::new();
    let use_cache = !base.starts_with("http://127.0.0.1") && !base.starts_with("http://localhost");
    let cache_ttl = Duration::from_secs(super::nvd::nvd_cache_ttl_secs());
    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_DETAIL_FETCHES));
    let mut join_set = JoinSet::new();

    for vuln_id in unique_vuln_ids.into_iter().take(MAX_DETAIL_FETCHES) {
        if use_cache {
            if let Ok(guard) = OSV_DETAIL_CACHE.lock() {
                if let Some((ts, cached)) = guard.get(&(base.to_string(), vuln_id.clone())) {
                    if ts.elapsed() < cache_ttl {
                        details_map.insert(vuln_id, cached.clone());
                        continue;
                    }
                }
            }
        }
        let client = client.clone();
        let url = format!("{base}/v1/vulns/{vuln_id}");
        let sem = sem.clone();
        join_set.spawn(async move {
            let _permit = sem.acquire_owned().await.ok();
            match client
                .get(&url)
                .timeout(Duration::from_secs(10))
                .send()
                .await
            {
                Ok(r) if r.status().is_success() => {
                    match super::read_bounded_bytes(r, 1024 * 1024).await {
                        Ok(bytes) => match serde_json::from_slice::<OsvVulnDetail>(&bytes) {
                            Ok(detail) => Some((vuln_id, detail)),
                            Err(err) => {
                                warn!(vuln_id = %vuln_id, error = %err, "failed to decode OSV vuln detail");
                                None
                            }
                        },
                        Err(err) => {
                            warn!(vuln_id = %vuln_id, error = %err, "OSV vuln detail exceeded size cap");
                            None
                        }
                    }
                }
                Ok(r) => {
                    warn!(vuln_id = %vuln_id, status = %r.status(), "failed to hydrate OSV vuln");
                    None
                }
                Err(err) => {
                    warn!(vuln_id = %vuln_id, error = %err.without_url(), "OSV vuln detail fetch failed");
                    None
                }
            }
        });
    }

    while let Some(res) = join_set.join_next().await {
        if let Ok(Some((vuln_id, detail))) = res {
            if use_cache {
                if let Ok(mut guard) = OSV_DETAIL_CACHE.lock() {
                    if guard.len() >= MAX_OSV_DETAIL_CACHE_ENTRIES {
                        guard.retain(|_, (ts, _)| ts.elapsed() < cache_ttl);
                        if guard.len() >= MAX_OSV_DETAIL_CACHE_ENTRIES {
                            if let Some(oldest_key) = guard
                                .iter()
                                .min_by_key(|(_, (ts, _))| *ts)
                                .map(|(k, _)| k.clone())
                            {
                                guard.remove(&oldest_key);
                            }
                        }
                    }
                    guard.insert(
                        (base.to_string(), vuln_id.clone()),
                        (Instant::now(), detail.clone()),
                    );
                }
            }
            details_map.insert(vuln_id, detail);
        }
    }

    let normalized_keywords: Vec<String> = watchlist_keywords
        .iter()
        .map(|k| k.trim().to_ascii_lowercase())
        .filter(|k| !k.is_empty())
        .collect();

    let mut findings = Vec::new();
    let mut dedup = HashSet::new();

    for (pkg, osv_id) in matched_pairs {
        let detail = details_map.get(&osv_id);
        let cve_id = detail
            .and_then(|d| d.aliases.iter().find(|a| a.starts_with("CVE-")).cloned())
            .unwrap_or_else(|| osv_id.clone());

        let dedup_key = (
            cve_id.clone(),
            pkg.name.clone(),
            pkg.version.clone(),
            pkg.ecosystem.clone(),
        );
        if !dedup.insert(dedup_key) {
            continue;
        }

        let in_kev = kev_ids.contains(&cve_id)
            || detail
                .map(|d| d.aliases.iter().any(|a| kev_ids.contains(a)))
                .unwrap_or(false);

        let severity = detail
            .map(extract_severity)
            .unwrap_or_else(|| "UNKNOWN".to_string());

        let summary = detail
            .and_then(|d| d.summary.clone().or_else(|| d.details.clone()))
            .unwrap_or_else(|| format!("Vulnerability {cve_id} reported by OSV"));
        let summary = truncate_summary(&summary, 1200);

        let haystack =
            format!("{} {} {} {}", cve_id, pkg.name, pkg.ecosystem, summary).to_ascii_lowercase();
        let ai_watchlist_match = normalized_keywords
            .iter()
            .any(|kw| haystack.contains(kw.as_str()));

        let fixed_version = detail.and_then(|d| extract_fixed_version(d, &pkg.name));
        let published_at = detail
            .and_then(|d| d.published.as_deref())
            .and_then(|s| s.get(..10))
            .filter(|d| d.len() == 10 && d.as_bytes()[4] == b'-' && d.as_bytes()[7] == b'-')
            .map(str::to_string);

        findings.push(CveFinding {
            cve_id,
            package_name: pkg.name.clone(),
            package_version: pkg.version.clone(),
            fixed_version,
            ecosystem: pkg.ecosystem.clone(),
            severity,
            in_kev,
            ai_watchlist_match,
            summary,
            published_at,
            first_seen_at: now_secs,
            last_seen_at: now_secs,
        });
    }

    Ok(findings)
}

/// Extract the first non-empty fixed/patched version for `pkg_name` from OSV `affected[].ranges[].events[].fixed`.
fn extract_fixed_version(detail: &OsvVulnDetail, pkg_name: &str) -> Option<String> {
    let mut fallback: Option<String> = None;
    for aff in &detail.affected {
        let pkg_matches = aff
            .package
            .as_ref()
            .and_then(|p| p.name.as_deref())
            .map(|n| n.eq_ignore_ascii_case(pkg_name))
            .unwrap_or(false);
        for range in &aff.ranges {
            for ev in &range.events {
                if let Some(ref fixed) = ev.fixed {
                    let trimmed = fixed.trim();
                    if !trimmed.is_empty() && trimmed != "0" {
                        if pkg_matches {
                            return Some(trimmed.to_string());
                        }
                        if fallback.is_none() {
                            fallback = Some(trimmed.to_string());
                        }
                    }
                }
            }
        }
    }
    fallback
}

/// Normalize OSV severity into `CRITICAL` / `HIGH` / `MEDIUM` / `LOW` / `UNKNOWN`.
pub fn extract_severity(detail: &OsvVulnDetail) -> String {
    if let Some(ref db) = detail.database_specific {
        for key in ["severity", "urgency", "ubuntu_priority"] {
            if let Some(sev) = db.get(key).and_then(|v| v.as_str()) {
                let normalized = normalize_severity_label(sev);
                if normalized != "UNKNOWN" {
                    return normalized;
                }
            }
        }
    }

    // Fallback: inspect CVSS numeric score or CVSS v3.x vector string
    for entry in &detail.severity {
        if let Some(ref score) = entry.score {
            let trimmed = score.trim();
            if let Ok(num) = trimmed.parse::<f32>() {
                return cvss_to_label(num);
            }
            if let Some(num) = compute_cvss_v3_base_score(trimmed) {
                return cvss_to_label(num);
            }
        }
    }

    "UNKNOWN".to_string()
}

fn normalize_severity_label(label: &str) -> String {
    match label.trim().to_ascii_uppercase().as_str() {
        "CRITICAL" => "CRITICAL".to_string(),
        "HIGH" | "IMPORTANT" | "END-OF-LIFE" => "HIGH".to_string(),
        "MODERATE" | "MEDIUM" => "MEDIUM".to_string(),
        "LOW" | "UNIMPORTANT" | "NEGLIGIBLE" => "LOW".to_string(),
        _ => "UNKNOWN".to_string(),
    }
}

/// Compute approximate CVSS v3.0 / v3.1 base score from a vector string
/// (e.g. `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` -> `9.8`).
fn compute_cvss_v3_base_score(vector: &str) -> Option<f32> {
    if !(vector.starts_with("CVSS:3.0/") || vector.starts_with("CVSS:3.1/")) {
        return None;
    }
    let (mut av, mut ac, mut pr, mut ui, mut s, mut c, mut i, mut a) =
        ("", "", "", "", "", "", "", "");
    for part in vector.split('/').skip(1) {
        if let Some((k, v)) = part.split_once(':') {
            match k {
                "AV" => av = v,
                "AC" => ac = v,
                "PR" => pr = v,
                "UI" => ui = v,
                "S" => s = v,
                "C" => c = v,
                "I" => i = v,
                "A" => a = v,
                _ => {}
            }
        }
    }
    let scope_changed = match s {
        "U" => false,
        "C" => true,
        _ => return None,
    };
    let av_w = match av {
        "N" => 0.85_f64,
        "A" => 0.62,
        "L" => 0.55,
        "P" => 0.20,
        _ => return None,
    };
    let ac_w = match ac {
        "L" => 0.77_f64,
        "H" => 0.44,
        _ => return None,
    };
    let pr_w = match (pr, scope_changed) {
        ("N", _) => 0.85_f64,
        ("L", false) => 0.62,
        ("L", true) => 0.68,
        ("H", false) => 0.27,
        ("H", true) => 0.50,
        _ => return None,
    };
    let ui_w = match ui {
        "N" => 0.85_f64,
        "R" => 0.62,
        _ => return None,
    };
    let cia = |v: &str| match v {
        "H" => Some(0.56_f64),
        "L" => Some(0.22),
        "N" => Some(0.0),
        _ => None,
    };
    let iss = 1.0 - (1.0 - cia(c)?) * (1.0 - cia(i)?) * (1.0 - cia(a)?);
    if iss <= 0.0 {
        return Some(0.0);
    }
    let impact = if scope_changed {
        7.52 * (iss - 0.029) - 3.25 * (iss - 0.02).powf(15.0)
    } else {
        6.42 * iss
    };
    if impact <= 0.0 {
        return Some(0.0);
    }
    let exploitability = 8.22 * av_w * ac_w * pr_w * ui_w;
    let raw = if scope_changed {
        (1.08 * (impact + exploitability)).min(10.0)
    } else {
        (impact + exploitability).min(10.0)
    };
    Some(((raw * 10.0).ceil() / 10.0) as f32)
}

fn cvss_to_label(score: f32) -> String {
    if score >= 9.0 {
        "CRITICAL".to_string()
    } else if score >= 7.0 {
        "HIGH".to_string()
    } else if score >= 4.0 {
        "MEDIUM".to_string()
    } else if score > 0.0 {
        "LOW".to_string()
    } else {
        "UNKNOWN".to_string()
    }
}

fn truncate_summary(input: &str, max_chars: usize) -> String {
    let single_line = input.lines().next().unwrap_or(input).trim();
    if single_line.chars().count() <= max_chars {
        single_line.to_string()
    } else {
        let prefix: String = single_line
            .chars()
            .take(max_chars.saturating_sub(3))
            .collect();
        format!("{prefix}...")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        routing::{get, post},
        Json, Router,
    };
    use serde_json::json;

    #[tokio::test]
    async fn queries_osv_batch_hydrates_cve_aliases_kev_and_ai_watchlist() {
        let app = Router::new()
            .route(
                "/v1/querybatch",
                post(|| async {
                    Json(json!({
                        "results": [
                            { "vulns": [ { "id": "GHSA-aaaa-bbbb-cccc" } ] }
                        ]
                    }))
                }),
            )
            .route(
                "/v1/vulns/GHSA-aaaa-bbbb-cccc",
                get(|| async {
                    Json(json!({
                        "id": "GHSA-aaaa-bbbb-cccc",
                        "aliases": ["CVE-2026-4242"],
                        "summary": "Prompt injection bypass in MCP server SDK",
                        "database_specific": { "severity": "CRITICAL" }
                    }))
                }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let inventory = vec![InventoryPackage {
            name: "@modelcontextprotocol/sdk".to_string(),
            version: "1.0.0".to_string(),
            ecosystem: "npm".to_string(),
            source: "package-lock.json".to_string(),
        }];
        let mut kev = HashSet::new();
        kev.insert("CVE-2026-4242".to_string());

        let watchlist = vec!["mcp".to_string(), "prompt injection".to_string()];
        let client = Client::new();
        let findings = query_osv_batch(
            &client,
            &format!("http://{addr}"),
            &inventory,
            &kev,
            &watchlist,
            1_700_000_000,
        )
        .await
        .expect("OSV batch should succeed");

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].cve_id, "CVE-2026-4242");
        assert_eq!(findings[0].severity, "CRITICAL");
        assert!(findings[0].in_kev);
        assert!(findings[0].ai_watchlist_match);

        server.abort();
    }

    #[test]
    fn extracts_severity_from_debian_urgency_and_cvss_v3_vectors() {
        let deb_detail = OsvVulnDetail {
            id: "DEBIAN-CVE-2026-0001".to_string(),
            published: None,
            aliases: vec!["CVE-2026-0001".to_string()],
            summary: None,
            details: None,
            database_specific: Some(json!({ "urgency": "high" })),
            severity: Vec::new(),
            affected: Vec::new(),
        };
        assert_eq!(extract_severity(&deb_detail), "HIGH");

        let cvss_detail = OsvVulnDetail {
            id: "GHSA-test".to_string(),
            published: None,
            aliases: Vec::new(),
            summary: None,
            details: None,
            database_specific: None,
            severity: vec![OsvSeverityEntry {
                kind: Some("CVSS_V3".to_string()),
                score: Some("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H".to_string()),
            }],
            affected: Vec::new(),
        };
        assert_eq!(extract_severity(&cvss_detail), "CRITICAL");
    }
}
