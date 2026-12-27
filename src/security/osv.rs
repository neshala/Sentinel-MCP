use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use reqwest::Client;
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tracing::warn;

use crate::models::{CveFinding, InventoryPackage};

pub const DEFAULT_OSV_BASE_URL: &str = "https://api.osv.dev";
const BATCH_CHUNK_SIZE: usize = 500;
const MAX_DETAIL_FETCHES: usize = 60;
const MAX_CONCURRENT_DETAIL_FETCHES: usize = 8;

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
    pub aliases: Vec<String>,
    #[serde(default)]
    pub summary: Option<String>,
    #[serde(default)]
    pub details: Option<String>,
    #[serde(default)]
    pub database_specific: Option<serde_json::Value>,
    #[serde(default)]
    pub severity: Vec<OsvSeverityEntry>,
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

    // Collect (package, osv_id) pairs across chunks
    let mut matched_pairs: Vec<(&InventoryPackage, String)> = Vec::new();
    let mut unique_vuln_ids: Vec<String> = Vec::new();
    let mut seen_ids: HashSet<String> = HashSet::new();

    for chunk in queryable.chunks(BATCH_CHUNK_SIZE) {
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

        let resp = client
            .post(&batch_url)
            .timeout(Duration::from_secs(20))
            .json(&req_body)
            .send()
            .await
            .map_err(|e| format!("OSV batch request failed: {e}"))?;

        if !resp.status().is_success() {
            return Err(format!("OSV batch API returned HTTP {}", resp.status()));
        }

        let raw_batch = super::read_bounded_bytes(resp, 8 * 1024 * 1024)
            .await
            .map_err(|e| format!("OSV batch body rejected: {e}"))?;
        let batch: OsvBatchResponse = serde_json::from_slice(&raw_batch)
            .map_err(|e| format!("failed to decode OSV batch response: {e}"))?;

        for (pkg, res_item) in chunk.iter().zip(batch.results) {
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

    // Hydrate details for up to MAX_DETAIL_FETCHES unique vulnerability IDs concurrently.
    let mut details_map: HashMap<String, OsvVulnDetail> = HashMap::new();
    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_DETAIL_FETCHES));
    let mut join_set = JoinSet::new();

    for vuln_id in unique_vuln_ids.into_iter().take(MAX_DETAIL_FETCHES) {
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

        findings.push(CveFinding {
            cve_id,
            package_name: pkg.name.clone(),
            package_version: pkg.version.clone(),
            ecosystem: pkg.ecosystem.clone(),
            severity,
            in_kev,
            ai_watchlist_match,
            summary,
            first_seen_at: now_secs,
            last_seen_at: now_secs,
        });
    }

    Ok(findings)
}

/// Normalize OSV severity into `CRITICAL` / `HIGH` / `MEDIUM` / `LOW` / `UNKNOWN`.
pub fn extract_severity(detail: &OsvVulnDetail) -> String {
    if let Some(ref db) = detail.database_specific {
        if let Some(sev) = db.get("severity").and_then(|v| v.as_str()) {
            let normalized = normalize_severity_label(sev);
            if normalized != "UNKNOWN" {
                return normalized;
            }
        }
    }

    // Fallback: inspect CVSS numeric score if present directly
    for entry in &detail.severity {
        if let Some(ref score) = entry.score {
            if let Ok(num) = score.trim().parse::<f32>() {
                return cvss_to_label(num);
            }
        }
    }

    "UNKNOWN".to_string()
}

fn normalize_severity_label(label: &str) -> String {
    match label.trim().to_ascii_uppercase().as_str() {
        "CRITICAL" => "CRITICAL".to_string(),
        "HIGH" => "HIGH".to_string(),
        "MODERATE" | "MEDIUM" => "MEDIUM".to_string(),
        "LOW" => "LOW".to_string(),
        _ => "UNKNOWN".to_string(),
    }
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
}
