use std::collections::HashSet;
use std::time::Duration;

use reqwest::Client;
use serde::Deserialize;
use tracing::warn;

pub const DEFAULT_CISA_KEV_URL: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";

#[derive(Deserialize)]
struct KevFeed {
    #[serde(default)]
    vulnerabilities: Vec<KevEntry>,
}

#[derive(Deserialize)]
struct KevEntry {
    #[serde(rename = "cveID")]
    cve_id: String,
}

/// Fetch the CISA Known Exploited Vulnerabilities catalog and return the set of CVE IDs.
///
/// Fails softly (returning an empty set with a warning) so offline hosts or transient
/// upstream outages do not break local CVE scanning.
pub async fn fetch_kev_set(client: &Client, url: &str) -> HashSet<String> {
    let resp = match client
        .get(url)
        .timeout(Duration::from_secs(15))
        .send()
        .await
    {
        Ok(r) if r.status().is_success() => r,
        Ok(r) => {
            warn!(status = %r.status(), "CISA KEV feed returned non-200 status");
            return HashSet::new();
        }
        Err(err) => {
            warn!(error = %err, "failed to fetch CISA KEV feed");
            return HashSet::new();
        }
    };

    match super::read_bounded_bytes(resp, 16 * 1024 * 1024).await {
        Ok(bytes) => match std::str::from_utf8(&bytes) {
            Ok(body) => parse_kev_feed(body),
            Err(_) => {
                warn!("CISA KEV response was not valid UTF-8");
                HashSet::new()
            }
        },
        Err(err) => {
            warn!(error = %err, "failed to read bounded CISA KEV response body");
            HashSet::new()
        }
    }
}

/// Parse CISA KEV JSON text into a lookup set of uppercase CVE IDs.
pub fn parse_kev_feed(json_text: &str) -> HashSet<String> {
    let Ok(feed) = serde_json::from_str::<KevFeed>(json_text) else {
        return HashSet::new();
    };
    feed.vulnerabilities
        .into_iter()
        .map(|v| v.cve_id.trim().to_ascii_uppercase())
        .filter(|id| super::is_safe_advisory_id(id))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cisa_kev_json_feed() {
        let sample = r#"{
          "title": "CISA Catalog of Known Exploited Vulnerabilities",
          "vulnerabilities": [
            { "cveID": "CVE-2024-3094", "vendorProject": "XZ" },
            { "cveID": "CVE-2026-1234", "vendorProject": "Example" }
          ]
        }"#;
        let set = parse_kev_feed(sample);
        assert!(set.contains("CVE-2024-3094"));
        assert!(set.contains("CVE-2026-1234"));
        assert_eq!(set.len(), 2);
    }
}
