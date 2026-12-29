use std::collections::HashSet;
use std::path::Path;
use std::time::Duration;

use tokio::process::Command;
use tokio::time::timeout;

use crate::models::CveFinding;

/// Run a strictly non-root, read-only `apt-get` upgrade simulation on Debian/Ubuntu systems
/// (`apt-get -s -o Debug::NoLocking=true upgrade`) and extract pending security updates.
pub async fn collect_apt_security_updates(
    ecosystem: &str,
    watchlist_keywords: &[String],
    now_secs: i64,
) -> Vec<CveFinding> {
    if !Path::new("/var/lib/dpkg/status").exists() {
        return Vec::new();
    }

    let Ok(Ok(output)) = timeout(
        Duration::from_secs(12),
        Command::new("apt-get")
            .args(["-s", "-o", "Debug::NoLocking=true", "upgrade"])
            .output(),
    )
    .await
    else {
        return Vec::new();
    };

    if !output.status.success() {
        return Vec::new();
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    parse_apt_simulated_upgrade(&stdout, ecosystem, watchlist_keywords, now_secs)
}

/// Parse simulated `apt-get -s upgrade` lines of the form:
/// `Inst openssl [3.0.13-0ubuntu3.1] (3.0.13-0ubuntu3.4 Ubuntu:24.04/noble-security [amd64])`
pub fn parse_apt_simulated_upgrade(
    output: &str,
    ecosystem: &str,
    watchlist_keywords: &[String],
    now_secs: i64,
) -> Vec<CveFinding> {
    let normalized_keywords: Vec<String> = watchlist_keywords
        .iter()
        .map(|k| k.trim().to_ascii_lowercase())
        .filter(|k| !k.is_empty())
        .collect();

    let mut findings = Vec::new();
    let mut seen = HashSet::new();

    for line in output.lines() {
        let Some(rest) = line.trim().strip_prefix("Inst ") else {
            continue;
        };
        let Some((pkg_part, paren_part)) = rest.split_once('(') else {
            continue;
        };
        let Some((inside_paren, _)) = paren_part.rsplit_once(')') else {
            continue;
        };

        // Keep only updates originating from a security repository/pocket.
        if !inside_paren.to_ascii_lowercase().contains("security") {
            continue;
        }

        let pkg_name = pkg_part
            .split_whitespace()
            .next()
            .unwrap_or_default()
            .trim();
        let new_version = inside_paren
            .split_whitespace()
            .next()
            .unwrap_or_default()
            .trim();
        if pkg_name.is_empty() || new_version.is_empty() {
            continue;
        }

        let old_version = pkg_part
            .split_once('[')
            .and_then(|(_, after)| after.split_once(']'))
            .map(|(v, _)| v.trim())
            .unwrap_or("installed");

        let advisory_id = format!("APT-SEC-{pkg_name}");
        if !seen.insert((pkg_name.to_string(), new_version.to_string())) {
            continue;
        }

        let summary = format!(
            "Pending {ecosystem} security update for {pkg_name}: {old_version} -> {new_version}"
        );
        let haystack = format!("{advisory_id} {pkg_name} {summary}").to_ascii_lowercase();
        let ai_watchlist_match = normalized_keywords
            .iter()
            .any(|kw| haystack.contains(kw.as_str()));

        findings.push(CveFinding {
            cve_id: advisory_id,
            package_name: pkg_name.to_string(),
            package_version: old_version.to_string(),
            fixed_version: Some(new_version.to_string()),
            ecosystem: ecosystem.to_string(),
            severity: "HIGH".to_string(),
            in_kev: false,
            ai_watchlist_match,
            summary,
            published_at: None,
            first_seen_at: now_secs,
            last_seen_at: now_secs,
        });
    }

    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_apt_simulated_security_upgrades_only() {
        let sample = r#"NOTE: This is only a simulation!
Inst openssl [3.0.13-0ubuntu3.1] (3.0.13-0ubuntu3.4 Ubuntu:24.04/noble-security [amd64])
Inst tzdata [2024a-2ubuntu1] (2024a-2ubuntu1.1 Ubuntu:24.04/noble-updates [all])
Inst libcurl4t64 [8.5.0-2ubuntu10.1] (8.5.0-2ubuntu10.6 Debian-Security:12/stable-security [amd64])
Conf openssl (3.0.13-0ubuntu3.4 Ubuntu:24.04/noble-security [amd64])
"#;

        let findings = parse_apt_simulated_upgrade(sample, "Ubuntu", &[], 1_700_000_000);
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].cve_id, "APT-SEC-openssl");
        assert_eq!(findings[0].package_name, "openssl");
        assert_eq!(findings[0].package_version, "3.0.13-0ubuntu3.1");
        assert_eq!(findings[0].severity, "HIGH");
        assert_eq!(findings[1].package_name, "libcurl4t64");
    }
}
