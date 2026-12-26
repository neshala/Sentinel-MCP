use std::collections::HashSet;
use std::time::Duration;

use tokio::process::Command;
use tokio::time::timeout;

use crate::models::CveFinding;

/// Run non-root `dnf advisory list` (Fedora / EL9+) or `dnf`/`yum updateinfo list security`
/// (EL7 / EL8 / Fedora 37 / CentOS / AlmaLinux / Rocky) and parse pending security advisories.
///
/// Prefers cached metadata (`-C`) first so EOL distributions or slow mirrors return in ~1s
/// instead of stalling on repo metadata refreshes, falling back to an online query only if
/// no local cache exists.
pub async fn collect_dnf_security_advisories(
    ecosystem: &str,
    kev_ids: &HashSet<String>,
    watchlist_keywords: &[String],
    now_secs: i64,
) -> Vec<CveFinding> {
    let attempts: &[(&str, &[&str], u64)] = &[
        (
            "dnf",
            &[
                "-C",
                "advisory",
                "list",
                "--updates",
                "--security",
                "--quiet",
            ],
            10,
        ),
        (
            "dnf",
            &["-C", "updateinfo", "list", "security", "--quiet"],
            10,
        ),
        (
            "yum",
            &["-C", "updateinfo", "list", "security", "--quiet"],
            10,
        ),
        (
            "dnf",
            &["advisory", "list", "--updates", "--security", "--quiet"],
            25,
        ),
        ("dnf", &["updateinfo", "list", "security", "--quiet"], 25),
        ("yum", &["updateinfo", "list", "security", "--quiet"], 25),
    ];

    for (bin, args, timeout_secs) in attempts {
        if let Some(stdout) = run_advisory_cmd(bin, args, *timeout_secs).await {
            let parsed = parse_dnf_advisory_output(
                &stdout,
                ecosystem,
                kev_ids,
                watchlist_keywords,
                now_secs,
            );
            if !parsed.is_empty() {
                return parsed;
            }
            if !args.contains(&"-C") {
                return Vec::new();
            }
        }
    }

    Vec::new()
}

async fn run_advisory_cmd(bin: &str, args: &[&str], timeout_secs: u64) -> Option<String> {
    let output = timeout(
        Duration::from_secs(timeout_secs),
        Command::new(bin).args(args).output(),
    )
    .await
    .ok()?
    .ok()?;
    if !output.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Parse stdout from either:
/// - dnf5 `dnf advisory list --updates --security --quiet`:
///   `<AdvisoryID> <Type> <Severity> <PackageNEVRA> <IssuedDate> [IssuedTime]`
/// - dnf4 / yum `updateinfo list security --quiet`:
///   `<AdvisoryID> <Severity>/Sec. <PackageNEVRA>`
pub fn parse_dnf_advisory_output(
    output: &str,
    ecosystem: &str,
    kev_ids: &HashSet<String>,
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
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("Name ")
            || trimmed.starts_with("Advisory ")
            || trimmed.starts_with("Last metadata")
            || trimmed.starts_with("updateinfo ")
            || trimmed.starts_with("Loaded plugins:")
        {
            continue;
        }

        let cols: Vec<&str> = trimmed.split_whitespace().collect();
        if cols.len() < 3 {
            continue;
        }

        let advisory_id = cols[0];
        let (severity, nevra, issued) =
            if cols.len() >= 4 && cols[1].to_ascii_lowercase().contains("security") {
                // dnf5 format: <AdvisoryID> security <Severity> <PackageNEVRA> [IssuedDate]
                let sev = normalize_dnf_severity(cols[2]);
                let pkg = cols[3];
                let date = if cols.len() >= 5 { cols[4] } else { "unknown" };
                (sev, pkg, date)
            } else if cols[1].to_ascii_lowercase().contains("/sec.")
                || cols[1].eq_ignore_ascii_case("security")
            {
                // dnf4 / yum updateinfo format: <AdvisoryID> Important/Sec. <PackageNEVRA>
                let raw_sev = cols[1].split('/').next().unwrap_or(cols[1]);
                let sev = normalize_dnf_severity(raw_sev);
                let pkg = cols[2];
                (sev, pkg, "pending")
            } else {
                continue;
            };

        let (pkg_name, pkg_version) = split_rpm_nevra(nevra);

        let key = (
            advisory_id.to_string(),
            pkg_name.clone(),
            pkg_version.clone(),
        );
        if !seen.insert(key) {
            continue;
        }

        let summary = format!(
            "Pending {ecosystem} security advisory {advisory_id} ({severity}) updating {pkg_name} to {pkg_version} (issued {issued})"
        );
        let in_kev = kev_ids.contains(&advisory_id.to_ascii_uppercase());
        let haystack = format!("{advisory_id} {pkg_name} {summary}").to_ascii_lowercase();
        let ai_watchlist_match = normalized_keywords
            .iter()
            .any(|kw| haystack.contains(kw.as_str()));

        findings.push(CveFinding {
            cve_id: advisory_id.to_string(),
            package_name: pkg_name,
            package_version: pkg_version,
            ecosystem: ecosystem.to_string(),
            severity,
            in_kev,
            ai_watchlist_match,
            summary,
            first_seen_at: now_secs,
            last_seen_at: now_secs,
        });
    }

    findings
}

fn normalize_dnf_severity(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "critical" => "CRITICAL".to_string(),
        "important" | "high" => "HIGH".to_string(),
        "moderate" | "medium" => "MEDIUM".to_string(),
        "low" => "LOW".to_string(),
        _ => "UNKNOWN".to_string(),
    }
}

/// Split an RPM NEVRA like `grub2-common-1:2.12-84.fc45.noarch` or `curl-8.21.0-13.fc45.x86_64`
/// into `(package_name, version_release)`.
pub fn split_rpm_nevra(nevra: &str) -> (String, String) {
    // Strip trailing `.arch` (e.g., `.x86_64`, `.noarch`, `.aarch64`)
    let without_arch = nevra
        .rsplit_once('.')
        .map(|(left, _)| left)
        .unwrap_or(nevra);

    // RPM format is `<name>-<version>-<release>` where neither version nor release contains `-`.
    let mut parts = without_arch.rsplitn(3, '-');
    let release = parts.next();
    let version = parts.next();
    let name = parts.next();

    match (name, version, release) {
        (Some(n), Some(v), Some(r)) if !n.is_empty() => (n.to_string(), format!("{v}-{r}")),
        _ => (without_arch.to_string(), "unknown".to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_dnf5_security_advisories_and_splits_nevra() {
        let sample = r#"Name                   Type     Severity                                                 Package              Issued
FEDORA-2026-42f7acc23b security Important                     grub2-common-1:2.12-84.fc45.noarch 2026-12-21 01:06:28
FEDORA-2026-31f8f9a32a security Moderate                            certbot-5.11.0-1.fc45.noarch 2026-12-18 01:30:15
FEDORA-2026-37b304a832 security Low                                   curl-8.21.0-13.fc45.x86_64 2026-12-11 01:33:01
"#;

        let findings =
            parse_dnf_advisory_output(sample, "Fedora", &HashSet::new(), &[], 1_700_000_000);
        assert_eq!(findings.len(), 3);

        assert_eq!(findings[0].cve_id, "FEDORA-2026-42f7acc23b");
        assert_eq!(findings[0].severity, "HIGH");
        assert_eq!(findings[0].package_name, "grub2-common");
        assert_eq!(findings[0].package_version, "1:2.12-84.fc45");

        assert_eq!(findings[1].severity, "MEDIUM");
        assert_eq!(findings[1].package_name, "certbot");
        assert_eq!(findings[1].package_version, "5.11.0-1.fc45");

        assert_eq!(findings[2].severity, "LOW");
        assert_eq!(findings[2].package_name, "curl");
    }

    #[test]
    fn parses_yum_and_dnf4_updateinfo_security_advisories() {
        let sample = r#"Loaded plugins: fastestmirror
RHSA-2025:0123 Critical/Sec.  openssl-1:1.1.1k-14.el8_10.x86_64
CESA-2024:9876 Important/Sec. glibc-2.28-251.el8.x86_64
ALSA-2025:0456 Moderate/Sec.  curl-7.61.1-34.el8.x86_64
updateinfo list done
"#;

        let findings =
            parse_dnf_advisory_output(sample, "Red Hat", &HashSet::new(), &[], 1_700_000_000);
        assert_eq!(findings.len(), 3);
        assert_eq!(findings[0].cve_id, "RHSA-2025:0123");
        assert_eq!(findings[0].severity, "CRITICAL");
        assert_eq!(findings[0].package_name, "openssl");
        assert_eq!(findings[1].severity, "HIGH");
        assert_eq!(findings[1].package_name, "glibc");
        assert_eq!(findings[2].severity, "MEDIUM");
        assert_eq!(findings[2].package_name, "curl");
    }
}
