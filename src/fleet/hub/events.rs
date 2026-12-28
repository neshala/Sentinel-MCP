use std::collections::HashSet;

use crate::models::{CveFinding, FleetAlertEvent, FleetNodeReport};
use crate::report::advisory_reference_url;

fn format_cve_alert_line(c: &CveFinding) -> String {
    let ver = if c.package_version.is_empty() {
        String::new()
    } else {
        format!(" {}", c.package_version)
    };
    match advisory_reference_url(&c.cve_id) {
        Some(url) => format!("{} ({}{}) [{}]", c.cve_id, c.package_name, ver, url),
        None => format!("{} ({}{})", c.cve_id, c.package_name, ver),
    }
}

/// Compare an incoming `FleetNodeReport` against the previously stored report for the same host
/// and emit deduplicated fleet alert events for newly discovered KEVs, Critical/High CVEs, EOL
/// transitions, or service outages.
pub(super) fn detect_fleet_events(
    prev: Option<&FleetNodeReport>,
    curr: &FleetNodeReport,
    now: i64,
) -> Vec<FleetAlertEvent> {
    let Some(old) = prev else {
        return Vec::new();
    };
    let mut events = Vec::new();

    // When a newly onboarded node completes its first security scan (`false -> true`),
    // treat that transition as baseline establishment for CVE/KEV/EOL rather than firing
    // a false-positive alert storm for every pre-existing finding on the host.
    // Also short-circuit when the agent sent a delta heartbeat (`security_unchanged = true`)
    // to avoid allocating CVE/EOL HashSets when nothing changed.
    let skip_security_diff =
        curr.security_unchanged || (!old.security_scan_completed && curr.security_scan_completed);

    if !skip_security_diff {
        let old_kevs: HashSet<&str> = old
            .top_cves
            .iter()
            .filter(|c| c.in_kev)
            .map(|c| c.cve_id.as_str())
            .collect();
        let new_kevs: Vec<_> = curr
            .top_cves
            .iter()
            .filter(|c| c.in_kev && !old_kevs.contains(c.cve_id.as_str()))
            .collect();
        if !new_kevs.is_empty() {
            let preview: Vec<String> = new_kevs
                .iter()
                .take(3)
                .map(|c| format_cve_alert_line(c))
                .collect();
            let extra = if new_kevs.len() > 3 {
                format!(" (+{} more)", new_kevs.len() - 3)
            } else {
                String::new()
            };
            events.push(FleetAlertEvent {
                id: 0,
                created_at: now,
                hostname: curr.hostname.clone(),
                severity: "critical".to_string(),
                category: "kev".to_string(),
                title: format!("New CISA KEV ({}) on {}", new_kevs.len(), curr.hostname),
                summary: format!("Actively exploited: {}{}", preview.join(" | "), extra),
            });
        }

        let old_crits: HashSet<&str> = old
            .top_cves
            .iter()
            .filter(|c| c.severity.eq_ignore_ascii_case("CRITICAL"))
            .map(|c| c.cve_id.as_str())
            .collect();
        let new_crits: Vec<_> = curr
            .top_cves
            .iter()
            .filter(|c| {
                !c.in_kev
                    && c.severity.eq_ignore_ascii_case("CRITICAL")
                    && !old_crits.contains(c.cve_id.as_str())
            })
            .collect();
        if !new_crits.is_empty() {
            let preview: Vec<String> = new_crits
                .iter()
                .take(3)
                .map(|c| format_cve_alert_line(c))
                .collect();
            let extra = if new_crits.len() > 3 {
                format!(" (+{} more)", new_crits.len() - 3)
            } else {
                String::new()
            };
            events.push(FleetAlertEvent {
                id: 0,
                created_at: now,
                hostname: curr.hostname.clone(),
                severity: "critical".to_string(),
                category: "cve".to_string(),
                title: format!(
                    "New CRITICAL CVE ({}) on {}",
                    new_crits.len(),
                    curr.hostname
                ),
                summary: format!("{}{}", preview.join(" | "), extra),
            });
        }

        let old_highs: HashSet<&str> = old
            .top_cves
            .iter()
            .filter(|c| c.severity.eq_ignore_ascii_case("HIGH"))
            .map(|c| c.cve_id.as_str())
            .collect();
        let new_highs: Vec<_> = curr
            .top_cves
            .iter()
            .filter(|c| {
                !c.in_kev
                    && c.severity.eq_ignore_ascii_case("HIGH")
                    && !old_highs.contains(c.cve_id.as_str())
            })
            .collect();
        if !new_highs.is_empty() {
            let preview: Vec<String> = new_highs
                .iter()
                .take(3)
                .map(|c| format_cve_alert_line(c))
                .collect();
            let extra = if new_highs.len() > 3 {
                format!(" (+{} more)", new_highs.len() - 3)
            } else {
                String::new()
            };
            events.push(FleetAlertEvent {
                id: 0,
                created_at: now,
                hostname: curr.hostname.clone(),
                severity: "high".to_string(),
                category: "cve".to_string(),
                title: format!("New HIGH CVE ({}) on {}", new_highs.len(), curr.hostname),
                summary: format!("{}{}", preview.join(" | "), extra),
            });
        }

        let old_eols: HashSet<(&str, &str)> = old
            .eol_findings
            .iter()
            .filter(|e| e.status.is_issue())
            .map(|e| (e.product.as_str(), e.status.as_str()))
            .collect();
        let new_eols: Vec<_> = curr
            .eol_findings
            .iter()
            .filter(|e| {
                e.status.is_issue() && !old_eols.contains(&(e.product.as_str(), e.status.as_str()))
            })
            .collect();
        if !new_eols.is_empty() {
            let preview: Vec<String> = new_eols
                .iter()
                .take(3)
                .map(|e| {
                    let mut meta = Vec::new();
                    if let Some(ref latest) = e.latest_in_cycle {
                        meta.push(format!("latest in cycle: {latest}"));
                    }
                    if let Some(ref overall) = e.latest_overall {
                        if e.latest_in_cycle.as_deref() != Some(overall.as_str()) {
                            meta.push(format!("latest overall: {overall}"));
                        }
                    }
                    if let Some(ref eol) = e.eol_date {
                        meta.push(format!("eol: {eol}"));
                    }
                    let extra_meta = if meta.is_empty() {
                        String::new()
                    } else {
                        format!("; {}", meta.join(", "))
                    };
                    format!(
                        "{} {} ({}{}) [https://endoflife.date/{}]",
                        e.product,
                        e.installed_version,
                        e.status.as_str(),
                        extra_meta,
                        e.product
                    )
                })
                .collect();
            let extra = if new_eols.len() > 3 {
                format!(" (+{} more)", new_eols.len() - 3)
            } else {
                String::new()
            };
            events.push(FleetAlertEvent {
                id: 0,
                created_at: now,
                hostname: curr.hostname.clone(),
                severity: "warning".to_string(),
                category: "eol".to_string(),
                title: format!("New EOL / Outdated issue on {}", curr.hostname),
                summary: format!("{}{}", preview.join(" | "), extra),
            });
        }
    }

    if curr.endpoints_unhealthy > old.endpoints_unhealthy {
        events.push(FleetAlertEvent {
            id: 0,
            created_at: now,
            hostname: curr.hostname.clone(),
            severity: "high".to_string(),
            category: "endpoint".to_string(),
            title: format!("Endpoint failure on {}", curr.hostname),
            summary: format!(
                "{} of {} configured endpoints are unhealthy",
                curr.endpoints_unhealthy, curr.endpoints_total
            ),
        });
    }

    if curr.databases_unhealthy > old.databases_unhealthy {
        events.push(FleetAlertEvent {
            id: 0,
            created_at: now,
            hostname: curr.hostname.clone(),
            severity: "high".to_string(),
            category: "database".to_string(),
            title: format!("Database health failure on {}", curr.hostname),
            summary: format!(
                "{} of {} configured databases are unhealthy",
                curr.databases_unhealthy, curr.databases_total
            ),
        });
    }

    events
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{CveFinding, EolCheckResult, EolStatus};

    fn base_report() -> FleetNodeReport {
        FleetNodeReport {
            hostname: "web-01".to_string(),
            tags: vec!["prod".to_string()],
            sentinel_version: "0.5.3".to_string(),
            reported_at: 1_000,
            uptime_secs: 86_400,
            cpu_usage_percent: 5.0,
            load_avg_1m: 0.2,
            ram_used_bytes: 1_000,
            ram_total_bytes: 10_000,
            disk_max_used_percent: 30.0,
            listening_ports_count: 4,
            endpoints_total: 2,
            endpoints_unhealthy: 0,
            databases_total: 1,
            databases_unhealthy: 0,
            critical_cves: 1,
            high_cves: 1,
            medium_cves: 0,
            low_cves: 0,
            kev_cves: 1,
            eol_issues: 0,
            top_cves: vec![
                CveFinding {
                    cve_id: "CVE-2024-0001".to_string(),
                    package_name: "httpd".to_string(),
                    package_version: "2.4.55".to_string(),
                    ecosystem: "NVD/Runtime".to_string(),
                    severity: "CRITICAL".to_string(),
                    in_kev: true,
                    ai_watchlist_match: false,
                    summary: "Existing KEV".to_string(),
                    first_seen_at: 900,
                    last_seen_at: 900,
                },
                CveFinding {
                    cve_id: "CVE-2024-0002".to_string(),
                    package_name: "openssl".to_string(),
                    package_version: "3.0.1".to_string(),
                    ecosystem: "NVD/Runtime".to_string(),
                    severity: "HIGH".to_string(),
                    in_kev: false,
                    ai_watchlist_match: false,
                    summary: "Existing HIGH".to_string(),
                    first_seen_at: 900,
                    last_seen_at: 900,
                },
            ],
            eol_findings: vec![],
            endpoints: vec![],
            databases: vec![],
            listening_ports: vec![],
            security_unchanged: false,
            security_scan_completed: true,
            scan_error: None,
            scan_source: None,
            offline_inventory: Vec::new(),
            offline_os_target: None,
        }
    }

    #[test]
    fn emits_no_events_for_first_seen_or_unchanged_reports() {
        let base = base_report();
        assert!(detect_fleet_events(None, &base, 1_000).is_empty());
        assert!(detect_fleet_events(Some(&base), &base, 1_060).is_empty());
    }

    #[test]
    fn detects_new_kev_critical_high_eol_and_outages_without_double_counting_kev() {
        let old = base_report();
        let mut curr = old.clone();
        curr.reported_at = 2_000;
        curr.endpoints_unhealthy = 1;
        curr.databases_unhealthy = 1;
        curr.top_cves.push(CveFinding {
            cve_id: "CVE-2026-1000".to_string(),
            package_name: "php".to_string(),
            package_version: "8.1.18".to_string(),
            ecosystem: "NVD/Runtime".to_string(),
            severity: "CRITICAL".to_string(),
            in_kev: true,
            ai_watchlist_match: false,
            summary: "New KEV should not double-count as regular CRITICAL".to_string(),
            first_seen_at: 2_000,
            last_seen_at: 2_000,
        });
        curr.top_cves.push(CveFinding {
            cve_id: "CVE-2026-2000".to_string(),
            package_name: "nginx".to_string(),
            package_version: "1.24.0".to_string(),
            ecosystem: "NVD/Runtime".to_string(),
            severity: "CRITICAL".to_string(),
            in_kev: false,
            ai_watchlist_match: false,
            summary: "New non-KEV Critical".to_string(),
            first_seen_at: 2_000,
            last_seen_at: 2_000,
        });
        curr.top_cves.push(CveFinding {
            cve_id: "CVE-2026-3000".to_string(),
            package_name: "git".to_string(),
            package_version: "2.39.0".to_string(),
            ecosystem: "NVD/Runtime".to_string(),
            severity: "HIGH".to_string(),
            in_kev: false,
            ai_watchlist_match: false,
            summary: "New High".to_string(),
            first_seen_at: 2_000,
            last_seen_at: 2_000,
        });
        curr.eol_findings.push(EolCheckResult {
            product: "php".to_string(),
            installed_version: "8.1.18".to_string(),
            cycle: Some("8.1".to_string()),
            latest_in_cycle: Some("8.1.34".to_string()),
            latest_overall: Some("8.5.14".to_string()),
            eol_date: Some("2025-12-31".to_string()),
            days_until_eol: Some(-360),
            status: EolStatus::Eol,
            summary: "php 8.1 is EOL".to_string(),
            checked_at: 2_000,
        });

        let events = detect_fleet_events(Some(&old), &curr, 2_000);
        assert_eq!(events.len(), 6);
        assert!(events
            .iter()
            .any(|e| e.category == "kev" && e.summary.contains("CVE-2026-1000")));
        assert!(events.iter().any(|e| e.category == "cve"
            && e.severity == "critical"
            && e.summary.contains("CVE-2026-2000")
            && !e.summary.contains("CVE-2026-1000")));
        assert!(events.iter().any(|e| e.category == "cve"
            && e.severity == "high"
            && e.summary.contains("CVE-2026-3000")));
        assert!(events
            .iter()
            .any(|e| e.category == "eol" && e.summary.contains("php 8.1.18")));
        assert!(events.iter().any(|e| e.category == "endpoint"));
        assert!(events.iter().any(|e| e.category == "database"));
    }

    #[test]
    fn skips_cve_and_eol_diff_on_initial_scan_completion_but_keeps_outage_alerts() {
        let mut old = base_report();
        old.hostname = "fresh-node".to_string();
        old.security_scan_completed = false;

        let mut curr = base_report();
        curr.hostname = "fresh-node".to_string();
        curr.security_scan_completed = true;
        curr.endpoints_total = 1;
        curr.endpoints_unhealthy = 1;
        curr.databases_total = 1;
        curr.databases_unhealthy = 1;
        curr.top_cves.push(CveFinding {
            cve_id: "CVE-2026-1000".to_string(),
            package_name: "openssl".to_string(),
            package_version: "3.0.1".to_string(),
            ecosystem: "NVD/Runtime".to_string(),
            severity: "CRITICAL".to_string(),
            in_kev: true,
            ai_watchlist_match: false,
            summary: "Pre-existing KEV".to_string(),
            first_seen_at: 2_000,
            last_seen_at: 2_000,
        });
        curr.eol_findings.push(EolCheckResult {
            product: "php".to_string(),
            installed_version: "8.1.18".to_string(),
            cycle: Some("8.1".to_string()),
            latest_in_cycle: Some("8.1.34".to_string()),
            latest_overall: Some("8.5.14".to_string()),
            eol_date: Some("2025-12-31".to_string()),
            days_until_eol: Some(-360),
            status: EolStatus::Eol,
            summary: "php 8.1 is EOL".to_string(),
            checked_at: 2_000,
        });

        let events = detect_fleet_events(Some(&old), &curr, 2_000);
        assert_eq!(events.len(), 2);
        assert!(events.iter().any(|e| e.category == "endpoint"));
        assert!(events.iter().any(|e| e.category == "database"));
        assert!(!events
            .iter()
            .any(|e| matches!(e.category.as_str(), "kev" | "cve" | "eol")));
    }
}
