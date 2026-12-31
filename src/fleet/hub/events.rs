use std::collections::HashSet;

use crate::models::{CveFinding, FleetAlertEvent, FleetNodeReport};
use crate::report::advisory_reference_url;

fn format_cve_alert_line(c: &CveFinding) -> String {
    let ver = if c.package_version.is_empty() {
        String::new()
    } else {
        format!(" {}", c.package_version)
    };
    let fix = c
        .fixed_version
        .as_deref()
        .filter(|v| !v.is_empty())
        .map(|v| format!(" -> fix: {v}"))
        .unwrap_or_default();
    match advisory_reference_url(&c.cve_id) {
        Some(url) => format!("{} ({}{}{}) [{}]", c.cve_id, c.package_name, ver, fix, url),
        None => format!("{} ({}{}{})", c.cve_id, c.package_name, ver, fix),
    }
}

/// Extract canonical advisory keys for a node report so the Hub can persist them in
/// `fleet_seen_advisories` and never re-alert on previously seen CVEs/KEVs/EOLs/TLS certs
/// after transient NVD rate-limits or node restarts.
pub(super) fn collect_advisory_keys(report: &FleetNodeReport) -> Vec<String> {
    let mut keys = Vec::with_capacity(
        report.top_cves.len() + report.eol_findings.len() + report.endpoints.len(),
    );
    for c in &report.top_cves {
        if c.in_kev {
            keys.push(format!("kev:{}", c.cve_id));
        }
        let sev = c.severity.to_ascii_uppercase();
        if sev == "CRITICAL" || sev == "HIGH" {
            keys.push(format!("cve:{}:{}", sev, c.cve_id));
        }
    }
    for e in &report.eol_findings {
        if e.status.is_issue() {
            keys.push(format!("eol:{}:{}", e.product, e.status.as_str()));
        }
    }
    for ep in &report.endpoints {
        if let Some(days) = ep.tls_cert_days_remaining {
            if days < 0 {
                keys.push(format!("tls:{}:expired", ep.name));
            } else if days <= 14 {
                keys.push(format!("tls:{}:expiring", ep.name));
            }
        }
    }
    keys
}

/// Extract only TLS certificate expiry dedup keys so delta heartbeats can deduplicate SSL
/// alerts without touching CVE/EOL history.
pub(super) fn collect_tls_advisory_keys(report: &FleetNodeReport) -> Vec<String> {
    let mut keys = Vec::new();
    for ep in &report.endpoints {
        if let Some(days) = ep.tls_cert_days_remaining {
            if days < 0 {
                keys.push(format!("tls:{}:expired", ep.name));
            } else if days <= 14 {
                keys.push(format!("tls:{}:expiring", ep.name));
            }
        }
    }
    keys
}

/// Compare an incoming `FleetNodeReport` against the previously stored report for the same host
/// and emit deduplicated fleet alert events for newly discovered KEVs, Critical/High CVEs, EOL
/// transitions, or service outages.
#[cfg(test)]
pub(super) fn detect_fleet_events(
    prev: Option<&FleetNodeReport>,
    curr: &FleetNodeReport,
    now: i64,
) -> Vec<FleetAlertEvent> {
    detect_fleet_events_with_seen(prev, curr, now, None)
}

/// Like `detect_fleet_events`, but additionally filters security findings against a persistent
/// set of genuinely unseen advisory keys (`unseen_keys`) and consolidates all newly discovered
/// security advisories for a host into at most ONE alert event per scan to prevent alert storms.
pub(super) fn detect_fleet_events_with_seen(
    prev: Option<&FleetNodeReport>,
    curr: &FleetNodeReport,
    now: i64,
    unseen_keys: Option<&HashSet<String>>,
) -> Vec<FleetAlertEvent> {
    let Some(old) = prev else {
        return Vec::new();
    };
    let mut events = Vec::new();

    // When a newly onboarded node completes its first security scan (`false -> true`), or
    // transitions from local/offline to its first Hub-side scan (`None -> Some("hub")`),
    // treat that transition as baseline establishment rather than firing an alert storm.
    // Also short-circuit when the agent sent a delta heartbeat (`security_unchanged = true`).
    let first_hub_scan_baseline =
        old.scan_source.is_none() && curr.scan_source.as_deref() == Some("hub");
    let skip_security_diff = curr.security_unchanged
        || curr.scan_error.is_some()
        || (!old.security_scan_completed && curr.security_scan_completed)
        || first_hub_scan_baseline;

    if !skip_security_diff {
        let is_unseen = |key: String| match unseen_keys {
            Some(set) => set.contains(&key),
            None => true,
        };

        let old_kevs: HashSet<&str> = old
            .top_cves
            .iter()
            .filter(|c| c.in_kev)
            .map(|c| c.cve_id.as_str())
            .collect();
        let new_kevs: Vec<_> = curr
            .top_cves
            .iter()
            .filter(|c| {
                c.in_kev
                    && !old_kevs.contains(c.cve_id.as_str())
                    && is_unseen(format!("kev:{}", c.cve_id))
            })
            .collect();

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
                    && is_unseen(format!("cve:CRITICAL:{}", c.cve_id))
            })
            .collect();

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
                    && is_unseen(format!("cve:HIGH:{}", c.cve_id))
            })
            .collect();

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
                e.status.is_issue()
                    && !old_eols.contains(&(e.product.as_str(), e.status.as_str()))
                    && is_unseen(format!("eol:{}:{}", e.product, e.status.as_str()))
            })
            .collect();

        // Consolidate all newly discovered security advisories for this host into ONE alert
        // per scan so webhooks/chat channels are never flooded with 4 separate notifications.
        if !new_kevs.is_empty()
            || !new_crits.is_empty()
            || !new_highs.is_empty()
            || !new_eols.is_empty()
        {
            let mut title_parts = Vec::new();
            let mut summary_parts = Vec::new();

            if !new_kevs.is_empty() {
                title_parts.push(format!("{} CISA KEV", new_kevs.len()));
                let preview: Vec<String> = new_kevs
                    .iter()
                    .take(2)
                    .map(|c| format_cve_alert_line(c))
                    .collect();
                let extra = if new_kevs.len() > 2 {
                    format!(" (+{} more)", new_kevs.len() - 2)
                } else {
                    String::new()
                };
                summary_parts.push(format!("KEV: {}{}", preview.join(" | "), extra));
            }
            if !new_crits.is_empty() {
                title_parts.push(format!("{} CRITICAL", new_crits.len()));
                let preview: Vec<String> = new_crits
                    .iter()
                    .take(2)
                    .map(|c| format_cve_alert_line(c))
                    .collect();
                let extra = if new_crits.len() > 2 {
                    format!(" (+{} more)", new_crits.len() - 2)
                } else {
                    String::new()
                };
                summary_parts.push(format!("CRITICAL: {}{}", preview.join(" | "), extra));
            }
            if !new_highs.is_empty() {
                title_parts.push(format!("{} HIGH", new_highs.len()));
                let preview: Vec<String> = new_highs
                    .iter()
                    .take(2)
                    .map(|c| format_cve_alert_line(c))
                    .collect();
                let extra = if new_highs.len() > 2 {
                    format!(" (+{} more)", new_highs.len() - 2)
                } else {
                    String::new()
                };
                summary_parts.push(format!("HIGH: {}{}", preview.join(" | "), extra));
            }
            if !new_eols.is_empty() {
                title_parts.push(format!("{} EOL/Outdated", new_eols.len()));
                let preview: Vec<String> = new_eols
                    .iter()
                    .take(2)
                    .map(|e| {
                        format!(
                            "{} {} ({}) [https://endoflife.date/{}]",
                            e.product,
                            e.installed_version,
                            e.status.as_str(),
                            e.product
                        )
                    })
                    .collect();
                let extra = if new_eols.len() > 2 {
                    format!(" (+{} more)", new_eols.len() - 2)
                } else {
                    String::new()
                };
                summary_parts.push(format!("EOL: {}{}", preview.join(" | "), extra));
            }

            let (severity, category) = if !new_kevs.is_empty() {
                ("critical", "kev")
            } else if !new_crits.is_empty() {
                ("critical", "cve")
            } else if !new_highs.is_empty() {
                ("high", "cve")
            } else {
                ("warning", "eol")
            };

            events.push(FleetAlertEvent {
                id: 0,
                created_at: now,
                hostname: curr.hostname.clone(),
                severity: severity.to_string(),
                category: category.to_string(),
                title: format!(
                    "New security findings ({}) on {}",
                    title_parts.join(", "),
                    curr.hostname
                ),
                summary: summary_parts.join(" ; "),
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
    } else if old.endpoints_unhealthy > 0 && curr.endpoints_unhealthy == 0 {
        events.push(FleetAlertEvent {
            id: 0,
            created_at: now,
            hostname: curr.hostname.clone(),
            severity: "info".to_string(),
            category: "endpoint".to_string(),
            title: format!("Endpoints recovered on {}", curr.hostname),
            summary: format!(
                "All {} configured endpoints are healthy again",
                curr.endpoints_total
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
    } else if old.databases_unhealthy > 0 && curr.databases_unhealthy == 0 {
        events.push(FleetAlertEvent {
            id: 0,
            created_at: now,
            hostname: curr.hostname.clone(),
            severity: "info".to_string(),
            category: "database".to_string(),
            title: format!("Databases recovered on {}", curr.hostname),
            summary: format!(
                "All {} configured databases are healthy again",
                curr.databases_total
            ),
        });
    }

    // Automatic SSL/TLS certificate expiry notifications from endpoint probes.
    for ep in &curr.endpoints {
        if let Some(days) = ep.tls_cert_days_remaining {
            let (state, severity, title, summary) = if days < 0 {
                (
                    "expired",
                    "critical",
                    format!(
                        "SSL certificate EXPIRED for {} on {}",
                        ep.name, curr.hostname
                    ),
                    format!(
                        "TLS certificate for {} ({}) expired {} day(s) ago",
                        ep.name,
                        ep.url,
                        days.abs()
                    ),
                )
            } else if days <= 14 {
                let sev = if days <= 3 { "critical" } else { "warning" };
                let when = if days == 0 {
                    "within 24h".to_string()
                } else {
                    format!("in {days}d")
                };
                (
                    "expiring",
                    sev,
                    format!(
                        "SSL certificate expiring {} for {} on {}",
                        when, ep.name, curr.hostname
                    ),
                    format!(
                        "TLS certificate for {} ({}) expires {}",
                        ep.name, ep.url, when
                    ),
                )
            } else {
                continue;
            };
            let key = format!("tls:{}:{state}", ep.name);
            let is_new = match unseen_keys {
                Some(set) => set.contains(&key),
                None => !old.endpoints.iter().any(|o| {
                    o.name == ep.name
                        && o.tls_cert_days_remaining.is_some_and(|d| {
                            if days < 0 {
                                d < 0
                            } else {
                                d <= 14
                            }
                        })
                }),
            };
            if is_new {
                events.push(FleetAlertEvent {
                    id: 0,
                    created_at: now,
                    hostname: curr.hostname.clone(),
                    severity: severity.to_string(),
                    category: "endpoint".to_string(),
                    title,
                    summary,
                });
            }
        }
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
            net_rx_bytes_per_sec: 0.0,
            net_tx_bytes_per_sec: 0.0,
            disk_read_bytes_per_sec: 0.0,
            disk_write_bytes_per_sec: 0.0,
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
                    fixed_version: None,
                    ecosystem: "NVD/Runtime".to_string(),
                    severity: "CRITICAL".to_string(),
                    in_kev: true,
                    ai_watchlist_match: false,
                    summary: "Existing KEV".to_string(),
                    published_at: None,
                    first_seen_at: 900,
                    last_seen_at: 900,
                },
                CveFinding {
                    cve_id: "CVE-2024-0002".to_string(),
                    package_name: "openssl".to_string(),
                    package_version: "3.0.1".to_string(),
                    fixed_version: None,
                    ecosystem: "NVD/Runtime".to_string(),
                    severity: "HIGH".to_string(),
                    in_kev: false,
                    ai_watchlist_match: false,
                    summary: "Existing HIGH".to_string(),
                    published_at: None,
                    first_seen_at: 900,
                    last_seen_at: 900,
                },
            ],
            eol_findings: vec![],
            endpoints: vec![],
            databases: vec![],
            listening_ports: vec![],
            top_io_processes: vec![],
            security_unchanged: false,
            security_scan_completed: true,
            scan_error: None,
            scan_source: None,
            last_security_scan_at: None,
            scan_interval_hours: None,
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
            fixed_version: None,
            ecosystem: "NVD/Runtime".to_string(),
            severity: "CRITICAL".to_string(),
            in_kev: true,
            ai_watchlist_match: false,
            summary: "New KEV should not double-count as regular CRITICAL".to_string(),
            published_at: None,
            first_seen_at: 2_000,
            last_seen_at: 2_000,
        });
        curr.top_cves.push(CveFinding {
            cve_id: "CVE-2026-2000".to_string(),
            package_name: "nginx".to_string(),
            package_version: "1.24.0".to_string(),
            fixed_version: None,
            ecosystem: "NVD/Runtime".to_string(),
            severity: "CRITICAL".to_string(),
            in_kev: false,
            ai_watchlist_match: false,
            summary: "New non-KEV Critical".to_string(),
            published_at: None,
            first_seen_at: 2_000,
            last_seen_at: 2_000,
        });
        curr.top_cves.push(CveFinding {
            cve_id: "CVE-2026-3000".to_string(),
            package_name: "git".to_string(),
            package_version: "2.39.0".to_string(),
            fixed_version: None,
            ecosystem: "NVD/Runtime".to_string(),
            severity: "HIGH".to_string(),
            in_kev: false,
            ai_watchlist_match: false,
            summary: "New High".to_string(),
            published_at: None,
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
        // All newly discovered security advisories (KEV, CRITICAL, HIGH, EOL) are consolidated
        // into ONE security alert per host per scan, plus separate endpoint/database outages.
        assert_eq!(events.len(), 3);
        let sec = events
            .iter()
            .find(|e| e.category == "kev" && e.severity == "critical")
            .expect("consolidated security event");
        assert!(sec.summary.contains("CVE-2026-1000"));
        assert!(sec.summary.contains("CVE-2026-2000"));
        assert!(sec.summary.contains("CVE-2026-3000"));
        assert!(sec.summary.contains("php 8.1.18"));
        assert!(events.iter().any(|e| e.category == "endpoint"));
        assert!(events.iter().any(|e| e.category == "database"));

        // Passing an empty unseen_keys set suppresses already-seen advisories (anti-flap).
        let empty_unseen = HashSet::new();
        let suppressed =
            detect_fleet_events_with_seen(Some(&old), &curr, 2_000, Some(&empty_unseen));
        assert_eq!(suppressed.len(), 2);
        assert!(!suppressed
            .iter()
            .any(|e| matches!(e.category.as_str(), "kev" | "cve" | "eol")));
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
            fixed_version: None,
            ecosystem: "NVD/Runtime".to_string(),
            severity: "CRITICAL".to_string(),
            in_kev: true,
            ai_watchlist_match: false,
            summary: "Pre-existing KEV".to_string(),
            published_at: None,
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
