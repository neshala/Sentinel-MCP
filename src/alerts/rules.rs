use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Utc};
use serde_json::json;
use uuid::Uuid;

use crate::config::{
    AlertSeverity, AlertsConfig, DatabaseConfig, EndpointConfig, ThresholdsConfig,
};
use crate::logs::{redact_text, LogErrorBatch};
use crate::models::{
    AlertCategory, AlertPayload, CveFinding, DatabaseCheckResult, EndpointCheckResult,
    EolCheckResult, EolStatus, SocketProtocol, SystemSnapshot,
};

/// An alert ready to be evaluated against cooldowns and dispatched to channels.
#[derive(Debug, Clone)]
pub struct PendingAlert {
    pub rule_key: String,
    pub payload: AlertPayload,
}

/// Stateful rule evaluator tracking sustained resource breaches to suppress brief spikes.
#[derive(Debug, Default)]
pub struct RuleEvaluator {
    cpu_breach_since: Option<i64>,
    ram_breach_since: Option<i64>,
    disk_breach_since: HashMap<String, i64>,
    prev_slow_queries: HashMap<String, u64>,
    known_ports: Option<HashSet<(SocketProtocol, u16)>>,
}

impl RuleEvaluator {
    pub fn new() -> Self {
        Self::default()
    }

    /// Detect newly opened unexpected listening TCP/UDP ports compared to the startup
    /// baseline and `alerts.allowed_ports`. Only active when `alerts.watch_listening_ports = true`.
    pub fn evaluate_listening_ports(
        &mut self,
        snapshot: &SystemSnapshot,
        alerts_cfg: &AlertsConfig,
    ) -> Vec<PendingAlert> {
        if !alerts_cfg.watch_listening_ports {
            return Vec::new();
        }
        let current_set: HashSet<(SocketProtocol, u16)> = snapshot
            .listening_ports
            .iter()
            .map(|p| (p.protocol, p.local_port))
            .collect();
        let Some(ref mut known) = self.known_ports else {
            self.known_ports = Some(current_set);
            return Vec::new();
        };

        let mut alerts = Vec::new();
        for p in &snapshot.listening_ports {
            let key = (p.protocol, p.local_port);
            if known.contains(&key) {
                continue;
            }
            known.insert(key);
            if alerts_cfg.allowed_ports.contains(&p.local_port) {
                continue;
            }
            let is_public = p.local_addr.is_unspecified()
                || (!p.local_addr.is_loopback() && !p.local_addr.to_string().starts_with("127."));
            let severity = if is_public {
                AlertSeverity::Critical
            } else {
                AlertSeverity::Warning
            };
            let proc_label = p.process_name.as_deref().unwrap_or("unknown");
            alerts.push(PendingAlert {
                rule_key: format!("port:new:{}:{}", p.protocol.as_str(), p.local_port),
                payload: build_payload(
                    &snapshot.hostname,
                    snapshot.recorded_at,
                    AlertCategory::Endpoint,
                    severity,
                    format!(
                        "Unexpected listening port opened: {}/{}",
                        p.protocol.as_str(),
                        p.local_port
                    ),
                    format!(
                        "New {} listener on {}:{} (process: {}, pid: {:?})",
                        p.protocol.as_str(),
                        p.local_addr,
                        p.local_port,
                        proc_label,
                        p.pid
                    ),
                    json!({
                        "protocol": p.protocol.as_str(),
                        "local_addr": p.local_addr.to_string(),
                        "local_port": p.local_port,
                        "pid": p.pid,
                        "process_name": proc_label,
                    }),
                ),
            });
        }
        alerts
    }

    /// Evaluate CPU, RAM, and disk thresholds against a new snapshot.
    pub fn evaluate_metrics(
        &mut self,
        snapshot: &SystemSnapshot,
        thresholds: &ThresholdsConfig,
    ) -> Vec<PendingAlert> {
        let mut alerts = Vec::new();
        let now = snapshot.recorded_at;
        let sustained = thresholds.sustained_secs as i64;

        // CPU threshold
        if snapshot.cpu_usage_percent >= thresholds.cpu_percent {
            let started = *self.cpu_breach_since.get_or_insert(now);
            if now.saturating_sub(started) >= sustained {
                let severity = if snapshot.cpu_usage_percent >= 95.0 {
                    AlertSeverity::Critical
                } else {
                    AlertSeverity::Warning
                };
                alerts.push(PendingAlert {
                    rule_key: "metric:cpu".to_string(),
                    payload: build_payload(
                        &snapshot.hostname,
                        now,
                        AlertCategory::Metric,
                        severity,
                        "High CPU Usage Detected",
                        format!(
                            "CPU usage is {:.1}% (threshold {:.1}%) sustained for {}s",
                            snapshot.cpu_usage_percent,
                            thresholds.cpu_percent,
                            now.saturating_sub(started)
                        ),
                        json!({
                            "cpu_percent": snapshot.cpu_usage_percent,
                            "threshold_percent": thresholds.cpu_percent,
                            "load_avg_1m": snapshot.load_avg_1m,
                            "sustained_secs": now.saturating_sub(started),
                        }),
                    ),
                });
            }
        } else {
            self.cpu_breach_since = None;
        }

        // RAM threshold
        let ram_pct = snapshot.ram_usage_percent() as f32;
        if ram_pct >= thresholds.ram_percent {
            let started = *self.ram_breach_since.get_or_insert(now);
            if now.saturating_sub(started) >= sustained {
                let severity = if ram_pct >= 95.0 {
                    AlertSeverity::Critical
                } else {
                    AlertSeverity::Warning
                };
                alerts.push(PendingAlert {
                    rule_key: "metric:ram".to_string(),
                    payload: build_payload(
                        &snapshot.hostname,
                        now,
                        AlertCategory::Metric,
                        severity,
                        "High Memory Usage Detected",
                        format!(
                            "RAM usage is {:.1}% (threshold {:.1}%) sustained for {}s",
                            ram_pct,
                            thresholds.ram_percent,
                            now.saturating_sub(started)
                        ),
                        json!({
                            "ram_percent": ram_pct,
                            "threshold_percent": thresholds.ram_percent,
                            "ram_used_bytes": snapshot.ram_used_bytes,
                            "ram_total_bytes": snapshot.ram_total_bytes,
                            "sustained_secs": now.saturating_sub(started),
                        }),
                    ),
                });
            }
        } else {
            self.ram_breach_since = None;
        }

        // Disk thresholds per mount point
        let mut active_mounts = HashMap::new();
        for disk in &snapshot.disks {
            if disk.total_bytes == 0 {
                continue;
            }
            let pct = disk.used_percent as f32;
            if pct >= thresholds.disk_percent {
                let started = *self
                    .disk_breach_since
                    .entry(disk.mount_point.clone())
                    .or_insert(now);
                active_mounts.insert(disk.mount_point.clone(), started);

                if now.saturating_sub(started) >= sustained {
                    let severity = if pct >= 97.0 {
                        AlertSeverity::Critical
                    } else {
                        AlertSeverity::High
                    };
                    alerts.push(PendingAlert {
                        rule_key: format!("metric:disk:{}", disk.mount_point),
                        payload: build_payload(
                            &snapshot.hostname,
                            now,
                            AlertCategory::Metric,
                            severity,
                            format!("High Disk Usage on {}", disk.mount_point),
                            format!(
                                "Mount {} is {:.1}% full (threshold {:.1}%)",
                                disk.mount_point, pct, thresholds.disk_percent
                            ),
                            json!({
                                "mount_point": disk.mount_point,
                                "file_system": disk.file_system,
                                "used_percent": disk.used_percent,
                                "available_bytes": disk.available_bytes,
                                "threshold_percent": thresholds.disk_percent,
                            }),
                        ),
                    });
                }
            }
        }
        self.disk_breach_since = active_mounts;

        alerts
    }

    /// Evaluate endpoint health checks for outages and high latency.
    pub fn evaluate_endpoints(
        hostname: &str,
        now_secs: i64,
        configs: &[EndpointConfig],
        results: &[EndpointCheckResult],
    ) -> Vec<PendingAlert> {
        let timeouts: HashMap<&str, (u64, u64)> = configs
            .iter()
            .map(|c| (c.name.as_str(), (c.timeout_secs, c.tls_expiry_warn_days)))
            .collect();

        let mut alerts = Vec::new();
        for res in results {
            if !res.healthy {
                let err_detail = res
                    .error_message
                    .as_deref()
                    .map(redact_text)
                    .unwrap_or_else(|| "endpoint check failed".to_string());
                alerts.push(PendingAlert {
                    rule_key: format!("endpoint:down:{}", res.name),
                    payload: build_payload(
                        hostname,
                        now_secs,
                        AlertCategory::Endpoint,
                        AlertSeverity::Critical,
                        format!("Endpoint Down: {}", res.name),
                        format!(
                            "Endpoint '{}' ({}) is unreachable: {}",
                            res.name, res.url, err_detail
                        ),
                        json!({
                            "endpoint": res.name,
                            "url": res.url,
                            "status_code": res.status_code,
                            "latency_ms": res.latency_ms,
                            "error": err_detail,
                        }),
                    ),
                });
                continue;
            }

            let (timeout_secs, tls_warn_days) =
                timeouts.get(res.name.as_str()).copied().unwrap_or((5, 14));
            let timeout_ms = timeout_secs * 1000;
            let warn_threshold_ms = (timeout_ms * 80 / 100).max(1000);
            if res.latency_ms >= warn_threshold_ms {
                alerts.push(PendingAlert {
                    rule_key: format!("endpoint:latency:{}", res.name),
                    payload: build_payload(
                        hostname,
                        now_secs,
                        AlertCategory::Endpoint,
                        AlertSeverity::Warning,
                        format!("High Latency on Endpoint: {}", res.name),
                        format!(
                            "Endpoint '{}' responded in {}ms (warning threshold {}ms)",
                            res.name, res.latency_ms, warn_threshold_ms
                        ),
                        json!({
                            "endpoint": res.name,
                            "url": res.url,
                            "status_code": res.status_code,
                            "latency_ms": res.latency_ms,
                            "threshold_ms": warn_threshold_ms,
                        }),
                    ),
                });
            }

            if tls_warn_days > 0 {
                if let Some(days) = res.tls_cert_days_remaining {
                    if days <= tls_warn_days as i64 {
                        let severity = if days <= 3 {
                            AlertSeverity::Critical
                        } else {
                            AlertSeverity::Warning
                        };
                        let title = if days < 0 {
                            format!("TLS Certificate Expired: {}", res.name)
                        } else {
                            format!("TLS Certificate Expiring Soon: {}", res.name)
                        };
                        let summary = if days < 0 {
                            format!(
                                "TLS certificate for '{}' ({}) expired {} day(s) ago",
                                res.name,
                                res.url,
                                days.abs()
                            )
                        } else if days == 0 {
                            format!(
                                "TLS certificate for '{}' ({}) expires within 24 hours (warning threshold {} days)",
                                res.name, res.url, tls_warn_days
                            )
                        } else {
                            format!(
                                "TLS certificate for '{}' ({}) expires in {} days (warning threshold {} days)",
                                res.name, res.url, days, tls_warn_days
                            )
                        };
                        alerts.push(PendingAlert {
                            rule_key: format!("endpoint:tls_expiry:{}", res.name),
                            payload: build_payload(
                                hostname,
                                now_secs,
                                AlertCategory::Endpoint,
                                severity,
                                title,
                                summary,
                                json!({
                                    "endpoint": res.name,
                                    "url": res.url,
                                    "tls_cert_days_remaining": days,
                                    "warn_days": tls_warn_days,
                                }),
                            ),
                        });
                    }
                }
            }
        }
        alerts
    }

    /// Evaluate newly matched error batches from watched log files.
    pub fn evaluate_logs(
        hostname: &str,
        now_secs: i64,
        batches: &[LogErrorBatch],
    ) -> Vec<PendingAlert> {
        let mut alerts = Vec::new();
        for batch in batches {
            let has_oom_or_fatal = batch.redacted_samples.iter().any(|s| {
                let lower = s.to_ascii_lowercase();
                lower.contains("oom")
                    || lower.contains("out of memory")
                    || lower.contains("fatal")
                    || lower.contains("panic")
            });

            // Trigger on fatal/OOM immediately, or on error spikes (>= 3 matches in one poll).
            if !has_oom_or_fatal && batch.match_count < 3 {
                continue;
            }

            let severity = if has_oom_or_fatal || batch.match_count >= 20 {
                AlertSeverity::Critical
            } else {
                AlertSeverity::High
            };
            let snippet = batch.redacted_samples.first().cloned().unwrap_or_default();

            alerts.push(PendingAlert {
                rule_key: format!("log:spike:{}", batch.source_name),
                payload: build_payload(
                    hostname,
                    now_secs,
                    AlertCategory::Log,
                    severity,
                    format!("Log Error Spike in '{}'", batch.source_name),
                    format!(
                        "Detected {} matching error lines in '{}' ({})",
                        batch.match_count,
                        batch.source_name,
                        batch.path.display()
                    ),
                    json!({
                        "source": batch.source_name,
                        "path": batch.path.display().to_string(),
                        "match_count": batch.match_count,
                        "redacted_snippet": snippet,
                        "redacted_samples": batch.redacted_samples,
                    }),
                ),
            });
        }
        alerts
    }

    /// Evaluate newly discovered CVEs and raise alerts for HIGH/CRITICAL/KEV findings.
    pub fn evaluate_new_cves(
        hostname: &str,
        now_secs: i64,
        new_findings: &[CveFinding],
    ) -> Vec<PendingAlert> {
        let mut alerts = Vec::new();
        for finding in new_findings {
            let sev_upper = finding.severity.to_ascii_uppercase();
            let alert_severity = if finding.in_kev || sev_upper == "CRITICAL" {
                AlertSeverity::Critical
            } else if sev_upper == "HIGH" || finding.ai_watchlist_match {
                AlertSeverity::High
            } else {
                continue;
            };

            let title = if finding.in_kev {
                format!("New CISA KEV Vulnerability Detected: {}", finding.cve_id)
            } else if sev_upper == "CRITICAL" {
                format!("New Critical CVE Detected: {}", finding.cve_id)
            } else {
                format!("New High-Severity CVE Detected: {}", finding.cve_id)
            };

            let redacted_summary = redact_text(&finding.summary);
            alerts.push(PendingAlert {
                rule_key: format!(
                    "cve:{}:{}:{}",
                    finding.cve_id, finding.package_name, finding.package_version
                ),
                payload: build_payload(
                    hostname,
                    now_secs,
                    AlertCategory::Cve,
                    alert_severity,
                    title,
                    format!(
                        "{} affects {} {} ({}) [severity={}, kev={}, ai_watchlist={}]",
                        finding.cve_id,
                        finding.package_name,
                        finding.package_version,
                        finding.ecosystem,
                        finding.severity,
                        finding.in_kev,
                        finding.ai_watchlist_match
                    ),
                    json!({
                        "cve_id": finding.cve_id,
                        "package": finding.package_name,
                        "version": finding.package_version,
                        "ecosystem": finding.ecosystem,
                        "in_kev": finding.in_kev,
                        "ai_watchlist_match": finding.ai_watchlist_match,
                        "redacted_snippet": redacted_summary,
                    }),
                ),
            });
        }
        alerts
    }

    /// Evaluate read-only database health checks for outages, high connection usage,
    /// slow-query spikes, and custom read-only SQL threshold breaches.
    pub fn evaluate_databases(
        &mut self,
        hostname: &str,
        now_secs: i64,
        configs: &[DatabaseConfig],
        results: &[DatabaseCheckResult],
    ) -> Vec<PendingAlert> {
        let cfg_map: HashMap<&str, &DatabaseConfig> =
            configs.iter().map(|c| (c.name.as_str(), c)).collect();
        let mut alerts = Vec::new();

        for res in results {
            if !res.healthy {
                let err = res
                    .error_message
                    .as_deref()
                    .map(redact_text)
                    .unwrap_or_else(|| "database health check failed".to_string());
                alerts.push(PendingAlert {
                    rule_key: format!("db:down:{}", res.name),
                    payload: build_payload(
                        hostname,
                        now_secs,
                        AlertCategory::Endpoint,
                        AlertSeverity::Critical,
                        format!("Database Unreachable: {}", res.name),
                        format!(
                            "Database '{}' ({}) failed health check: {}",
                            res.name, res.engine, err
                        ),
                        json!({
                            "database": res.name,
                            "engine": res.engine,
                            "latency_ms": res.latency_ms,
                            "error": err,
                        }),
                    ),
                });
                continue;
            }

            let db_cfg = cfg_map.get(res.name.as_str()).copied();
            let max_conn_pct = db_cfg
                .map(|c| c.max_connection_usage_percent as f64)
                .unwrap_or(80.0);

            if let Some(usage) = res.connection_usage_percent {
                if usage >= max_conn_pct {
                    let sev = if usage >= 95.0 {
                        AlertSeverity::Critical
                    } else {
                        AlertSeverity::High
                    };
                    alerts.push(PendingAlert {
                        rule_key: format!("db:connections:{}", res.name),
                        payload: build_payload(
                            hostname,
                            now_secs,
                            AlertCategory::Metric,
                            sev,
                            format!("High Database Connections on {}", res.name),
                            format!(
                                "Database '{}' connection usage is {:.1}% ({:?}/{:?})",
                                res.name, usage, res.threads_connected, res.max_connections
                            ),
                            json!({
                                "database": res.name,
                                "threads_connected": res.threads_connected,
                                "max_connections": res.max_connections,
                                "connection_usage_percent": usage,
                            }),
                        ),
                    });
                }
            }

            if let Some(current_slow) = res.slow_queries {
                let threshold = db_cfg.map(|c| c.slow_query_spike_threshold).unwrap_or(5);
                if let Some(prev) = self
                    .prev_slow_queries
                    .insert(res.name.clone(), current_slow)
                {
                    let delta = current_slow.saturating_sub(prev);
                    if threshold > 0 && delta >= threshold {
                        alerts.push(PendingAlert {
                            rule_key: format!("db:slow_queries:{}", res.name),
                            payload: build_payload(
                                hostname,
                                now_secs,
                                AlertCategory::Metric,
                                AlertSeverity::Warning,
                                format!("Database Slow Query Spike on {}", res.name),
                                format!(
                                    "Database '{}' recorded {} new slow queries since last poll (total {})",
                                    res.name, delta, current_slow
                                ),
                                json!({
                                    "database": res.name,
                                    "delta_slow_queries": delta,
                                    "total_slow_queries": current_slow,
                                }),
                            ),
                        });
                    }
                }
            }

            for check in &res.custom_checks {
                let sev = match check.status.as_str() {
                    "critical" => AlertSeverity::Critical,
                    "warning" => AlertSeverity::Warning,
                    _ => continue,
                };
                alerts.push(PendingAlert {
                    rule_key: format!("db:check:{}:{}", res.name, check.name),
                    payload: build_payload(
                        hostname,
                        now_secs,
                        AlertCategory::Metric,
                        sev,
                        format!("Database Check '{}' Breached on {}", check.name, res.name),
                        format!(
                            "Read-only check '{}' on '{}' returned {:?} (status={})",
                            check.name, res.name, check.value, check.status
                        ),
                        json!({
                            "database": res.name,
                            "check": check.name,
                            "value": check.value,
                            "status": check.status,
                        }),
                    ),
                });
            }
        }

        alerts
    }

    /// Evaluate OS/runtime lifecycle checks from endoflife.date for EOL or outdated versions.
    pub fn evaluate_eol_results(
        hostname: &str,
        now_secs: i64,
        results: &[EolCheckResult],
    ) -> Vec<PendingAlert> {
        let mut alerts = Vec::new();
        for item in results {
            let sev = match item.status {
                EolStatus::Eol => AlertSeverity::Critical,
                EolStatus::EolSoon => AlertSeverity::High,
                EolStatus::Outdated => AlertSeverity::Warning,
                EolStatus::Current | EolStatus::Unknown => continue,
            };
            alerts.push(PendingAlert {
                rule_key: format!("eol:{}:{}", item.product, item.installed_version),
                payload: build_payload(
                    hostname,
                    now_secs,
                    AlertCategory::Cve,
                    sev,
                    format!(
                        "Software Lifecycle {}: {} {}",
                        item.status.as_str(),
                        item.product,
                        item.installed_version
                    ),
                    item.summary.clone(),
                    json!({
                        "product": item.product,
                        "installed_version": item.installed_version,
                        "cycle": item.cycle,
                        "latest_in_cycle": item.latest_in_cycle,
                        "latest_overall": item.latest_overall,
                        "eol_date": item.eol_date,
                        "days_until_eol": item.days_until_eol,
                        "status": item.status.as_str(),
                    }),
                ),
            });
        }
        alerts
    }
}

fn build_payload(
    hostname: &str,
    now_secs: i64,
    category: AlertCategory,
    severity: AlertSeverity,
    title: impl Into<String>,
    summary: impl Into<String>,
    details: serde_json::Value,
) -> AlertPayload {
    let timestamp = DateTime::<Utc>::from_timestamp(now_secs, 0)
        .unwrap_or_else(Utc::now)
        .to_rfc3339();
    AlertPayload {
        event_id: Uuid::new_v4().to_string(),
        timestamp,
        server: hostname.to_string(),
        category,
        severity,
        title: title.into(),
        summary: summary.into(),
        details,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::DiskMetric;

    fn snapshot_at(ts: i64, cpu: f32, ram_pct: f64, disk_pct: f64) -> SystemSnapshot {
        let ram_total = 10_000_u64;
        let ram_used = (ram_total as f64 * (ram_pct / 100.0)) as u64;
        SystemSnapshot {
            recorded_at: ts,
            hostname: "prod-web-01".to_string(),
            cpu_usage_percent: cpu,
            load_avg_1m: 2.0,
            load_avg_5m: 1.5,
            load_avg_15m: 1.0,
            ram_used_bytes: ram_used,
            ram_total_bytes: ram_total,
            swap_used_bytes: 0,
            swap_total_bytes: 0,
            uptime_secs: 1000,
            disks: vec![DiskMetric {
                name: "/dev/vda1".to_string(),
                mount_point: "/".to_string(),
                file_system: "ext4".to_string(),
                total_bytes: 1000,
                available_bytes: (1000.0 * (1.0 - disk_pct / 100.0)) as u64,
                used_bytes: (1000.0 * (disk_pct / 100.0)) as u64,
                used_percent: disk_pct,
                inodes_total: None,
                inodes_free: None,
            }],
            top_cpu_processes: vec![],
            top_memory_processes: vec![],
            listening_ports: vec![],
            net_rx_bytes_per_sec: 0.0,
            net_tx_bytes_per_sec: 0.0,
            disk_read_bytes_per_sec: 0.0,
            disk_write_bytes_per_sec: 0.0,
            top_io_processes: vec![],
        }
    }

    #[test]
    fn suppresses_brief_cpu_spike_and_fires_after_sustained_duration() {
        let thresholds = ThresholdsConfig {
            cpu_percent: 85.0,
            ram_percent: 85.0,
            disk_percent: 90.0,
            sustained_secs: 60,
        };
        let mut eval = RuleEvaluator::new();

        // First breach at t=100 -> suppressed (0s < 60s)
        assert!(eval
            .evaluate_metrics(&snapshot_at(100, 92.0, 40.0, 50.0), &thresholds)
            .is_empty());

        // Still breached at t=130 -> suppressed (30s < 60s)
        assert!(eval
            .evaluate_metrics(&snapshot_at(130, 91.0, 40.0, 50.0), &thresholds)
            .is_empty());

        // Sustained at t=160 -> fires!
        let fired = eval.evaluate_metrics(&snapshot_at(160, 96.0, 40.0, 50.0), &thresholds);
        assert_eq!(fired.len(), 1);
        assert_eq!(fired[0].rule_key, "metric:cpu");
        assert_eq!(fired[0].payload.severity, AlertSeverity::Critical);

        // Drops below threshold -> resets timer
        assert!(eval
            .evaluate_metrics(&snapshot_at(190, 20.0, 40.0, 50.0), &thresholds)
            .is_empty());

        // New spike at t=220 -> suppressed again
        assert!(eval
            .evaluate_metrics(&snapshot_at(220, 90.0, 40.0, 50.0), &thresholds)
            .is_empty());
    }

    #[test]
    fn evaluates_cve_findings_only_for_high_critical_or_kev() {
        let findings = vec![
            CveFinding {
                cve_id: "CVE-2026-0001".to_string(),
                package_name: "php".to_string(),
                package_version: "8.3.0".to_string(),
                fixed_version: None,
                ecosystem: "Debian".to_string(),
                severity: "CRITICAL".to_string(),
                in_kev: true,
                ai_watchlist_match: false,
                summary: "Remote code execution".to_string(),
                published_at: None,
                first_seen_at: 1000,
                last_seen_at: 1000,
            },
            CveFinding {
                cve_id: "CVE-2026-0002".to_string(),
                package_name: "less".to_string(),
                package_version: "600".to_string(),
                fixed_version: None,
                ecosystem: "Debian".to_string(),
                severity: "LOW".to_string(),
                in_kev: false,
                ai_watchlist_match: false,
                summary: "Minor issue".to_string(),
                published_at: None,
                first_seen_at: 1000,
                last_seen_at: 1000,
            },
        ];

        let alerts = RuleEvaluator::evaluate_new_cves("prod-web-01", 1000, &findings);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].payload.severity, AlertSeverity::Critical);
        assert_eq!(alerts[0].payload.details["cve_id"], "CVE-2026-0001");
    }

    #[test]
    fn detects_unexpected_newly_opened_listening_ports() {
        use crate::models::ListeningPort;
        use std::net::{IpAddr, Ipv4Addr};

        let mut eval = RuleEvaluator::new();
        let cfg = AlertsConfig {
            watch_listening_ports: true,
            allowed_ports: vec![8080],
            ..Default::default()
        };

        let mut snap1 = snapshot_at(1000, 10.0, 20.0, 30.0);
        snap1.listening_ports.push(ListeningPort {
            protocol: SocketProtocol::Tcp,
            local_addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            local_port: 22,
            state: "LISTEN".to_string(),
            uid: 0,
            inode: 1,
            pid: Some(100),
            process_name: Some("sshd".to_string()),
        });
        // First tick establishes baseline -> no alerts.
        assert!(eval.evaluate_listening_ports(&snap1, &cfg).is_empty());

        let mut snap2 = snap1.clone();
        snap2.recorded_at = 1030;
        // Allowed port 8080 -> ignored.
        snap2.listening_ports.push(ListeningPort {
            protocol: SocketProtocol::Tcp,
            local_addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            local_port: 8080,
            state: "LISTEN".to_string(),
            uid: 1000,
            inode: 2,
            pid: Some(200),
            process_name: Some("node".to_string()),
        });
        // Unexpected public port 4444 -> Critical alert!
        snap2.listening_ports.push(ListeningPort {
            protocol: SocketProtocol::Tcp,
            local_addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            local_port: 4444,
            state: "LISTEN".to_string(),
            uid: 1000,
            inode: 3,
            pid: Some(999),
            process_name: Some("nc".to_string()),
        });
        let alerts = eval.evaluate_listening_ports(&snap2, &cfg);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].payload.severity, AlertSeverity::Critical);
        assert!(alerts[0].payload.title.contains("4444"));
        // Repeat tick does not re-fire for same known port.
        assert!(eval.evaluate_listening_ports(&snap2, &cfg).is_empty());
    }
}
