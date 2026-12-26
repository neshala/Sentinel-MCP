pub mod dnf;
pub mod eol;
pub mod inventory;
pub mod kev;
pub mod osv;

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::Utc;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::config::Config;
use crate::models::{CveFinding, EolCheckResult};
use crate::storage::Storage;

const MIN_ON_DEMAND_SCAN_INTERVAL_SECS: u64 = 60;

#[derive(Debug, Error)]
pub enum SecurityScanError {
    #[error("security scan is rate-limited; try again in {retry_after_secs}s")]
    RateLimited { retry_after_secs: u64 },

    #[error("security scan failed: {0}")]
    ScanFailed(String),
}

/// Summary returned after a scheduled or on-demand non-root CVE & EOL scan.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityScanReport {
    pub scanned_at: i64,
    pub inventory_packages: usize,
    pub total_findings: usize,
    pub newly_discovered: Vec<CveFinding>,
    pub kev_matches: usize,
    pub ai_watchlist_matches: usize,
    pub eol_checked: usize,
    pub outdated_or_eol_count: usize,
    pub eol_results: Vec<EolCheckResult>,
    pub duration_ms: u64,
}

/// Coordinates non-root inventory collection, OSV.dev + CISA KEV + DNF advisory scanning,
/// endoflife.date lifecycle checks, SQLite caching, and rate-limiting for MCP refreshes.
#[derive(Clone)]
pub struct SecurityScanner {
    config: Config,
    storage: Storage,
    client: Client,
    osv_base_url: String,
    kev_url: String,
    eol_base_url: String,
    last_on_demand: Arc<Mutex<Option<Instant>>>,
}

impl SecurityScanner {
    pub fn new(config: Config, storage: Storage) -> Result<Self, reqwest::Error> {
        let client = Client::builder()
            .user_agent(concat!("sentinel-monitor/", env!("CARGO_PKG_VERSION")))
            .build()?;
        Ok(Self {
            config,
            storage,
            client,
            osv_base_url: osv::DEFAULT_OSV_BASE_URL.to_string(),
            kev_url: kev::DEFAULT_CISA_KEV_URL.to_string(),
            eol_base_url: eol::DEFAULT_ENDOFLIFE_BASE_URL.to_string(),
            last_on_demand: Arc::new(Mutex::new(None)),
        })
    }

    /// Execute an immediate non-root security & EOL scan (rate-limited when `enforce_rate_limit` is true).
    pub async fn run_scan(
        &self,
        enforce_rate_limit: bool,
    ) -> Result<SecurityScanReport, SecurityScanError> {
        if enforce_rate_limit {
            let mut guard = self
                .last_on_demand
                .lock()
                .map_err(|_| SecurityScanError::ScanFailed("rate-limiter lock poisoned".into()))?;
            if let Some(prev) = *guard {
                let elapsed = prev.elapsed();
                let min_interval = Duration::from_secs(MIN_ON_DEMAND_SCAN_INTERVAL_SECS);
                if elapsed < min_interval {
                    let remaining = (min_interval - elapsed).as_secs().max(1);
                    return Err(SecurityScanError::RateLimited {
                        retry_after_secs: remaining,
                    });
                }
            }
            *guard = Some(Instant::now());
        }

        let start = Instant::now();
        let now = Utc::now();
        let now_secs = now.timestamp();
        let today = now.date_naive();

        let inv = inventory::collect_inventory(&self.config.security).await;
        let kev_ids = kev::fetch_kev_set(&self.client, &self.kev_url).await;

        let mut findings = osv::query_osv_batch(
            &self.client,
            &self.osv_base_url,
            &inv,
            &kev_ids,
            &self.config.security.watchlist_keywords,
            now_secs,
        )
        .await
        .map_err(SecurityScanError::ScanFailed)?;

        // Merge non-root DNF security advisories (Fedora/RHEL/AlmaLinux/Rocky) when available
        let rpm_eco = inventory::detect_rpm_ecosystem(Path::new("/etc/os-release"));
        let dnf_findings = dnf::collect_dnf_security_advisories(
            rpm_eco,
            &kev_ids,
            &self.config.security.watchlist_keywords,
            now_secs,
        )
        .await;
        findings.extend(dnf_findings);

        let newly_discovered = self
            .storage
            .upsert_cve_findings(&findings, now_secs)
            .map_err(|e| SecurityScanError::ScanFailed(e.to_string()))?;

        // Check OS distro & configured runtimes against endoflife.date
        let eol_results = if self.config.security.check_eol {
            let targets = eol::collect_eol_targets(&inv, Path::new("/etc/os-release"));
            let results = eol::check_eol_targets(
                &self.client,
                &self.eol_base_url,
                &targets,
                self.config.security.eol_warn_days,
                today,
                now_secs,
            )
            .await;
            if let Err(err) = self.storage.replace_eol_findings(&results) {
                tracing::warn!(error = %err, "failed to persist EOL findings");
            }
            results
        } else {
            Vec::new()
        };

        let kev_matches = findings.iter().filter(|f| f.in_kev).count();
        let ai_watchlist_matches = findings.iter().filter(|f| f.ai_watchlist_match).count();
        let outdated_or_eol_count = eol_results.iter().filter(|e| e.status.is_issue()).count();

        Ok(SecurityScanReport {
            scanned_at: now_secs,
            inventory_packages: inv.len(),
            total_findings: findings.len(),
            newly_discovered,
            kev_matches,
            ai_watchlist_matches,
            eol_checked: eol_results.len(),
            outdated_or_eol_count,
            eol_results,
            duration_ms: start.elapsed().as_millis() as u64,
        })
    }
}
