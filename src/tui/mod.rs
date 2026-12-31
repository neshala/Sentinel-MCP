pub mod ui;

use std::io;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::Result;
use chrono::Utc;
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;
use tokio::sync::mpsc;

use crate::collector::Collector;
use crate::config::Config;
use crate::logs::{self, LogQuery, LogQueryResult};
use crate::models::{
    AlertRecord, CveFinding, DatabaseCheckResult, EndpointCheckResult, EolCheckResult,
    SystemSnapshot,
};
use crate::report::{self, ReportData};
use crate::security::SecurityScanner;
use crate::storage::Storage;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Overview,
    Security,
    Eol,
    Databases,
    Ports,
    Logs,
    Alerts,
}

impl Tab {
    pub const ALL: [Tab; 7] = [
        Tab::Overview,
        Tab::Security,
        Tab::Eol,
        Tab::Databases,
        Tab::Ports,
        Tab::Logs,
        Tab::Alerts,
    ];

    pub fn index(self) -> usize {
        match self {
            Self::Overview => 0,
            Self::Security => 1,
            Self::Eol => 2,
            Self::Databases => 3,
            Self::Ports => 4,
            Self::Logs => 5,
            Self::Alerts => 6,
        }
    }

    pub fn next(self) -> Self {
        Self::ALL[(self.index() + 1) % Self::ALL.len()]
    }

    pub fn prev(self) -> Self {
        Self::ALL[(self.index() + Self::ALL.len() - 1) % Self::ALL.len()]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CveFilter {
    All,
    Critical,
    High,
    Medium,
    Low,
    KevOnly,
}

impl CveFilter {
    pub fn next(self) -> Self {
        match self {
            Self::All => Self::Critical,
            Self::Critical => Self::High,
            Self::High => Self::Medium,
            Self::Medium => Self::Low,
            Self::Low => Self::KevOnly,
            Self::KevOnly => Self::All,
        }
    }
}

enum BgMessage {
    CollectionDone {
        snapshot: Box<SystemSnapshot>,
        endpoints: Vec<EndpointCheckResult>,
        databases: Vec<DatabaseCheckResult>,
    },
    ScanDone(Result<(usize, usize, usize, Option<String>), String>),
    LatestVersion(Option<String>),
}

/// Interactive terminal dashboard state.
pub struct TuiApp {
    pub config: Config,
    pub active_tab: Tab,
    pub selected_row: usize,
    pub cve_filter: CveFilter,
    pub sort_procs_by_memory: bool,
    pub logs_errors_only: bool,
    /// `None` = all configured log sources, `Some(i)` = `config.logs[i]`.
    pub log_source_index: Option<usize>,
    pub snapshot: SystemSnapshot,
    pub endpoints: Vec<EndpointCheckResult>,
    pub databases: Vec<DatabaseCheckResult>,
    pub cve_findings: Vec<CveFinding>,
    pub eol_findings: Vec<EolCheckResult>,
    pub recent_alerts: Vec<AlertRecord>,
    pub log_result: LogQueryResult,
    pub last_updated_label: String,
    pub status_message: String,
    pub refresh_in_progress: bool,
    pub scan_in_progress: bool,
    pub security_scan_completed: bool,
    pub last_scan_error: Option<String>,
    pub available_update: Option<String>,
    pub should_quit: bool,
}

impl TuiApp {
    pub fn new(
        config: Config,
        snapshot: SystemSnapshot,
        endpoints: Vec<EndpointCheckResult>,
        databases: Vec<DatabaseCheckResult>,
        storage: &Storage,
    ) -> Self {
        let mut app = Self {
            config,
            active_tab: Tab::Overview,
            selected_row: 0,
            cve_filter: CveFilter::All,
            sort_procs_by_memory: false,
            logs_errors_only: true,
            log_source_index: None,
            snapshot,
            endpoints,
            databases,
            cve_findings: Vec::new(),
            eol_findings: Vec::new(),
            recent_alerts: Vec::new(),
            log_result: LogQueryResult {
                lines: Vec::new(),
                skipped_sources: Vec::new(),
                total_matched: 0,
            },
            last_updated_label: Utc::now().format("%H:%M:%S UTC").to_string(),
            status_message: "Ready (read-only non-root monitor)".to_string(),
            refresh_in_progress: false,
            scan_in_progress: false,
            security_scan_completed: false,
            last_scan_error: None,
            available_update: None,
            should_quit: false,
        };
        app.reload_from_storage(storage);
        app.reload_logs();
        app
    }

    pub fn reload_from_storage(&mut self, storage: &Storage) {
        self.cve_findings = storage.query_cve_findings(None, false).unwrap_or_default();
        self.eol_findings = storage.query_eol_findings(false).unwrap_or_default();
        self.security_scan_completed = storage.last_security_scan_at().ok().flatten().is_some()
            || !self.cve_findings.is_empty()
            || !self.eol_findings.is_empty();
        if let Ok(persisted_err) = storage.last_scan_error() {
            if self.last_scan_error.is_none() || persisted_err.is_some() {
                self.last_scan_error = persisted_err;
            }
        }
        self.recent_alerts = storage.recent_alerts(100).unwrap_or_default();
    }

    pub fn reload_logs(&mut self) {
        let source = self.selected_log_source_name().map(ToOwned::to_owned);
        self.log_result = logs::query_logs(
            &self.config.logs,
            &LogQuery {
                source,
                errors_only: self.logs_errors_only,
                max_lines: Some(200),
                ..Default::default()
            },
        )
        .unwrap_or(LogQueryResult {
            lines: Vec::new(),
            skipped_sources: Vec::new(),
            total_matched: 0,
        });
    }

    pub fn selected_log_source_name(&self) -> Option<&str> {
        self.log_source_index
            .and_then(|idx| self.config.logs.get(idx))
            .map(|s| s.name.as_str())
    }

    pub fn filtered_cves(&self) -> Vec<&CveFinding> {
        self.cve_findings
            .iter()
            .filter(|f| match self.cve_filter {
                CveFilter::All => true,
                CveFilter::Critical => f.severity.eq_ignore_ascii_case("CRITICAL"),
                CveFilter::High => f.severity.eq_ignore_ascii_case("HIGH"),
                CveFilter::Medium => f.severity.eq_ignore_ascii_case("MEDIUM"),
                CveFilter::Low => f.severity.eq_ignore_ascii_case("LOW"),
                CveFilter::KevOnly => f.in_kev,
            })
            .collect()
    }

    pub fn cve_counts(&self) -> (usize, usize, usize, usize, usize) {
        let mut crit = 0;
        let mut high = 0;
        let mut med = 0;
        let mut low = 0;
        let mut kev = 0;
        for f in &self.cve_findings {
            if f.in_kev {
                kev += 1;
            }
            match f.severity.to_ascii_uppercase().as_str() {
                "CRITICAL" => crit += 1,
                "HIGH" => high += 1,
                "MEDIUM" => med += 1,
                "LOW" => low += 1,
                _ => {}
            }
        }
        (crit, high, med, low, kev)
    }

    fn current_list_len(&self) -> usize {
        match self.active_tab {
            Tab::Overview => self.snapshot.disks.len(),
            Tab::Security => self.filtered_cves().len(),
            Tab::Eol => self.eol_findings.len(),
            Tab::Databases => self.databases.len(),
            Tab::Ports => self.snapshot.listening_ports.len(),
            Tab::Logs => self.log_result.lines.len(),
            Tab::Alerts => self.recent_alerts.len(),
        }
    }

    pub fn export_html_report(&mut self) -> Result<PathBuf, String> {
        let hostname = self.config.effective_hostname();
        let safe_host: String = hostname
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '-'
                }
            })
            .collect();
        let out_path = PathBuf::from(format!("./{safe_host}-report.html"));

        let report_data = ReportData {
            generated_at: Utc::now().to_rfc3339(),
            sentinel_version: env!("CARGO_PKG_VERSION").to_string(),
            hostname,
            snapshot: self.snapshot.clone(),
            endpoints: self.endpoints.clone(),
            databases: self.databases.clone(),
            cve_findings: self.cve_findings.clone(),
            eol_findings: self.eol_findings.clone(),
            recent_alerts: self.recent_alerts.clone(),
            recent_log_errors: self.log_result.clone(),
        };

        let html = report::render_html(&report_data);
        crate::storage::write_private_file(&out_path, html.as_bytes())
            .map_err(|e| e.to_string())?;
        Ok(out_path)
    }

    /// Process a keyboard event. Returns `(trigger_refresh, trigger_scan)`.
    pub fn handle_key(&mut self, key: KeyEvent) -> (bool, bool) {
        if key.kind != KeyEventKind::Press {
            return (false, false);
        }
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            self.should_quit = true;
            return (false, false);
        }

        let mut trigger_refresh = false;
        let mut trigger_scan = false;

        match key.code {
            KeyCode::Char('q') | KeyCode::Esc => self.should_quit = true,
            KeyCode::Tab | KeyCode::Right => {
                self.active_tab = self.active_tab.next();
                self.selected_row = 0;
            }
            KeyCode::BackTab | KeyCode::Left => {
                self.active_tab = self.active_tab.prev();
                self.selected_row = 0;
            }
            KeyCode::Char('1') => self.switch_tab(Tab::Overview),
            KeyCode::Char('2') => self.switch_tab(Tab::Security),
            KeyCode::Char('3') => self.switch_tab(Tab::Eol),
            KeyCode::Char('4') => self.switch_tab(Tab::Databases),
            KeyCode::Char('5') => self.switch_tab(Tab::Ports),
            KeyCode::Char('6') => self.switch_tab(Tab::Logs),
            KeyCode::Char('7') => self.switch_tab(Tab::Alerts),
            KeyCode::Down | KeyCode::Char('j') => {
                let len = self.current_list_len();
                if len > 0 && self.selected_row + 1 < len {
                    self.selected_row += 1;
                }
            }
            KeyCode::Up | KeyCode::Char('k') => {
                self.selected_row = self.selected_row.saturating_sub(1);
            }
            KeyCode::PageDown => {
                let len = self.current_list_len();
                if len > 0 {
                    self.selected_row = (self.selected_row + 10).min(len - 1);
                }
            }
            KeyCode::PageUp => {
                self.selected_row = self.selected_row.saturating_sub(10);
            }
            KeyCode::Char('g') | KeyCode::Home => self.selected_row = 0,
            KeyCode::Char('G') | KeyCode::End => {
                let len = self.current_list_len();
                if len > 0 {
                    self.selected_row = len - 1;
                }
            }
            KeyCode::Char('f') if self.active_tab == Tab::Security => {
                self.cve_filter = self.cve_filter.next();
                self.selected_row = 0;
                self.status_message = format!("CVE filter set to {}", self.cve_filter.label());
            }
            KeyCode::Char('m') if self.active_tab == Tab::Ports => {
                self.sort_procs_by_memory = !self.sort_procs_by_memory;
                self.status_message = if self.sort_procs_by_memory {
                    "Sorting processes by Memory".to_string()
                } else {
                    "Sorting processes by CPU".to_string()
                };
            }
            KeyCode::Char('e') if self.active_tab == Tab::Logs => {
                self.logs_errors_only = !self.logs_errors_only;
                self.selected_row = 0;
                self.reload_logs();
                self.status_message = if self.logs_errors_only {
                    "Logs: showing errors only".to_string()
                } else {
                    "Logs: showing all recent lines (redacted)".to_string()
                };
            }
            KeyCode::Char('l') if self.active_tab == Tab::Logs => {
                if !self.config.logs.is_empty() {
                    self.log_source_index = match self.log_source_index {
                        None => Some(0),
                        Some(i) if i + 1 < self.config.logs.len() => Some(i + 1),
                        Some(_) => None,
                    };
                    self.selected_row = 0;
                    self.reload_logs();
                    self.status_message = format!(
                        "Log source: {}",
                        self.selected_log_source_name().unwrap_or("ALL")
                    );
                }
            }
            KeyCode::Char('r') => {
                trigger_refresh = true;
            }
            KeyCode::Char('s') => {
                trigger_scan = true;
            }
            KeyCode::Char('h') => match self.export_html_report() {
                Ok(path) => {
                    self.status_message = format!("Saved HTML report to {}", path.display());
                }
                Err(err) => {
                    self.status_message = format!("Failed to save HTML report: {err}");
                }
            },
            _ => {}
        }

        (trigger_refresh, trigger_scan)
    }

    fn switch_tab(&mut self, tab: Tab) {
        self.active_tab = tab;
        self.selected_row = 0;
    }
}

struct TerminalGuard;

impl TerminalGuard {
    fn enter() -> io::Result<Self> {
        enable_raw_mode()?;
        execute!(io::stdout(), EnterAlternateScreen)?;
        Ok(Self)
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
    }
}

/// Launch the interactive non-root Sentinel-Monitor terminal dashboard.
pub async fn run_tui(config: Config, storage: Storage, refresh_secs: u64) -> Result<()> {
    let collector = std::sync::Arc::new(tokio::sync::Mutex::new(Collector::new(config.clone())?));
    let (snapshot, endpoints, databases) = {
        let mut c = collector.lock().await;
        c.collect_once().await
    };

    let mut app = TuiApp::new(config.clone(), snapshot, endpoints, databases, &storage);
    let scanner = SecurityScanner::new(config.clone(), storage.clone())?;

    let _guard = TerminalGuard::enter()?;
    let backend = CrosstermBackend::new(io::stdout());
    let mut terminal = Terminal::new(backend)?;
    terminal.clear()?;

    let (tx, mut rx) = mpsc::unbounded_channel::<BgMessage>();
    let refresh_interval = Duration::from_secs(refresh_secs.max(2));
    let mut last_refresh = Instant::now();

    // Non-blocking background release check (silent when offline).
    {
        let tx_upd = tx.clone();
        tokio::spawn(async move {
            let latest = crate::updater::check_latest_version(Duration::from_secs(3)).await;
            let _ = tx_upd.send(BgMessage::LatestVersion(latest));
        });
    }

    // Auto-trigger an initial non-root security & EOL scan when SQLite cache is empty
    // so fresh installations populate Security and EOL tabs immediately with zero config.
    if app.cve_findings.is_empty() && app.eol_findings.is_empty() {
        app.scan_in_progress = true;
        app.status_message =
            "Running initial security & EOL scan (NVD, OSV, CISA KEV, DNF/YUM, endoflife.date)..."
                .to_string();
        let scanner_clone = scanner.clone();
        let tx_clone = tx.clone();
        tokio::spawn(async move {
            let res = match scanner_clone.run_scan(false).await {
                Ok(report) => Ok((
                    report.total_findings,
                    report.newly_discovered.len(),
                    report.outdated_or_eol_count,
                    report.scan_error,
                )),
                Err(err) => Err(err.to_string()),
            };
            let _ = tx_clone.send(BgMessage::ScanDone(res));
        });
    }

    while !app.should_quit {
        terminal.draw(|f| ui::draw(f, &app))?;

        // Drain any completed background collection or scan tasks
        while let Ok(msg) = rx.try_recv() {
            match msg {
                BgMessage::CollectionDone {
                    snapshot,
                    endpoints,
                    databases,
                } => {
                    app.snapshot = *snapshot;
                    app.endpoints = endpoints;
                    app.databases = databases;
                    app.reload_from_storage(&storage);
                    app.reload_logs();
                    app.last_updated_label = Utc::now().format("%H:%M:%S UTC").to_string();
                    app.refresh_in_progress = false;
                }
                BgMessage::ScanDone(Ok((total, newly, outdated, scan_error))) => {
                    app.reload_from_storage(&storage);
                    app.scan_in_progress = false;
                    app.last_scan_error = scan_error.clone();
                    app.status_message = if let Some(err) = scan_error {
                        format!("Security scan offline/error: {err}")
                    } else {
                        format!(
                            "Security scan complete: {total} findings ({newly} new), {outdated} outdated/EOL"
                        )
                    };
                }
                BgMessage::ScanDone(Err(err)) => {
                    app.scan_in_progress = false;
                    app.last_scan_error = Some(err.clone());
                    app.status_message = format!("Security scan error: {err}");
                }
                BgMessage::LatestVersion(latest) => {
                    app.available_update = latest;
                }
            }
        }

        let mut want_refresh = last_refresh.elapsed() >= refresh_interval;
        let mut want_scan = false;

        if event::poll(Duration::from_millis(120))? {
            if let Event::Key(key) = event::read()? {
                if key.kind == KeyEventKind::Press
                    && key.modifiers.contains(KeyModifiers::CONTROL)
                    && key.code == KeyCode::Char('l')
                {
                    let _ = terminal.clear();
                } else {
                    let (r, s) = app.handle_key(key);
                    want_refresh |= r;
                    want_scan |= s;
                }
            }
        }

        if want_refresh && !app.refresh_in_progress {
            app.refresh_in_progress = true;
            last_refresh = Instant::now();
            let collector_clone = collector.clone();
            let tx_clone = tx.clone();
            tokio::spawn(async move {
                let mut c = collector_clone.lock().await;
                let (snapshot, endpoints, databases) = c.collect_once().await;
                let _ = tx_clone.send(BgMessage::CollectionDone {
                    snapshot: Box::new(snapshot),
                    endpoints,
                    databases,
                });
            });
        }

        if want_scan && !app.scan_in_progress {
            app.scan_in_progress = true;
            app.status_message =
                "Running non-root CVE, DNF/YUM advisory, and EOL scan...".to_string();
            let scanner_clone = scanner.clone();
            let tx_clone = tx.clone();
            tokio::spawn(async move {
                let res = match scanner_clone.run_scan(false).await {
                    Ok(report) => Ok((
                        report.total_findings,
                        report.newly_discovered.len(),
                        report.outdated_or_eol_count,
                        report.scan_error,
                    )),
                    Err(err) => Err(err.to_string()),
                };
                let _ = tx_clone.send(BgMessage::ScanDone(res));
            });
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::backend::TestBackend;

    use crate::models::{DiskMetric, EolStatus};

    fn sample_app() -> TuiApp {
        let storage = Storage::open_in_memory().unwrap();
        let cves = vec![
            CveFinding {
                cve_id: "FEDORA-2026-HIGH".to_string(),
                package_name: "grub2".to_string(),
                package_version: "2.12".to_string(),
                fixed_version: None,
                ecosystem: "Fedora".to_string(),
                severity: "HIGH".to_string(),
                in_kev: false,
                ai_watchlist_match: false,
                summary: "High severity advisory".to_string(),
                published_at: None,
                first_seen_at: 1000,
                last_seen_at: 1000,
            },
            CveFinding {
                cve_id: "CVE-2026-9999".to_string(),
                package_name: "php".to_string(),
                package_version: "8.5.13".to_string(),
                fixed_version: None,
                ecosystem: "Packagist".to_string(),
                severity: "CRITICAL".to_string(),
                in_kev: true,
                ai_watchlist_match: true,
                summary: "Critical KEV".to_string(),
                published_at: None,
                first_seen_at: 1000,
                last_seen_at: 1000,
            },
        ];
        storage.upsert_cve_findings(&cves, 1000).unwrap();
        storage
            .replace_eol_findings(&[EolCheckResult {
                product: "php".to_string(),
                installed_version: "8.5.13".to_string(),
                cycle: Some("8.5".to_string()),
                latest_in_cycle: Some("8.5.14".to_string()),
                latest_overall: Some("8.6.1".to_string()),
                eol_date: Some("2029-12-31".to_string()),
                days_until_eol: Some(1100),
                status: EolStatus::Outdated,
                summary: "php behind 8.5.14".to_string(),
                checked_at: 1000,
            }])
            .unwrap();

        let snap = SystemSnapshot {
            recorded_at: 1000,
            hostname: "prod-web-01".to_string(),
            cpu_usage_percent: 14.2,
            load_avg_1m: 0.1,
            load_avg_5m: 0.2,
            load_avg_15m: 0.3,
            ram_used_bytes: 512 * 1024 * 1024,
            ram_total_bytes: 2048 * 1024 * 1024,
            swap_used_bytes: 0,
            swap_total_bytes: 0,
            uptime_secs: 86_400,
            disks: vec![DiskMetric {
                name: "/dev/vda1".to_string(),
                mount_point: "/".to_string(),
                file_system: "btrfs".to_string(),
                total_bytes: 20 * 1024 * 1024 * 1024,
                available_bytes: 15 * 1024 * 1024 * 1024,
                used_bytes: 5 * 1024 * 1024 * 1024,
                used_percent: 25.0,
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
        };

        TuiApp::new(Config::default(), snap, vec![], vec![], &storage)
    }

    #[test]
    fn renders_all_seven_tabs_and_cycles_cve_filters() {
        let mut app = sample_app();
        let backend = TestBackend::new(120, 36);
        let mut terminal = Terminal::new(backend).unwrap();

        for tab in Tab::ALL {
            app.active_tab = tab;
            terminal.draw(|f| ui::draw(f, &app)).unwrap();
        }

        // Navigate to Security tab and verify filter cycling
        app.handle_key(KeyEvent::new(KeyCode::Char('2'), KeyModifiers::NONE));
        assert_eq!(app.active_tab, Tab::Security);
        assert_eq!(app.filtered_cves().len(), 2);

        app.handle_key(KeyEvent::new(KeyCode::Char('f'), KeyModifiers::NONE));
        assert_eq!(app.cve_filter, CveFilter::Critical);
        assert_eq!(app.filtered_cves().len(), 1);

        app.handle_key(KeyEvent::new(KeyCode::Char('q'), KeyModifiers::NONE));
        assert!(app.should_quit);
    }
}
