use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use chrono::Utc;
use clap::Parser;
use serde::Serialize;
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

use sentinel_monitor::alerts::AlertEngine;
use sentinel_monitor::cli::{AlertCommand, Cli, Command, OAuthCommand};
use sentinel_monitor::collector::Collector;
use sentinel_monitor::config::{Config, McpTransport};
use sentinel_monitor::fleet;
use sentinel_monitor::logs::{self, LogQuery, LogTracker};
use sentinel_monitor::mcp::{self, SentinelMcpServer};
use sentinel_monitor::models::{
    format_memory_pair, format_uptime, DatabaseCheckResult, EndpointCheckResult, SystemSnapshot,
};
use sentinel_monitor::report::{self, ReportData};
use sentinel_monitor::security::SecurityScanner;
use sentinel_monitor::storage::{self, Storage};
use sentinel_monitor::tui;

// Cap async worker threads so large 40-192 core servers do not spawn dozens of idle Tokio workers.
#[tokio::main(worker_threads = 4)]
async fn main() -> Result<()> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let cli = Cli::parse();
    // Keep tracing off stderr during interactive TUI mode so background scan/storage
    // warnings never corrupt the ratatui alternate-screen layout.
    if !matches!(cli.command, Command::Tui { .. }) {
        init_tracing();
    }
    let explicit_config = cli.config.is_some();
    let config_path = cli.resolve_config_path();

    match cli.command {
        Command::CheckConfig => cmd_check_config(&config_path),
        Command::Status { json } => cmd_status(&config_path, explicit_config, json).await,
        Command::Run => cmd_run(&config_path).await,
        Command::Mcp => cmd_mcp_stdio(&config_path, explicit_config).await,
        Command::Scan { json } => cmd_scan(&config_path, explicit_config, json).await,
        Command::Report {
            output,
            format,
            refresh_scan,
        } => {
            cmd_report(
                &config_path,
                explicit_config,
                output.as_deref(),
                &format,
                refresh_scan,
            )
            .await
        }
        Command::Tui { refresh_secs } => cmd_tui(&config_path, explicit_config, refresh_secs).await,
        Command::Hub => cmd_hub(&config_path).await,
        Command::Update { check } => sentinel_monitor::updater::run_cli_update(check)
            .await
            .map_err(|e| anyhow::anyhow!(e)),
        Command::Alert { action } => match action {
            AlertCommand::Test { channel } => {
                cmd_alert_test(&config_path, explicit_config, channel.as_deref()).await
            }
        },
        Command::Oauth { action } => cmd_oauth(&config_path, explicit_config, action),
        Command::About => {
            println!("Sentinel-Monitor v{}", env!("CARGO_PKG_VERSION"));
            println!("Lightweight, non-root Linux server monitor, CVE/KEV/EOL watcher & read-only MCP server");
            println!();
            println!("Author:     Nenad Milosavljevic");
            println!("GitHub:     https://github.com/neshala");
            println!("Repository: https://github.com/neshala/sentinel-monitor");
            println!("License:    MIT");
            Ok(())
        }
    }
}

fn cmd_oauth(path: &Path, explicit: bool, action: OAuthCommand) -> Result<()> {
    let cfg = load_config_or_default(path, explicit)?;
    let storage = Storage::open(&cfg.server.sqlite_path).with_context(|| {
        format!(
            "failed to open SQLite database at '{}'",
            cfg.server.sqlite_path.display()
        )
    })?;
    match action {
        OAuthCommand::List => {
            let now = Utc::now().timestamp();
            let clients = storage.list_oauth_clients(now)?;
            if clients.is_empty() {
                println!(
                    "No OAuth 2.1 clients registered in {}.",
                    cfg.server.sqlite_path.display()
                );
            } else {
                println!(
                    "{:<36}  {:<20}  {:>6}  {:>7}",
                    "CLIENT ID", "NAME", "ACCESS", "REFRESH"
                );
                println!("{}", "-".repeat(76));
                for (cid, name, _created, access, refresh) in clients {
                    println!("{cid:<36}  {name:<20}  {access:>6}  {refresh:>7}");
                }
            }
            Ok(())
        }
        OAuthCommand::Revoke { client_id, all } => {
            if !all && client_id.as_deref().map(str::trim).unwrap_or("").is_empty() {
                anyhow::bail!(
                    "specify a <client_id> or pass --all to revoke all OAuth 2.1 clients"
                );
            }
            let target = if all { None } else { client_id.as_deref() };
            let (tokens, clients) = storage.revoke_oauth_clients(target)?;
            println!("Revoked {tokens} OAuth token(s) and {clients} client registration(s).");
            Ok(())
        }
    }
}

async fn cmd_alert_test(path: &Path, explicit: bool, channel_filter: Option<&str>) -> Result<()> {
    let cfg = load_config_or_default(path, explicit)?;
    let hostname = cfg.effective_hostname();
    let client = reqwest::Client::builder()
        .use_preconfigured_tls(sentinel_monitor::tls_client_config())
        .user_agent(concat!("sentinel-monitor/", env!("CARGO_PKG_VERSION")))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .context("failed to initialize HTTP client for alert test")?;

    let payload = sentinel_monitor::models::AlertPayload {
        event_id: uuid::Uuid::new_v4().to_string(),
        timestamp: Utc::now().to_rfc3339(),
        server: hostname.clone(),
        category: sentinel_monitor::models::AlertCategory::Metric,
        severity: sentinel_monitor::config::AlertSeverity::Warning,
        title: format!("Sentinel-Monitor CLI Alert Test ({hostname})"),
        summary: format!(
            "Test notification triggered via `sentinel-monitor alert test` on {hostname}."
        ),
        details: serde_json::json!({
            "test": true,
            "source": "cli",
            "version": env!("CARGO_PKG_VERSION"),
        }),
    };

    let filter = channel_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    let mut attempted = 0usize;
    let mut failed = 0usize;

    if let Some(ref tg) = cfg.alerts.telegram {
        let matches = filter.as_deref().is_none_or(|f| f == "telegram");
        if tg.enabled && matches {
            attempted += 1;
            match sentinel_monitor::alerts::channels::send_telegram(&client, tg, &payload).await {
                Ok(()) => println!("[OK]   telegram"),
                Err(err) => {
                    failed += 1;
                    eprintln!("[FAIL] telegram: {err}");
                }
            }
        }
    }

    for wh in &cfg.alerts.webhooks {
        let matches = filter
            .as_deref()
            .is_none_or(|f| f == wh.name.to_ascii_lowercase());
        if wh.enabled && matches {
            attempted += 1;
            match sentinel_monitor::alerts::channels::send_webhook(&client, wh, &payload).await {
                Ok(()) => println!("[OK]   webhook:{}", wh.name),
                Err(err) => {
                    failed += 1;
                    eprintln!("[FAIL] webhook:{}: {err}", wh.name);
                }
            }
        }
    }

    if attempted == 0 {
        anyhow::bail!(
            "no enabled alert channels matched (check [alerts.telegram] / [[alerts.webhooks]] in {})",
            path.display()
        );
    }
    if failed > 0 {
        anyhow::bail!("{failed} of {attempted} alert channel(s) failed");
    }
    println!("All {attempted} alert channel(s) delivered successfully.");
    Ok(())
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("sentinel_monitor=info,warn"));
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(filter)
        .with_target(false)
        .init();
}

fn load_config_or_default(path: &Path, explicit: bool) -> Result<Config> {
    if path.exists() {
        Config::from_file(path)
            .with_context(|| format!("failed to load config '{}'", path.display()))
    } else if explicit {
        anyhow::bail!("explicit --config file not found: '{}'", path.display());
    } else {
        warn!(
            path = %path.display(),
            "config file not found; using default settings"
        );
        Ok(Config::default())
    }
}

fn cmd_check_config(path: &Path) -> Result<()> {
    let cfg = Config::from_file(path)
        .with_context(|| format!("invalid configuration at '{}'", path.display()))?;

    let enabled_webhooks = cfg.alerts.webhooks.iter().filter(|w| w.enabled).count();
    let tg_enabled = cfg
        .alerts
        .telegram
        .as_ref()
        .map(|t| t.enabled)
        .unwrap_or(false);

    println!("Configuration OK: {}", path.display());
    println!("  Hostname:      {}", cfg.effective_hostname());
    println!("  Poll interval: {}s", cfg.server.poll_interval_secs);
    println!("  SQLite path:   {}", cfg.server.sqlite_path.display());
    println!("  Retention:     {} days", cfg.server.retention_days);
    println!(
        "  MCP server:    {} ({:?}, bind: {})",
        if cfg.mcp.enabled {
            "enabled"
        } else {
            "disabled"
        },
        cfg.mcp.transport,
        cfg.mcp.bind_address
    );
    println!("  Endpoints:     {}", cfg.endpoints.len());
    println!("  Databases:     {}", cfg.databases.len());
    println!("  Log sources:   {}", cfg.logs.len());
    println!(
        "  CVE & EOL:     every {}h (check_eol={})",
        cfg.security.scan_interval_hours, cfg.security.check_eol
    );
    println!(
        "  Alerts:        telegram={}, webhooks={}/{} enabled",
        tg_enabled,
        enabled_webhooks,
        cfg.alerts.webhooks.len()
    );
    Ok(())
}

#[derive(Serialize)]
struct StatusReport {
    snapshot: SystemSnapshot,
    endpoints: Vec<EndpointCheckResult>,
    databases: Vec<DatabaseCheckResult>,
}

async fn cmd_status(path: &Path, explicit: bool, json: bool) -> Result<()> {
    let loaded_from_file = path.exists();
    let cfg = load_config_or_default(path, explicit)?;
    let mut collector = Collector::new(cfg).context("failed to initialize collector")?;
    let (snapshot, endpoints, databases) = collector.collect_once().await;

    if json {
        let report = StatusReport {
            snapshot,
            endpoints,
            databases,
        };
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }

    let cfg_state = if loaded_from_file {
        "loaded"
    } else {
        "built-in defaults (file not found)"
    };
    println!("Config: {} ({})", path.display(), cfg_state);
    print_human_status(&snapshot, &endpoints, &databases);
    if let Some(latest) =
        sentinel_monitor::updater::check_latest_version(Duration::from_millis(1500)).await
    {
        println!(
            "\nUpdate available: {latest} (current: v{}) - run 'sentinel-fleet.sh upgrade' or re-run scripts/install.sh",
            env!("CARGO_PKG_VERSION")
        );
    }

    Ok(())
}

async fn cmd_mcp_stdio(path: &Path, explicit: bool) -> Result<()> {
    let cfg = load_config_or_default(path, explicit)?;
    let storage = Storage::open(&cfg.server.sqlite_path).with_context(|| {
        format!(
            "failed to open SQLite database at '{}'",
            cfg.server.sqlite_path.display()
        )
    })?;
    let scanner = SecurityScanner::new(cfg.clone(), storage.clone())
        .context("failed to initialize security scanner")?;
    let server = SentinelMcpServer::new(cfg, storage, scanner);

    info!("starting sentinel-monitor read-only MCP server on stdio");
    tokio::select! {
        _ = shutdown_signal() => {
            info!("received shutdown signal, exiting stdio MCP server cleanly");
            // Exit immediately so Tokio runtime drop does not block on stdin's blocking read thread.
            std::process::exit(0);
        }
        res = mcp::serve_stdio(server) => res,
    }
}

async fn cmd_scan(path: &Path, explicit: bool, json: bool) -> Result<()> {
    let cfg = load_config_or_default(path, explicit)?;
    let storage = Storage::open(&cfg.server.sqlite_path).with_context(|| {
        format!(
            "failed to open SQLite database at '{}'",
            cfg.server.sqlite_path.display()
        )
    })?;
    let scanner =
        SecurityScanner::new(cfg, storage).context("failed to initialize security scanner")?;

    let report = scanner.run_scan(false).await?;
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }

    if let Some(ref err) = report.scan_error {
        eprintln!("ERROR: {err}");
        println!(
            "Sentinel-Monitor Security Scan INCOMPLETE / FEED ERROR ({}ms)",
            report.duration_ms
        );
        println!("  Scan error:           {err}");
    } else {
        println!(
            "Sentinel-Monitor Security Scan Complete ({}ms)",
            report.duration_ms
        );
    }
    println!("  Inventory packages:   {}", report.inventory_packages);
    println!("  Total CVE findings:   {}", report.total_findings);
    println!("  Newly discovered:     {}", report.newly_discovered.len());
    println!("  CISA KEV matches:     {}", report.kev_matches);
    println!("  AI watchlist matches: {}", report.ai_watchlist_matches);
    println!(
        "  EOL/Outdated checks:  {} ({} issues)",
        report.eol_checked, report.outdated_or_eol_count
    );
    for eol in &report.eol_results {
        println!(
            "    - [{:8}] {} {} (latest_cycle={:?}, eol={:?})",
            eol.status.as_str(),
            eol.product,
            eol.installed_version,
            eol.latest_in_cycle.as_deref().unwrap_or("-"),
            eol.eol_date.as_deref().unwrap_or("-")
        );
    }
    for finding in report.newly_discovered.iter().take(20) {
        println!(
            "    - [{}] {} ({} {} / {}) kev={} {}",
            finding.severity,
            finding.cve_id,
            finding.package_name,
            finding.package_version,
            finding.ecosystem,
            finding.in_kev,
            finding.summary
        );
    }
    Ok(())
}

async fn cmd_report(
    path: &Path,
    explicit: bool,
    output: Option<&Path>,
    format: &str,
    refresh_scan: bool,
) -> Result<()> {
    let cfg = load_config_or_default(path, explicit)?;
    let storage = Storage::open(&cfg.server.sqlite_path).with_context(|| {
        format!(
            "failed to open SQLite database at '{}'",
            cfg.server.sqlite_path.display()
        )
    })?;

    let mut collector = Collector::new(cfg.clone()).context("failed to initialize collector")?;
    let (snapshot, endpoints, databases) = collector.collect_once().await;

    let storage_for_check = storage.clone();
    let (cached_cves, cached_eol) = tokio::task::spawn_blocking(move || {
        (
            storage_for_check
                .query_cve_findings(None, false)
                .unwrap_or_default(),
            storage_for_check
                .query_eol_findings(false)
                .unwrap_or_default(),
        )
    })
    .await
    .unwrap_or_default();

    if refresh_scan || (cached_cves.is_empty() && cached_eol.is_empty()) {
        let scanner = SecurityScanner::new(cfg.clone(), storage.clone())
            .context("failed to initialize security scanner")?;
        if let Err(err) = scanner.run_scan(false).await {
            warn!(error = %err, "security scan during report generation failed; using cached data");
        }
    }

    let storage_for_read = storage.clone();
    let (db_bundle, recent_log_errors) = tokio::join!(
        tokio::task::spawn_blocking(move || {
            let cve_findings = storage_for_read
                .query_cve_findings(None, false)
                .unwrap_or_default();
            let eol_findings = storage_for_read
                .query_eol_findings(false)
                .unwrap_or_default();
            let recent_alerts = storage_for_read.recent_alerts(50).unwrap_or_default();
            (cve_findings, eol_findings, recent_alerts)
        }),
        logs::query_logs_async(
            cfg.logs.clone(),
            LogQuery {
                errors_only: true,
                max_lines: Some(80),
                ..Default::default()
            },
        ),
    );
    let (cve_findings, eol_findings, recent_alerts) = db_bundle.unwrap_or_default();
    let recent_log_errors = recent_log_errors.unwrap_or(logs::LogQueryResult {
        lines: Vec::new(),
        skipped_sources: Vec::new(),
        total_matched: 0,
    });

    let report_data = ReportData {
        generated_at: Utc::now().to_rfc3339(),
        sentinel_version: env!("CARGO_PKG_VERSION").to_string(),
        hostname: cfg.effective_hostname(),
        snapshot,
        endpoints,
        databases,
        cve_findings,
        eol_findings,
        recent_alerts,
        recent_log_errors,
    };

    let rendered = match format.trim().to_ascii_lowercase().as_str() {
        "json" => serde_json::to_string_pretty(&report_data)?,
        "html" => report::render_html(&report_data),
        other => anyhow::bail!("unsupported report format '{other}' (expected 'html' or 'json')"),
    };

    if let Some(out_path) = output {
        storage::write_private_file(out_path, rendered.as_bytes())
            .with_context(|| format!("failed to write report to '{}'", out_path.display()))?;
        println!(
            "Report written to {} ({} bytes)",
            out_path.display(),
            rendered.len()
        );
    } else {
        println!("{rendered}");
    }

    Ok(())
}

async fn cmd_tui(path: &Path, explicit: bool, refresh_secs: u64) -> Result<()> {
    let cfg = load_config_or_default(path, explicit)?;
    let storage = Storage::open(&cfg.server.sqlite_path).with_context(|| {
        format!(
            "failed to open SQLite database at '{}'",
            cfg.server.sqlite_path.display()
        )
    })?;
    tui::run_tui(cfg, storage, refresh_secs).await
}

/// Advisory non-blocking OS file lock (`flock`) that guarantees at most one daemon instance
/// (`run` or `hub`) can operate on the same configuration/database at a time.
struct InstanceLock {
    #[cfg(unix)]
    _file: std::fs::File,
}

impl InstanceLock {
    fn acquire(mode: &str, db_path: &Path) -> Result<Self> {
        #[cfg(unix)]
        {
            use std::collections::hash_map::DefaultHasher;
            use std::hash::{Hash, Hasher};
            use std::os::unix::fs::OpenOptionsExt;
            use std::os::unix::io::AsRawFd;

            let euid = unsafe { libc::geteuid() };
            let lock_dir = std::env::var_os("XDG_RUNTIME_DIR")
                .filter(|v| !v.is_empty())
                .map(|v| std::path::PathBuf::from(v).join("sentinel-monitor"))
                .filter(|d| storage::ensure_verified_private_dir(d).is_ok())
                .unwrap_or_else(|| std::env::temp_dir().join(format!("sentinel-monitor-{euid}")));
            storage::ensure_verified_private_dir(&lock_dir)
                .map_err(|e| anyhow::anyhow!("failed to verify private lock dir: {e}"))?;

            let canonical_db = std::fs::canonicalize(db_path).unwrap_or_else(|_| {
                let parent = db_path
                    .parent()
                    .and_then(|p| {
                        if p.as_os_str().is_empty() {
                            std::env::current_dir().ok()
                        } else {
                            std::fs::canonicalize(p).ok()
                        }
                    })
                    .unwrap_or_else(|| std::path::PathBuf::from("."));
                match db_path.file_name() {
                    Some(name) => parent.join(name),
                    None => db_path.to_path_buf(),
                }
            });

            let mut h = DefaultHasher::new();
            mode.hash(&mut h);
            canonical_db.to_string_lossy().hash(&mut h);
            let lock_path = lock_dir.join(format!("sentinel-{mode}-{:016x}.lock", h.finish()));

            let file = std::fs::OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&lock_path)
                .with_context(|| {
                    format!("failed to open instance lock '{}'", lock_path.display())
                })?;

            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if rc != 0 {
                anyhow::bail!(
                    "another sentinel-monitor '{mode}' instance is already running (lock held on '{}')",
                    lock_path.display()
                );
            }
            Ok(Self { _file: file })
        }
        #[cfg(not(unix))]
        {
            let _ = (mode, db_path);
            Ok(Self {})
        }
    }
}

async fn cmd_hub(path: &Path) -> Result<()> {
    let cfg = Config::from_file(path)
        .with_context(|| format!("failed to load config '{}'", path.display()))?;
    let _instance_lock = InstanceLock::acquire("hub", &cfg.server.sqlite_path)?;
    let bearer_token = cfg
        .fleet
        .hub_bearer_token
        .clone()
        .or_else(|| cfg.mcp.bearer_token.clone())
        .filter(|t| !t.trim().is_empty())
        .context("fleet.hub_bearer_token (or mcp.bearer_token) must be set to run `sentinel-monitor hub`")?;
    let ingest_token = cfg
        .fleet
        .hub_ingest_token
        .clone()
        .filter(|t| !t.trim().is_empty())
        .unwrap_or_else(|| bearer_token.clone());

    let storage = Storage::open(&cfg.server.sqlite_path).with_context(|| {
        format!(
            "failed to open SQLite database at '{}'",
            cfg.server.sqlite_path.display()
        )
    })?;

    let ct = CancellationToken::new();
    let hub_ct = ct.clone();
    sentinel_monitor::security::nvd::set_nvd_cache_ttl_hours(cfg.security.scan_interval_hours);
    let bind = cfg.fleet.hub_bind_address.clone();
    let hmac_secret = cfg.fleet.hub_hmac_secret.clone();
    let stale_after = cfg.fleet.stale_after_secs as i64;

    let hub_alerts = if cfg
        .alerts
        .telegram
        .as_ref()
        .map(|t| t.enabled)
        .unwrap_or(false)
        || cfg.alerts.webhooks.iter().any(|w| w.enabled)
    {
        Some(Arc::new(
            AlertEngine::new(cfg.clone(), storage.clone())
                .context("failed to initialize Hub alert engine")?,
        ))
    } else {
        None
    };

    let updater_task = sentinel_monitor::updater::spawn_auto_updater(
        cfg.server.auto_update,
        cfg.server.auto_update_interval_hours,
        ct.clone(),
    );

    let oauth_state = sentinel_monitor::mcp::oauth::OAuthState::from_config(
        storage.clone(),
        &cfg.fleet.oauth,
        "Sentinel-Monitor Fleet",
    );

    let mut hub_result: Result<()> = Ok(());
    tokio::select! {
        _ = shutdown_signal() => {
            info!("received shutdown signal, stopping Fleet Hub cleanly");
        }
        res = fleet::hub::serve_hub(
            storage,
            &bind,
            bearer_token,
            ingest_token,
            hmac_secret,
            cfg.security.nvd_api_key.clone(),
            cfg.security.ignore_cves.clone(),
            stale_after,
            hub_alerts,
            cfg.fleet.allowed_hosts.clone(),
            oauth_state,
            hub_ct,
        ) => {
            if let Err(err) = res {
                error!(error = %err, "Fleet Hub server failed");
                hub_result = Err(err);
            }
        }
    }

    ct.cancel();
    if let Some(handle) = updater_task {
        handle.abort();
    }
    hub_result
}

async fn cmd_run(path: &Path) -> Result<()> {
    let cfg = Config::from_file(path)
        .with_context(|| format!("failed to load config '{}'", path.display()))?;
    let _instance_lock = InstanceLock::acquire("run", &cfg.server.sqlite_path)?;

    let storage = Storage::open(&cfg.server.sqlite_path).with_context(|| {
        format!(
            "failed to open SQLite database at '{}'",
            cfg.server.sqlite_path.display()
        )
    })?;

    let hostname = cfg.effective_hostname();
    let poll_interval = Duration::from_secs(cfg.server.poll_interval_secs);
    let retention_secs = (cfg.server.retention_days as i64).saturating_mul(86_400);
    let scan_interval = Duration::from_secs(cfg.security.scan_interval_hours.saturating_mul(3600));

    let alert_engine = Arc::new(
        AlertEngine::new(cfg.clone(), storage.clone())
            .context("failed to initialize alert engine")?,
    );
    let scanner = SecurityScanner::new(cfg.clone(), storage.clone())
        .context("failed to initialize security scanner")?;

    let ct = CancellationToken::new();

    // 0. Optional non-root self-auto-updater (disabled by default; opt-in via server.auto_update = true)
    let _updater_task = sentinel_monitor::updater::spawn_auto_updater(
        cfg.server.auto_update,
        cfg.server.auto_update_interval_hours,
        ct.clone(),
    );

    // 1. Background periodic non-root CVE & AI Threat Scanner
    let scanner_task = {
        let scanner = scanner.clone();
        let alerts = alert_engine.clone();
        let hostname = hostname.clone();
        let ct = ct.clone();
        tokio::spawn(async move {
            // Brief startup delay so the first system CPU sample completes before
            // spawning rpm/dnf/runtime inventory subprocesses.
            tokio::select! {
                _ = ct.cancelled() => return,
                _ = tokio::time::sleep(Duration::from_secs(3)) => {}
            }
            let mut ticker = tokio::time::interval(scan_interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

            loop {
                tokio::select! {
                    _ = ct.cancelled() => break,
                    _ = ticker.tick() => {
                        match scanner.run_scan(false).await {
                            Ok(report) => {
                                info!(
                                    packages = report.inventory_packages,
                                    findings = report.total_findings,
                                    newly_discovered = report.newly_discovered.len(),
                                    kev_matches = report.kev_matches,
                                    eol_issues = report.outdated_or_eol_count,
                                    duration_ms = report.duration_ms,
                                    "completed periodic security scan"
                                );
                                if report.scan_error.is_none()
                                    && (!report.newly_discovered.is_empty()
                                        || report.outdated_or_eol_count > 0)
                                {
                                    alerts.process_security_results(
                                        &hostname,
                                        &report.newly_discovered,
                                        &report.eol_results,
                                    );
                                }
                            }
                            Err(err) => {
                                warn!(error = %err, "periodic security scan failed");
                            }
                        }
                    }
                }
            }
        })
    };

    // 2. Background metric, log triage, endpoint, and alerting collector loop
    let collector_task = {
        let cfg_loop = cfg.clone();
        let storage_loop = storage.clone();
        let alerts = alert_engine.clone();
        let ct = ct.clone();
        let mut collector =
            Collector::new(cfg.clone()).context("failed to initialize collector")?;
        let log_tracker = Arc::new(std::sync::Mutex::new({
            let mut t = LogTracker::new();
            t.prime(&cfg.logs);
            t
        }));

        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(poll_interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut last_pruned: Option<std::time::Instant> = None;

            loop {
                tokio::select! {
                    _ = ct.cancelled() => break,
                    _ = ticker.tick() => {
                        let (snapshot, endpoint_results, db_results) = collector.collect_once().await;
                        let ts = snapshot.recorded_at;
                        let should_prune = last_pruned
                            .map(|prev| prev.elapsed() >= Duration::from_secs(3600))
                            .unwrap_or(true);
                        if should_prune {
                            last_pruned = Some(std::time::Instant::now());
                        }
                        let cutoff = Utc::now().timestamp().saturating_sub(retention_secs);

                        let storage_bg = storage_loop.clone();
                        let snap_bg = snapshot.clone();
                        let ep_bg = endpoint_results.clone();
                        let db_bg = db_results.clone();
                        let tracker_bg = log_tracker.clone();
                        let logs_cfg_bg = cfg_loop.logs.clone();

                        let log_batches = tokio::task::spawn_blocking(move || {
                            if let Err(err) = storage_bg.insert_snapshot(&snap_bg) {
                                error!(error = %err, "failed to persist system snapshot");
                            }
                            if let Err(err) = storage_bg.insert_endpoint_checks(ts, &ep_bg) {
                                error!(error = %err, "failed to persist endpoint checks");
                            }
                            if let Err(err) = storage_bg.insert_database_checks(ts, &db_bg) {
                                error!(error = %err, "failed to persist database checks");
                            }
                            if should_prune {
                                if let Err(err) = storage_bg.prune_before(cutoff) {
                                    warn!(error = %err, "failed to prune expired records");
                                }
                            }

                            let mut tracker = tracker_bg.lock().expect("log tracker poisoned");
                            tracker.poll_errors(&logs_cfg_bg)
                        })
                        .await
                        .unwrap_or_default();

                        alerts.process_collection(
                            &snapshot,
                            &endpoint_results,
                            &db_results,
                            &log_batches,
                        );

                        let unhealthy = endpoint_results.iter().filter(|e| !e.healthy).count();
                        let unhealthy_dbs = db_results.iter().filter(|d| !d.healthy).count();
                        info!(
                            cpu_pct = format_args!("{:.1}", snapshot.cpu_usage_percent),
                            ram_pct = format_args!("{:.1}", snapshot.ram_usage_percent()),
                            listening_ports = snapshot.listening_ports.len(),
                            endpoints_total = endpoint_results.len(),
                            endpoints_unhealthy = unhealthy,
                            databases_total = db_results.len(),
                            databases_unhealthy = unhealthy_dbs,
                            log_error_batches = log_batches.len(),
                            "collected snapshot and evaluated alert rules"
                        );
                    }
                }
            }
        })
    };

    // 2b. Optional background Fleet Hub push loop (agent -> central Hub over HTTPS)
    let fleet_push_task = if cfg.fleet.push_enabled {
        let cfg_push = cfg.clone();
        let storage_push = storage.clone();
        let scanner_push = scanner.clone();
        let ct_push = ct.clone();
        let push_interval = Duration::from_secs(cfg.fleet.push_interval_secs.max(10));
        let push_client =
            fleet::build_fleet_http_client().context("failed to initialize fleet HTTP client")?;

        Some(tokio::spawn(async move {
            // Brief initial delay so first collection and scan can populate SQLite.
            tokio::select! {
                _ = ct_push.cancelled() => return,
                _ = tokio::time::sleep(Duration::from_secs(5)) => {}
            }
            let mut ticker = tokio::time::interval(push_interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut last_security_fp: Option<u64> = None;
            let mut last_loaded_scan_at: Option<i64> = None;
            let mut cached_counts: Option<(usize, usize, usize, usize, usize, usize)> = None;
            let mut last_offline_inv_sent_at: i64 = 0;

            loop {
                tokio::select! {
                    _ = ct_push.cancelled() => break,
                    _ = ticker.tick() => {
                        let st = storage_push.clone();
                        let prev_scan_ts = last_loaded_scan_at;
                        let scan_via_hub = cfg_push.fleet.scan_via_hub;
                        let offline = scanner_push.offline_state();
                        let need_full_security = !scan_via_hub
                            && (offline.is_some() || prev_scan_ts.is_none() || cached_counts.is_none());
                        let bundle = tokio::task::spawn_blocking(move || {
                            let snap = st.latest_snapshot().ok().flatten()?;
                            let eps = st.latest_endpoint_checks().unwrap_or_default();
                            let dbs = st.latest_database_checks().unwrap_or_default();
                            if scan_via_hub {
                                return Some((snap, eps, dbs, Vec::new(), Vec::new(), false, None, true));
                            }
                            let latest_scan_ts = st.last_security_scan_at().ok().flatten();
                            let scan_changed = latest_scan_ts != prev_scan_ts;
                            let (cves, eols, loaded_full) = if need_full_security || scan_changed {
                                let c = st.query_cve_findings(None, false).unwrap_or_default();
                                let e = st.query_eol_findings(false).unwrap_or_default();
                                (c, e, true)
                            } else {
                                (Vec::new(), Vec::new(), false)
                            };
                            let scan_done = latest_scan_ts.is_some()
                                || !cves.is_empty()
                                || !eols.is_empty()
                                || !loaded_full;
                            Some((snap, eps, dbs, cves, eols, scan_done, latest_scan_ts, loaded_full))
                        })
                        .await
                        .ok()
                        .flatten();

                        if let Some((snap, eps, dbs, cves, eols, scan_done, latest_scan_ts, loaded_full)) = bundle {
                            let now_ts = Utc::now().timestamp();
                            let (mut report, unchanged, fp_opt) = if !loaded_full {
                                let mut r = fleet::build_node_report_with_scan_state(
                                    &cfg_push, &snap, &eps, &dbs, &[], &[], scan_done,
                                );
                                if let Some((crit, high, med, low, kev, eol_issues)) = cached_counts {
                                    r.critical_cves = crit;
                                    r.high_cves = high;
                                    r.medium_cves = med;
                                    r.low_cves = low;
                                    r.kev_cves = kev;
                                    r.eol_issues = eol_issues;
                                }
                                r.security_unchanged = true;
                                r.last_security_scan_at = latest_scan_ts.or(r.last_security_scan_at);
                                (r, true, None)
                            } else {
                                let fp = fleet::compute_security_fingerprint(&cves, &eols);
                                let unchanged = !scan_via_hub && offline.is_none() && scan_done && last_security_fp == Some(fp);
                                let mut r = fleet::build_node_report_with_scan_state(
                                    &cfg_push, &snap, &eps, &dbs, &cves, &eols, scan_done,
                                );
                                r.last_security_scan_at = latest_scan_ts.or(r.last_security_scan_at);
                                if scan_via_hub {
                                    r.scan_source = Some("hub".to_string());
                                }
                                if !scan_via_hub && offline.is_none() && unchanged {
                                    r.top_cves.clear();
                                    r.eol_findings.clear();
                                    r.security_unchanged = true;
                                }
                                (r, unchanged, Some(fp))
                            };

                            if let Some(off) = offline {
                                if !off.error.is_empty() {
                                    report.scan_error = Some(off.error);
                                }
                                if now_ts.saturating_sub(last_offline_inv_sent_at) >= 1800 {
                                    report.offline_inventory = off.inventory;
                                    report.offline_os_target = off.os_target;
                                }
                            } else {
                                last_offline_inv_sent_at = 0;
                            }

                            if let Err(err) =
                                fleet::push_node_report(&push_client, &cfg_push.fleet, &report).await
                            {
                                warn!(error = %err, "failed to push fleet node report to hub");
                            } else {
                                if !report.offline_inventory.is_empty() {
                                    last_offline_inv_sent_at = now_ts;
                                } else if scan_done && report.scan_error.is_none() {
                                    if let Some(fp) = fp_opt {
                                        last_security_fp = Some(fp);
                                    }
                                    if loaded_full {
                                        last_loaded_scan_at = latest_scan_ts;
                                        cached_counts = Some((
                                            report.critical_cves,
                                            report.high_cves,
                                            report.medium_cves,
                                            report.low_cves,
                                            report.kev_cves,
                                            report.eol_issues,
                                        ));
                                    }
                                }
                                info!(
                                    hostname = %report.hostname,
                                    delta_heartbeat = unchanged,
                                    security_scan_completed = scan_done,
                                    offline = report.scan_error.is_some(),
                                    "pushed fleet node report to hub"
                                );
                            }
                        }
                    }
                }
            }
        }))
    } else {
        None
    };

    // 3. Optional built-in read-only MCP server
    info!(
        hostname = %hostname,
        poll_interval_secs = poll_interval.as_secs(),
        mcp_enabled = cfg.mcp.enabled,
        mcp_transport = ?cfg.mcp.transport,
        "sentinel-monitor daemon started"
    );

    let used_stdio = cfg.mcp.enabled && cfg.mcp.transport == McpTransport::Stdio;

    if cfg.mcp.enabled {
        let mcp_server = SentinelMcpServer::new(cfg.clone(), storage.clone(), scanner);
        match cfg.mcp.transport {
            McpTransport::Stdio => {
                tokio::select! {
                    _ = shutdown_signal() => {
                        info!("received shutdown signal, exiting cleanly");
                    }
                    res = mcp::serve_stdio(mcp_server) => {
                        if let Err(err) = res {
                            error!(error = %err, "MCP stdio server exited with error");
                        }
                    }
                }
            }
            McpTransport::Http => {
                let bearer = cfg.mcp.bearer_token.clone().unwrap_or_default();
                let bind = cfg.mcp.bind_address.clone();
                let http_ct = ct.clone();
                let oauth_state = sentinel_monitor::mcp::oauth::OAuthState::from_config(
                    storage.clone(),
                    &cfg.mcp.oauth,
                    hostname.clone(),
                );

                tokio::select! {
                    _ = shutdown_signal() => {
                        info!("received shutdown signal, stopping services cleanly");
                    }
                    res = mcp::http::serve_http(
                        mcp_server,
                        &bind,
                        bearer,
                        cfg.mcp.allowed_hosts.clone(),
                        oauth_state,
                        http_ct,
                    ) => {
                        if let Err(err) = res {
                            error!(error = %err, "MCP HTTP server failed; stopping daemon to prevent duplicate/broken instance");
                            ct.cancel();
                            let _ = tokio::time::timeout(Duration::from_secs(2), async {
                                let _ = collector_task.await;
                                let _ = scanner_task.await;
                                if let Some(t) = fleet_push_task {
                                    let _ = t.await;
                                }
                            })
                            .await;
                            return Err(err);
                        }
                    }
                }
            }
        }
    } else {
        shutdown_signal().await;
        info!("received shutdown signal, exiting cleanly");
    }

    ct.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(3), async {
        let _ = collector_task.await;
        let _ = scanner_task.await;
        if let Some(t) = fleet_push_task {
            let _ = t.await;
        }
    })
    .await;

    if used_stdio {
        // `tokio::io::stdin()` uses an uninterruptible blocking read thread; exit cleanly now
        // that all background collector/scanner tasks have already been stopped.
        std::process::exit(0);
    }

    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut sigterm) = signal(SignalKind::terminate()) {
            sigterm.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
}

fn print_human_status(
    snapshot: &SystemSnapshot,
    endpoints: &[EndpointCheckResult],
    databases: &[DatabaseCheckResult],
) {
    println!("Sentinel-Monitor Status: {}", snapshot.hostname);
    println!(
        "  Uptime: {} | Load avg: {:.2} {:.2} {:.2}",
        format_uptime(snapshot.uptime_secs),
        snapshot.load_avg_1m,
        snapshot.load_avg_5m,
        snapshot.load_avg_15m
    );
    println!(
        "  CPU:    {:.1}% | RAM: {:.1}% ({}) | Swap: {}",
        snapshot.cpu_usage_percent,
        snapshot.ram_usage_percent(),
        format_memory_pair(snapshot.ram_used_bytes, snapshot.ram_total_bytes),
        format_memory_pair(snapshot.swap_used_bytes, snapshot.swap_total_bytes),
    );
    println!(
        "  I/O:    Net RX {} / TX {} | Disk R {} / W {}",
        sentinel_monitor::models::format_rate_bytes_per_sec(snapshot.net_rx_bytes_per_sec),
        sentinel_monitor::models::format_rate_bytes_per_sec(snapshot.net_tx_bytes_per_sec),
        sentinel_monitor::models::format_rate_bytes_per_sec(snapshot.disk_read_bytes_per_sec),
        sentinel_monitor::models::format_rate_bytes_per_sec(snapshot.disk_write_bytes_per_sec),
    );

    if !snapshot.disks.is_empty() {
        println!("  Disks:");
        for d in &snapshot.disks {
            println!(
                "    - {} ({}) {:.1}% used ({} / {} GiB)",
                d.mount_point,
                d.file_system,
                d.used_percent,
                d.used_bytes / (1024 * 1024 * 1024),
                d.total_bytes / (1024 * 1024 * 1024),
            );
        }
    }

    println!("  Listening ports ({}):", snapshot.listening_ports.len());
    for port in snapshot.listening_ports.iter().take(15) {
        let proc_info = match (&port.pid, &port.process_name) {
            (Some(pid), Some(name)) => format!("{name} (pid {pid})"),
            (Some(pid), None) => format!("pid {pid}"),
            _ => "unreadable/non-owned".to_string(),
        };
        println!(
            "    - {:4} {}:{} [{}] uid={} {}",
            port.protocol.as_str(),
            port.local_addr,
            port.local_port,
            port.state,
            port.uid,
            proc_info
        );
    }

    if !endpoints.is_empty() {
        println!("  Endpoints ({}):", endpoints.len());
        for ep in endpoints {
            let status = if ep.healthy { "OK" } else { "FAIL" };
            let detail = ep
                .error_message
                .as_deref()
                .map(|m| format!(" ({m})"))
                .unwrap_or_default();
            println!(
                "    - [{}] {} ({}) {}ms{}",
                status, ep.name, ep.url, ep.latency_ms, detail
            );
        }
    }

    if !databases.is_empty() {
        println!("  Databases ({}):", databases.len());
        for db in databases {
            let status = if db.healthy { "OK" } else { "FAIL" };
            if db.healthy {
                let ver = db.server_version.as_deref().unwrap_or("unknown");
                let conns = match (db.threads_connected, db.max_connections) {
                    (Some(c), Some(m)) => format!("{c}/{m} conns"),
                    _ => "conns n/a".to_string(),
                };
                let slow = db
                    .slow_queries
                    .map(|s| format!(" slow={s}"))
                    .unwrap_or_default();
                let size_mb = db
                    .database_size_bytes
                    .map(|b| format!(" size={}MiB", b / (1024 * 1024)))
                    .unwrap_or_default();
                println!(
                    "    - [{}] {} ({} / {}) {}ms {}{}{}",
                    status, db.name, db.engine, ver, db.latency_ms, conns, slow, size_mb
                );
                for check in &db.custom_checks {
                    println!(
                        "      * check '{}': {:?} [{}]",
                        check.name, check.value, check.status
                    );
                }
            } else {
                let err = db.error_message.as_deref().unwrap_or("failed");
                println!(
                    "    - [{}] {} ({}) {}ms ({})",
                    status, db.name, db.engine, db.latency_ms, err
                );
            }
        }
    }
}
