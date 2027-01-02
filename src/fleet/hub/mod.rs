mod events;
mod html;

pub use html::{render_fleet_export_html, render_fleet_html, render_fleet_node_html};

use events::{collect_advisory_keys, collect_tls_advisory_keys, detect_fleet_events_with_seen};
use html::{FLEET_OVERVIEW_SCRIPT, NODE_REPORT_SCRIPT, THEME_INIT_SCRIPT};

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use aws_lc_rs::hmac;
use axum::{
    body::Bytes,
    extract::{ConnectInfo, DefaultBodyLimit, Path as AxumPath, Request, State},
    http::{header, HeaderMap, HeaderValue, StatusCode, Uri},
    middleware::{self, Next},
    response::{Html, IntoResponse, Json, Response},
    routing::{get, post},
    Router,
};
use chrono::Utc;
use rmcp::{
    handler::server::{router::tool::ToolRouter, wrapper::Parameters},
    model::{CallToolResult, ContentBlock, ServerCapabilities, ServerConfig},
    schemars, tool, tool_handler, tool_router,
    transport::streamable_http_server::{
        session::local::LocalSessionManager, StreamableHttpServerConfig, StreamableHttpService,
    },
    ServerHandler,
};
use serde::Deserialize;
use serde_json::json;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};
use uuid::Uuid;

use crate::alerts::{channels::compute_hmac_signature, rules::PendingAlert, AlertEngine};
use crate::config::AlertSeverity;
use crate::mcp::http::security_headers_middleware;
use crate::models::{
    format_memory_pair, format_uptime, AlertCategory, AlertPayload, FleetAlertEvent,
    FleetNodeReport,
};
use crate::report::{csp_sha256_source, SHARED_UI_JS};
use crate::storage::Storage;

const AUTH_FAIL_WINDOW: Duration = Duration::from_secs(60);
const MAX_AUTH_FAILURES_PER_WINDOW: u32 = 20;
const MAX_TRACKED_IPS: usize = 4_096;
const MAX_INGEST_BODY_BYTES: usize = 4 * 1024 * 1024;
const MAX_HOSTNAME_BYTES: usize = 253;
const MAX_INGEST_FUTURE_SKEW_SECS: i64 = 300;
const MAX_INGEST_PAST_AGE_SECS: i64 = 86_400;

#[derive(Default)]
struct HubRateLimiter {
    entries: HashMap<IpAddr, (Instant, u32)>,
}

impl HubRateLimiter {
    fn is_throttled(&mut self, ip: IpAddr, now: Instant) -> bool {
        if let Some((start, count)) = self.entries.get(&ip) {
            if now.duration_since(*start) < AUTH_FAIL_WINDOW {
                return *count >= MAX_AUTH_FAILURES_PER_WINDOW;
            }
            self.entries.remove(&ip);
        }
        false
    }

    fn record_failure(&mut self, ip: IpAddr, now: Instant) {
        if self.entries.len() >= MAX_TRACKED_IPS && !self.entries.contains_key(&ip) {
            self.entries
                .retain(|_, (start, _)| now.duration_since(*start) < AUTH_FAIL_WINDOW);
            if self.entries.len() >= MAX_TRACKED_IPS {
                if let Some(oldest_ip) = self
                    .entries
                    .iter()
                    .min_by_key(|(_, (start, _))| *start)
                    .map(|(k, _)| *k)
                {
                    self.entries.remove(&oldest_ip);
                }
            }
        }
        let entry = self.entries.entry(ip).or_insert((now, 0));
        if now.duration_since(entry.0) >= AUTH_FAIL_WINDOW {
            *entry = (now, 1);
        } else {
            entry.1 = entry.1.saturating_add(1);
        }
    }

    fn clear(&mut self, ip: IpAddr) {
        self.entries.remove(&ip);
    }
}

#[derive(Clone)]
struct HubAuthState {
    hmac_key: [u8; 32],
    expected_digest: [u8; 32],
    oauth: Option<crate::mcp::oauth::OAuthState>,
    rate_limiter: Arc<Mutex<HubRateLimiter>>,
}

impl HubAuthState {
    fn new(expected_token: &str) -> Self {
        Self::with_oauth(expected_token, None)
    }

    fn with_oauth(expected_token: &str, oauth: Option<crate::mcp::oauth::OAuthState>) -> Self {
        let mut hmac_key = [0u8; 32];
        hmac_key[..16].copy_from_slice(Uuid::new_v4().as_bytes());
        hmac_key[16..].copy_from_slice(Uuid::new_v4().as_bytes());

        let key = hmac::Key::new(hmac::HMAC_SHA256, &hmac_key);
        let tag = hmac::sign(&key, expected_token.as_bytes());
        let mut expected_digest = [0u8; 32];
        expected_digest.copy_from_slice(tag.as_ref());

        Self {
            hmac_key,
            expected_digest,
            oauth,
            rate_limiter: Arc::new(Mutex::new(HubRateLimiter::default())),
        }
    }

    fn verify(&self, provided: &str) -> bool {
        let key = hmac::Key::new(hmac::HMAC_SHA256, &self.hmac_key);
        hmac::verify(&key, provided.as_bytes(), &self.expected_digest).is_ok()
    }

    async fn verify_async(&self, provided: &str) -> bool {
        if self.verify(provided) {
            return true;
        }
        if let Some(ref oauth) = self.oauth {
            let oauth_cl = oauth.clone();
            let tok = provided.to_string();
            return tokio::task::spawn_blocking(move || oauth_cl.verify_access_token(&tok))
                .await
                .unwrap_or(false);
        }
        false
    }
}

type OfflineInventoryEntry = (
    Vec<crate::models::InventoryPackage>,
    Option<(String, String)>,
);

#[derive(Clone)]
struct IngestState {
    storage: Storage,
    hmac_secret: Option<Arc<String>>,
    nvd_api_key: Option<Arc<String>>,
    ignore_cves: Arc<Vec<String>>,
    stale_after_secs: i64,
    last_agg_ts: Arc<std::sync::atomic::AtomicI64>,
    last_node_ts: Arc<Mutex<HashMap<String, i64>>>,
    last_hub_scan: Arc<Mutex<HashMap<String, i64>>>,
    offline_inventories: Arc<Mutex<HashMap<String, OfflineInventoryEntry>>>,
    in_flight_hub_scans: Arc<Mutex<std::collections::HashSet<String>>>,
    hub_scan_sem: Arc<tokio::sync::Semaphore>,
    hub_scan_client: reqwest::Client,
    alerts: Option<Arc<AlertEngine>>,
}

#[derive(Clone)]
struct ReadState {
    storage: Storage,
    stale_after_secs: i64,
}

/// Parameters for `list_fleet_nodes`.
#[derive(Debug, Default, Deserialize, schemars::JsonSchema)]
pub struct ListFleetNodesParams {
    /// Optional server tag filter (e.g. "prod", "eu-west").
    #[serde(default)]
    pub tag: Option<String>,
    /// When true, return only nodes that are stale/offline or have CRITICAL/KEV/EOL/outage issues.
    #[serde(default)]
    pub only_issues: Option<bool>,
}

/// Parameters for `get_fleet_node_details`.
#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct FleetNodeDetailsParams {
    /// Hostname of the server to inspect.
    pub hostname: String,
}

/// Parameters for `search_fleet_cves`.
#[derive(Debug, Default, Deserialize, schemars::JsonSchema)]
pub struct SearchFleetCvesParams {
    /// Optional severity filter: CRITICAL, HIGH, MEDIUM, or LOW.
    #[serde(default)]
    pub severity: Option<String>,
    /// When true, return only CISA KEV matches across the fleet.
    #[serde(default)]
    pub kev_only: Option<bool>,
    /// Optional case-insensitive package/runtime substring filter (e.g. "php", "openssl").
    #[serde(default)]
    pub package: Option<String>,
    /// Optional server tag filter.
    #[serde(default)]
    pub tag: Option<String>,
}

/// Parameters for `get_fleet_eol_summary`.
#[derive(Debug, Default, Deserialize, schemars::JsonSchema)]
pub struct FleetEolParams {
    /// When true, return only EOL, EOL_SOON, or OUTDATED components (default true).
    #[serde(default)]
    pub only_issues: Option<bool>,
    /// Optional server tag filter.
    #[serde(default)]
    pub tag: Option<String>,
}

/// Strictly read-only Fleet MCP Server exposing multi-server CVE, EOL, and health queries.
#[derive(Clone)]
pub struct FleetMcpServer {
    storage: Storage,
    stale_after_secs: i64,
    #[allow(dead_code)]
    tool_router: ToolRouter<Self>,
}

impl FleetMcpServer {
    pub fn new(storage: Storage, stale_after_secs: i64) -> Self {
        Self {
            storage,
            stale_after_secs,
            tool_router: Self::tool_router(),
        }
    }
}

#[tool_router]
impl FleetMcpServer {
    #[tool(
        description = "List all servers reporting to this Sentinel-Monitor Fleet Hub with online/stale status, CPU, RAM, disk, CVE/KEV counts, and EOL issues."
    )]
    async fn list_fleet_nodes(
        &self,
        Parameters(params): Parameters<ListFleetNodesParams>,
    ) -> CallToolResult {
        let storage = self.storage.clone();
        let nodes = match tokio::task::spawn_blocking(move || storage.list_fleet_node_overviews())
            .await
        {
            Ok(Ok(list)) => list,
            Ok(Err(err)) => {
                return CallToolResult::error(vec![ContentBlock::text(err.to_string())])
            }
            Err(err) => return CallToolResult::error(vec![ContentBlock::text(err.to_string())]),
        };

        let now = Utc::now().timestamp();
        let tag_filter = params
            .tag
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let only_issues = params.only_issues.unwrap_or(false);

        let summaries: Vec<serde_json::Value> = nodes
            .into_iter()
            .filter(|n| {
                tag_filter
                    .map(|t| n.tags.iter().any(|nt| nt.eq_ignore_ascii_case(t)))
                    .unwrap_or(true)
            })
            .filter_map(|n| {
                let stale = now.saturating_sub(n.reported_at) > self.stale_after_secs;
                let has_issue = stale
                    || n.critical_cves > 0
                    || n.kev_cves > 0
                    || n.eol_issues > 0
                    || n.endpoints_unhealthy > 0
                    || n.databases_unhealthy > 0;
                if only_issues && !has_issue {
                    return None;
                }
                Some(json!({
                    "hostname": n.hostname,
                    "status": if stale { "stale" } else { "online" },
                    "tags": n.tags,
                    "sentinel_version": n.sentinel_version,
                    "reported_at": n.reported_at,
                    "uptime": format_uptime(n.uptime_secs),
                    "cpu_usage_percent": n.cpu_usage_percent,
                    "ram_usage_percent": n.ram_usage_percent(),
                    "disk_max_used_percent": n.disk_max_used_percent,
                    "critical_cves": n.critical_cves,
                    "high_cves": n.high_cves,
                    "kev_cves": n.kev_cves,
                    "eol_issues": n.eol_issues,
                    "endpoints_unhealthy": n.endpoints_unhealthy,
                    "databases_unhealthy": n.databases_unhealthy,
                }))
            })
            .collect();

        ok_json(&json!({
            "count": summaries.len(),
            "nodes": summaries,
        }))
    }

    #[tool(
        description = "Get the full latest telemetry, CVE findings, EOL checks, endpoints, and databases for a specific server hostname in the fleet."
    )]
    async fn get_fleet_node_details(
        &self,
        Parameters(params): Parameters<FleetNodeDetailsParams>,
    ) -> CallToolResult {
        let storage = self.storage.clone();
        let hostname = params.hostname;
        match tokio::task::spawn_blocking(move || storage.get_fleet_node(&hostname)).await {
            Ok(Ok(Some(node))) => ok_json(&node),
            Ok(Ok(None)) => CallToolResult::error(vec![ContentBlock::text(
                "node hostname not found in fleet hub".to_string(),
            )]),
            Ok(Err(err)) => CallToolResult::error(vec![ContentBlock::text(err.to_string())]),
            Err(err) => CallToolResult::error(vec![ContentBlock::text(err.to_string())]),
        }
    }

    #[tool(
        description = "Search CVE findings across the entire server fleet, filterable by severity (CRITICAL/HIGH/MEDIUM/LOW), CISA KEV status, package name, or server tag."
    )]
    async fn search_fleet_cves(
        &self,
        Parameters(params): Parameters<SearchFleetCvesParams>,
    ) -> CallToolResult {
        let storage = self.storage.clone();
        let node_cves = match tokio::task::spawn_blocking(move || storage.list_fleet_node_cves())
            .await
        {
            Ok(Ok(list)) => list,
            Ok(Err(err)) => {
                return CallToolResult::error(vec![ContentBlock::text(err.to_string())])
            }
            Err(err) => return CallToolResult::error(vec![ContentBlock::text(err.to_string())]),
        };

        let sev_filter = params
            .severity
            .as_deref()
            .map(|s| s.trim().to_ascii_uppercase())
            .filter(|s| !s.is_empty());
        let kev_only = params.kev_only.unwrap_or(false);
        let pkg_filter = params
            .package
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        let tag_filter = params
            .tag
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let mut matches = Vec::new();
        const MAX_SEARCH_RESULTS: usize = 500;
        'outer: for (hostname, tags, top_cves) in node_cves {
            if let Some(t) = tag_filter {
                if !tags.iter().any(|nt| nt.eq_ignore_ascii_case(t)) {
                    continue;
                }
            }
            for cve in top_cves {
                if kev_only && !cve.in_kev {
                    continue;
                }
                if let Some(ref sev) = sev_filter {
                    if !cve.severity.eq_ignore_ascii_case(sev) {
                        continue;
                    }
                }
                if let Some(ref pkg) = pkg_filter {
                    if !cve.package_name.to_ascii_lowercase().contains(pkg) {
                        continue;
                    }
                }
                matches.push(json!({
                    "hostname": hostname,
                    "tags": tags,
                    "cve_id": cve.cve_id,
                    "severity": cve.severity,
                    "in_kev": cve.in_kev,
                    "package": cve.package_name,
                    "version": cve.package_version,
                    "ecosystem": cve.ecosystem,
                    "summary": cve.summary,
                }));
                if matches.len() >= MAX_SEARCH_RESULTS {
                    break 'outer;
                }
            }
        }

        ok_json(&json!({
            "count": matches.len(),
            "findings": matches,
        }))
    }

    #[tool(
        description = "List OS and runtime EOL/outdated software across all servers in the fleet."
    )]
    async fn get_fleet_eol_summary(
        &self,
        Parameters(params): Parameters<FleetEolParams>,
    ) -> CallToolResult {
        let storage = self.storage.clone();
        let node_eols = match tokio::task::spawn_blocking(move || storage.list_fleet_node_eols())
            .await
        {
            Ok(Ok(list)) => list,
            Ok(Err(err)) => {
                return CallToolResult::error(vec![ContentBlock::text(err.to_string())])
            }
            Err(err) => return CallToolResult::error(vec![ContentBlock::text(err.to_string())]),
        };

        let only_issues = params.only_issues.unwrap_or(true);
        let tag_filter = params
            .tag
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let mut items = Vec::new();
        for (hostname, tags, eol_findings) in node_eols {
            if let Some(t) = tag_filter {
                if !tags.iter().any(|nt| nt.eq_ignore_ascii_case(t)) {
                    continue;
                }
            }
            for eol in eol_findings {
                if only_issues && !eol.status.is_issue() {
                    continue;
                }
                items.push(json!({
                    "hostname": hostname,
                    "tags": tags,
                    "product": eol.product,
                    "installed_version": eol.installed_version,
                    "latest_in_cycle": eol.latest_in_cycle,
                    "latest_overall": eol.latest_overall,
                    "eol_date": eol.eol_date,
                    "status": eol.status.as_str(),
                    "summary": eol.summary,
                }));
            }
        }

        ok_json(&json!({
            "count": items.len(),
            "components": items,
        }))
    }
}

#[tool_handler]
impl ServerHandler for FleetMcpServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build()).with_instructions(
            "Sentinel-Monitor Fleet Hub provides strictly read-only multi-server health, CVE/KEV, and EOL triage across all reporting nodes.",
        )
    }
}

fn ok_json<T: serde::Serialize>(value: &T) -> CallToolResult {
    match serde_json::to_string_pretty(value) {
        Ok(text) => CallToolResult::success(vec![ContentBlock::text(text)]),
        Err(err) => CallToolResult::error(vec![ContentBlock::text(format!(
            "failed to serialize response: {err}"
        ))]),
    }
}

/// Build the Axum router for the central Fleet Hub:
/// - `GET /healthz` (liveness)
/// - `POST /api/v1/ingest` (Bearer + optional HMAC-SHA256 agent push endpoint)
/// - `GET /api/v1/nodes` (Bearer-protected JSON node summary)
/// - `GET /report` (Bearer-protected WCAG 2.2 AA Fleet HTML dashboard)
/// - `/mcp` (Bearer-protected read-only Fleet MCP Streamable HTTP server)
pub fn build_hub_router(
    storage: Storage,
    bearer_token: String,
    ingest_token: String,
    hmac_secret: Option<String>,
    stale_after_secs: i64,
    ct: CancellationToken,
) -> Router {
    build_hub_router_with_alerts(
        storage,
        bearer_token,
        ingest_token,
        hmac_secret,
        None,
        Vec::new(),
        stale_after_secs,
        None,
        Vec::new(),
        None,
        ct,
    )
}

/// Build the Fleet Hub router with optional Hub-level outbound alerting (`[[alerts.webhooks]]` / `[alerts.telegram]`)
/// and optional standard OAuth 2.1 + PKCE + DCR for `/mcp`.
#[allow(clippy::too_many_arguments)]
pub fn build_hub_router_with_alerts(
    storage: Storage,
    bearer_token: String,
    ingest_token: String,
    hmac_secret: Option<String>,
    nvd_api_key: Option<String>,
    ignore_cves: Vec<String>,
    stale_after_secs: i64,
    alerts: Option<Arc<AlertEngine>>,
    allowed_hosts: Vec<String>,
    oauth_state: Option<crate::mcp::oauth::OAuthState>,
    ct: CancellationToken,
) -> Router {
    let mut http_config = StreamableHttpServerConfig::default().with_cancellation_token(ct);
    http_config.legacy_session_mode = false;
    http_config.json_response = true;
    for host in allowed_hosts {
        let h = host.trim();
        if !h.is_empty() && !http_config.allowed_hosts.iter().any(|x| x == h) {
            http_config.allowed_hosts.push(h.to_string());
        }
    }
    if let Some(ref oauth) = oauth_state {
        if let Some(host) = oauth.issuer_host() {
            if !http_config.allowed_hosts.iter().any(|x| x == &host) {
                http_config.allowed_hosts.push(host);
            }
        }
    }
    let mcp_server = FleetMcpServer::new(storage.clone(), stale_after_secs);
    let mcp_service: StreamableHttpService<FleetMcpServer, LocalSessionManager> =
        StreamableHttpService::new(
            move || Ok(mcp_server.clone()),
            Arc::new(LocalSessionManager::default()),
            http_config,
        );

    let read_auth = HubAuthState::new(&bearer_token);
    let mcp_auth = HubAuthState::with_oauth(&bearer_token, oauth_state.clone());
    let ingest_auth = HubAuthState::new(&ingest_token);

    let read_state = ReadState {
        storage: storage.clone(),
        stale_after_secs,
    };
    let hub_scan_client = reqwest::Client::builder()
        .use_preconfigured_tls(crate::tls_client_config())
        .user_agent(concat!("sentinel-monitor/", env!("CARGO_PKG_VERSION")))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("valid Hub security scan HTTP client");
    let ingest_state = IngestState {
        storage,
        hmac_secret: hmac_secret.filter(|s| !s.trim().is_empty()).map(Arc::new),
        nvd_api_key: nvd_api_key.filter(|s| !s.trim().is_empty()).map(Arc::new),
        ignore_cves: Arc::new(ignore_cves),
        stale_after_secs,
        last_agg_ts: Arc::new(std::sync::atomic::AtomicI64::new(0)),
        last_node_ts: Arc::new(Mutex::new(HashMap::new())),
        last_hub_scan: Arc::new(Mutex::new(HashMap::new())),
        offline_inventories: Arc::new(Mutex::new(HashMap::new())),
        in_flight_hub_scans: Arc::new(Mutex::new(std::collections::HashSet::new())),
        hub_scan_sem: Arc::new(tokio::sync::Semaphore::new(1)),
        hub_scan_client,
        alerts,
    };

    let ingest_routes = Router::new()
        .route("/api/v1/ingest", post(handle_ingest))
        .route("/api/v1/hub-rescan", post(handle_hub_rescan))
        .route(
            "/api/v1/nodes/{hostname}",
            axum::routing::delete(handle_delete_node),
        )
        .with_state(ingest_state)
        .layer(DefaultBodyLimit::max(MAX_INGEST_BODY_BYTES))
        .layer(middleware::from_fn_with_state(
            ingest_auth,
            hub_auth_middleware,
        ));

    let read_routes = Router::new()
        .route("/api/v1/nodes", get(handle_list_nodes))
        .route("/api/v1/nodes/{hostname}", get(handle_get_node))
        .route("/api/v1/alerts", get(handle_list_alerts))
        .route("/api/v1/history", get(handle_list_history))
        .route("/api/v1/export", get(handle_fleet_export))
        .route("/report", get(handle_fleet_report))
        .route("/report/node/{hostname}", get(handle_fleet_node_report))
        .with_state(read_state)
        .layer(middleware::from_fn_with_state(
            read_auth,
            hub_auth_middleware,
        ));

    let mcp_routes =
        Router::new()
            .route_service("/mcp", mcp_service)
            .layer(middleware::from_fn_with_state(
                mcp_auth,
                hub_auth_middleware,
            ));

    let csp = HeaderValue::from_str(&format!(
        "default-src 'none'; style-src 'unsafe-inline'; script-src {} {} {} {}; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
        csp_sha256_source(THEME_INIT_SCRIPT),
        csp_sha256_source(SHARED_UI_JS),
        csp_sha256_source(FLEET_OVERVIEW_SCRIPT),
        csp_sha256_source(NODE_REPORT_SCRIPT),
    ))
    .expect("valid Hub CSP header value");

    let mut router = Router::new()
        .route("/healthz", get(|| async { StatusCode::OK }))
        .merge(ingest_routes)
        .merge(read_routes)
        .merge(mcp_routes);
    if let Some(oauth_st) = oauth_state {
        router = router.merge(crate::mcp::oauth::build_oauth_router(oauth_st));
    }
    router.layer(middleware::from_fn_with_state(
        csp,
        security_headers_middleware,
    ))
}

/// Start the central Fleet Hub HTTP + MCP server (plus optional Hub-level outbound alerting
/// for all fleet events and stale/offline nodes) until `ct` is cancelled.
#[allow(clippy::too_many_arguments)]
pub async fn serve_hub(
    storage: Storage,
    bind_address: &str,
    bearer_token: String,
    ingest_token: String,
    hmac_secret: Option<String>,
    nvd_api_key: Option<String>,
    ignore_cves: Vec<String>,
    stale_after_secs: i64,
    alerts: Option<Arc<AlertEngine>>,
    mut allowed_hosts: Vec<String>,
    oauth_state: Option<crate::mcp::oauth::OAuthState>,
    ct: CancellationToken,
) -> anyhow::Result<()> {
    let addr: SocketAddr = bind_address.parse()?;
    let bind_ip = addr.ip().to_string();
    if !addr.ip().is_unspecified() && !allowed_hosts.iter().any(|h| h == &bind_ip) {
        allowed_hosts.push(bind_ip);
    }
    let router = build_hub_router_with_alerts(
        storage.clone(),
        bearer_token,
        ingest_token,
        hmac_secret,
        nvd_api_key,
        ignore_cves,
        stale_after_secs,
        alerts.clone(),
        allowed_hosts,
        oauth_state,
        ct.clone(),
    );

    // Optional background stale/offline node watcher for Hub-level outbound webhooks & Telegram.
    let stale_watcher = alerts.map(|engine| {
        let storage_w = storage.clone();
        let ct_w = ct.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(60));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut recorded_stale: std::collections::HashSet<String> =
                std::collections::HashSet::new();
            loop {
                tokio::select! {
                    _ = ct_w.cancelled() => break,
                    _ = ticker.tick() => {
                        let st = storage_w.clone();
                        let summaries = tokio::task::spawn_blocking(move || {
                            st.list_fleet_node_summaries().unwrap_or_default()
                        })
                        .await
                        .unwrap_or_default();
                        let now = Utc::now().timestamp();
                        let mut pending = Vec::new();
                        let mut new_events: Vec<FleetAlertEvent> = Vec::new();
                        for n in summaries {
                            let age = now.saturating_sub(n.reported_at);
                            if age > stale_after_secs {
                                let title = format!("Fleet node offline/stale: {}", n.hostname);
                                let summary = format!(
                                    "No telemetry received from {} for {} minutes (threshold {}s)",
                                    n.hostname,
                                    age / 60,
                                    stale_after_secs
                                );
                                if recorded_stale.insert(n.hostname.clone()) {
                                    new_events.push(FleetAlertEvent {
                                        id: 0,
                                        created_at: now,
                                        hostname: n.hostname.clone(),
                                        severity: "critical".to_string(),
                                        category: "endpoint".to_string(),
                                        title: title.clone(),
                                        summary: summary.clone(),
                                    });
                                }
                                pending.push(PendingAlert {
                                    rule_key: format!("fleet:stale:{}", n.hostname),
                                    payload: AlertPayload {
                                        event_id: Uuid::new_v4().to_string(),
                                        timestamp: Utc::now().to_rfc3339(),
                                        server: n.hostname.clone(),
                                        category: AlertCategory::Endpoint,
                                        severity: AlertSeverity::Critical,
                                        title,
                                        summary,
                                        details: json!({
                                            "hostname": n.hostname,
                                            "last_seen_at": n.reported_at,
                                            "age_secs": age,
                                            "source": "fleet_hub",
                                        }),
                                    },
                                });
                            } else if recorded_stale.remove(&n.hostname) {
                                new_events.push(FleetAlertEvent {
                                    id: 0,
                                    created_at: now,
                                    hostname: n.hostname.clone(),
                                    severity: "info".to_string(),
                                    category: "endpoint".to_string(),
                                    title: format!("Fleet node back online: {}", n.hostname),
                                    summary: format!(
                                        "{} resumed sending telemetry to the Fleet Hub.",
                                        n.hostname
                                    ),
                                });
                            }
                        }
                        if !new_events.is_empty() {
                            let st_ev = storage_w.clone();
                            let _ = tokio::task::spawn_blocking(move || {
                                let _ = st_ev.insert_fleet_events(&new_events);
                            })
                            .await;
                        }
                        if !pending.is_empty() {
                            engine.dispatch_all(pending);
                        }
                        // Prune old alert history / cooldowns periodically (at most once per hour).
                        static LAST_HUB_ALERT_PRUNE: std::sync::atomic::AtomicI64 =
                            std::sync::atomic::AtomicI64::new(0);
                        let prev_p =
                            LAST_HUB_ALERT_PRUNE.load(std::sync::atomic::Ordering::Relaxed);
                        if now.saturating_sub(prev_p) >= 3600
                            && LAST_HUB_ALERT_PRUNE
                                .compare_exchange(
                                    prev_p,
                                    now,
                                    std::sync::atomic::Ordering::Relaxed,
                                    std::sync::atomic::Ordering::Relaxed,
                                )
                                .is_ok()
                        {
                            let st_p = storage_w.clone();
                            let cutoff = now.saturating_sub(30 * 86_400);
                            let _ = tokio::task::spawn_blocking(move || {
                                let _ = st_p.prune_before(cutoff);
                            })
                            .await;
                        }
                    }
                }
            }
        })
    });

    let listener = tokio::net::TcpListener::bind(addr).await?;
    info!(
        bind = %addr,
        ingest = "/api/v1/ingest",
        mcp = "/mcp",
        report = "/report",
        "starting Sentinel-Monitor Fleet Hub server"
    );

    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        ct.cancelled_owned().await;
    })
    .await?;

    if let Some(handle) = stale_watcher {
        handle.abort();
    }

    Ok(())
}

fn fleet_event_to_pending_alert(ev: &FleetAlertEvent) -> PendingAlert {
    let severity = match ev.severity.as_str() {
        "critical" => AlertSeverity::Critical,
        "high" => AlertSeverity::High,
        "warning" => AlertSeverity::Warning,
        _ => AlertSeverity::Info,
    };
    let category = match ev.category.as_str() {
        "kev" | "cve" | "eol" => AlertCategory::Cve,
        _ => AlertCategory::Endpoint,
    };
    let ts = chrono::DateTime::from_timestamp(ev.created_at, 0)
        .map(|dt| dt.to_rfc3339())
        .unwrap_or_else(|| Utc::now().to_rfc3339());
    PendingAlert {
        rule_key: format!("fleet:{}:{}:{}", ev.category, ev.severity, ev.hostname),
        payload: AlertPayload {
            event_id: Uuid::new_v4().to_string(),
            timestamp: ts,
            server: ev.hostname.clone(),
            category,
            severity,
            title: ev.title.clone(),
            summary: ev.summary.clone(),
            details: json!({
                "hostname": ev.hostname,
                "fleet_category": ev.category,
                "source": "fleet_hub",
            }),
        },
    }
}

fn is_valid_hostname(name: &str) -> bool {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_HOSTNAME_BYTES || trimmed != name {
        return false;
    }
    if trimmed.contains("..") {
        return false;
    }
    trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':'))
}

fn sanitize_version_field(v: &str) -> String {
    v.trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+' | '_'))
        .take(32)
        .collect()
}

fn sanitize_tag_field(t: &str) -> String {
    t.trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(64)
        .collect()
}

async fn handle_ingest(
    State(state): State<IngestState>,
    headers: HeaderMap,
    body: Bytes,
) -> StatusCode {
    let provided_sig = headers
        .get("x-sentinel-signature-256")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let hmac_secret = state.hmac_secret.clone();
    let now = Utc::now().timestamp();
    let storage = state.storage.clone();
    let stale_after = state.stale_after_secs;
    let last_agg_ts = state.last_agg_ts.clone();
    let last_node_ts = state.last_node_ts.clone();
    let last_hub_scan = state.last_hub_scan.clone();
    let offline_inventories = state.offline_inventories.clone();
    let in_flight_hub_scans = state.in_flight_hub_scans.clone();
    let hub_scan_sem = state.hub_scan_sem.clone();
    let hub_scan_client = state.hub_scan_client.clone();
    let nvd_api_key_for_hub_scan = state.nvd_api_key.clone();
    let ignore_cves_for_hub_scan = state.ignore_cves.clone();
    let alerts_engine = state.alerts.clone();
    let storage_for_hub_scan = state.storage.clone();
    let alerts_for_hub_scan = state.alerts.clone();

    // Offload HMAC verification, JSON deserialization, and SQLite write to blocking pool
    // so large fleet payloads never stall Tokio async worker threads.
    let result = tokio::task::spawn_blocking(move || {
        if let Some(ref secret) = hmac_secret {
            let expected = compute_hmac_signature(secret, &body);
            let verifier = HubAuthState::new(&expected);
            if !verifier.verify(&provided_sig) {
                warn!("fleet ingest rejected due to invalid X-Sentinel-Signature-256");
                return (StatusCode::UNAUTHORIZED, None);
            }
        }

        let Ok(mut report) = serde_json::from_slice::<FleetNodeReport>(&body) else {
            return (StatusCode::BAD_REQUEST, None);
        };
        if !is_valid_hostname(&report.hostname) {
            warn!("fleet ingest rejected due to invalid hostname");
            return (StatusCode::BAD_REQUEST, None);
        }
        report.sentinel_version = sanitize_version_field(&report.sentinel_version);
        if report.sentinel_version.is_empty() {
            report.sentinel_version = "unknown".to_string();
        }
        report.tags = report
            .tags
            .into_iter()
            .map(|t| sanitize_tag_field(&t))
            .filter(|t| !t.is_empty())
            .take(16)
            .collect();
        if report.reported_at > now + MAX_INGEST_FUTURE_SKEW_SECS
            || report.reported_at < now - MAX_INGEST_PAST_AGE_SECS
        {
            warn!(
                hostname = %report.hostname,
                reported_at = report.reported_at,
                now = now,
                "fleet ingest rejected due to out-of-window reported_at timestamp"
            );
            return (StatusCode::BAD_REQUEST, None);
        }

        // Extract optional offline inventory before persisting so SQLite stays compact.
        const MAX_OFFLINE_INVENTORY_PACKAGES: usize = 2_000;
        let mut offline_inv = std::mem::take(&mut report.offline_inventory);
        if offline_inv.len() > MAX_OFFLINE_INVENTORY_PACKAGES {
            offline_inv.truncate(MAX_OFFLINE_INVENTORY_PACKAGES);
        }
        let offline_os = report.offline_os_target.take();

        if !offline_inv.is_empty() {
            if let Ok(mut inv_map) = offline_inventories.lock() {
                if inv_map.len() >= 512 && !inv_map.contains_key(&report.hostname) {
                    if let Some(evict_key) = inv_map.keys().next().cloned() {
                        inv_map.remove(&evict_key);
                    }
                }
                inv_map.insert(
                    report.hostname.clone(),
                    (offline_inv.clone(), offline_os.clone()),
                );
            }
        } else if !report.security_unchanged
            && report.security_scan_completed
            && report.scan_error.is_none()
            && report.scan_source.as_deref() != Some("hub")
        {
            // Node completed a clean local scan with internet access; evict any stale
            // offline inventory so it is no longer treated as Hub-scanned.
            if let Ok(mut inv_map) = offline_inventories.lock() {
                inv_map.remove(&report.hostname);
            }
        }

        // If this node is offline/air-gapped, Hub-delegated (`scan_via_hub = true`), or just
        // restarted before its local scan finished, and the Hub already completed a Hub-side scan
        // for it, preserve the Hub-scanned CVE/EOL results so heartbeats never wipe them out.
        if let Ok(Some(prev_stored)) = storage.get_fleet_node(&report.hostname) {
            let hub_delegated = !offline_inv.is_empty()
                || report.scan_source.as_deref() == Some("hub")
                || report.scan_error.is_some()
                || !report.security_scan_completed;
            if prev_stored.scan_source.as_deref() == Some("hub") && hub_delegated {
                report.critical_cves = prev_stored.critical_cves;
                report.high_cves = prev_stored.high_cves;
                report.medium_cves = prev_stored.medium_cves;
                report.low_cves = prev_stored.low_cves;
                report.kev_cves = prev_stored.kev_cves;
                report.eol_issues = prev_stored.eol_issues;
                report.top_cves = prev_stored.top_cves;
                report.eol_findings = prev_stored.eol_findings;
                report.scan_error = prev_stored.scan_error;
                report.scan_source = Some("hub".to_string());
                report.security_scan_completed = prev_stored.security_scan_completed;
                report.last_security_scan_at = prev_stored.last_security_scan_at;
                if report.scan_interval_hours.is_none() {
                    report.scan_interval_hours = prev_stored.scan_interval_hours;
                }
                // Security payload is unchanged from the previously stored Hub-side scan;
                // skip redundant per-minute advisory deduplication inserts.
                report.security_unchanged = true;
            }
        }

        let record_node_hist = last_node_ts
            .lock()
            .map(|map| {
                let last = map.get(&report.hostname).copied().unwrap_or(0);
                now.saturating_sub(last) >= 60
            })
            .unwrap_or(false);

        let hostname = report.hostname.clone();
        match storage.upsert_fleet_node_with_history(&report, Some(now), record_node_hist) {
            Ok((true, prev)) => {
                if record_node_hist {
                    if let Ok(mut map) = last_node_ts.lock() {
                        if map.len() >= 512 && !map.contains_key(&hostname) {
                            map.retain(|_, ts| now.saturating_sub(*ts) < 3600);
                        }
                        if map.len() < 512 || map.contains_key(&hostname) {
                            map.insert(hostname.clone(), now);
                        }
                    }
                }
                let is_baseline = prev.is_none()
                    || prev.as_ref().is_some_and(|p| {
                        !p.security_scan_completed && report.security_scan_completed
                    });
                let mut unseen: Option<std::collections::HashSet<String>> =
                    if !report.security_unchanged && report.scan_error.is_none() {
                        let keys = collect_advisory_keys(&report);
                        storage
                            .filter_new_fleet_advisories(&hostname, &keys, now, is_baseline)
                            .ok()
                    } else {
                        None
                    };
                // Always deduplicate TLS expiry keys on every heartbeat (including delta
                // heartbeats where `security_unchanged` is true) so SSL alerts never duplicate.
                let tls_keys = collect_tls_advisory_keys(&report);
                if !tls_keys.is_empty() && unseen.is_none() {
                    if let Ok(new_tls) = storage.filter_new_fleet_advisories(
                        &hostname,
                        &tls_keys,
                        now,
                        prev.is_none(),
                    ) {
                        unseen = Some(new_tls);
                    }
                }
                let events =
                    detect_fleet_events_with_seen(prev.as_ref(), &report, now, unseen.as_ref());
                if !events.is_empty() {
                    let _ = storage.insert_fleet_events(&events);
                    if let Some(ref engine) = alerts_engine {
                        let pending: Vec<PendingAlert> =
                            events.iter().map(fleet_event_to_pending_alert).collect();
                        engine.dispatch_all(pending);
                    }
                }
                let prev_agg = last_agg_ts.load(std::sync::atomic::Ordering::Relaxed);
                if now.saturating_sub(prev_agg) >= 60
                    && last_agg_ts
                        .compare_exchange(
                            prev_agg,
                            now,
                            std::sync::atomic::Ordering::Relaxed,
                            std::sync::atomic::Ordering::Relaxed,
                        )
                        .is_ok()
                {
                    let _ = storage.record_fleet_history_if_due(now, stale_after);
                }
                let hub_scan_interval_secs = crate::security::nvd::nvd_cache_ttl_secs() as i64;
                let hub_scan_job = if !offline_inv.is_empty() {
                    let should_scan = last_hub_scan
                        .lock()
                        .map(|mut map| {
                            let last = map.get(&hostname).copied().unwrap_or(0);
                            if now.saturating_sub(last) >= hub_scan_interval_secs {
                                if map.len() >= 512 && !map.contains_key(&hostname) {
                                    if let Some(oldest_key) =
                                        map.iter().min_by_key(|(_, ts)| *ts).map(|(k, _)| k.clone())
                                    {
                                        map.remove(&oldest_key);
                                    }
                                }
                                map.insert(hostname.clone(), now);
                                true
                            } else {
                                false
                            }
                        })
                        .unwrap_or(false);
                    if should_scan {
                        Some((hostname.clone(), offline_inv, offline_os))
                    } else {
                        None
                    }
                } else {
                    None
                };
                info!(hostname = %hostname, "ingested fleet node report");
                (StatusCode::ACCEPTED, hub_scan_job)
            }
            Ok((false, _)) => {
                warn!(hostname = %hostname, "fleet hub reached maximum tracked node capacity");
                (StatusCode::INSUFFICIENT_STORAGE, None)
            }
            Err(err) => {
                warn!(hostname = %hostname, error = %err, "failed to store fleet node report");
                (StatusCode::INTERNAL_SERVER_ERROR, None)
            }
        }
    })
    .await;

    match result {
        Ok((status, Some((target_host, inv, os_target)))) => {
            spawn_hub_side_scan(
                hub_scan_client,
                storage_for_hub_scan,
                alerts_for_hub_scan,
                hub_scan_sem,
                in_flight_hub_scans,
                nvd_api_key_for_hub_scan,
                ignore_cves_for_hub_scan,
                target_host,
                inv,
                os_target,
            );
            status
        }
        Ok((status, None)) => status,
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

struct InFlightGuard {
    set: Arc<Mutex<std::collections::HashSet<String>>>,
    host: String,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.set.lock() {
            guard.remove(&self.host);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_hub_side_scan(
    hub_scan_client: reqwest::Client,
    storage: Storage,
    alerts: Option<Arc<AlertEngine>>,
    hub_scan_sem: Arc<tokio::sync::Semaphore>,
    in_flight_hub_scans: Arc<Mutex<std::collections::HashSet<String>>>,
    nvd_api_key: Option<Arc<String>>,
    ignore_cves: Arc<Vec<String>>,
    target_host: String,
    inv: Vec<crate::models::InventoryPackage>,
    os_target: Option<(String, String)>,
) -> bool {
    let inserted = in_flight_hub_scans
        .lock()
        .map(|mut set| set.insert(target_host.clone()))
        .unwrap_or(false);
    if !inserted {
        return false;
    }
    let guard = InFlightGuard {
        set: in_flight_hub_scans,
        host: target_host.clone(),
    };
    tokio::spawn(async move {
        let _in_flight_guard = guard;
        let _permit = hub_scan_sem.acquire_owned().await.ok();
        info!(hostname = %target_host, packages = inv.len(), "starting Hub-side CVE/EOL scan for offline node");
        let scan_now = Utc::now().timestamp();
        match crate::security::scan_remote_inventory_for_hub(
            &hub_scan_client,
            &inv,
            os_target.as_ref(),
            nvd_api_key.as_deref().map(String::as_str),
            &ignore_cves,
            scan_now,
        )
        .await
        {
            Ok((cves, eols, scan_complete)) => {
                let st = storage.clone();
                let host_bg = target_host.clone();
                let alerts_bg = alerts.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    if let Ok(Some(mut node)) = st.get_fleet_node(&host_bg) {
                        let prev = node.clone();
                        let mut crit = 0;
                        let mut high = 0;
                        let mut med = 0;
                        let mut low = 0;
                        let mut kev = 0;
                        for f in &cves {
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
                        node.critical_cves = crit;
                        node.high_cves = high;
                        node.medium_cves = med;
                        node.low_cves = low;
                        node.kev_cves = kev;
                        node.eol_issues = eols.iter().filter(|e| e.status.is_issue()).count();
                        node.top_cves = cves.into_iter().take(500).collect();
                        node.eol_findings = eols;
                        node.scan_error = if scan_complete {
                            None
                        } else {
                            Some(
                                "Partial Hub-side scan: external CVE feed temporarily rate-limited or unreachable"
                                    .to_string(),
                            )
                        };
                        node.scan_source = Some("hub".to_string());
                        node.security_scan_completed = scan_complete;
                        node.last_security_scan_at = Some(scan_now);
                        if node.scan_interval_hours.is_none() {
                            node.scan_interval_hours = Some(6);
                        }
                        node.security_unchanged = false;
                        if let Ok((true, _)) =
                            st.upsert_fleet_node_with_history(&node, Some(scan_now), false)
                        {
                            // Never emit security alert notifications on incomplete/rate-limited scans.
                            if scan_complete {
                                let is_baseline = prev.scan_source.is_none();
                                let keys = collect_advisory_keys(&node);
                                let unseen = st
                                    .filter_new_fleet_advisories(
                                        &host_bg,
                                        &keys,
                                        scan_now,
                                        is_baseline,
                                    )
                                    .ok();
                                let events = detect_fleet_events_with_seen(
                                    Some(&prev),
                                    &node,
                                    scan_now,
                                    unseen.as_ref(),
                                );
                                if !events.is_empty() {
                                    let _ = st.insert_fleet_events(&events);
                                    if let Some(ref engine) = alerts_bg {
                                        let pending: Vec<PendingAlert> = events
                                            .iter()
                                            .map(fleet_event_to_pending_alert)
                                            .collect();
                                        engine.dispatch_all(pending);
                                    }
                                }
                            }
                            info!(
                                hostname = %host_bg,
                                crit = node.critical_cves,
                                high = node.high_cves,
                                kev = node.kev_cves,
                                eol = node.eol_issues,
                                scan_complete = scan_complete,
                                "completed Hub-side CVE/EOL scan for offline node"
                            );
                        }
                    }
                })
                .await;
            }
            Err(err) => {
                warn!(hostname = %target_host, error = %err, "Hub-side scan for offline node failed");
            }
        }
    });
    true
}

#[derive(Deserialize, Default)]
struct HubRescanRequest {
    #[serde(default)]
    hostname: Option<String>,
}

async fn handle_hub_rescan(
    State(state): State<IngestState>,
    headers: HeaderMap,
    body: Bytes,
) -> (StatusCode, Json<serde_json::Value>) {
    if let Some(ref secret) = state.hmac_secret {
        let provided = headers
            .get("x-sentinel-signature-256")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let expected = compute_hmac_signature(secret, &body);
        let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
        let expected_tag = hmac::sign(&key, expected.as_bytes());
        if hmac::verify(&key, provided.as_bytes(), expected_tag.as_ref()).is_err() {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "ok": false, "error": "Invalid or missing HMAC signature" })),
            );
        }
    }

    let req: HubRescanRequest = if body.is_empty() {
        HubRescanRequest::default()
    } else {
        serde_json::from_slice(&body).unwrap_or_default()
    };
    let filter_host = req
        .hostname
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);

    let jobs: Vec<(String, OfflineInventoryEntry)> = state
        .offline_inventories
        .lock()
        .map(|map| {
            map.iter()
                .filter(|(host, _)| {
                    if let Some(ref f) = filter_host {
                        let h = host.to_ascii_lowercase();
                        h == *f || h.starts_with(&format!("{f}."))
                    } else {
                        true
                    }
                })
                .map(|(h, entry)| (h.clone(), entry.clone()))
                .collect()
        })
        .unwrap_or_default();

    const MIN_MANUAL_HUB_RESCAN_COOLDOWN_SECS: i64 = 30;
    let now = Utc::now().timestamp();
    let mut queued_hosts = Vec::with_capacity(jobs.len());
    let mut skipped_cooldown = Vec::new();
    let mut skipped_in_flight = Vec::new();
    for (host, (inv, os)) in jobs {
        let already_running = state
            .in_flight_hub_scans
            .lock()
            .map(|set| set.contains(&host))
            .unwrap_or(false);
        if already_running {
            skipped_in_flight.push(host);
            continue;
        }
        let cooled_down = state
            .last_hub_scan
            .lock()
            .map(|mut ts_map| {
                let last = ts_map.get(&host).copied().unwrap_or(0);
                if now.saturating_sub(last) < MIN_MANUAL_HUB_RESCAN_COOLDOWN_SECS {
                    false
                } else {
                    ts_map.insert(host.clone(), now);
                    true
                }
            })
            .unwrap_or(true);
        if !cooled_down {
            skipped_cooldown.push(host);
            continue;
        }
        if spawn_hub_side_scan(
            state.hub_scan_client.clone(),
            state.storage.clone(),
            state.alerts.clone(),
            state.hub_scan_sem.clone(),
            state.in_flight_hub_scans.clone(),
            state.nvd_api_key.clone(),
            state.ignore_cves.clone(),
            host.clone(),
            inv,
            os,
        ) {
            queued_hosts.push(host);
        } else {
            skipped_in_flight.push(host);
        }
    }

    (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "queued": queued_hosts.len(),
            "hosts": queued_hosts,
            "skipped_cooldown": skipped_cooldown,
            "skipped_in_flight": skipped_in_flight,
            "message": if queued_hosts.is_empty() && !skipped_in_flight.is_empty() {
                "Hub rescan is already running for the requested node(s)."
            } else if queued_hosts.is_empty() && !skipped_cooldown.is_empty() {
                "Hub rescan recently triggered (30s per-host cooldown active)."
            } else if queued_hosts.is_empty() {
                "No offline/air-gapped nodes with cached inventory on the Hub yet."
            } else {
                "Triggered immediate Hub-side CVE & EOL rescan for offline nodes."
            }
        })),
    )
}

async fn handle_list_alerts(State(state): State<ReadState>) -> Json<serde_json::Value> {
    let storage = state.storage.clone();
    let (events, nodes) = tokio::task::spawn_blocking(move || {
        let events = storage.recent_fleet_events(50).unwrap_or_default();
        let nodes = storage.list_fleet_node_summaries().unwrap_or_default();
        (events, nodes)
    })
    .await
    .unwrap_or_default();

    let now = Utc::now().timestamp();
    let latest_event_id = events.first().map(|e| e.id).unwrap_or(0);

    let mut active_issues = Vec::new();
    for n in &nodes {
        let age = now.saturating_sub(n.reported_at);
        if age > state.stale_after_secs {
            active_issues.push(json!({
                "key": format!("stale:{}", n.hostname),
                "hostname": n.hostname,
                "severity": "critical",
                "category": "node",
                "title": format!("Server stale / offline: {}", n.hostname),
                "summary": format!("No heartbeat for {}m", age / 60),
                "urgent": true,
            }));
        }
        if n.databases_unhealthy > 0 || n.endpoints_unhealthy > 0 {
            active_issues.push(json!({
                "key": format!("outage:{}:{}:{}", n.hostname, n.databases_unhealthy, n.endpoints_unhealthy),
                "hostname": n.hostname,
                "severity": "high",
                "category": "outage",
                "title": format!("Service check failing on {}", n.hostname),
                "summary": format!("{} DB(s) failed, {} endpoint(s) failed", n.databases_unhealthy, n.endpoints_unhealthy),
                "urgent": true,
            }));
        }
        if n.kev_cves > 0 {
            active_issues.push(json!({
                "key": format!("kev:{}:{}", n.hostname, n.kev_cves),
                "hostname": n.hostname,
                "severity": "critical",
                "category": "kev",
                "title": format!("{} active CISA KEV on {}", n.kev_cves, n.hostname),
                "summary": format!("{} Critical CVEs, {} High CVEs, {} EOL issues", n.critical_cves, n.high_cves, n.eol_issues),
                "urgent": false,
            }));
        }
    }

    let event_items: Vec<serde_json::Value> = events
        .into_iter()
        .map(|e| {
            let ts = chrono::DateTime::from_timestamp(e.created_at, 0)
                .map(|dt| dt.to_rfc3339())
                .unwrap_or_else(|| e.created_at.to_string());
            json!({
                "id": e.id,
                "created_at": ts,
                "hostname": e.hostname,
                "severity": e.severity,
                "category": e.category,
                "title": e.title,
                "summary": e.summary,
            })
        })
        .collect();

    Json(json!({
        "generated_at": Utc::now().to_rfc3339(),
        "latest_event_id": latest_event_id,
        "events": event_items,
        "active_issues": active_issues,
    }))
}

async fn handle_get_node(
    State(state): State<ReadState>,
    AxumPath(hostname): AxumPath<String>,
) -> Response {
    if !is_valid_hostname(&hostname) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let storage = state.storage.clone();
    match tokio::task::spawn_blocking(move || storage.get_fleet_node(&hostname)).await {
        Ok(Ok(Some(node))) => Json(node).into_response(),
        Ok(Ok(None)) => StatusCode::NOT_FOUND.into_response(),
        _ => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn handle_delete_node(
    State(state): State<IngestState>,
    headers: HeaderMap,
    AxumPath(hostname): AxumPath<String>,
) -> Response {
    if !is_valid_hostname(&hostname) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    if let Some(ref secret) = state.hmac_secret {
        let provided = headers
            .get("x-sentinel-signature-256")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let msg = format!("DELETE:/api/v1/nodes/{hostname}");
        let expected = compute_hmac_signature(secret, msg.as_bytes());
        let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
        let expected_tag = hmac::sign(&key, expected.as_bytes());
        if hmac::verify(&key, provided.as_bytes(), expected_tag.as_ref()).is_err() {
            return StatusCode::UNAUTHORIZED.into_response();
        }
    }
    let storage = state.storage.clone();
    let target = hostname.clone();
    match tokio::task::spawn_blocking(move || storage.delete_fleet_node(&target)).await {
        Ok(Ok(true)) => {
            if let Ok(mut map) = state.offline_inventories.lock() {
                map.remove(&hostname);
            }
            if let Ok(mut map) = state.last_hub_scan.lock() {
                map.remove(&hostname);
            }
            if let Ok(mut map) = state.last_node_ts.lock() {
                map.remove(&hostname);
            }
            if let Ok(mut set) = state.in_flight_hub_scans.lock() {
                set.remove(&hostname);
            }
            info!(hostname = %hostname, "removed node from fleet hub");
            Json(json!({ "ok": true, "deleted": hostname })).into_response()
        }
        Ok(Ok(false)) => StatusCode::NOT_FOUND.into_response(),
        _ => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn handle_fleet_node_report(
    State(state): State<ReadState>,
    AxumPath(hostname): AxumPath<String>,
) -> Response {
    if !is_valid_hostname(&hostname) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let storage = state.storage.clone();
    let stale_after = state.stale_after_secs;
    match tokio::task::spawn_blocking(move || {
        storage
            .get_fleet_node(&hostname)
            .map(|opt| opt.map(|node| render_fleet_node_html(&node, stale_after)))
    })
    .await
    {
        Ok(Ok(Some(html))) => Html(html).into_response(),
        Ok(Ok(None)) => StatusCode::NOT_FOUND.into_response(),
        _ => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn handle_list_nodes(State(state): State<ReadState>) -> Json<serde_json::Value> {
    let storage = state.storage.clone();
    let nodes = tokio::task::spawn_blocking(move || storage.list_fleet_node_overviews())
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or_default();
    let now = Utc::now().timestamp();

    let items: Vec<serde_json::Value> = nodes
        .into_iter()
        .map(|n| {
            let stale = now.saturating_sub(n.reported_at) > state.stale_after_secs;
            json!({
                "hostname": n.hostname,
                "status": if stale { "stale" } else { "online" },
                "tags": n.tags,
                "sentinel_version": n.sentinel_version,
                "reported_at": n.reported_at,
                "uptime": format_uptime(n.uptime_secs),
                "uptime_secs": n.uptime_secs,
                "cpu_usage_percent": n.cpu_usage_percent,
                "ram_usage_percent": n.ram_usage_percent(),
                "ram_pair": format_memory_pair(n.ram_used_bytes, n.ram_total_bytes),
                "disk_max_used_percent": n.disk_max_used_percent,
                "critical_cves": n.critical_cves,
                "high_cves": n.high_cves,
                "kev_cves": n.kev_cves,
                "eol_issues": n.eol_issues,
                "endpoints_total": n.endpoints_total,
                "endpoints_unhealthy": n.endpoints_unhealthy,
                "databases_total": n.databases_total,
                "databases_unhealthy": n.databases_unhealthy,
                "security_scan_completed": n.security_scan_completed,
                "scan_error": n.scan_error,
                "scan_source": n.scan_source,
                "last_security_scan_at": n.last_security_scan_at,
                "scan_interval_hours": n.scan_interval_hours,
            })
        })
        .collect();

    Json(json!({
        "generated_at": Utc::now().to_rfc3339(),
        "count": items.len(),
        "nodes": items,
    }))
}

fn parse_history_query(uri: &Uri) -> (i64, Option<String>) {
    let mut hours = 24_i64;
    let mut hosts = None;
    if let Some(q) = uri.query() {
        for pair in q.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if k == "hours" {
                    if let Ok(parsed) = v.parse::<i64>() {
                        hours = parsed;
                    }
                } else if k == "hosts" && !v.is_empty() {
                    hosts = Some(v.to_string());
                }
            }
        }
    }
    (hours.clamp(1, 168), hosts)
}

async fn handle_list_history(State(state): State<ReadState>, uri: Uri) -> Json<serde_json::Value> {
    let (hours, hosts_param) = parse_history_query(&uri);
    let now = Utc::now().timestamp();
    let since_ts = now.saturating_sub(hours * 3600);
    let storage = state.storage.clone();
    let stale_after = state.stale_after_secs;

    let (points, series) = tokio::task::spawn_blocking(move || {
        let mut pts = storage
            .list_fleet_history(since_ts, 240)
            .unwrap_or_default();
        if pts.is_empty() {
            let _ = storage.record_fleet_history_if_due(now, stale_after);
            pts = storage
                .list_fleet_history(since_ts, 240)
                .unwrap_or_default();
        }

        let want_series = hosts_param
            .as_deref()
            .is_some_and(|h| !h.is_empty() && h != "avg");
        let build_filter = || -> Option<Vec<String>> {
            match hosts_param.as_deref() {
                Some("all") | None => None,
                Some(raw) => Some(
                    raw.split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty() && is_valid_hostname(s))
                        .map(ToString::to_string)
                        .collect(),
                ),
            }
        };

        let filter = if want_series { build_filter() } else { None };
        let mut series_map = if want_series {
            storage
                .list_fleet_node_history(since_ts, filter.as_deref(), 160)
                .unwrap_or_default()
        } else {
            std::collections::BTreeMap::new()
        };

        // Only seed node history when requesting `hosts=all` on a brand-new Hub with zero rows;
        // never fall back to full-fleet deserialization when a specific hostname filter is empty.
        if want_series && filter.is_none() && series_map.is_empty() {
            if let Ok(nodes) = storage.list_fleet_node_overviews() {
                for n in &nodes {
                    let _ = storage.record_fleet_node_history_if_due(n, now);
                }
                series_map = storage
                    .list_fleet_node_history(since_ts, None, 160)
                    .unwrap_or_default();
            }
        }
        (pts, series_map)
    })
    .await
    .unwrap_or_default();

    Json(json!({
        "hours": hours,
        "points": points,
        "series": series,
    }))
}

fn parse_export_query(uri: &Uri) -> (String, Option<Vec<String>>, Option<String>) {
    let mut format = "html".to_string();
    let mut hosts: Option<Vec<String>> = None;
    let mut theme: Option<String> = None;
    if let Some(q) = uri.query() {
        for pair in q.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if k == "format" {
                    let lower = v.to_ascii_lowercase();
                    if lower == "json" || lower == "html" {
                        format = lower;
                    }
                } else if k == "theme" {
                    let lower = v.to_ascii_lowercase();
                    if lower == "dark" || lower == "light" {
                        theme = Some(lower);
                    }
                } else if k == "hosts" && !v.is_empty() {
                    let parsed: Vec<String> = v
                        .split(',')
                        .map(|s| s.replace("%2C", ",").replace("%2c", ","))
                        .flat_map(|s| {
                            s.split(',')
                                .map(|p| p.trim().to_string())
                                .collect::<Vec<_>>()
                        })
                        .filter(|s| !s.is_empty() && is_valid_hostname(s))
                        .collect();
                    if !parsed.is_empty() {
                        hosts = Some(parsed);
                    }
                }
            }
        }
    }
    (format, hosts, theme)
}

fn sanitize_export_prefix(raw: &str) -> String {
    let short = raw.trim().split('.').next().unwrap_or(raw.trim());
    let cleaned: String = short
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('-');
    if trimmed.is_empty() {
        "sentinel".to_string()
    } else {
        trimmed.chars().take(40).collect()
    }
}

async fn handle_fleet_export(State(state): State<ReadState>, uri: Uri) -> Response {
    let (format, host_filter, theme) = parse_export_query(&uri);
    let storage = state.storage.clone();
    let stale_after = state.stale_after_secs;
    let stamp = Utc::now().format("%Y%m%d-%H%M%S").to_string();
    let scope = if host_filter.is_some() {
        "selected"
    } else {
        "all"
    };

    let nodes = tokio::task::spawn_blocking(move || {
        let mut all = storage.list_fleet_nodes().unwrap_or_default();
        if let Some(ref allowed) = host_filter {
            let set: std::collections::HashSet<&str> = allowed.iter().map(String::as_str).collect();
            all.retain(|n| set.contains(n.hostname.as_str()));
        }
        all
    })
    .await
    .unwrap_or_default();

    let hub_host = sysinfo::System::host_name().unwrap_or_else(|| "sentinel".to_string());
    let file_prefix = if nodes.len() == 1 {
        format!(
            "{}-report-{stamp}",
            sanitize_export_prefix(&nodes[0].hostname)
        )
    } else {
        format!(
            "{}-fleet-report-{scope}-{stamp}",
            sanitize_export_prefix(&hub_host)
        )
    };

    if format == "json" {
        let now = Utc::now().timestamp();
        let online = nodes
            .iter()
            .filter(|n| now.saturating_sub(n.reported_at) <= stale_after)
            .count();
        let scope_owned = scope.to_string();
        let body = tokio::task::spawn_blocking(move || {
            serde_json::to_string_pretty(&json!({
                "generated_at": Utc::now().to_rfc3339(),
                "hub_version": env!("CARGO_PKG_VERSION"),
                "scope": scope_owned,
                "node_count": nodes.len(),
                "online_count": online,
                "summary": {
                    "critical_cves": nodes.iter().map(|n| n.critical_cves).sum::<usize>(),
                    "high_cves": nodes.iter().map(|n| n.high_cves).sum::<usize>(),
                    "kev_cves": nodes.iter().map(|n| n.kev_cves).sum::<usize>(),
                    "eol_issues": nodes.iter().map(|n| n.eol_issues).sum::<usize>(),
                },
                "nodes": nodes,
            }))
            .unwrap_or_else(|_| "{}".to_string())
        })
        .await
        .unwrap_or_else(|_| "{}".to_string());
        let disposition = format!("attachment; filename=\"{file_prefix}.json\"");
        return (
            [
                (
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json; charset=utf-8"),
                ),
                (
                    header::CONTENT_DISPOSITION,
                    HeaderValue::from_str(&disposition)
                        .unwrap_or_else(|_| HeaderValue::from_static("attachment")),
                ),
            ],
            body,
        )
            .into_response();
    }

    let html = tokio::task::spawn_blocking(move || {
        render_fleet_export_html(&nodes, stale_after, theme.as_deref())
    })
    .await
    .unwrap_or_default();
    let disposition = format!("attachment; filename=\"{file_prefix}.html\"");
    (
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/html; charset=utf-8"),
            ),
            (
                header::CONTENT_DISPOSITION,
                HeaderValue::from_str(&disposition)
                    .unwrap_or_else(|_| HeaderValue::from_static("attachment")),
            ),
        ],
        html,
    )
        .into_response()
}

async fn handle_fleet_report(State(state): State<ReadState>) -> Html<String> {
    let storage = state.storage.clone();
    let stale_after = state.stale_after_secs;
    let html = tokio::task::spawn_blocking(move || {
        let nodes = storage.list_fleet_node_overviews().unwrap_or_default();
        render_fleet_html(&nodes, stale_after)
    })
    .await
    .unwrap_or_default();
    Html(html)
}

async fn hub_auth_middleware(
    State(auth): State<HubAuthState>,
    mut req: Request,
    next: Next,
) -> Response {
    use axum::http::Method;
    use axum::response::IntoResponse;

    if req.method() == Method::OPTIONS && auth.oauth.is_some() {
        return crate::mcp::oauth::cors_preflight_response();
    }

    let client_ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let now = Instant::now();

    {
        let mut limiter = auth.rate_limiter.lock().expect("hub auth limiter poisoned");
        if limiter.is_throttled(client_ip, now) {
            return StatusCode::TOO_MANY_REQUESTS.into_response();
        }
    }

    let provided = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "));

    let authed = match provided {
        Some(token) => auth.verify_async(token).await,
        None => false,
    };

    if authed {
        if let Ok(mut limiter) = auth.rate_limiter.lock() {
            limiter.clear(client_ip);
        }
        let is_mcp = auth.oauth.is_some() || req.uri().path() == "/mcp";
        let method = req.method().clone();
        if is_mcp && method == Method::POST {
            // Ensure remote MCP clients sending `Accept: application/json` or `*/*`
            // are not rejected with 406 by rmcp's strict dual-media-type check.
            let accept_ok = req
                .headers()
                .get(header::ACCEPT)
                .and_then(|v| v.to_str().ok())
                .map(|s| s.contains("application/json") && s.contains("text/event-stream"))
                .unwrap_or(false);
            if !accept_ok {
                req.headers_mut().insert(
                    header::ACCEPT,
                    HeaderValue::from_static("application/json, text/event-stream"),
                );
            }
        }
        let mut resp = next.run(req).await;
        if is_mcp {
            info!(
                method = %method,
                status = resp.status().as_u16(),
                "handled Fleet MCP HTTP request"
            );
        }
        if auth.oauth.is_some() {
            crate::mcp::oauth::attach_cors_headers(&mut resp);
        }
        resp
    } else {
        if let Ok(mut limiter) = auth.rate_limiter.lock() {
            limiter.record_failure(client_ip, now);
        }
        let mut resp = StatusCode::UNAUTHORIZED.into_response();
        if let Some(ref oauth) = auth.oauth {
            resp.headers_mut()
                .insert(header::WWW_AUTHENTICATE, oauth.www_authenticate_header());
            crate::mcp::oauth::attach_cors_headers(&mut resp);
        }
        resp
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::FleetConfig;
    use crate::fleet::push_node_report;
    use crate::models::{CveFinding, EolCheckResult, EolStatus};

    #[tokio::test]
    async fn hub_ingests_hmac_signed_reports_serves_dashboard_and_lists_fleet_mcp_tools() {
        let storage = Storage::open_in_memory().unwrap();
        let ct = CancellationToken::new();
        let router = build_hub_router(
            storage,
            "hub-read-token".to_string(),
            "hub-ingest-token".to_string(),
            Some("shared-hmac-secret".to_string()),
            300,
            ct.clone(),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn({
            let ct = ct.clone();
            async move {
                let _ = axum::serve(
                    listener,
                    router.into_make_service_with_connect_info::<SocketAddr>(),
                )
                .with_graceful_shutdown(async move { ct.cancelled_owned().await })
                .await;
            }
        });

        let client = crate::fleet::build_fleet_http_client().unwrap();
        let report = FleetNodeReport {
            hostname: "web-node-01".to_string(),
            tags: vec!["prod".to_string(), "eu".to_string()],
            sentinel_version: "0.5.0".to_string(),
            reported_at: Utc::now().timestamp(),
            uptime_secs: 400 * 86_400,
            cpu_usage_percent: 22.5,
            load_avg_1m: 0.4,
            ram_used_bytes: 8 * 1024 * 1024 * 1024,
            ram_total_bytes: 32 * 1024 * 1024 * 1024,
            disk_max_used_percent: 42.0,
            net_rx_bytes_per_sec: 0.0,
            net_tx_bytes_per_sec: 0.0,
            disk_read_bytes_per_sec: 0.0,
            disk_write_bytes_per_sec: 0.0,
            listening_ports_count: 12,
            endpoints_total: 2,
            endpoints_unhealthy: 0,
            databases_total: 1,
            databases_unhealthy: 0,
            critical_cves: 1,
            high_cves: 2,
            medium_cves: 0,
            low_cves: 0,
            kev_cves: 1,
            eol_issues: 1,
            top_cves: vec![CveFinding {
                cve_id: "CVE-2024-38474".to_string(),
                package_name: "httpd".to_string(),
                package_version: "2.4.55".to_string(),
                fixed_version: None,
                ecosystem: "NVD/Runtime".to_string(),
                severity: "CRITICAL".to_string(),
                in_kev: true,
                ai_watchlist_match: false,
                summary: "Apache mod_rewrite issue".to_string(),
                published_at: None,
                first_seen_at: 1000,
                last_seen_at: 1000,
            }],
            eol_findings: vec![EolCheckResult {
                product: "php".to_string(),
                installed_version: "8.1.18".to_string(),
                cycle: Some("8.1".to_string()),
                latest_in_cycle: Some("8.1.34".to_string()),
                latest_overall: Some("8.5.14".to_string()),
                eol_date: Some("2025-12-31".to_string()),
                days_until_eol: Some(-360),
                status: EolStatus::Eol,
                summary: "php 8.1 is EOL".to_string(),
                checked_at: 1000,
            }],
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
            offline_inventory: vec![],
            offline_os_target: None,
        };

        // 1. Push with wrong HMAC secret -> rejected 401
        let bad_cfg = FleetConfig {
            push_enabled: true,
            hub_url: Some(format!("http://{addr}/api/v1/ingest")),
            hub_token: Some("hub-ingest-token".to_string()),
            hmac_secret: Some("wrong-secret".to_string()),
            ..Default::default()
        };
        assert!(push_node_report(&client, &bad_cfg, &report).await.is_err());

        // 2. Push with valid Bearer + HMAC -> accepted 202
        let good_cfg = FleetConfig {
            hmac_secret: Some("shared-hmac-secret".to_string()),
            ..bad_cfg
        };
        push_node_report(&client, &good_cfg, &report)
            .await
            .expect("signed fleet push should succeed");

        // 3. Query /api/v1/nodes and /report
        let nodes_resp: serde_json::Value = client
            .get(format!("http://{addr}/api/v1/nodes"))
            .header("Authorization", "Bearer hub-read-token")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(nodes_resp["count"], 1);
        assert_eq!(nodes_resp["nodes"][0]["hostname"], "web-node-01");
        assert_eq!(nodes_resp["nodes"][0]["kev_cves"], 1);
        assert!(nodes_resp["nodes"][0]["uptime"].as_str().is_some());
        assert!(nodes_resp["nodes"][0]["ram_pair"].as_str().is_some());

        let report_resp = client
            .get(format!("http://{addr}/report"))
            .header("Authorization", "Bearer hub-read-token")
            .send()
            .await
            .unwrap();
        assert_eq!(report_resp.status(), StatusCode::OK);
        assert_eq!(
            report_resp
                .headers()
                .get(header::X_CONTENT_TYPE_OPTIONS)
                .unwrap(),
            "nosniff"
        );
        assert_eq!(
            report_resp.headers().get(header::X_FRAME_OPTIONS).unwrap(),
            "DENY"
        );
        assert_eq!(
            report_resp.headers().get(header::REFERRER_POLICY).unwrap(),
            "no-referrer"
        );
        assert_eq!(
            report_resp.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-store"
        );
        let csp = report_resp
            .headers()
            .get("content-security-policy")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(csp.contains(&csp_sha256_source(THEME_INIT_SCRIPT)));
        assert!(csp.contains(&csp_sha256_source(FLEET_OVERVIEW_SCRIPT)));
        assert!(csp.contains(&csp_sha256_source(NODE_REPORT_SCRIPT)));
        assert!(!csp.contains("script-src 'unsafe-inline'"));

        let html = report_resp.text().await.unwrap();
        assert!(html.contains("/report/node/web-node-01"));
        assert!(html.contains("class=\"cve-grid\""));
        assert!(html.contains("KEV 1"));
        assert!(
            html.contains("<a class=\"skip-link\" href=\"#main-content\">Skip to main content</a>")
        );
        assert!(html.contains("id=\"fleet-filter-status\""));
        assert!(html.contains("role=\"status\" aria-live=\"polite\" aria-atomic=\"true\""));
        assert!(html.contains("id=\"fleet-empty-row\""));
        assert!(html.contains("id=\"fleet-refresh-now\""));
        assert!(html.contains("id=\"fleet-autorefresh-toggle\""));
        assert!(html.contains("id=\"fleet-alerts-btn\""));
        assert!(html.contains("id=\"fleet-alerts-badge\""));
        assert!(html.contains("id=\"fleet-alerts-panel\""));
        assert!(html.contains("id=\"fleet-toast-region\""));
        assert!(html.contains("visibilitychange"));
        assert!(html.contains("contentvisibilityautostatechange"));

        // 3a. Push an updated report introducing a new CISA KEV and new CRITICAL CVE -> verify /api/v1/alerts
        let mut updated_report = report.clone();
        updated_report.reported_at = Utc::now().timestamp() + 2;
        updated_report.kev_cves = 2;
        updated_report.critical_cves = 2;
        updated_report.top_cves.push(CveFinding {
            cve_id: "CVE-2026-99999".to_string(),
            package_name: "openssl".to_string(),
            package_version: "3.0.1".to_string(),
            fixed_version: None,
            ecosystem: "NVD/Runtime".to_string(),
            severity: "CRITICAL".to_string(),
            in_kev: true,
            ai_watchlist_match: false,
            summary: "New KEV vulnerability".to_string(),
            published_at: None,
            first_seen_at: 2000,
            last_seen_at: 2000,
        });
        updated_report.top_cves.push(CveFinding {
            cve_id: "CVE-2026-88888".to_string(),
            package_name: "php".to_string(),
            package_version: "8.1.18".to_string(),
            fixed_version: None,
            ecosystem: "NVD/Runtime".to_string(),
            severity: "CRITICAL".to_string(),
            in_kev: false,
            ai_watchlist_match: false,
            summary: "New Critical vulnerability".to_string(),
            published_at: None,
            first_seen_at: 2000,
            last_seen_at: 2000,
        });
        push_node_report(&client, &good_cfg, &updated_report)
            .await
            .expect("updated fleet push should succeed");

        let alerts_resp: serde_json::Value = client
            .get(format!("http://{addr}/api/v1/alerts"))
            .header("Authorization", "Bearer hub-read-token")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let events = alerts_resp["events"].as_array().unwrap();
        assert_eq!(
            events.len(),
            1,
            "expected 1 consolidated security event containing both new KEV and CRITICAL CVE"
        );
        let summary = events[0]["summary"].as_str().unwrap();
        assert_eq!(events[0]["category"], "kev");
        assert!(summary.contains("CVE-2026-99999"));
        assert!(summary.contains("CVE-2026-88888"));
        assert!(alerts_resp["latest_event_id"].as_i64().unwrap() >= 1);

        // 3b. Query per-node JSON and per-node full HTML detail report
        let node_json: serde_json::Value = client
            .get(format!("http://{addr}/api/v1/nodes/web-node-01"))
            .header("Authorization", "Bearer hub-read-token")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(node_json["hostname"], "web-node-01");
        assert_eq!(node_json["top_cves"][0]["cve_id"], "CVE-2024-38474");

        let node_html_resp = client
            .get(format!("http://{addr}/report/node/web-node-01"))
            .header("Authorization", "Bearer hub-read-token")
            .send()
            .await
            .unwrap();
        assert_eq!(node_html_resp.status(), StatusCode::OK);
        assert_eq!(
            node_html_resp
                .headers()
                .get(header::X_CONTENT_TYPE_OPTIONS)
                .unwrap(),
            "nosniff"
        );
        assert_eq!(
            node_html_resp
                .headers()
                .get(header::X_FRAME_OPTIONS)
                .unwrap(),
            "DENY"
        );
        assert_eq!(
            node_html_resp
                .headers()
                .get(header::REFERRER_POLICY)
                .unwrap(),
            "no-referrer"
        );
        assert_eq!(
            node_html_resp.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-store"
        );
        let node_csp = node_html_resp
            .headers()
            .get("content-security-policy")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(node_csp.contains(&csp_sha256_source(THEME_INIT_SCRIPT)));
        assert!(node_csp.contains(&csp_sha256_source(NODE_REPORT_SCRIPT)));
        assert!(!node_csp.contains("script-src 'unsafe-inline'"));

        let node_html = node_html_resp.text().await.unwrap();
        assert!(node_html.contains("href=\"/report\""));
        assert!(node_html.contains("CVE-2024-38474"));
        assert!(node_html.contains("php 8.1 is EOL"));
        assert!(node_html.contains("id=\"cve-search\""));
        assert!(node_html.contains("id=\"theme-toggle-btn\""));
        assert!(node_html.contains("class=\"brand-shield\""));
        // Verify Security Findings & CVEs appear BEFORE OS & Runtime EOL on the node detail page
        let cve_pos = node_html.find("id=\"cve-heading\"").unwrap();
        let eol_pos = node_html.find("id=\"eol-heading\"").unwrap();
        assert!(
            cve_pos < eol_pos,
            "Security Findings & CVEs section must appear above OS & Runtime EOL"
        );

        // 3b2. Full Fleet export (JSON & HTML, all and filtered hosts)
        let export_json_resp = client
            .get(format!(
                "http://{addr}/api/v1/export?format=json&hosts=web-node-01"
            ))
            .bearer_auth("hub-read-token")
            .send()
            .await
            .unwrap();
        assert_eq!(export_json_resp.status(), StatusCode::OK);
        assert!(export_json_resp
            .headers()
            .get(header::CONTENT_DISPOSITION)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("web-node-01-report-"));
        let export_json: serde_json::Value = export_json_resp.json().await.unwrap();
        assert_eq!(export_json["node_count"], 1);
        assert_eq!(export_json["nodes"][0]["hostname"], "web-node-01");

        let export_html_resp = client
            .get(format!("http://{addr}/api/v1/export?format=html"))
            .bearer_auth("hub-read-token")
            .send()
            .await
            .unwrap();
        assert_eq!(export_html_resp.status(), StatusCode::OK);
        let export_html = export_html_resp.text().await.unwrap();
        assert!(export_html.contains("Sentinel-Monitor Full Fleet Report"));
        assert!(export_html.contains("CVE-2024-38474"));
        assert!(export_html.contains("php 8.1 is EOL"));

        // 3c. Reject invalid hostname and out-of-window replay/future timestamps
        let mut future_report = report.clone();
        future_report.reported_at = Utc::now().timestamp() + 3_600;
        assert!(push_node_report(&client, &good_cfg, &future_report)
            .await
            .is_err());

        let mut old_report = report.clone();
        old_report.reported_at = Utc::now().timestamp() - 200_000;
        assert!(push_node_report(&client, &good_cfg, &old_report)
            .await
            .is_err());

        let mut bad_host = report.clone();
        bad_host.hostname = "../etc/passwd".to_string();
        assert!(push_node_report(&client, &good_cfg, &bad_host)
            .await
            .is_err());

        // 4. Verify Fleet MCP tools/list exposes all 4 read-only fleet tools
        let mcp_url = format!("http://{addr}/mcp");
        let init_resp = client
            .post(&mcp_url)
            .header("Authorization", "Bearer hub-read-token")
            .header("Accept", "application/json, text/event-stream")
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": { "name": "test-client", "version": "1.0" }
                }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(init_resp.status(), StatusCode::OK);
        let session_id = init_resp
            .headers()
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned);

        let mut list_req = client
            .post(&mcp_url)
            .header("Authorization", "Bearer hub-read-token")
            .header("Accept", "application/json, text/event-stream")
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/list",
                "params": {}
            }));
        if let Some(ref sid) = session_id {
            list_req = list_req.header("mcp-session-id", sid);
        }
        let body = list_req.send().await.unwrap().text().await.unwrap();
        let json_payload = body
            .lines()
            .filter_map(|l| l.strip_prefix("data: ").map(str::trim))
            .find(|s| !s.is_empty())
            .unwrap_or(body.trim());
        let parsed: serde_json::Value = serde_json::from_str(json_payload).unwrap();
        let names: Vec<&str> = parsed["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        for expected in [
            "list_fleet_nodes",
            "get_fleet_node_details",
            "search_fleet_cves",
            "get_fleet_eol_summary",
        ] {
            assert!(names.contains(&expected), "missing fleet tool {expected}");
        }

        // Verify search_fleet_cves and get_fleet_eol_summary actually return ingested findings
        for (req_id, tool_name, expected_needle) in [
            (3, "search_fleet_cves", "CVE-2024-38474"),
            (4, "get_fleet_eol_summary", "8.1.18"),
        ] {
            let mut call_req = client
                .post(format!("http://{addr}/mcp"))
                .header("Authorization", "Bearer hub-read-token")
                .header("Accept", "application/json, text/event-stream")
                .json(&json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "method": "tools/call",
                    "params": {
                        "name": tool_name,
                        "arguments": {}
                    }
                }));
            if let Some(ref sid) = session_id {
                call_req = call_req.header("mcp-session-id", sid);
            }
            let call_body = call_req.send().await.unwrap().text().await.unwrap();
            assert!(
                call_body.contains(expected_needle),
                "MCP tool {tool_name} response missing {expected_needle}: {call_body}"
            );
        }

        // Verify DELETE /api/v1/nodes/{hostname} rejects read-only bearer token, rejects
        // unsigned admin requests when HMAC is configured, and accepts HMAC-signed admin requests.
        let del_ro = client
            .delete(format!("http://{addr}/api/v1/nodes/web-node-01"))
            .header("Authorization", "Bearer hub-read-token")
            .send()
            .await
            .unwrap();
        assert_eq!(del_ro.status(), StatusCode::UNAUTHORIZED);

        let del_unsigned = client
            .delete(format!("http://{addr}/api/v1/nodes/web-node-01"))
            .header("Authorization", "Bearer hub-ingest-token")
            .send()
            .await
            .unwrap();
        assert_eq!(del_unsigned.status(), StatusCode::UNAUTHORIZED);

        let del_sig =
            compute_hmac_signature("shared-hmac-secret", b"DELETE:/api/v1/nodes/web-node-01");
        let del_admin = client
            .delete(format!("http://{addr}/api/v1/nodes/web-node-01"))
            .header("Authorization", "Bearer hub-ingest-token")
            .header("X-Sentinel-Signature-256", del_sig)
            .send()
            .await
            .unwrap();
        assert_eq!(del_admin.status(), StatusCode::OK);

        ct.cancel();
        let _ = task.await;
    }

    #[test]
    fn hub_rate_limiter_evicts_oldest_entry_when_full_of_fresh_ips() {
        let mut limiter = HubRateLimiter::default();
        let base = Instant::now();
        for i in 0..(MAX_TRACKED_IPS + 50) {
            let ip = IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + i as u32));
            limiter.record_failure(ip, base + Duration::from_millis(i as u64));
        }
        assert_eq!(limiter.entries.len(), MAX_TRACKED_IPS);
    }
}
