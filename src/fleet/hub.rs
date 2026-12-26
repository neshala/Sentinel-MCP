use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::{
    body::Bytes,
    extract::{ConnectInfo, DefaultBodyLimit, Path as AxumPath, Request, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    middleware::{self, Next},
    response::{Html, IntoResponse, Json, Response},
    routing::{get, post},
    Router,
};
use chrono::Utc;
use hmac::{Hmac, Mac};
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
use sha2::Sha256;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};
use uuid::Uuid;

use crate::alerts::channels::compute_hmac_signature;
use crate::mcp::http::security_headers_middleware;
use crate::models::{
    format_memory_pair, format_uptime, EolStatus, FleetAlertEvent, FleetNodeReport,
};
use crate::report::{advisory_reference_url, csp_sha256_source, escape_html, REPORT_INLINE_SCRIPT};
use crate::storage::Storage;

type HmacSha256 = Hmac<Sha256>;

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
    rate_limiter: Arc<Mutex<HubRateLimiter>>,
}

impl HubAuthState {
    fn new(expected_token: &str) -> Self {
        let mut hmac_key = [0u8; 32];
        hmac_key[..16].copy_from_slice(Uuid::new_v4().as_bytes());
        hmac_key[16..].copy_from_slice(Uuid::new_v4().as_bytes());

        let mut mac = HmacSha256::new_from_slice(&hmac_key).expect("HMAC accepts 32-byte keys");
        mac.update(expected_token.as_bytes());
        let mut expected_digest = [0u8; 32];
        expected_digest.copy_from_slice(&mac.finalize().into_bytes());

        Self {
            hmac_key,
            expected_digest,
            rate_limiter: Arc::new(Mutex::new(HubRateLimiter::default())),
        }
    }

    fn verify(&self, provided: &str) -> bool {
        let mut mac =
            HmacSha256::new_from_slice(&self.hmac_key).expect("HMAC accepts 32-byte keys");
        mac.update(provided.as_bytes());
        mac.verify_slice(&self.expected_digest).is_ok()
    }
}

#[derive(Clone)]
struct IngestState {
    storage: Storage,
    hmac_secret: Option<Arc<String>>,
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
        let nodes = match tokio::task::spawn_blocking(move || storage.list_fleet_nodes()).await {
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
        let nodes = match tokio::task::spawn_blocking(move || storage.list_fleet_nodes()).await {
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
        for node in nodes {
            if let Some(t) = tag_filter {
                if !node.tags.iter().any(|nt| nt.eq_ignore_ascii_case(t)) {
                    continue;
                }
            }
            for cve in node.top_cves {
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
                    "hostname": node.hostname,
                    "tags": node.tags,
                    "cve_id": cve.cve_id,
                    "severity": cve.severity,
                    "in_kev": cve.in_kev,
                    "package": cve.package_name,
                    "version": cve.package_version,
                    "ecosystem": cve.ecosystem,
                    "summary": cve.summary,
                }));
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
        let nodes = match tokio::task::spawn_blocking(move || storage.list_fleet_nodes()).await {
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
        for node in nodes {
            if let Some(t) = tag_filter {
                if !node.tags.iter().any(|nt| nt.eq_ignore_ascii_case(t)) {
                    continue;
                }
            }
            for eol in node.eol_findings {
                if only_issues && !eol.status.is_issue() {
                    continue;
                }
                items.push(json!({
                    "hostname": node.hostname,
                    "tags": node.tags,
                    "product": eol.product,
                    "installed_version": eol.installed_version,
                    "latest_in_cycle": eol.latest_in_cycle,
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
    let http_config = StreamableHttpServerConfig::default().with_cancellation_token(ct);
    let mcp_server = FleetMcpServer::new(storage.clone(), stale_after_secs);
    let mcp_service: StreamableHttpService<FleetMcpServer, LocalSessionManager> =
        StreamableHttpService::new(
            move || Ok(mcp_server.clone()),
            Arc::new(LocalSessionManager::default()),
            http_config,
        );

    let read_auth = HubAuthState::new(&bearer_token);
    let ingest_auth = HubAuthState::new(&ingest_token);

    let read_state = ReadState {
        storage: storage.clone(),
        stale_after_secs,
    };
    let ingest_state = IngestState {
        storage,
        hmac_secret: hmac_secret.filter(|s| !s.trim().is_empty()).map(Arc::new),
    };

    let ingest_routes = Router::new()
        .route("/api/v1/ingest", post(handle_ingest))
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
        .route("/report", get(handle_fleet_report))
        .route("/report/node/{hostname}", get(handle_fleet_node_report))
        .with_state(read_state)
        .route_service("/mcp", mcp_service)
        .layer(middleware::from_fn_with_state(
            read_auth,
            hub_auth_middleware,
        ));

    let csp = HeaderValue::from_str(&format!(
        "default-src 'none'; style-src 'unsafe-inline'; script-src {} {}; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
        csp_sha256_source(FLEET_OVERVIEW_SCRIPT),
        csp_sha256_source(REPORT_INLINE_SCRIPT),
    ))
    .expect("valid Hub CSP header value");

    Router::new()
        .route("/healthz", get(|| async { StatusCode::OK }))
        .merge(ingest_routes)
        .merge(read_routes)
        .layer(middleware::from_fn_with_state(
            csp,
            security_headers_middleware,
        ))
}

/// Start the central Fleet Hub HTTP + MCP server until `ct` is cancelled.
pub async fn serve_hub(
    storage: Storage,
    bind_address: &str,
    bearer_token: String,
    ingest_token: String,
    hmac_secret: Option<String>,
    stale_after_secs: i64,
    ct: CancellationToken,
) -> anyhow::Result<()> {
    let addr: SocketAddr = bind_address.parse()?;
    let router = build_hub_router(
        storage,
        bearer_token,
        ingest_token,
        hmac_secret,
        stale_after_secs,
        ct.clone(),
    );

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

    Ok(())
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

async fn handle_ingest(
    State(state): State<IngestState>,
    headers: HeaderMap,
    body: Bytes,
) -> StatusCode {
    if let Some(ref secret) = state.hmac_secret {
        let expected = compute_hmac_signature(secret, &body);
        let provided = headers
            .get("x-sentinel-signature-256")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        // Compare HMAC signatures in constant time via HMAC-SHA256 digest verification.
        let verifier = HubAuthState::new(&expected);
        if !verifier.verify(provided) {
            warn!("fleet ingest rejected due to invalid X-Sentinel-Signature-256");
            return StatusCode::UNAUTHORIZED;
        }
    }

    let Ok(report) = serde_json::from_slice::<FleetNodeReport>(&body) else {
        return StatusCode::BAD_REQUEST;
    };
    if !is_valid_hostname(&report.hostname) {
        warn!("fleet ingest rejected due to invalid hostname");
        return StatusCode::BAD_REQUEST;
    }

    let now = Utc::now().timestamp();
    if report.reported_at > now + MAX_INGEST_FUTURE_SKEW_SECS
        || report.reported_at < now - MAX_INGEST_PAST_AGE_SECS
    {
        warn!(
            hostname = %report.hostname,
            reported_at = report.reported_at,
            now = now,
            "fleet ingest rejected due to out-of-window reported_at timestamp"
        );
        return StatusCode::BAD_REQUEST;
    }

    let hostname = report.hostname.clone();
    let storage = state.storage.clone();
    match tokio::task::spawn_blocking(move || {
        let (admitted, prev) = storage.upsert_fleet_node_returning_prev(&report)?;
        if admitted {
            let events = detect_fleet_events(prev.as_ref(), &report, now);
            if !events.is_empty() {
                let _ = storage.insert_fleet_events(&events);
            }
        }
        Ok::<bool, crate::storage::StorageError>(admitted)
    })
    .await
    {
        Ok(Ok(true)) => {
            info!(hostname = %hostname, "ingested fleet node report");
            StatusCode::ACCEPTED
        }
        Ok(Ok(false)) => {
            warn!(hostname = %hostname, "fleet hub reached maximum tracked node capacity");
            StatusCode::INSUFFICIENT_STORAGE
        }
        Ok(Err(err)) => {
            warn!(hostname = %hostname, error = %err, "failed to store fleet node report");
            StatusCode::INTERNAL_SERVER_ERROR
        }
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

/// Compare an incoming `FleetNodeReport` against the previously stored report for the same host
/// and emit deduplicated fleet alert events for newly discovered KEVs, Critical/High CVEs, EOL
/// transitions, or service outages.
fn detect_fleet_events(
    prev: Option<&FleetNodeReport>,
    curr: &FleetNodeReport,
    now: i64,
) -> Vec<FleetAlertEvent> {
    let Some(old) = prev else {
        return Vec::new();
    };
    let mut events = Vec::new();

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
            .map(|c| format!("{} ({})", c.cve_id, c.package_name))
            .collect();
        let extra = if new_kevs.len() > 3 {
            format!(" +{} more", new_kevs.len() - 3)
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
            summary: format!("{}{}", preview.join(", "), extra),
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
            .map(|c| format!("{} ({})", c.cve_id, c.package_name))
            .collect();
        let extra = if new_crits.len() > 3 {
            format!(" +{} more", new_crits.len() - 3)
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
            summary: format!("{}{}", preview.join(", "), extra),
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
            .map(|c| format!("{} ({})", c.cve_id, c.package_name))
            .collect();
        let extra = if new_highs.len() > 3 {
            format!(" +{} more", new_highs.len() - 3)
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
            summary: format!("{}{}", preview.join(", "), extra),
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
                format!(
                    "{} {} ({})",
                    e.product,
                    e.installed_version,
                    e.status.as_str()
                )
            })
            .collect();
        events.push(FleetAlertEvent {
            id: 0,
            created_at: now,
            hostname: curr.hostname.clone(),
            severity: "warning".to_string(),
            category: "eol".to_string(),
            title: format!("New EOL / Outdated issue on {}", curr.hostname),
            summary: preview.join(", "),
        });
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

async fn handle_list_alerts(State(state): State<ReadState>) -> Json<serde_json::Value> {
    let storage = state.storage.clone();
    let (events, nodes) = tokio::task::spawn_blocking(move || {
        let events = storage.recent_fleet_events(50).unwrap_or_default();
        let nodes = storage.list_fleet_nodes().unwrap_or_default();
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

async fn handle_fleet_node_report(
    State(state): State<ReadState>,
    AxumPath(hostname): AxumPath<String>,
) -> Response {
    if !is_valid_hostname(&hostname) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let storage = state.storage.clone();
    let stale_after = state.stale_after_secs;
    match tokio::task::spawn_blocking(move || storage.get_fleet_node(&hostname)).await {
        Ok(Ok(Some(node))) => Html(render_fleet_node_html(&node, stale_after)).into_response(),
        Ok(Ok(None)) => StatusCode::NOT_FOUND.into_response(),
        _ => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn handle_list_nodes(State(state): State<ReadState>) -> Json<serde_json::Value> {
    let storage = state.storage.clone();
    let nodes = tokio::task::spawn_blocking(move || storage.list_fleet_nodes())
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
                "cpu_usage_percent": n.cpu_usage_percent,
                "ram_usage_percent": n.ram_usage_percent(),
                "ram_pair": format_memory_pair(n.ram_used_bytes, n.ram_total_bytes),
                "disk_max_used_percent": n.disk_max_used_percent,
                "critical_cves": n.critical_cves,
                "high_cves": n.high_cves,
                "kev_cves": n.kev_cves,
                "eol_issues": n.eol_issues,
                "endpoints_unhealthy": n.endpoints_unhealthy,
                "databases_unhealthy": n.databases_unhealthy,
            })
        })
        .collect();

    Json(json!({
        "generated_at": Utc::now().to_rfc3339(),
        "count": items.len(),
        "nodes": items,
    }))
}

async fn handle_fleet_report(State(state): State<ReadState>) -> Html<String> {
    let storage = state.storage.clone();
    let nodes = tokio::task::spawn_blocking(move || storage.list_fleet_nodes())
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or_default();
    Html(render_fleet_html(&nodes, state.stale_after_secs))
}

/// Inline client-side script embedded in the Fleet Overview dashboard (`/report`).
const FLEET_OVERVIEW_SCRIPT: &str = r#"
(() => {
  const REFRESH_MS = 30000;
  const input = document.getElementById('fleet-search');
  const tbody = document.querySelector('#fleet-table tbody');
  const emptyRow = document.getElementById('fleet-empty-row');
  const statusEl = document.getElementById('fleet-filter-status');
  const liveControls = document.getElementById('fleet-live-controls');
  const refreshBtn = document.getElementById('fleet-refresh-now');
  const toggleBtn = document.getElementById('fleet-autorefresh-toggle');
  const tableRegion = document.getElementById('fleet-table-region');

  let filterTimer = null;
  let pollTimer = null;
  let autoEnabled = true;
  let inFlight = false;
  let tableSkipped = false;

  function dataRows() {
    return Array.from(document.querySelectorAll('#fleet-table tbody tr:not(#fleet-empty-row)'));
  }

  function announce(shown, total) {
    if (!statusEl) return;
    statusEl.textContent = shown === 0
      ? 'No servers match the active filter.'
      : `Showing ${shown} of ${total} servers.`;
  }

  function applyFilter(immediate) {
    if (!input) return;
    const q = input.value.trim().toLowerCase();
    const rows = dataRows();
    let shown = 0;
    for (const r of rows) {
      const visible = !q || r.textContent.toLowerCase().includes(q);
      r.hidden = !visible;
      if (visible) shown++;
    }
    if (emptyRow) emptyRow.hidden = shown !== 0;
    if (filterTimer) clearTimeout(filterTimer);
    if (immediate) {
      announce(shown, rows.length);
    } else {
      filterTimer = setTimeout(() => announce(shown, rows.length), 150);
    }
  }

  if (input) {
    input.addEventListener('input', () => applyFilter(false));
  }

  if (!window.location.protocol.startsWith('http') || !tbody) {
    return;
  }

  if (liveControls) liveControls.hidden = false;

  function makeBadge(cls, text) {
    const span = document.createElement('span');
    span.className = `badge ${cls}`;
    span.textContent = text;
    return span;
  }

  function makeSlot(childOrText, extraClass) {
    const slot = document.createElement('span');
    slot.className = extraClass ? `cve-slot ${extraClass}` : 'cve-slot';
    if (typeof childOrText === 'string') {
      slot.textContent = childOrText;
    } else if (childOrText) {
      slot.appendChild(childOrText);
    }
    return slot;
  }

  function renderNodeRow(n) {
    const tr = document.createElement('tr');
    const isOnline = n.status === 'online';
    const host = n.hostname || '-';

    const tdStatus = document.createElement('td');
    tdStatus.appendChild(makeBadge(isOnline ? 'st-ok' : 'st-fail', isOnline ? 'ONLINE' : 'STALE'));
    tr.appendChild(tdStatus);

    const tdHost = document.createElement('td');
    const link = document.createElement('a');
    link.className = 'host-link';
    link.href = `/report/node/${encodeURIComponent(host)}`;
    const strong = document.createElement('strong');
    const codeHost = document.createElement('code');
    codeHost.textContent = host;
    strong.appendChild(codeHost);
    link.appendChild(strong);
    tdHost.appendChild(link);
    tr.appendChild(tdHost);

    const tdTags = document.createElement('td');
    tdTags.textContent = Array.isArray(n.tags) && n.tags.length > 0 ? n.tags.join(', ') : '-';
    tr.appendChild(tdTags);

    const tdMetrics = document.createElement('td');
    const cpu = Number(n.cpu_usage_percent || 0).toFixed(1);
    const ram = n.ram_pair || `${Number(n.ram_usage_percent || 0).toFixed(1)}%`;
    const disk = Number(n.disk_max_used_percent || 0).toFixed(1);
    tdMetrics.textContent = `${cpu}% / ${ram} / ${disk}%`;
    tr.appendChild(tdMetrics);

    const tdUptime = document.createElement('td');
    tdUptime.textContent = n.uptime || '-';
    tr.appendChild(tdUptime);

    const tdCves = document.createElement('td');
    const grid = document.createElement('span');
    grid.className = 'cve-grid';
    const crit = Number(n.critical_cves || 0);
    const high = Number(n.high_cves || 0);
    const kev = Number(n.kev_cves || 0);
    grid.appendChild(
      crit > 0
        ? makeSlot(makeBadge('st-fail', `C:${crit}`))
        : makeSlot('C:0', 'cve-zero')
    );
    grid.appendChild(makeSlot(`H:${high}`, high === 0 ? 'cve-zero' : ''));
    grid.appendChild(
      kev > 0
        ? makeSlot(makeBadge('st-kev', `KEV ${kev}`))
        : makeSlot('', 'cve-zero')
    );
    tdCves.appendChild(grid);
    tr.appendChild(tdCves);

    const tdEol = document.createElement('td');
    const eol = Number(n.eol_issues || 0);
    if (eol > 0) {
      tdEol.appendChild(makeBadge('st-warn', String(eol)));
    } else {
      tdEol.textContent = '0';
    }
    tr.appendChild(tdEol);

    const tdChecks = document.createElement('td');
    tdChecks.textContent = `${Number(n.databases_unhealthy || 0)} / ${Number(n.endpoints_unhealthy || 0)}`;
    tr.appendChild(tdChecks);

    const tdVer = document.createElement('td');
    const codeVer = document.createElement('code');
    codeVer.textContent = n.sentinel_version || '-';
    tdVer.appendChild(codeVer);
    tr.appendChild(tdVer);

    return tr;
  }

  const alertsBtn = document.getElementById('fleet-alerts-btn');
  const alertsBadge = document.getElementById('fleet-alerts-badge');
  const alertsPanel = document.getElementById('fleet-alerts-panel');
  const alertsMarkReadBtn = document.getElementById('fleet-alerts-mark-read');
  const alertsEventsList = document.getElementById('fleet-alerts-events');
  const alertsActiveList = document.getElementById('fleet-alerts-active');
  const toastRegion = document.getElementById('fleet-toast-region');
  const alertLive = document.getElementById('fleet-alert-live');
  const BASE_TITLE = document.title;
  const ACK_KEY = 'sentinel_fleet_ack_event_id';

  let latestEventId = 0;
  let lastToastedEventId = null;
  let ackEventId = 0;
  try {
    ackEventId = Number(window.localStorage.getItem(ACK_KEY) || '0') || 0;
  } catch (_e) {
    ackEventId = 0;
  }

  function announceAlert(text) {
    if (typeof document.ariaNotify === 'function') {
      try {
        document.ariaNotify(text);
        return;
      } catch (_e) {}
    }
    if (alertLive) {
      alertLive.textContent = '';
      window.setTimeout(() => { alertLive.textContent = text; }, 30);
    }
  }

  function sevBadgeClass(sev, cat) {
    if (cat === 'kev') return 'st-kev';
    if (sev === 'critical') return 'st-fail';
    if (sev === 'high') return 'st-high';
    if (sev === 'warning') return 'st-warn';
    return 'st-ok';
  }

  function showToast(ev) {
    if (!toastRegion) return;
    const toast = document.createElement('div');
    toast.className = 'toast-card';
    toast.setAttribute('popover', 'manual');

    const head = document.createElement('div');
    head.className = 'toast-head';
    head.appendChild(makeBadge(sevBadgeClass(ev.severity, ev.category), (ev.category || ev.severity || 'ALERT').toUpperCase()));
    const titleEl = document.createElement('strong');
    titleEl.textContent = ev.title || 'New Fleet Alert';
    head.appendChild(titleEl);

    const closeBtn = document.createElement('button');
    closeBtn.type = 'button';
    closeBtn.className = 'toast-close';
    closeBtn.setAttribute('aria-label', 'Close notification');
    closeBtn.textContent = '×';
    head.appendChild(closeBtn);
    toast.appendChild(head);

    const body = document.createElement('div');
    body.className = 'toast-body';
    body.textContent = ev.summary || '';
    toast.appendChild(body);

    if (ev.hostname) {
      const link = document.createElement('a');
      link.className = 'toast-link';
      link.href = `/report/node/${encodeURIComponent(ev.hostname)}`;
      link.textContent = `Inspect ${ev.hostname} ->`;
      toast.appendChild(link);
    }

    toastRegion.appendChild(toast);
    if (typeof toast.showPopover === 'function') {
      try { toast.showPopover(); } catch (_e) {}
    }

    let dismissTimer = null;
    const removeToast = () => {
      if (dismissTimer) clearTimeout(dismissTimer);
      if (typeof toast.hidePopover === 'function') {
        try { toast.hidePopover(); } catch (_e) {}
      }
      toast.remove();
    };
    const armTimer = () => {
      if (dismissTimer) clearTimeout(dismissTimer);
      dismissTimer = setTimeout(() => {
        if (!toast.matches(':focus-within') && !toast.matches(':hover')) {
          removeToast();
        }
      }, 12000);
    };

    closeBtn.addEventListener('click', removeToast);
    toast.addEventListener('mouseenter', () => { if (dismissTimer) clearTimeout(dismissTimer); });
    toast.addEventListener('mouseleave', armTimer);
    toast.addEventListener('focusin', () => { if (dismissTimer) clearTimeout(dismissTimer); });
    toast.addEventListener('focusout', armTimer);
    armTimer();
    announceAlert(`${ev.title}: ${ev.summary}. Actions available.`);
  }

  function renderAlertRow(item, isUnread) {
    const li = document.createElement('li');
    li.className = isUnread ? 'alert-item alert-unread' : 'alert-item';

    const top = document.createElement('div');
    top.className = 'alert-item-top';
    top.appendChild(makeBadge(sevBadgeClass(item.severity, item.category), (item.category || item.severity || 'alert').toUpperCase()));
    const link = document.createElement('a');
    link.className = 'host-link';
    link.href = `/report/node/${encodeURIComponent(item.hostname || '')}`;
    const title = document.createElement('strong');
    title.textContent = item.title || '';
    link.appendChild(title);
    top.appendChild(link);
    li.appendChild(top);

    if (item.summary) {
      const sum = document.createElement('div');
      sum.className = 'alert-item-sum';
      sum.textContent = item.summary;
      li.appendChild(sum);
    }
    if (item.created_at) {
      const ts = document.createElement('div');
      ts.className = 'alert-item-ts';
      ts.textContent = item.created_at;
      li.appendChild(ts);
    }
    return li;
  }

  function renderAlerts(alertData) {
    const events = Array.isArray(alertData.events) ? alertData.events : [];
    const activeIssues = Array.isArray(alertData.active_issues) ? alertData.active_issues : [];
    latestEventId = Number(alertData.latest_event_id || 0);

    const unreadEvents = events.filter((e) => Number(e.id || 0) > ackEventId);
    const urgentActive = activeIssues.filter((i) => Boolean(i.urgent));
    const badgeCount = unreadEvents.length + urgentActive.length;

    if (alertsBadge && alertsBtn) {
      if (badgeCount > 0) {
        alertsBadge.textContent = badgeCount > 99 ? '99+' : String(badgeCount);
        alertsBadge.hidden = false;
        alertsBtn.setAttribute('aria-label', `Fleet alerts (${badgeCount} unread)`);
        document.title = `(${badgeCount}) ${BASE_TITLE}`;
      } else {
        alertsBadge.hidden = true;
        alertsBadge.textContent = '0';
        alertsBtn.setAttribute('aria-label', 'Fleet alerts (no unread alerts)');
        document.title = BASE_TITLE;
      }
    }

    if (alertsEventsList) {
      const frag = document.createDocumentFragment();
      if (events.length === 0) {
        const empty = document.createElement('li');
        empty.className = 'alert-empty';
        empty.textContent = 'No new CVE, KEV, EOL, or outage events recorded yet.';
        frag.appendChild(empty);
      } else {
        for (const ev of events.slice(0, 25)) {
          frag.appendChild(renderAlertRow(ev, Number(ev.id || 0) > ackEventId));
        }
      }
      alertsEventsList.replaceChildren(frag);
    }

    if (alertsActiveList) {
      const frag = document.createDocumentFragment();
      if (activeIssues.length === 0) {
        const empty = document.createElement('li');
        empty.className = 'alert-empty';
        empty.textContent = 'No stale servers, failed checks, or active CISA KEVs.';
        frag.appendChild(empty);
      } else {
        for (const issue of activeIssues) {
          frag.appendChild(renderAlertRow(issue, Boolean(issue.urgent)));
        }
      }
      alertsActiveList.replaceChildren(frag);
    }

    if (lastToastedEventId === null) {
      lastToastedEventId = latestEventId;
    } else if (latestEventId > lastToastedEventId) {
      const fresh = events
        .filter((e) => Number(e.id || 0) > lastToastedEventId)
        .reverse();
      lastToastedEventId = latestEventId;
      for (const ev of fresh.slice(0, 3)) {
        showToast(ev);
      }
    }
  }

  async function fetchAlerts() {
    try {
      const resp = await fetch('/api/v1/alerts', { cache: 'no-store' });
      if (!resp.ok) return;
      const data = await resp.json();
      renderAlerts(data);
    } catch (_err) {}
  }

  if (alertsBtn && alertsPanel) {
    alertsBtn.hidden = false;
    alertsBtn.addEventListener('click', () => {
      const opening = alertsPanel.hidden;
      alertsPanel.hidden = !opening;
      alertsBtn.setAttribute('aria-expanded', String(opening));
    });
    document.addEventListener('click', (ev) => {
      if (!alertsPanel.hidden && !alertsPanel.contains(ev.target) && !alertsBtn.contains(ev.target)) {
        alertsPanel.hidden = true;
        alertsBtn.setAttribute('aria-expanded', 'false');
      }
    });
    document.addEventListener('keydown', (ev) => {
      if (ev.key === 'Escape' && !alertsPanel.hidden) {
        alertsPanel.hidden = true;
        alertsBtn.setAttribute('aria-expanded', 'false');
        alertsBtn.focus();
      }
    });
  }

  if (alertsMarkReadBtn) {
    alertsMarkReadBtn.addEventListener('click', () => {
      ackEventId = Math.max(ackEventId, latestEventId);
      try { window.localStorage.setItem(ACK_KEY, String(ackEventId)); } catch (_e) {}
      void fetchAlerts();
    });
  }

  function scheduleNext() {
    if (pollTimer) clearTimeout(pollTimer);
    if (!autoEnabled || document.hidden || tableSkipped) return;
    pollTimer = setTimeout(() => { void refreshNodes(false); }, REFRESH_MS);
  }

  async function refreshNodes(manual) {
    if (inFlight) return;
    inFlight = true;
    if (refreshBtn && manual) refreshBtn.disabled = true;
    try {
      const [resp] = await Promise.all([
        fetch('/api/v1/nodes', { cache: 'no-store' }),
        fetchAlerts(),
      ]);
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const data = await resp.json();
      const nodes = Array.isArray(data.nodes) ? data.nodes : [];

      const online = nodes.filter((n) => n.status === 'online').length;
      const totalCrit = nodes.reduce((acc, n) => acc + Number(n.critical_cves || 0), 0);
      const totalKev = nodes.reduce((acc, n) => acc + Number(n.kev_cves || 0), 0);
      const totalEol = nodes.reduce((acc, n) => acc + Number(n.eol_issues || 0), 0);

      const genEl = document.getElementById('fleet-generated-at');
      if (genEl && data.generated_at) genEl.textContent = data.generated_at;
      const hdrOnline = document.getElementById('header-online');
      if (hdrOnline) hdrOnline.textContent = `${online}/${nodes.length} nodes online`;
      const kpiNodes = document.getElementById('kpi-nodes');
      if (kpiNodes) kpiNodes.textContent = `${online} / ${nodes.length}`;
      const kpiCrit = document.getElementById('kpi-critical');
      if (kpiCrit) kpiCrit.textContent = String(totalCrit);
      const kpiKev = document.getElementById('kpi-kev');
      if (kpiKev) kpiKev.textContent = String(totalKev);
      const kpiEol = document.getElementById('kpi-eol');
      if (kpiEol) kpiEol.textContent = String(totalEol);

      const frag = document.createDocumentFragment();
      for (const n of nodes) {
        frag.appendChild(renderNodeRow(n));
      }
      if (emptyRow) frag.appendChild(emptyRow);
      tbody.replaceChildren(frag);
      applyFilter(true);
    } catch (_err) {
      // Keep the last rendered table intact on transient network hiccups.
    } finally {
      inFlight = false;
      if (refreshBtn && manual) refreshBtn.disabled = false;
      scheduleNext();
    }
  }

  if (refreshBtn) {
    refreshBtn.addEventListener('click', () => { void refreshNodes(true); });
  }

  if (toggleBtn) {
    toggleBtn.addEventListener('click', () => {
      autoEnabled = !autoEnabled;
      toggleBtn.setAttribute('aria-pressed', String(autoEnabled));
      toggleBtn.textContent = autoEnabled ? 'Auto-refresh: ON (30s)' : 'Auto-refresh: PAUSED';
      if (autoEnabled) {
        scheduleNext();
      } else if (pollTimer) {
        clearTimeout(pollTimer);
        pollTimer = null;
      }
    });
  }

  document.addEventListener('visibilitychange', () => {
    if (document.hidden) {
      if (pollTimer) { clearTimeout(pollTimer); pollTimer = null; }
    } else if (autoEnabled && !tableSkipped) {
      void refreshNodes(false);
    }
  });

  if (tableRegion) {
    tableRegion.addEventListener('contentvisibilityautostatechange', (event) => {
      tableSkipped = Boolean(event.skipped);
      if (tableSkipped) {
        if (pollTimer) { clearTimeout(pollTimer); pollTimer = null; }
      } else if (autoEnabled && !document.hidden) {
        scheduleNext();
      }
    });
  }

  void fetchAlerts();
  scheduleNext();
})();
"#;

/// Render a self-contained WCAG 2.2 AA HTML Fleet Overview dashboard for all reporting nodes.
pub fn render_fleet_html(nodes: &[FleetNodeReport], stale_after_secs: i64) -> String {
    let now = Utc::now().timestamp();
    let online_count = nodes
        .iter()
        .filter(|n| now.saturating_sub(n.reported_at) <= stale_after_secs)
        .count();
    let total_critical: usize = nodes.iter().map(|n| n.critical_cves).sum();
    let total_kev: usize = nodes.iter().map(|n| n.kev_cves).sum();
    let total_eol: usize = nodes.iter().map(|n| n.eol_issues).sum();

    let mut html = String::with_capacity(18 * 1024);
    let _ = write!(
        html,
        r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>Sentinel-Monitor Fleet Dashboard</title>
<style>
:root {{
  --bg: light-dark(#f6f8fa, #0d1117);
  --surface: light-dark(#ffffff, #161b22);
  --surface-alt: light-dark(#f0f3f7, #1f2630);
  --border: light-dark(#d0d7de, #30363d);
  --control-border: light-dark(#767676, #8b949e);
  --text: light-dark(#1f2328, #e6edf3);
  --muted: light-dark(#59636e, #8b949e);
  --accent: light-dark(#0969da, #58a6ff);
  --accent-solid-bg: light-dark(#0969da, #1f6feb);
  --accent-solid-fg: #ffffff;
  color-scheme: light dark;
  font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
}}
* {{ box-sizing: border-box; }}
body {{ margin: 0; background: var(--bg); color: var(--text); line-height: 1.5; }}
.container {{ max-inline-size: 1320px; margin-inline: auto; padding: 1.5rem 1.25rem 3rem; }}
header {{ border-bottom: 1px solid var(--border); padding-bottom: 1rem; margin-bottom: 1.5rem; display: flex; flex-wrap: wrap; justify-content: space-between; align-items: baseline; gap: 1rem; }}
h1 {{ margin: 0; font-size: 1.6rem; }}
.meta {{ color: var(--muted); font-size: 0.9rem; }}
.kpi-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 0.9rem; margin-bottom: 1.5rem; }}
.card {{ background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 1rem 1.1rem; }}
.kpi-label {{ font-size: 0.8rem; text-transform: uppercase; color: var(--muted); }}
.kpi-value {{ font-size: 1.55rem; font-weight: 700; margin-top: 0.25rem; }}
.badge {{ display: inline-block; padding: 0.14rem 0.55rem; border: 1px solid transparent; border-radius: 999px; font-size: 0.75rem; font-weight: 700; white-space: nowrap; }}
.st-ok {{ background: #1a7f37; color: #ffffff; }}
.st-fail {{ background: #cf222e; color: #ffffff; }}
.st-high {{ background: #b84a00; color: #ffffff; }}
.st-warn {{ background: #8a6800; color: #ffffff; }}
.st-kev {{ background: #8250df; color: #ffffff; }}
.header-right {{ display: flex; align-items: center; gap: 0.9rem; position: relative; }}
.alerts-btn {{ position: relative; display: inline-flex; align-items: center; gap: 0.4rem; padding: 0.45rem 0.85rem; border: 1px solid var(--control-border); border-radius: 8px; background: var(--surface); color: var(--text); font-size: 0.86rem; font-weight: 600; cursor: pointer; }}
.alerts-btn:hover {{ border-color: var(--accent); }}
.alerts-badge {{ position: absolute; inset-block-start: -0.45rem; inset-inline-end: -0.45rem; min-inline-size: 1.35rem; block-size: 1.35rem; padding: 0 0.32rem; border-radius: 999px; background: #cf222e; color: #ffffff; font-size: 0.72rem; font-weight: 800; display: inline-flex; align-items: center; justify-content: center; border: 2px solid var(--bg); line-height: 1; }}
.alerts-badge[hidden] {{ display: none; }}
.alerts-panel {{ position: absolute; inset-block-start: calc(100% + 0.5rem); inset-inline-end: 0; inline-size: min(440px, 92vw); max-block-size: 72vh; overflow: auto; z-index: 60; background: var(--surface); border: 1px solid var(--control-border); border-radius: 12px; box-shadow: 0 12px 32px rgba(0, 0, 0, 0.28); padding: 0.9rem 1rem; }}
.alerts-panel-head {{ display: flex; justify-content: space-between; align-items: center; gap: 0.5rem; padding-bottom: 0.55rem; border-bottom: 1px solid var(--border); margin-bottom: 0.6rem; }}
.alerts-panel-section {{ font-size: 0.76rem; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); margin: 0.75rem 0 0.4rem; font-weight: 700; }}
.alerts-list {{ list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 0.45rem; }}
.alert-item {{ padding: 0.55rem 0.65rem; border: 1px solid var(--border); border-radius: 8px; background: var(--bg); }}
.alert-unread {{ border-inline-start: 4px solid #cf222e; }}
.alert-item-top {{ display: flex; align-items: center; gap: 0.45rem; flex-wrap: wrap; font-size: 0.85rem; }}
.alert-item-sum {{ font-size: 0.81rem; color: var(--text); margin-top: 0.25rem; white-space: normal; word-break: break-word; }}
.alert-item-ts {{ font-size: 0.74rem; color: var(--muted); margin-top: 0.2rem; }}
.alert-empty {{ font-size: 0.82rem; color: var(--muted); font-style: italic; padding: 0.35rem 0; }}
.toast-stack {{ position: fixed; inset-block-end: 1rem; inset-inline-end: 1rem; z-index: 80; display: flex; flex-direction: column; gap: 0.6rem; max-inline-size: min(380px, 92vw); pointer-events: none; }}
.toast-card {{ position: relative; inset: auto; margin: 0; pointer-events: auto; background: var(--surface); color: var(--text); border: 1px solid #cf222e; border-inline-start: 5px solid #cf222e; border-radius: 10px; padding: 0.75rem 0.9rem; box-shadow: 0 10px 28px rgba(0, 0, 0, 0.32); display: flex; flex-direction: column; gap: 0.35rem; }}
.toast-head {{ display: flex; align-items: center; gap: 0.45rem; font-size: 0.86rem; }}
.toast-close {{ margin-inline-start: auto; background: transparent; border: 1px solid var(--control-border); color: var(--text); border-radius: 6px; inline-size: 1.65rem; block-size: 1.65rem; cursor: pointer; font-weight: 700; line-height: 1; }}
.toast-body {{ font-size: 0.82rem; color: var(--muted); word-break: break-word; }}
.toast-link {{ font-size: 0.82rem; font-weight: 600; color: var(--accent); text-decoration: none; }}
.toast-link:hover {{ text-decoration: underline; }}
.sr-only {{ position: absolute; inline-size: 1px; block-size: 1px; overflow: hidden; clip-path: inset(50%); white-space: nowrap; }}
@media (prefers-reduced-motion: reduce) {{ * {{ transition: none !important; animation: none !important; }} }}
.table-wrapper {{ overflow: auto; border: 1px solid var(--border); border-radius: 10px; background: var(--surface); content-visibility: auto; contain-intrinsic-size: auto 320px; }}
table {{ width: 100%; border-collapse: separate; border-spacing: 0; font-size: 0.88rem; }}
th, td {{ text-align: left; padding: 0.6rem 0.85rem; border-bottom: 1px solid var(--border); white-space: nowrap; }}
th {{ background: var(--surface-alt); font-weight: 600; }}
tbody tr:last-child td {{ border-bottom: none; }}
tbody tr:hover {{ background: var(--surface-alt); }}
.host-link {{ color: var(--text); text-decoration: none; }}
.host-link:hover {{ color: var(--accent); text-decoration: underline; text-underline-offset: 3px; }}
.cve-grid {{ display: inline-grid; grid-template-columns: 3.7rem 4.1rem 4.6rem; align-items: center; gap: 0.35rem; font-variant-numeric: tabular-nums; }}
.cve-slot {{ display: inline-flex; align-items: center; }}
.cve-zero {{ color: var(--muted); }}
.toolbar {{ display: flex; flex-wrap: wrap; justify-content: space-between; align-items: flex-end; gap: 0.9rem; margin-bottom: 0.5rem; }}
.search-bar {{ display: flex; flex-direction: column; gap: 0.25rem; flex: 1 1 280px; max-inline-size: 420px; }}
.search-bar input {{ padding: 0.5rem 0.75rem; border: 1px solid var(--control-border); border-radius: 8px; background: var(--surface); color: var(--text); font-size: 0.92rem; }}
.refresh-controls {{ display: flex; flex-wrap: wrap; align-items: center; gap: 0.5rem; }}
.ctrl-btn {{ padding: 0.48rem 0.8rem; border: 1px solid var(--control-border); border-radius: 8px; background: var(--surface); color: var(--text); font-size: 0.85rem; font-weight: 600; cursor: pointer; }}
.ctrl-btn[aria-pressed="true"] {{ background: var(--accent-solid-bg); color: var(--accent-solid-fg); border-color: var(--accent-solid-bg); }}
.ctrl-btn:disabled {{ opacity: 0.6; cursor: wait; }}
.filter-status {{ margin: 0 0 0.65rem; font-size: 0.85rem; color: var(--muted); }}
.empty-cell {{ text-align: center; color: var(--muted); font-style: italic; padding: 1rem; }}
.skip-link {{ position: absolute; inset-block-start: -100px; inset-inline-start: 1rem; z-index: 100; padding: 0.55rem 0.9rem; border-radius: 8px; background: #0969da; color: #ffffff; font-weight: 700; text-decoration: none; }}
.skip-link:focus-visible {{ inset-block-start: 0.75rem; }}
a:focus-visible, button:focus-visible, input:focus-visible, .table-wrapper:focus-visible, #main-content:focus-visible {{ outline: 2px solid var(--accent); outline-offset: 2px; box-shadow: 0 0 0 4px var(--surface); }}
</style>
</head>
<body>
<a class="skip-link" href="#main-content">Skip to main content</a>
<div class="container">
<header>
  <div>
    <h1>Sentinel-Monitor Fleet Dashboard</h1>
    <div class="meta">Updated <span id="fleet-generated-at">{generated_at}</span> | Sentinel-Monitor Hub v{version}</div>
  </div>
  <div class="header-right">
    <div id="header-online" class="meta">{online}/{total} nodes online</div>
    <button id="fleet-alerts-btn" class="alerts-btn" type="button" aria-expanded="false" aria-controls="fleet-alerts-panel" aria-label="Fleet alerts" hidden>
      <span>Alerts</span>
      <span id="fleet-alerts-badge" class="alerts-badge" hidden>0</span>
    </button>
    <div id="fleet-alerts-panel" class="alerts-panel" role="region" aria-label="Fleet alert notifications" hidden>
      <div class="alerts-panel-head">
        <strong>Fleet Notifications</strong>
        <button id="fleet-alerts-mark-read" class="ctrl-btn" type="button">Mark all read</button>
      </div>
      <div class="alerts-panel-section">New CVE / KEV / Outage Events</div>
      <ul id="fleet-alerts-events" class="alerts-list"></ul>
      <div class="alerts-panel-section">Active CISA KEV &amp; Urgent Issues</div>
      <ul id="fleet-alerts-active" class="alerts-list"></ul>
    </div>
  </div>
</header>
<main id="main-content" tabindex="-1">
<div class="kpi-grid">
  <div class="card"><div class="kpi-label">Fleet Nodes</div><div id="kpi-nodes" class="kpi-value">{online} / {total}</div></div>
  <div class="card"><div class="kpi-label">Total Critical CVEs</div><div id="kpi-critical" class="kpi-value">{total_critical}</div></div>
  <div class="card"><div class="kpi-label">Total CISA KEV</div><div id="kpi-kev" class="kpi-value">{total_kev}</div></div>
  <div class="card"><div class="kpi-label">Total EOL / Outdated</div><div id="kpi-eol" class="kpi-value">{total_eol}</div></div>
</div>
<div class="toolbar">
  <div class="search-bar">
    <label for="fleet-search"><strong>Filter servers</strong></label>
    <input id="fleet-search" type="search" placeholder="Filter by hostname, tag, or status...">
  </div>
  <div id="fleet-live-controls" class="refresh-controls" hidden>
    <button id="fleet-refresh-now" class="ctrl-btn" type="button">Refresh now</button>
    <button id="fleet-autorefresh-toggle" class="ctrl-btn" type="button" aria-pressed="true">Auto-refresh: ON (30s)</button>
  </div>
</div>
<p id="fleet-filter-status" class="filter-status" role="status" aria-live="polite" aria-atomic="true">Showing {total} of {total} servers. Click any hostname for its full report.</p>
<div id="fleet-table-region" tabindex="0" role="region" aria-label="Fleet servers table" class="table-wrapper">
<table id="fleet-table">
<thead><tr><th scope="col">Status</th><th scope="col">Hostname</th><th scope="col">Tags</th><th scope="col">CPU / RAM / Disk</th><th scope="col">Uptime</th><th scope="col">CRIT / HIGH / KEV</th><th scope="col">EOL Issues</th><th scope="col">DB / EP Failed</th><th scope="col">Version</th></tr></thead>
<tbody>
"##,
        generated_at = escape_html(&Utc::now().to_rfc3339()),
        version = escape_html(env!("CARGO_PKG_VERSION")),
        online = online_count,
        total = nodes.len(),
        total_critical = total_critical,
        total_kev = total_kev,
        total_eol = total_eol,
    );

    for n in nodes {
        let stale = now.saturating_sub(n.reported_at) > stale_after_secs;
        let (st_cls, st_lbl) = if stale {
            ("st-fail", "STALE")
        } else {
            ("st-ok", "ONLINE")
        };
        let tags = if n.tags.is_empty() {
            "-".to_string()
        } else {
            n.tags.join(", ")
        };
        let crit_slot = if n.critical_cves > 0 {
            format!(
                "<span class=\"cve-slot\"><span class=\"badge st-fail\">C:{}</span></span>",
                n.critical_cves
            )
        } else {
            "<span class=\"cve-slot cve-zero\">C:0</span>".to_string()
        };
        let high_slot = if n.high_cves > 0 {
            format!("<span class=\"cve-slot\">H:{}</span>", n.high_cves)
        } else {
            "<span class=\"cve-slot cve-zero\">H:0</span>".to_string()
        };
        let kev_slot = if n.kev_cves > 0 {
            format!(
                "<span class=\"cve-slot\"><span class=\"badge st-kev\">KEV {}</span></span>",
                n.kev_cves
            )
        } else {
            "<span class=\"cve-slot cve-zero\"></span>".to_string()
        };
        let eol_badge = if n.eol_issues > 0 {
            format!("<span class=\"badge st-warn\">{}</span>", n.eol_issues)
        } else {
            "0".to_string()
        };
        let escaped_host = escape_html(&n.hostname);
        let _ = writeln!(
            html,
            "<tr><td><span class=\"badge {st_cls}\">{st_lbl}</span></td><td><a class=\"host-link\" href=\"/report/node/{host_href}\"><strong><code>{host}</code></strong></a></td><td>{tags}</td><td>{cpu:.1}% / {ram} / {disk:.1}%</td><td>{uptime}</td><td><span class=\"cve-grid\">{crit_slot}{high_slot}{kev_slot}</span></td><td>{eol_badge}</td><td>{dbf} / {epf}</td><td><code>{ver}</code></td></tr>",
            st_cls = st_cls,
            st_lbl = st_lbl,
            host_href = escaped_host,
            host = escaped_host,
            tags = escape_html(&tags),
            cpu = n.cpu_usage_percent,
            ram = escape_html(&format_memory_pair(n.ram_used_bytes, n.ram_total_bytes)),
            disk = n.disk_max_used_percent,
            uptime = escape_html(&format_uptime(n.uptime_secs)),
            crit_slot = crit_slot,
            high_slot = high_slot,
            kev_slot = kev_slot,
            eol_badge = eol_badge,
            dbf = n.databases_unhealthy,
            epf = n.endpoints_unhealthy,
            ver = escape_html(&n.sentinel_version),
        );
    }

    html.push_str(
        "<tr id=\"fleet-empty-row\" hidden><td colspan=\"9\" class=\"empty-cell\">No servers match the active filter.</td></tr>\n\
         </tbody></table></div></main></div>\n\
         <div id=\"fleet-toast-region\" role=\"region\" aria-label=\"Notifications\" class=\"toast-stack\"></div>\n\
         <div id=\"fleet-alert-live\" class=\"sr-only\" aria-live=\"polite\" aria-atomic=\"true\"></div>\n<script>",
    );
    html.push_str(FLEET_OVERVIEW_SCRIPT);
    html.push_str("</script>\n</body></html>");

    html
}

/// Render a full, interactive, WCAG 2.2 AA per-host report for a single server in the Fleet Hub.
pub fn render_fleet_node_html(node: &FleetNodeReport, stale_after_secs: i64) -> String {
    let now = Utc::now().timestamp();
    let stale = now.saturating_sub(node.reported_at) > stale_after_secs;
    let (st_cls, st_lbl) = if stale {
        ("st-fail", "STALE")
    } else {
        ("st-ok", "ONLINE")
    };
    let reported_iso = chrono::DateTime::from_timestamp(node.reported_at, 0)
        .map(|dt| dt.to_rfc3339())
        .unwrap_or_else(|| node.reported_at.to_string());
    let tags = if node.tags.is_empty() {
        "none".to_string()
    } else {
        node.tags.join(", ")
    };

    let mut html = String::with_capacity(28 * 1024);
    let _ = write!(
        html,
        r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>{host} | Sentinel-Monitor Fleet Report</title>
<style>
:root {{
  --bg: light-dark(#f6f8fa, #0d1117);
  --surface: light-dark(#ffffff, #161b22);
  --surface-alt: light-dark(#f0f3f7, #1f2630);
  --border: light-dark(#d0d7de, #30363d);
  --control-border: light-dark(#767676, #8b949e);
  --text: light-dark(#1f2328, #e6edf3);
  --muted: light-dark(#59636e, #8b949e);
  --accent: light-dark(#0969da, #58a6ff);
  --accent-solid-bg: light-dark(#0969da, #1d64c8);
  --accent-solid-fg: #ffffff;
  color-scheme: light dark;
  font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
}}
* {{ box-sizing: border-box; }}
body {{ margin: 0; background: var(--bg); color: var(--text); line-height: 1.5; }}
.container {{ max-inline-size: 1320px; margin-inline: auto; padding: 1.5rem 1.25rem 3rem; }}
header {{ border-bottom: 1px solid var(--border); padding-bottom: 1rem; margin-bottom: 1.4rem; display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 1rem; }}
h1 {{ margin: 0.25rem 0 0; font-size: 1.55rem; display: flex; flex-wrap: wrap; align-items: center; gap: 0.6rem; }}
h2 {{ margin: 1.8rem 0 0.75rem; font-size: 1.15rem; }}
.meta {{ color: var(--muted); font-size: 0.88rem; }}
.back-link {{ display: inline-block; padding: 0.42rem 0.8rem; border: 1px solid var(--control-border); border-radius: 8px; background: var(--surface); color: var(--text); text-decoration: none; font-size: 0.88rem; font-weight: 600; }}
.back-link:hover {{ border-color: var(--accent); color: var(--accent); }}
.kpi-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(185px, 1fr)); gap: 0.85rem; margin-bottom: 1.4rem; }}
.card {{ background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 0.95rem 1.05rem; }}
.kpi-label {{ font-size: 0.78rem; text-transform: uppercase; color: var(--muted); }}
.kpi-value {{ font-size: 1.38rem; font-weight: 700; margin-top: 0.2rem; }}
.kpi-sub {{ font-size: 0.82rem; color: var(--muted); margin-top: 0.15rem; }}
.badge {{ display: inline-block; padding: 0.14rem 0.55rem; border: 1px solid transparent; border-radius: 999px; font-size: 0.74rem; font-weight: 700; white-space: nowrap; }}
.st-ok, .st-current {{ background: #1a7f37; color: #ffffff; }}
.st-fail, .sev-critical, .st-eol {{ background: #cf222e; color: #ffffff; }}
.sev-high, .st-eol_soon {{ background: #b84a00; color: #ffffff; }}
.sev-medium, .st-outdated, .st-warn {{ background: #8a6800; color: #ffffff; }}
.sev-low {{ background: #1d64c8; color: #ffffff; }}
.st-kev {{ background: #8250df; color: #ffffff; }}
.st-ai {{ background: #0969da; color: #ffffff; }}
.st-unknown {{ background: #59636e; color: #ffffff; }}
.table-wrapper {{ overflow: auto; border: 1px solid var(--border); border-radius: 10px; background: var(--surface); }}
table {{ width: 100%; border-collapse: separate; border-spacing: 0; font-size: 0.86rem; }}
th, td {{ text-align: left; padding: 0.55rem 0.8rem; border-bottom: 1px solid var(--border); vertical-align: top; }}
th {{ background: var(--surface-alt); font-weight: 600; white-space: nowrap; }}
tbody tr:last-child td {{ border-bottom: none; }}
tbody tr:hover {{ background: var(--surface-alt); }}
.nowrap {{ white-space: nowrap; }}
.adv-link {{ color: var(--accent); text-decoration: none; font-weight: 600; }}
.adv-link:hover {{ text-decoration: underline; }}
.toolbar {{ display: flex; flex-wrap: wrap; gap: 0.65rem; align-items: flex-end; margin-bottom: 0.55rem; }}
.search-group {{ display: flex; flex-direction: column; gap: 0.25rem; flex: 1 1 260px; max-inline-size: 420px; }}
.search-group input {{ padding: 0.48rem 0.75rem; border: 1px solid var(--control-border); border-radius: 8px; background: var(--surface); color: var(--text); font-size: 0.9rem; }}
.filter-group {{ display: flex; flex-wrap: wrap; gap: 0.4rem; }}
.filter-btn {{ padding: 0.42rem 0.75rem; border: 1px solid var(--control-border); border-radius: 8px; background: var(--surface); color: var(--text); font-size: 0.82rem; font-weight: 600; cursor: pointer; }}
.filter-btn[aria-pressed="true"] {{ background: var(--accent-solid-bg); color: var(--accent-solid-fg); border-color: var(--accent-solid-bg); }}
.filter-status {{ margin: 0 0 0.6rem; font-size: 0.84rem; color: var(--muted); }}
.empty-cell {{ text-align: center; color: var(--muted); font-style: italic; padding: 1rem; }}
.skip-link {{ position: absolute; inset-block-start: -100px; inset-inline-start: 1rem; z-index: 100; padding: 0.55rem 0.9rem; border-radius: 8px; background: #0969da; color: #ffffff; font-weight: 700; text-decoration: none; }}
.skip-link:focus-visible {{ inset-block-start: 0.75rem; }}
a:focus-visible, button:focus-visible, input:focus-visible, .table-wrapper:focus-visible, #main-content:focus-visible {{ outline: 2px solid var(--accent); outline-offset: 2px; box-shadow: 0 0 0 4px var(--surface); }}
</style>
</head>
<body>
<a class="skip-link" href="#main-content">Skip to main content</a>
<div class="container">
<header>
  <div>
    <a class="back-link" href="/report">&larr; Back to Fleet Dashboard</a>
    <h1><code>{host}</code> <span class="badge {st_cls}">{st_lbl}</span></h1>
    <div class="meta">Last reported {reported_iso} | Tags: {tags} | Sentinel-Monitor v{ver}</div>
  </div>
</header>
<main id="main-content" tabindex="-1">
<div class="kpi-grid">
  <div class="card"><div class="kpi-label">CPU Usage</div><div class="kpi-value">{cpu:.1}%</div><div class="kpi-sub">Load avg 1m: {load:.2}</div></div>
  <div class="card"><div class="kpi-label">Memory</div><div class="kpi-value">{ram_pct:.1}%</div><div class="kpi-sub">{ram_pair}</div></div>
  <div class="card"><div class="kpi-label">Max Disk Usage</div><div class="kpi-value">{disk:.1}%</div><div class="kpi-sub">Listening ports: {ports}</div></div>
  <div class="card"><div class="kpi-label">Uptime</div><div class="kpi-value">{uptime}</div><div class="kpi-sub">Endpoints: {ep_ok}/{ep_tot} | DBs: {db_ok}/{db_tot}</div></div>
  <div class="card"><div class="kpi-label">Critical / High CVEs</div><div class="kpi-value">{crit} / {high}</div><div class="kpi-sub">Medium: {med} | Low: {low}</div></div>
  <div class="card"><div class="kpi-label">CISA KEV / EOL Issues</div><div class="kpi-value">{kev} / {eol}</div><div class="kpi-sub">Tracked findings: {shown_cves}</div></div>
</div>
"##,
        host = escape_html(&node.hostname),
        st_cls = st_cls,
        st_lbl = st_lbl,
        reported_iso = escape_html(&reported_iso),
        tags = escape_html(&tags),
        ver = escape_html(&node.sentinel_version),
        cpu = node.cpu_usage_percent,
        load = node.load_avg_1m,
        ram_pct = node.ram_usage_percent(),
        ram_pair = escape_html(&format_memory_pair(
            node.ram_used_bytes,
            node.ram_total_bytes
        )),
        disk = node.disk_max_used_percent,
        ports = node.listening_ports_count,
        uptime = escape_html(&format_uptime(node.uptime_secs)),
        ep_ok = node
            .endpoints_total
            .saturating_sub(node.endpoints_unhealthy),
        ep_tot = node.endpoints_total,
        db_ok = node
            .databases_total
            .saturating_sub(node.databases_unhealthy),
        db_tot = node.databases_total,
        crit = node.critical_cves,
        high = node.high_cves,
        med = node.medium_cves,
        low = node.low_cves,
        kev = node.kev_cves,
        eol = node.eol_issues,
        shown_cves = node.top_cves.len(),
    );

    if !node.endpoints.is_empty() {
        html.push_str(
            "<section aria-labelledby=\"ep-heading\"><h2 id=\"ep-heading\">Endpoints</h2>\
             <div tabindex=\"0\" role=\"region\" aria-labelledby=\"ep-heading\" class=\"table-wrapper\">\
             <table><thead><tr><th scope=\"col\">Status</th><th scope=\"col\">Name</th><th scope=\"col\">URL</th><th scope=\"col\">HTTP</th><th scope=\"col\">Latency</th><th scope=\"col\">TLS Cert</th><th scope=\"col\">Details</th></tr></thead><tbody>",
        );
        for ep in &node.endpoints {
            let (cls, lbl) = if ep.healthy {
                ("st-ok", "OK")
            } else {
                ("st-fail", "FAIL")
            };
            let tls = match ep.tls_cert_days_remaining {
                Some(d) if d <= 0 => format!("EXPIRED ({d}d)"),
                Some(d) => format!("{d}d left"),
                None => "-".to_string(),
            };
            let _ = writeln!(
                html,
                "<tr><td><span class=\"badge {cls}\">{lbl}</span></td><td><strong>{name}</strong></td><td><code>{url}</code></td><td>{code}</td><td>{lat}ms</td><td>{tls}</td><td>{err}</td></tr>",
                name = escape_html(&ep.name),
                url = escape_html(&ep.url),
                code = ep.status_code.map(|c| c.to_string()).unwrap_or_else(|| "-".to_string()),
                lat = ep.latency_ms,
                tls = escape_html(&tls),
                err = escape_html(ep.error_message.as_deref().unwrap_or("healthy")),
            );
        }
        html.push_str("</tbody></table></div></section>");
    }

    if !node.databases.is_empty() {
        html.push_str(
            "<section aria-labelledby=\"db-heading\"><h2 id=\"db-heading\">Databases</h2>\
             <div tabindex=\"0\" role=\"region\" aria-labelledby=\"db-heading\" class=\"table-wrapper\">\
             <table><thead><tr><th scope=\"col\">Status</th><th scope=\"col\">Name</th><th scope=\"col\">Engine / Version</th><th scope=\"col\">Latency</th><th scope=\"col\">Connections</th><th scope=\"col\">Slow</th><th scope=\"col\">Size</th><th scope=\"col\">Details</th></tr></thead><tbody>",
        );
        for db in &node.databases {
            let (cls, lbl) = if db.healthy {
                ("st-ok", "OK")
            } else {
                ("st-fail", "FAIL")
            };
            let conns = match (db.threads_connected, db.max_connections) {
                (Some(a), Some(m)) => format!("{a}/{m}"),
                (Some(a), None) => a.to_string(),
                _ => "-".to_string(),
            };
            let size = db
                .database_size_bytes
                .map(|b| format!("{:.1} MiB", b as f64 / (1024.0 * 1024.0)))
                .unwrap_or_else(|| "-".to_string());
            let _ = writeln!(
                html,
                "<tr><td><span class=\"badge {cls}\">{lbl}</span></td><td><strong>{name}</strong></td><td>{eng} / {ver}</td><td>{lat}ms</td><td>{conns}</td><td>{slow}</td><td>{size}</td><td>{err}</td></tr>",
                name = escape_html(&db.name),
                eng = escape_html(&db.engine),
                ver = escape_html(db.server_version.as_deref().unwrap_or("-")),
                lat = db.latency_ms,
                conns = escape_html(&conns),
                slow = db.slow_queries.map(|s| s.to_string()).unwrap_or_else(|| "-".to_string()),
                size = escape_html(&size),
                err = escape_html(db.error_message.as_deref().unwrap_or("healthy")),
            );
        }
        html.push_str("</tbody></table></div></section>");
    }

    html.push_str("<section aria-labelledby=\"eol-heading\"><h2 id=\"eol-heading\">OS &amp; Runtime Lifecycle (EOL / Outdated)</h2>");
    if node.eol_findings.is_empty() {
        html.push_str("<p class=\"meta\">No EOL or runtime lifecycle records reported.</p>");
    } else {
        html.push_str(
            "<div tabindex=\"0\" role=\"region\" aria-labelledby=\"eol-heading\" class=\"table-wrapper\">\
             <table><thead><tr><th scope=\"col\">Status</th><th scope=\"col\">Product</th><th scope=\"col\">Installed</th><th scope=\"col\">Latest in Cycle</th><th scope=\"col\">EOL Date</th><th scope=\"col\">Summary</th></tr></thead><tbody>",
        );
        for eol in &node.eol_findings {
            let st_cls = match eol.status {
                EolStatus::Eol => "st-eol",
                EolStatus::EolSoon => "st-eol_soon",
                EolStatus::Outdated => "st-outdated",
                EolStatus::Current => "st-current",
                EolStatus::Unknown => "st-unknown",
            };
            let _ = writeln!(
                html,
                "<tr><td><span class=\"badge {st_cls}\">{st_lbl}</span></td><td><strong>{prod}</strong></td><td><code>{inst}</code></td><td><code>{latest}</code></td><td class=\"nowrap\">{eol_date}</td><td>{summary}</td></tr>",
                st_lbl = escape_html(eol.status.as_str()),
                prod = escape_html(&eol.product),
                inst = escape_html(&eol.installed_version),
                latest = escape_html(eol.latest_in_cycle.as_deref().unwrap_or("-")),
                eol_date = escape_html(eol.eol_date.as_deref().unwrap_or("-")),
                summary = escape_html(&eol.summary),
            );
        }
        html.push_str("</tbody></table></div>");
    }
    html.push_str("</section>");

    let _ = write!(
        html,
        r##"<section aria-labelledby="cve-heading">
<h2 id="cve-heading">Security Findings &amp; CVEs (<span id="cve-visible-count">{total_cves}</span> shown)</h2>
<div class="toolbar">
  <div class="search-group">
    <label for="cve-search"><strong>Filter security findings</strong></label>
    <input id="cve-search" type="search" placeholder="Search CVE ID, package, ecosystem, or summary...">
  </div>
  <div class="filter-group" role="group" aria-label="Filter by severity">
    <button type="button" class="filter-btn" data-sev="ALL" aria-pressed="true">All ({total_cves})</button>
    <button type="button" class="filter-btn" data-sev="CRITICAL" aria-pressed="false">Critical ({crit})</button>
    <button type="button" class="filter-btn" data-sev="HIGH" aria-pressed="false">High ({high})</button>
    <button type="button" class="filter-btn" data-sev="MEDIUM" aria-pressed="false">Medium ({med})</button>
    <button type="button" class="filter-btn" data-sev="LOW" aria-pressed="false">Low ({low})</button>
    <button type="button" class="filter-btn" data-sev="KEV" aria-pressed="false">KEV ({kev})</button>
  </div>
</div>
<p id="cve-filter-status" class="filter-status" role="status" aria-live="polite" aria-atomic="true">Showing {total_cves} of {total_cves} findings.</p>
<div tabindex="0" role="region" aria-labelledby="cve-heading" class="table-wrapper">
<table id="cve-table">
<thead><tr><th scope="col">Severity</th><th scope="col">Advisory / CVE</th><th scope="col">Package</th><th scope="col">Version</th><th scope="col">Ecosystem</th><th scope="col">Summary</th></tr></thead>
<tbody>
"##,
        total_cves = node.top_cves.len(),
        crit = node.critical_cves,
        high = node.high_cves,
        med = node.medium_cves,
        low = node.low_cves,
        kev = node.kev_cves,
    );

    for f in &node.top_cves {
        let sev_upper = f.severity.to_ascii_uppercase();
        let sev_cls = match sev_upper.as_str() {
            "CRITICAL" => "sev-critical",
            "HIGH" => "sev-high",
            "MEDIUM" => "sev-medium",
            "LOW" => "sev-low",
            _ => "st-unknown",
        };
        let kev_badge = if f.in_kev {
            " <span class=\"badge st-kev\" title=\"CISA Known Exploited Vulnerability\">KEV</span>"
        } else {
            ""
        };
        let ai_badge = if f.ai_watchlist_match {
            " <span class=\"badge st-ai\" title=\"Matches AI/MCP/supply-chain watchlist\">AI</span>"
        } else {
            ""
        };
        let escaped_id = escape_html(&f.cve_id);
        let id_cell = match advisory_reference_url(&f.cve_id) {
            Some(url) => format!(
                "<a class=\"adv-link\" href=\"{}\" target=\"_blank\" rel=\"noopener noreferrer\"><code>{}</code></a>",
                escape_html(&url),
                escaped_id
            ),
            None => format!("<code>{escaped_id}</code>"),
        };
        let _ = writeln!(
            html,
            "<tr data-sev=\"{sev}\" data-kev=\"{kev_flag}\"><td class=\"nowrap\"><span class=\"badge {sev_cls}\">{sev}</span>{kev_badge}{ai_badge}</td><td class=\"nowrap\">{id_cell}</td><td><strong>{pkg}</strong></td><td class=\"nowrap\"><code>{ver}</code></td><td class=\"nowrap\">{eco}</td><td>{summary}</td></tr>",
            sev = escape_html(&sev_upper),
            kev_flag = if f.in_kev { "1" } else { "0" },
            sev_cls = sev_cls,
            kev_badge = kev_badge,
            ai_badge = ai_badge,
            id_cell = id_cell,
            pkg = escape_html(&f.package_name),
            ver = escape_html(&f.package_version),
            eco = escape_html(&f.ecosystem),
            summary = escape_html(&f.summary),
        );
    }

    html.push_str(
        "<tr id=\"cve-empty-row\" hidden><td colspan=\"6\" class=\"empty-cell\">No security findings match the active filter.</td></tr>\n\
         </tbody></table></div></section></main></div>\n<script>",
    );
    html.push_str(REPORT_INLINE_SCRIPT);
    html.push_str("</script>\n</body></html>");

    html
}

async fn hub_auth_middleware(
    State(auth): State<HubAuthState>,
    req: Request,
    next: Next,
) -> Result<Response, StatusCode> {
    let client_ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let now = Instant::now();

    {
        let mut limiter = auth.rate_limiter.lock().expect("hub auth limiter poisoned");
        if limiter.is_throttled(client_ip, now) {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
    }

    let provided = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "));

    match provided {
        Some(token) if auth.verify(token) => {
            if let Ok(mut limiter) = auth.rate_limiter.lock() {
                limiter.clear(client_ip);
            }
            Ok(next.run(req).await)
        }
        _ => {
            if let Ok(mut limiter) = auth.rate_limiter.lock() {
                limiter.record_failure(client_ip, now);
            }
            Err(StatusCode::UNAUTHORIZED)
        }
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
                ecosystem: "NVD/Runtime".to_string(),
                severity: "CRITICAL".to_string(),
                in_kev: true,
                ai_watchlist_match: false,
                summary: "Apache mod_rewrite issue".to_string(),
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
        assert!(csp.contains(&csp_sha256_source(FLEET_OVERVIEW_SCRIPT)));
        assert!(csp.contains(&csp_sha256_source(REPORT_INLINE_SCRIPT)));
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
            ecosystem: "NVD/Runtime".to_string(),
            severity: "CRITICAL".to_string(),
            in_kev: true,
            ai_watchlist_match: false,
            summary: "New KEV vulnerability".to_string(),
            first_seen_at: 2000,
            last_seen_at: 2000,
        });
        updated_report.top_cves.push(CveFinding {
            cve_id: "CVE-2026-88888".to_string(),
            package_name: "php".to_string(),
            package_version: "8.1.18".to_string(),
            ecosystem: "NVD/Runtime".to_string(),
            severity: "CRITICAL".to_string(),
            in_kev: false,
            ai_watchlist_match: false,
            summary: "New Critical vulnerability".to_string(),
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
            2,
            "expected 1 new KEV + 1 new CRITICAL CVE event"
        );
        assert!(events
            .iter()
            .any(|e| e["category"] == "kev"
                && e["summary"].as_str().unwrap().contains("CVE-2026-99999")));
        assert!(events
            .iter()
            .any(|e| e["category"] == "cve"
                && e["summary"].as_str().unwrap().contains("CVE-2026-88888")));
        assert!(alerts_resp["latest_event_id"].as_i64().unwrap() >= 2);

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

        let node_html = client
            .get(format!("http://{addr}/report/node/web-node-01"))
            .header("Authorization", "Bearer hub-read-token")
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(node_html.contains("Back to Fleet Dashboard"));
        assert!(node_html.contains("CVE-2024-38474"));
        assert!(node_html.contains("php 8.1 is EOL"));
        assert!(node_html.contains("id=\"cve-search\""));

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
