use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::{
    body::Bytes,
    extract::{ConnectInfo, DefaultBodyLimit, Request, State},
    http::{header, HeaderMap, StatusCode},
    middleware::{self, Next},
    response::{Html, Json, Response},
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
use crate::models::{format_memory_pair, format_uptime, FleetNodeReport};
use crate::report::escape_html;
use crate::storage::Storage;

type HmacSha256 = Hmac<Sha256>;

const AUTH_FAIL_WINDOW: Duration = Duration::from_secs(60);
const MAX_AUTH_FAILURES_PER_WINDOW: u32 = 20;
const MAX_TRACKED_IPS: usize = 4_096;
const MAX_INGEST_BODY_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone)]
struct HubAuthState {
    hmac_key: [u8; 32],
    expected_digest: [u8; 32],
    rate_limiter: Arc<Mutex<HashMap<IpAddr, (Instant, u32)>>>,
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
            rate_limiter: Arc::new(Mutex::new(HashMap::new())),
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
        .route("/report", get(handle_fleet_report))
        .with_state(read_state)
        .route_service("/mcp", mcp_service)
        .layer(middleware::from_fn_with_state(
            read_auth,
            hub_auth_middleware,
        ));

    Router::new()
        .route("/healthz", get(|| async { StatusCode::OK }))
        .merge(ingest_routes)
        .merge(read_routes)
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
    if report.hostname.trim().is_empty() {
        return StatusCode::BAD_REQUEST;
    }

    let hostname = report.hostname.clone();
    let storage = state.storage.clone();
    match tokio::task::spawn_blocking(move || storage.upsert_fleet_node(&report)).await {
        Ok(Ok(())) => {
            info!(hostname = %hostname, "ingested fleet node report");
            StatusCode::ACCEPTED
        }
        Ok(Err(err)) => {
            warn!(hostname = %hostname, error = %err, "failed to store fleet node report");
            StatusCode::INTERNAL_SERVER_ERROR
        }
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR,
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

    let mut html = String::with_capacity(16 * 1024);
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
.st-warn {{ background: #8a6800; color: #ffffff; }}
.st-kev {{ background: #8250df; color: #ffffff; }}
.table-wrapper {{ overflow: auto; border: 1px solid var(--border); border-radius: 10px; background: var(--surface); content-visibility: auto; contain-intrinsic-size: auto 320px; }}
table {{ width: 100%; border-collapse: separate; border-spacing: 0; font-size: 0.88rem; }}
th, td {{ text-align: left; padding: 0.6rem 0.85rem; border-bottom: 1px solid var(--border); white-space: nowrap; }}
th {{ background: var(--surface-alt); font-weight: 600; }}
tbody tr:last-child td {{ border-bottom: none; }}
tbody tr:hover {{ background: var(--surface-alt); }}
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
  <div id="header-online" class="meta">{online}/{total} nodes online</div>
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
<p id="fleet-filter-status" class="filter-status" role="status" aria-live="polite" aria-atomic="true">Showing {total} of {total} servers.</p>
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
        let kev_tag = if n.kev_cves > 0 {
            format!(" <span class=\"badge st-kev\">KEV {}</span>", n.kev_cves)
        } else {
            String::new()
        };
        let crit_badge = if n.critical_cves > 0 {
            format!(
                "<span class=\"badge st-fail\">C:{}</span> ",
                n.critical_cves
            )
        } else {
            "C:0 ".to_string()
        };
        let eol_badge = if n.eol_issues > 0 {
            format!("<span class=\"badge st-warn\">{}</span>", n.eol_issues)
        } else {
            "0".to_string()
        };
        let _ = writeln!(
            html,
            "<tr><td><span class=\"badge {st_cls}\">{st_lbl}</span></td><td><strong><code>{host}</code></strong></td><td>{tags}</td><td>{cpu:.1}% / {ram} / {disk:.1}%</td><td>{uptime}</td><td>{crit_badge}H:{high}{kev_tag}</td><td>{eol_badge}</td><td>{dbf} / {epf}</td><td><code>{ver}</code></td></tr>",
            st_cls = st_cls,
            st_lbl = st_lbl,
            host = escape_html(&n.hostname),
            tags = escape_html(&tags),
            cpu = n.cpu_usage_percent,
            ram = escape_html(&format_memory_pair(n.ram_used_bytes, n.ram_total_bytes)),
            disk = n.disk_max_used_percent,
            uptime = escape_html(&format_uptime(n.uptime_secs)),
            crit_badge = crit_badge,
            high = n.high_cves,
            kev_tag = kev_tag,
            eol_badge = eol_badge,
            dbf = n.databases_unhealthy,
            epf = n.endpoints_unhealthy,
            ver = escape_html(&n.sentinel_version),
        );
    }

    html.push_str(
        r#"<tr id="fleet-empty-row" hidden><td colspan="9" class="empty-cell">No servers match the active filter.</td></tr>
</tbody></table></div></main></div>
<script>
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

  function renderNodeRow(n) {
    const tr = document.createElement('tr');
    const isOnline = n.status === 'online';

    const tdStatus = document.createElement('td');
    tdStatus.appendChild(makeBadge(isOnline ? 'st-ok' : 'st-fail', isOnline ? 'ONLINE' : 'STALE'));
    tr.appendChild(tdStatus);

    const tdHost = document.createElement('td');
    const strong = document.createElement('strong');
    const codeHost = document.createElement('code');
    codeHost.textContent = n.hostname || '-';
    strong.appendChild(codeHost);
    tdHost.appendChild(strong);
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
    const crit = Number(n.critical_cves || 0);
    const high = Number(n.high_cves || 0);
    const kev = Number(n.kev_cves || 0);
    if (crit > 0) {
      tdCves.appendChild(makeBadge('st-fail', `C:${crit}`));
      tdCves.appendChild(document.createTextNode(` H:${high}`));
    } else {
      tdCves.appendChild(document.createTextNode(`C:0 H:${high}`));
    }
    if (kev > 0) {
      tdCves.appendChild(document.createTextNode(' '));
      tdCves.appendChild(makeBadge('st-kev', `KEV ${kev}`));
    }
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
      const resp = await fetch('/api/v1/nodes', { cache: 'no-store' });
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

  scheduleNext();
})();
</script>
</body></html>"#,
    );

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
        let limiter = auth.rate_limiter.lock().expect("hub auth limiter poisoned");
        if let Some((start, count)) = limiter.get(&client_ip) {
            if now.duration_since(*start) < AUTH_FAIL_WINDOW
                && *count >= MAX_AUTH_FAILURES_PER_WINDOW
            {
                return Err(StatusCode::TOO_MANY_REQUESTS);
            }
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
                limiter.remove(&client_ip);
            }
            Ok(next.run(req).await)
        }
        _ => {
            if let Ok(mut limiter) = auth.rate_limiter.lock() {
                if limiter.len() >= MAX_TRACKED_IPS && !limiter.contains_key(&client_ip) {
                    limiter.retain(|_, (s, _)| now.duration_since(*s) < AUTH_FAIL_WINDOW);
                }
                let entry = limiter.entry(client_ip).or_insert((now, 0));
                if now.duration_since(entry.0) >= AUTH_FAIL_WINDOW {
                    *entry = (now, 1);
                } else {
                    entry.1 = entry.1.saturating_add(1);
                }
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

        let html = client
            .get(format!("http://{addr}/report"))
            .header("Authorization", "Bearer hub-read-token")
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(html.contains("web-node-01"));
        assert!(html.contains("KEV 1"));
        assert!(
            html.contains("<a class=\"skip-link\" href=\"#main-content\">Skip to main content</a>")
        );
        assert!(html.contains("id=\"fleet-filter-status\""));
        assert!(html.contains("role=\"status\" aria-live=\"polite\" aria-atomic=\"true\""));
        assert!(html.contains("id=\"fleet-empty-row\""));
        assert!(html.contains("id=\"fleet-refresh-now\""));
        assert!(html.contains("id=\"fleet-autorefresh-toggle\""));
        assert!(html.contains("visibilitychange"));
        assert!(html.contains("contentvisibilityautostatechange"));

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
}
