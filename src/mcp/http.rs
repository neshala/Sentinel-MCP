use std::net::SocketAddr;
use std::sync::Arc;

use axum::{
    extract::{Request, State},
    http::{header, StatusCode},
    middleware::{self, Next},
    response::{Html, Response},
    routing::get,
    Router,
};
use chrono::Utc;
use rmcp::transport::streamable_http_server::{
    session::local::LocalSessionManager, StreamableHttpServerConfig, StreamableHttpService,
};
use tokio_util::sync::CancellationToken;
use tracing::info;

use crate::logs::{self, LogQuery};
use crate::mcp::SentinelMcpServer;
use crate::report::{self, ReportData};

#[derive(Clone)]
struct AuthState {
    expected_token: Arc<String>,
}

/// Build the Axum router serving `/mcp` (Streamable HTTP with Bearer auth)
/// and `/healthz` (lightweight liveness probe).
pub fn build_http_router(
    server: SentinelMcpServer,
    bearer_token: String,
    ct: CancellationToken,
) -> Router {
    let http_config = StreamableHttpServerConfig::default().with_cancellation_token(ct);
    let report_server = server.clone();
    let mcp_service: StreamableHttpService<SentinelMcpServer, LocalSessionManager> =
        StreamableHttpService::new(
            move || Ok(server.clone()),
            Arc::new(LocalSessionManager::default()),
            http_config,
        );

    let auth_state = AuthState {
        expected_token: Arc::new(bearer_token),
    };

    let protected_mcp = Router::new()
        .route_service("/mcp", mcp_service)
        .route(
            "/report",
            get(move || render_live_http_report(report_server.clone())),
        )
        .layer(middleware::from_fn_with_state(
            auth_state,
            bearer_auth_middleware,
        ));

    Router::new()
        .route("/healthz", get(|| async { StatusCode::OK }))
        .merge(protected_mcp)
}

/// Start the Streamable HTTP MCP server bound to `bind_address` until `ct` is cancelled.
pub async fn serve_http(
    server: SentinelMcpServer,
    bind_address: &str,
    bearer_token: String,
    ct: CancellationToken,
) -> anyhow::Result<()> {
    let addr: SocketAddr = bind_address.parse()?;
    let router = build_http_router(server, bearer_token, ct.clone());

    let listener = tokio::net::TcpListener::bind(addr).await?;
    info!(bind = %addr, path = "/mcp", "starting MCP Streamable HTTP server");

    axum::serve(listener, router)
        .with_graceful_shutdown(async move {
            ct.cancelled_owned().await;
        })
        .await?;

    Ok(())
}

async fn render_live_http_report(server: SentinelMcpServer) -> Html<String> {
    let snapshot = server.load_or_collect_snapshot().await;
    let endpoints = server
        .storage()
        .latest_endpoint_checks()
        .unwrap_or_default();
    let databases = server
        .storage()
        .latest_database_checks()
        .unwrap_or_default();
    let cve_findings = server
        .storage()
        .query_cve_findings(None, false)
        .unwrap_or_default();
    let eol_findings = server
        .storage()
        .query_eol_findings(false)
        .unwrap_or_default();
    let recent_alerts = server.storage().recent_alerts(50).unwrap_or_default();
    let recent_log_errors = logs::query_logs(
        &server.config().logs,
        &LogQuery {
            errors_only: true,
            max_lines: Some(80),
            ..Default::default()
        },
    )
    .unwrap_or(logs::LogQueryResult {
        lines: Vec::new(),
        skipped_sources: Vec::new(),
        total_matched: 0,
    });

    let data = ReportData {
        generated_at: Utc::now().to_rfc3339(),
        sentinel_version: env!("CARGO_PKG_VERSION").to_string(),
        hostname: server.config().effective_hostname(),
        snapshot,
        endpoints,
        databases,
        cve_findings,
        eol_findings,
        recent_alerts,
        recent_log_errors,
    };

    Html(report::render_html(&data))
}

async fn bearer_auth_middleware(
    State(auth): State<AuthState>,
    req: Request,
    next: Next,
) -> Result<Response, StatusCode> {
    let provided = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "));

    match provided {
        Some(token) if constant_time_eq(token.as_bytes(), auth.expected_token.as_bytes()) => {
            Ok(next.run(req).await)
        }
        _ => Err(StatusCode::UNAUTHORIZED),
    }
}

/// Constant-time byte slice equality check to prevent timing attacks on static Bearer tokens.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    use crate::config::Config;
    use crate::security::SecurityScanner;
    use crate::storage::Storage;

    #[test]
    fn constant_time_eq_checks_exact_match() {
        assert!(constant_time_eq(b"secret-token", b"secret-token"));
        assert!(!constant_time_eq(b"secret-token", b"secret-tokeN"));
        assert!(!constant_time_eq(b"short", b"longer"));
    }

    #[tokio::test]
    async fn streamable_http_enforces_bearer_auth_and_lists_all_seven_readonly_tools() {
        let cfg = Config::default();
        let storage = Storage::open_in_memory().unwrap();
        let scanner = SecurityScanner::new(cfg.clone(), storage.clone()).unwrap();
        let server = SentinelMcpServer::new(cfg, storage, scanner);

        let ct = CancellationToken::new();
        let router = build_http_router(server, "super-secret-bearer".to_string(), ct.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let task = tokio::spawn({
            let ct = ct.clone();
            async move {
                let _ = axum::serve(listener, router)
                    .with_graceful_shutdown(async move { ct.cancelled_owned().await })
                    .await;
            }
        });

        let client = reqwest::Client::new();
        let mcp_url = format!("http://{addr}/mcp");

        // 1. Missing Authorization header -> 401 Unauthorized
        let unauth = client
            .post(&mcp_url)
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
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        // 2. Wrong Bearer token -> 401 Unauthorized
        let bad_token = client
            .post(&mcp_url)
            .header("Authorization", "Bearer wrong-token")
            .header("Accept", "application/json, text/event-stream")
            .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "ping"}))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_token.status(), StatusCode::UNAUTHORIZED);

        // 3. Valid Bearer token -> initialize succeeds and returns MCP session header
        let init_resp = client
            .post(&mcp_url)
            .header("Authorization", "Bearer super-secret-bearer")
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

        // Send initialized notification if session_id was returned
        let mut notif = client
            .post(&mcp_url)
            .header("Authorization", "Bearer super-secret-bearer")
            .header("Accept", "application/json, text/event-stream")
            .json(&json!({
                "jsonrpc": "2.0",
                "method": "notifications/initialized"
            }));
        if let Some(ref sid) = session_id {
            notif = notif.header("mcp-session-id", sid);
        }
        let _ = notif.send().await.unwrap();

        // 4. Call tools/list and verify all 7 read-only tools are registered
        let mut list_req = client
            .post(&mcp_url)
            .header("Authorization", "Bearer super-secret-bearer")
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
        let list_resp = list_req.send().await.unwrap();
        assert_eq!(list_resp.status(), StatusCode::OK);
        let body_text = list_resp.text().await.unwrap();

        // Parse either direct JSON or the first non-empty SSE `data: {...}` event payload
        let json_payload = body_text
            .lines()
            .filter_map(|l| l.strip_prefix("data: ").map(str::trim))
            .find(|s| !s.is_empty())
            .unwrap_or(body_text.trim());
        let parsed: Value = serde_json::from_str(json_payload).unwrap_or_else(|e| {
            panic!("failed to parse MCP tools/list response '{body_text}': {e}")
        });

        let tool_names: Vec<&str> = parsed["result"]["tools"]
            .as_array()
            .expect("tools array")
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();

        for expected in [
            "get_system_health",
            "get_top_processes",
            "get_open_ports",
            "query_logs",
            "get_cve_report",
            "get_recent_alerts",
            "get_database_health",
            "get_outdated_software",
            "run_security_scan",
        ] {
            assert!(
                tool_names.contains(&expected),
                "missing expected MCP tool '{expected}', got: {tool_names:?}"
            );
        }

        ct.cancel();
        let _ = task.await;
    }
}
