use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::{
    extract::{ConnectInfo, Request, State},
    http::{header, HeaderName, HeaderValue, StatusCode},
    middleware::{self, Next},
    response::{Html, Response},
    routing::get,
    Router,
};
use chrono::Utc;
use hmac::{Hmac, Mac};
use rmcp::transport::streamable_http_server::{
    session::local::LocalSessionManager, StreamableHttpServerConfig, StreamableHttpService,
};
use sha2::Sha256;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};
use uuid::Uuid;

use crate::logs::{self, LogQuery};
use crate::mcp::SentinelMcpServer;
use crate::report::{self, ReportData};

type HmacSha256 = Hmac<Sha256>;

const AUTH_FAIL_WINDOW: Duration = Duration::from_secs(60);
const MAX_AUTH_FAILURES_PER_WINDOW: u32 = 20;
const MAX_TRACKED_CLIENT_IPS: usize = 4_096;

#[derive(Clone)]
struct AuthState {
    hmac_key: [u8; 32],
    expected_digest: [u8; 32],
    rate_limiter: Arc<Mutex<AuthRateLimiter>>,
}

impl AuthState {
    fn new(expected_token: &str) -> Self {
        // Ephemeral 32-byte random HMAC key per router instance for fixed-length constant-time verification.
        let mut hmac_key = [0u8; 32];
        hmac_key[..16].copy_from_slice(Uuid::new_v4().as_bytes());
        hmac_key[16..].copy_from_slice(Uuid::new_v4().as_bytes());

        let expected_digest = compute_token_digest(&hmac_key, expected_token.as_bytes());
        Self {
            hmac_key,
            expected_digest,
            rate_limiter: Arc::new(Mutex::new(AuthRateLimiter::default())),
        }
    }

    fn verify_token(&self, provided: &str) -> bool {
        let mut mac =
            HmacSha256::new_from_slice(&self.hmac_key).expect("HMAC accepts 32-byte keys");
        mac.update(provided.as_bytes());
        mac.verify_slice(&self.expected_digest).is_ok()
    }
}

fn compute_token_digest(key: &[u8; 32], token: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts 32-byte keys");
    mac.update(token);
    let result = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&result);
    out
}

#[derive(Default)]
struct AuthRateLimiter {
    entries: HashMap<IpAddr, (Instant, u32)>,
}

impl AuthRateLimiter {
    fn is_throttled(&mut self, ip: IpAddr, now: Instant) -> bool {
        if let Some((window_start, count)) = self.entries.get(&ip) {
            if now.duration_since(*window_start) < AUTH_FAIL_WINDOW {
                return *count >= MAX_AUTH_FAILURES_PER_WINDOW;
            }
            self.entries.remove(&ip);
        }
        false
    }

    fn record_failure(&mut self, ip: IpAddr, now: Instant) {
        if self.entries.len() >= MAX_TRACKED_CLIENT_IPS && !self.entries.contains_key(&ip) {
            self.entries
                .retain(|_, (start, _)| now.duration_since(*start) < AUTH_FAIL_WINDOW);
            if self.entries.len() >= MAX_TRACKED_CLIENT_IPS {
                // Evict oldest window if still full under distributed brute force.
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

/// Shared Axum middleware attaching strict defensive security headers to every HTTP response.
pub async fn security_headers_middleware(
    State(csp): State<HeaderValue>,
    req: Request,
    next: Next,
) -> Response {
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(HeaderName::from_static("content-security-policy"), csp);
    resp
}

/// Build the Axum router serving `/mcp` (Streamable HTTP with Bearer auth),
/// `/report` (live HTML report with Bearer auth), and `/healthz` (lightweight liveness probe).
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

    let auth_state = AuthState::new(&bearer_token);
    let csp = HeaderValue::from_str(&format!(
        "default-src 'none'; style-src 'unsafe-inline'; script-src {} {}; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
        report::csp_sha256_source(report::SHARED_UI_JS),
        report::csp_sha256_source(report::REPORT_INLINE_SCRIPT)
    ))
    .expect("valid CSP header value");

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
        .layer(middleware::from_fn_with_state(
            csp,
            security_headers_middleware,
        ))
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

async fn render_live_http_report(server: SentinelMcpServer) -> Html<String> {
    let snapshot = server.load_or_collect_snapshot().await;
    let storage = server.storage().clone();
    let log_sources = server.config().logs.clone();
    let hostname = server.config().effective_hostname();

    let (db_bundle, recent_log_errors) = tokio::join!(
        tokio::task::spawn_blocking(move || {
            let endpoints = storage.latest_endpoint_checks().unwrap_or_default();
            let databases = storage.latest_database_checks().unwrap_or_default();
            let cve_findings = storage.query_cve_findings(None, false).unwrap_or_default();
            let eol_findings = storage.query_eol_findings(false).unwrap_or_default();
            let recent_alerts = storage.recent_alerts(50).unwrap_or_default();
            (
                endpoints,
                databases,
                cve_findings,
                eol_findings,
                recent_alerts,
            )
        }),
        logs::query_logs_async(
            log_sources,
            LogQuery {
                errors_only: true,
                max_lines: Some(80),
                ..Default::default()
            },
        ),
    );

    let (endpoints, databases, cve_findings, eol_findings, recent_alerts) =
        db_bundle.unwrap_or_default();
    let recent_log_errors = recent_log_errors.unwrap_or(logs::LogQueryResult {
        lines: Vec::new(),
        skipped_sources: Vec::new(),
        total_matched: 0,
    });

    let data = ReportData {
        generated_at: Utc::now().to_rfc3339(),
        sentinel_version: env!("CARGO_PKG_VERSION").to_string(),
        hostname,
        snapshot,
        endpoints,
        databases,
        cve_findings,
        eol_findings,
        recent_alerts,
        recent_log_errors,
    };

    let html = tokio::task::spawn_blocking(move || report::render_html(&data))
        .await
        .unwrap_or_default();
    Html(html)
}

fn extract_client_ip(req: &Request) -> IpAddr {
    if let Some(ConnectInfo(addr)) = req.extensions().get::<ConnectInfo<SocketAddr>>() {
        return addr.ip();
    }
    IpAddr::V4(Ipv4Addr::LOCALHOST)
}

async fn bearer_auth_middleware(
    State(auth): State<AuthState>,
    req: Request,
    next: Next,
) -> Result<Response, StatusCode> {
    let client_ip = extract_client_ip(&req);
    let now = Instant::now();

    {
        let mut limiter = auth
            .rate_limiter
            .lock()
            .expect("auth rate limiter poisoned");
        if limiter.is_throttled(client_ip, now) {
            warn!(ip = %client_ip, "throttling repeated failed Bearer auth attempts");
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
    }

    let provided = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "));

    match provided {
        Some(token) if auth.verify_token(token) => {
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
    use serde_json::{json, Value};

    use crate::config::Config;
    use crate::security::SecurityScanner;
    use crate::storage::Storage;

    #[test]
    fn hmac_token_verifier_checks_exact_match_in_constant_time() {
        let auth = AuthState::new("secret-token");
        assert!(auth.verify_token("secret-token"));
        assert!(!auth.verify_token("secret-tokeN"));
        assert!(!auth.verify_token("short"));
        assert!(!auth.verify_token(""));
    }

    #[tokio::test]
    async fn streamable_http_throttles_repeated_failed_auth_attempts() {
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
                let _ = axum::serve(
                    listener,
                    router.into_make_service_with_connect_info::<SocketAddr>(),
                )
                .with_graceful_shutdown(async move { ct.cancelled_owned().await })
                .await;
            }
        });

        let client = reqwest::Client::new();
        let report_url = format!("http://{addr}/report");

        for _ in 0..MAX_AUTH_FAILURES_PER_WINDOW {
            let resp = client
                .get(&report_url)
                .header("Authorization", "Bearer bad-token")
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        }

        // Next attempt within window must return 429 Too Many Requests
        let throttled = client
            .get(&report_url)
            .header("Authorization", "Bearer bad-token")
            .send()
            .await
            .unwrap();
        assert_eq!(throttled.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            throttled
                .headers()
                .get(header::X_CONTENT_TYPE_OPTIONS)
                .unwrap(),
            "nosniff"
        );
        assert_eq!(
            throttled.headers().get(header::X_FRAME_OPTIONS).unwrap(),
            "DENY"
        );
        assert_eq!(
            throttled.headers().get(header::REFERRER_POLICY).unwrap(),
            "no-referrer"
        );
        assert_eq!(
            throttled.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-store"
        );
        let csp = throttled
            .headers()
            .get("content-security-policy")
            .unwrap()
            .to_str()
            .unwrap();
        assert!(csp.contains("script-src 'sha256-"));
        assert!(!csp.contains("script-src 'unsafe-inline'"));

        ct.cancel();
        let _ = task.await;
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
                let _ = axum::serve(
                    listener,
                    router.into_make_service_with_connect_info::<SocketAddr>(),
                )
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

        // 4. Call tools/list and verify all 9 read-only tools are registered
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
