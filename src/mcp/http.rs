use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use aws_lc_rs::hmac;
use axum::{
    extract::{ConnectInfo, Request, State},
    http::{header, HeaderName, HeaderValue, StatusCode},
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
use tracing::{info, warn};
use uuid::Uuid;

use crate::logs::{self, LogQuery};
use crate::mcp::oauth::{self, OAuthState};
use crate::mcp::SentinelMcpServer;
use crate::report::{self, ReportData};

const AUTH_FAIL_WINDOW: Duration = Duration::from_secs(60);
const MAX_AUTH_FAILURES_PER_WINDOW: u32 = 20;
const MAX_TRACKED_CLIENT_IPS: usize = 4_096;

#[derive(Clone)]
struct AuthState {
    hmac_key: [u8; 32],
    expected_digest: [u8; 32],
    oauth: Option<OAuthState>,
    rate_limiter: Arc<Mutex<AuthRateLimiter>>,
}

impl AuthState {
    fn new(expected_token: &str, oauth: Option<OAuthState>) -> Self {
        // Ephemeral 32-byte random HMAC key per router instance for fixed-length constant-time verification.
        let mut hmac_key = [0u8; 32];
        hmac_key[..16].copy_from_slice(Uuid::new_v4().as_bytes());
        hmac_key[16..].copy_from_slice(Uuid::new_v4().as_bytes());

        let expected_digest = compute_token_digest(&hmac_key, expected_token.as_bytes());
        Self {
            hmac_key,
            expected_digest,
            oauth,
            rate_limiter: Arc::new(Mutex::new(AuthRateLimiter::default())),
        }
    }

    fn verify_token(&self, provided: &str) -> bool {
        let key = hmac::Key::new(hmac::HMAC_SHA256, &self.hmac_key);
        hmac::verify(&key, provided.as_bytes(), &self.expected_digest).is_ok()
    }

    async fn verify_token_async(&self, provided: &str) -> bool {
        if self.verify_token(provided) {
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

fn compute_token_digest(key: &[u8; 32], token: &[u8]) -> [u8; 32] {
    let hmac_key = hmac::Key::new(hmac::HMAC_SHA256, key);
    let tag = hmac::sign(&hmac_key, token);
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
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
    let csp_name = HeaderName::from_static("content-security-policy");
    if !headers.contains_key(&csp_name) {
        headers.insert(csp_name, csp);
    }
    resp
}

/// Build the Axum router serving `/mcp` (Streamable HTTP with Bearer auth),
/// `/report` (live HTML report with Bearer auth), and `/healthz` (lightweight liveness probe).
pub fn build_http_router(
    server: SentinelMcpServer,
    bearer_token: String,
    ct: CancellationToken,
) -> Router {
    build_http_router_with_oauth(server, bearer_token, Vec::new(), None, ct)
}

/// Build the Axum router with optional standard OAuth 2.1 + PKCE + DCR support for `/mcp`.
pub fn build_http_router_with_oauth(
    server: SentinelMcpServer,
    bearer_token: String,
    allowed_hosts: Vec<String>,
    oauth_state: Option<OAuthState>,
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
    let report_server = server.clone();
    let mcp_service: StreamableHttpService<SentinelMcpServer, LocalSessionManager> =
        StreamableHttpService::new(
            move || Ok(server.clone()),
            Arc::new(LocalSessionManager::default()),
            http_config,
        );

    let mcp_auth = AuthState::new(&bearer_token, oauth_state.clone());
    let report_auth = AuthState::new(&bearer_token, None);
    let csp = HeaderValue::from_str(&format!(
        "default-src 'none'; style-src 'unsafe-inline'; script-src {} {}; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
        report::csp_sha256_source(report::SHARED_UI_JS),
        report::csp_sha256_source(report::REPORT_INLINE_SCRIPT)
    ))
    .expect("valid CSP header value");

    let protected_mcp =
        Router::new()
            .route_service("/mcp", mcp_service)
            .layer(middleware::from_fn_with_state(
                mcp_auth,
                bearer_auth_middleware,
            ));

    let protected_report = Router::new()
        .route(
            "/report",
            get(move || render_live_http_report(report_server.clone())),
        )
        .layer(middleware::from_fn_with_state(
            report_auth,
            bearer_auth_middleware,
        ));

    let mut router = Router::new()
        .route("/healthz", get(|| async { StatusCode::OK }))
        .merge(protected_mcp)
        .merge(protected_report);
    if let Some(oauth_st) = oauth_state {
        router = router.merge(oauth::build_oauth_router(oauth_st));
    }
    router.layer(middleware::from_fn_with_state(
        csp,
        security_headers_middleware,
    ))
}

/// Start the Streamable HTTP MCP server bound to `bind_address` until `ct` is cancelled.
pub async fn serve_http(
    server: SentinelMcpServer,
    bind_address: &str,
    bearer_token: String,
    mut allowed_hosts: Vec<String>,
    oauth_state: Option<OAuthState>,
    ct: CancellationToken,
) -> anyhow::Result<()> {
    let addr: SocketAddr = bind_address.parse()?;
    let bind_ip = addr.ip().to_string();
    if !addr.ip().is_unspecified() && !allowed_hosts.iter().any(|h| h == &bind_ip) {
        allowed_hosts.push(bind_ip);
    }
    let oauth_enabled = oauth_state.is_some();
    let router =
        build_http_router_with_oauth(server, bearer_token, allowed_hosts, oauth_state, ct.clone());

    let listener = tokio::net::TcpListener::bind(addr).await?;
    info!(bind = %addr, path = "/mcp", oauth = oauth_enabled, "starting MCP Streamable HTTP server");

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
    mut req: Request,
    next: Next,
) -> Response {
    use axum::http::Method;
    use axum::response::IntoResponse;

    if req.method() == Method::OPTIONS && auth.oauth.is_some() {
        return oauth::cors_preflight_response();
    }

    let client_ip = extract_client_ip(&req);
    let now = Instant::now();

    {
        let mut limiter = auth
            .rate_limiter
            .lock()
            .expect("auth rate limiter poisoned");
        if limiter.is_throttled(client_ip, now) {
            warn!(ip = %client_ip, "throttling repeated failed Bearer auth attempts");
            return StatusCode::TOO_MANY_REQUESTS.into_response();
        }
    }

    let provided = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "));

    let authed = match provided {
        Some(token) => auth.verify_token_async(token).await,
        None => false,
    };

    if authed {
        if let Ok(mut limiter) = auth.rate_limiter.lock() {
            limiter.clear(client_ip);
        }
        if req.uri().path() == "/mcp" && req.method() == Method::POST {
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
        if auth.oauth.is_some() {
            oauth::attach_cors_headers(&mut resp);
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
            oauth::attach_cors_headers(&mut resp);
        }
        resp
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
        let auth = AuthState::new("secret-token", None);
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
