use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use aws_lc_rs::{digest, hmac, rand as aws_rand};
use axum::{
    body::Bytes,
    extract::{ConnectInfo, DefaultBodyLimit, State},
    http::{header, HeaderName, HeaderValue, StatusCode, Uri},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tracing::warn;
use uuid::Uuid;

use crate::config::OAuthConfig;
use crate::report::escape_html;
use crate::storage::Storage;

const MAX_OAUTH_BODY_BYTES: usize = 16 * 1024;
const AUTH_CODE_TTL_SECS: i64 = 60;
const CSRF_TTL_SECS: i64 = 600;
const MAX_PENDING_ENTRIES: usize = 512;
const RATE_WINDOW: Duration = Duration::from_secs(60);
const MAX_FAILURES_PER_WINDOW: u32 = 10;
const MAX_REGISTRATIONS_PER_WINDOW: u32 = 20;
const DEFAULT_SCOPE: &str = "mcp:read";

#[derive(Clone)]
struct PendingCsrf {
    client_id: String,
    client_name: String,
    redirect_uri: String,
    code_challenge: String,
    state: Option<String>,
    scope: String,
    expires_at: i64,
}

#[derive(Clone)]
struct PendingAuthCode {
    client_id: String,
    redirect_uri: String,
    code_challenge: String,
    scope: String,
    expires_at: i64,
}

#[derive(Default)]
struct WindowLimiter {
    entries: HashMap<IpAddr, (Instant, u32)>,
}

impl WindowLimiter {
    fn check_and_increment(&mut self, ip: IpAddr, now: Instant, max: u32) -> bool {
        if self.entries.len() >= 2048 && !self.entries.contains_key(&ip) {
            self.entries
                .retain(|_, (start, _)| now.duration_since(*start) < RATE_WINDOW);
        }
        let entry = self.entries.entry(ip).or_insert((now, 0));
        if now.duration_since(entry.0) >= RATE_WINDOW {
            *entry = (now, 1);
            true
        } else if entry.1 >= max {
            false
        } else {
            entry.1 = entry.1.saturating_add(1);
            true
        }
    }

    fn is_throttled(&mut self, ip: IpAddr, now: Instant, max: u32) -> bool {
        if let Some((start, count)) = self.entries.get(&ip) {
            if now.duration_since(*start) < RATE_WINDOW {
                return *count >= max;
            }
            self.entries.remove(&ip);
        }
        false
    }

    fn record(&mut self, ip: IpAddr, now: Instant) {
        let _ = self.check_and_increment(ip, now, u32::MAX);
    }

    fn clear(&mut self, ip: IpAddr) {
        self.entries.remove(&ip);
    }
}

/// Shared OAuth 2.1 Authorization Server state for both Fleet Hub and standalone MCP HTTP servers.
#[derive(Clone)]
pub struct OAuthState {
    storage: Storage,
    issuer_url: String,
    resource_url: String,
    server_label: String,
    hmac_key: [u8; 32],
    expected_secret_digest: [u8; 32],
    access_ttl_secs: i64,
    refresh_ttl_secs: i64,
    pending_csrf: Arc<Mutex<HashMap<String, PendingCsrf>>>,
    pending_codes: Arc<Mutex<HashMap<String, PendingAuthCode>>>,
    auth_limiter: Arc<Mutex<WindowLimiter>>,
    reg_limiter: Arc<Mutex<WindowLimiter>>,
}

impl OAuthState {
    /// Construct an `OAuthState` if `cfg.enabled` is true and required fields are valid.
    pub fn from_config(
        storage: Storage,
        cfg: &OAuthConfig,
        server_label: impl Into<String>,
    ) -> Option<Self> {
        if !cfg.enabled {
            return None;
        }
        let issuer = cfg
            .issuer_url
            .as_deref()?
            .trim()
            .trim_end_matches('/')
            .to_string();
        let secret = cfg.authorize_secret.as_deref()?.trim();
        if issuer.is_empty() || secret.len() < 8 {
            return None;
        }

        let mut hmac_key = [0u8; 32];
        if aws_rand::fill(&mut hmac_key).is_err() {
            hmac_key[..16].copy_from_slice(Uuid::new_v4().as_bytes());
            hmac_key[16..].copy_from_slice(Uuid::new_v4().as_bytes());
        }
        let key = hmac::Key::new(hmac::HMAC_SHA256, &hmac_key);
        let tag = hmac::sign(&key, secret.as_bytes());
        let mut expected_secret_digest = [0u8; 32];
        expected_secret_digest.copy_from_slice(tag.as_ref());

        let resource_url = format!("{issuer}/mcp");
        Some(Self {
            storage,
            issuer_url: issuer,
            resource_url,
            server_label: server_label.into(),
            hmac_key,
            expected_secret_digest,
            access_ttl_secs: cfg.access_token_ttl_secs.clamp(60, 86_400) as i64,
            refresh_ttl_secs: cfg.refresh_token_ttl_secs.max(300) as i64,
            pending_csrf: Arc::new(Mutex::new(HashMap::new())),
            pending_codes: Arc::new(Mutex::new(HashMap::new())),
            auth_limiter: Arc::new(Mutex::new(WindowLimiter::default())),
            reg_limiter: Arc::new(Mutex::new(WindowLimiter::default())),
        })
    }

    /// Return the RFC 9728 `WWW-Authenticate` header value for 401 responses on `/mcp`.
    pub fn www_authenticate_header(&self) -> HeaderValue {
        let val = format!(
            "Bearer resource_metadata=\"{}/.well-known/oauth-protected-resource\"",
            self.issuer_url
        );
        HeaderValue::from_str(&val).unwrap_or_else(|_| HeaderValue::from_static("Bearer"))
    }

    /// Extract the authority/hostname from `issuer_url` so `rmcp`'s DNS rebinding protection
    /// (`StreamableHttpServerConfig::allowed_hosts`) permits requests to the public MCP hostname.
    pub fn issuer_host(&self) -> Option<String> {
        let rest = self
            .issuer_url
            .strip_prefix("https://")
            .or_else(|| self.issuer_url.strip_prefix("http://"))?;
        let authority = rest.split('/').next()?.trim();
        if authority.is_empty() {
            return None;
        }
        // Strip port when present so both `host` and `host:443` match rmcp's portless host check.
        let host = if authority.starts_with('[') {
            authority
                .split(']')
                .next()
                .map(|s| format!("{s}]"))
                .unwrap_or_else(|| authority.to_string())
        } else {
            authority.split(':').next().unwrap_or(authority).to_string()
        };
        if host.is_empty() {
            None
        } else {
            Some(host)
        }
    }

    /// Verify a presented OAuth 2.1 Bearer access token against SQLite `oauth_tokens`.
    pub fn verify_access_token(&self, token: &str) -> bool {
        if !token.starts_with("sm_at_") || token.len() < 32 || token.len() > 160 {
            return false;
        }
        let hash = sha256_hex(token.as_bytes());
        let now = Utc::now().timestamp();
        self.storage
            .verify_oauth_access_token(&hash, now)
            .unwrap_or(false)
    }

    fn verify_authorize_secret(&self, candidate: &str) -> bool {
        let key = hmac::Key::new(hmac::HMAC_SHA256, &self.hmac_key);
        hmac::verify(&key, candidate.as_bytes(), &self.expected_secret_digest).is_ok()
    }
}

/// Build the Axum router providing RFC 9728, RFC 8414, RFC 7591, and OAuth 2.1 endpoints.
pub fn build_oauth_router(state: OAuthState) -> Router {
    Router::new()
        .route(
            "/.well-known/oauth-protected-resource",
            get(handle_protected_resource_metadata).options(handle_cors_preflight),
        )
        .route(
            "/.well-known/oauth-protected-resource/mcp",
            get(handle_protected_resource_metadata).options(handle_cors_preflight),
        )
        .route(
            "/.well-known/oauth-authorization-server",
            get(handle_auth_server_metadata).options(handle_cors_preflight),
        )
        .route(
            "/oauth/register",
            post(handle_register).options(handle_cors_preflight),
        )
        .route(
            "/oauth/authorize",
            get(handle_authorize_get).post(handle_authorize_post),
        )
        .route(
            "/oauth/token",
            post(handle_token).options(handle_cors_preflight),
        )
        .layer(DefaultBodyLimit::max(MAX_OAUTH_BODY_BYTES))
        .with_state(state)
}

pub fn cors_preflight_response() -> Response {
    let mut resp = StatusCode::NO_CONTENT.into_response();
    attach_cors_headers(&mut resp);
    resp
}

async fn handle_cors_preflight() -> Response {
    cors_preflight_response()
}

pub fn attach_cors_headers(resp: &mut Response) {
    let h = resp.headers_mut();
    h.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    h.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, POST, DELETE, OPTIONS"),
    );
    h.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static("Authorization, Content-Type, Accept, Mcp-Session-Id"),
    );
    h.insert(
        header::ACCESS_CONTROL_EXPOSE_HEADERS,
        HeaderValue::from_static("Mcp-Session-Id, WWW-Authenticate"),
    );
}

async fn handle_protected_resource_metadata(State(state): State<OAuthState>) -> Response {
    let mut resp = Json(json!({
        "resource": state.resource_url,
        "authorization_servers": [state.issuer_url],
        "bearer_methods_supported": ["header"],
        "scopes_supported": [DEFAULT_SCOPE],
    }))
    .into_response();
    attach_cors_headers(&mut resp);
    resp
}

async fn handle_auth_server_metadata(State(state): State<OAuthState>) -> Response {
    let mut resp = Json(json!({
        "issuer": state.issuer_url,
        "authorization_endpoint": format!("{}/oauth/authorize", state.issuer_url),
        "token_endpoint": format!("{}/oauth/token", state.issuer_url),
        "registration_endpoint": format!("{}/oauth/register", state.issuer_url),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "token_endpoint_auth_methods_supported": ["none"],
        "code_challenge_methods_supported": ["S256"],
        "scopes_supported": [DEFAULT_SCOPE],
    }))
    .into_response();
    attach_cors_headers(&mut resp);
    resp
}

#[derive(Deserialize)]
struct RegisterRequest {
    #[serde(default)]
    client_name: Option<String>,
    #[serde(default)]
    redirect_uris: Vec<String>,
}

#[derive(Serialize)]
struct RegisterResponse {
    client_id: String,
    client_name: String,
    redirect_uris: Vec<String>,
    grant_types: Vec<&'static str>,
    response_types: Vec<&'static str>,
    token_endpoint_auth_method: &'static str,
    client_id_issued_at: i64,
}

async fn handle_register(
    State(state): State<OAuthState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Json(req): Json<RegisterRequest>,
) -> Response {
    let ip = addr.ip();
    let allowed = state
        .reg_limiter
        .lock()
        .map(|mut l| l.check_and_increment(ip, Instant::now(), MAX_REGISTRATIONS_PER_WINDOW))
        .unwrap_or(false);
    if !allowed {
        return oauth_json_error(
            StatusCode::TOO_MANY_REQUESTS,
            "temporarily_unavailable",
            "Too many client registrations; try again later.",
        );
    }

    if req.redirect_uris.is_empty() || req.redirect_uris.len() > 8 {
        return oauth_json_error(
            StatusCode::BAD_REQUEST,
            "invalid_redirect_uri",
            "redirect_uris must contain between 1 and 8 valid URIs.",
        );
    }
    for uri in &req.redirect_uris {
        if !is_valid_redirect_uri(uri) {
            return oauth_json_error(
                StatusCode::BAD_REQUEST,
                "invalid_redirect_uri",
                "Each redirect_uri must use https:// or loopback http://127.0.0.1 / http://localhost without fragments.",
            );
        }
    }

    let client_name: String = req
        .client_name
        .unwrap_or_else(|| "MCP Client".to_string())
        .chars()
        .filter(|c| !c.is_control())
        .take(80)
        .collect::<String>()
        .trim()
        .to_string();
    let client_name = if client_name.is_empty() {
        "MCP Client".to_string()
    } else {
        client_name
    };

    let client_id = format!("sm_{}", Uuid::new_v4().simple());
    let now = Utc::now().timestamp();
    let storage = state.storage.clone();
    let cid_bg = client_id.clone();
    let cname_bg = client_name.clone();
    let uris_bg = req.redirect_uris.clone();

    let saved = tokio::task::spawn_blocking(move || {
        storage.insert_oauth_client(&cid_bg, &cname_bg, &uris_bg, now)
    })
    .await
    .ok()
    .and_then(Result::ok);

    if saved.is_none() {
        return oauth_json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "Failed to persist OAuth client registration.",
        );
    }

    let mut resp = (
        StatusCode::CREATED,
        Json(RegisterResponse {
            client_id,
            client_name,
            redirect_uris: req.redirect_uris,
            grant_types: vec!["authorization_code", "refresh_token"],
            response_types: vec!["code"],
            token_endpoint_auth_method: "none",
            client_id_issued_at: now,
        }),
    )
        .into_response();
    attach_cors_headers(&mut resp);
    resp
}

async fn handle_authorize_get(State(state): State<OAuthState>, uri: Uri) -> Response {
    let params = parse_urlencoded(uri.query().unwrap_or(""));
    let response_type = params
        .get("response_type")
        .map(String::as_str)
        .unwrap_or("");
    let client_id = params.get("client_id").map(String::as_str).unwrap_or("");
    let redirect_uri = params.get("redirect_uri").map(String::as_str).unwrap_or("");
    let code_challenge = params
        .get("code_challenge")
        .map(String::as_str)
        .unwrap_or("");
    let code_challenge_method = params
        .get("code_challenge_method")
        .map(String::as_str)
        .unwrap_or("");
    let req_state = params.get("state").cloned().filter(|s| s.len() <= 8192);
    let _scope = params
        .get("scope")
        .map(String::as_str)
        .unwrap_or(DEFAULT_SCOPE);

    if response_type != "code" {
        return render_authorize_error("Unsupported response_type (expected 'code').");
    }
    if client_id.is_empty() || redirect_uri.is_empty() {
        return render_authorize_error("Missing required client_id or redirect_uri.");
    }
    if code_challenge_method != "S256" || !is_valid_pkce_token(code_challenge) {
        return render_authorize_error(
            "OAuth 2.1 requires PKCE with code_challenge_method=S256 and a valid code_challenge.",
        );
    }

    let storage = state.storage.clone();
    let cid_bg = client_id.to_string();
    let client = tokio::task::spawn_blocking(move || storage.get_oauth_client(&cid_bg))
        .await
        .ok()
        .and_then(Result::ok)
        .flatten();

    let Some((client_name, registered_uris)) = client else {
        return render_authorize_error("Unknown client_id. Please register via /oauth/register.");
    };

    if !registered_uris.iter().any(|u| u == redirect_uri) {
        return render_authorize_error("redirect_uri does not match the registered client.");
    }

    let csrf_token = issue_csrf(
        &state,
        PendingCsrf {
            client_id: client_id.to_string(),
            client_name: client_name.clone(),
            redirect_uri: redirect_uri.to_string(),
            code_challenge: code_challenge.to_string(),
            state: req_state,
            scope: DEFAULT_SCOPE.to_string(),
            expires_at: Utc::now().timestamp() + CSRF_TTL_SECS,
        },
    );

    render_consent_page(
        &state.server_label,
        &client_name,
        redirect_uri,
        &csrf_token,
        None,
    )
}

async fn handle_authorize_post(
    State(state): State<OAuthState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    body: Bytes,
) -> Response {
    let ip = addr.ip();
    let raw = String::from_utf8_lossy(&body);
    let form = parse_urlencoded(&raw);
    let csrf_token = form.get("csrf_token").map(String::as_str).unwrap_or("");
    let action = form.get("action").map(String::as_str).unwrap_or("approve");
    let secret = form.get("secret").map(String::as_str).unwrap_or("");

    let now = Utc::now().timestamp();
    let pending = state
        .pending_csrf
        .lock()
        .ok()
        .and_then(|mut map| map.remove(csrf_token));

    let Some(pending) = pending.filter(|p| p.expires_at >= now) else {
        return render_authorize_error(
            "Authorization session expired or already used. Please restart login from your MCP client.",
        );
    };

    if action == "deny" {
        let mut loc = append_query_param(&pending.redirect_uri, "error", "access_denied");
        if let Some(ref st) = pending.state {
            loc = append_query_param(&loc, "state", st);
        }
        return redirect_302(&loc);
    }

    let throttled = state
        .auth_limiter
        .lock()
        .map(|mut l| l.is_throttled(ip, Instant::now(), MAX_FAILURES_PER_WINDOW))
        .unwrap_or(false);
    if throttled {
        let fresh_csrf = issue_csrf(
            &state,
            PendingCsrf {
                expires_at: now + CSRF_TTL_SECS,
                ..pending.clone()
            },
        );
        return render_consent_page(
            &state.server_label,
            &pending.client_name,
            &pending.redirect_uri,
            &fresh_csrf,
            Some("Too many failed attempts. Please wait a minute and try again."),
        );
    }

    if !state.verify_authorize_secret(secret) {
        if let Ok(mut l) = state.auth_limiter.lock() {
            l.record(ip, Instant::now());
        }
        warn!(client_id = %pending.client_id, "OAuth 2.1 authorization rejected due to invalid passphrase");
        let fresh_csrf = issue_csrf(
            &state,
            PendingCsrf {
                expires_at: now + CSRF_TTL_SECS,
                ..pending.clone()
            },
        );
        return render_consent_page(
            &state.server_label,
            &pending.client_name,
            &pending.redirect_uri,
            &fresh_csrf,
            Some("Invalid authorization passphrase. Please try again."),
        );
    }

    if let Ok(mut l) = state.auth_limiter.lock() {
        l.clear(ip);
    }

    let code = random_token("sm_code_");
    if let Ok(mut codes) = state.pending_codes.lock() {
        if codes.len() >= MAX_PENDING_ENTRIES {
            codes.retain(|_, v| v.expires_at >= now);
            if codes.len() >= MAX_PENDING_ENTRIES {
                if let Some(oldest) = codes
                    .iter()
                    .min_by_key(|(_, v)| v.expires_at)
                    .map(|(k, _)| k.clone())
                {
                    codes.remove(&oldest);
                }
            }
        }
        codes.insert(
            code.clone(),
            PendingAuthCode {
                client_id: pending.client_id,
                redirect_uri: pending.redirect_uri.clone(),
                code_challenge: pending.code_challenge,
                scope: pending.scope,
                expires_at: now + AUTH_CODE_TTL_SECS,
            },
        );
    }

    let mut loc = append_query_param(&pending.redirect_uri, "code", &code);
    if let Some(ref st) = pending.state {
        loc = append_query_param(&loc, "state", st);
    }
    redirect_302(&loc)
}

async fn handle_token(State(state): State<OAuthState>, body: Bytes) -> Response {
    let raw = String::from_utf8_lossy(&body);
    let params = if raw.trim_start().starts_with('{') {
        serde_json::from_str::<HashMap<String, String>>(&raw).unwrap_or_default()
    } else {
        parse_urlencoded(&raw)
    };

    let grant_type = params.get("grant_type").map(String::as_str).unwrap_or("");
    let now = Utc::now().timestamp();

    let (client_id, scope) = match grant_type {
        "authorization_code" => {
            let code = params.get("code").map(String::as_str).unwrap_or("");
            let redirect_uri = params.get("redirect_uri").map(String::as_str).unwrap_or("");
            let client_id = params.get("client_id").map(String::as_str).unwrap_or("");
            let code_verifier = params
                .get("code_verifier")
                .map(String::as_str)
                .unwrap_or("");

            if code.is_empty() || !is_valid_pkce_token(code_verifier) {
                return oauth_json_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "Missing authorization code or invalid PKCE code_verifier.",
                );
            }

            let pending = state
                .pending_codes
                .lock()
                .ok()
                .and_then(|mut map| map.remove(code));

            let Some(pending) = pending.filter(|p| p.expires_at >= now) else {
                return oauth_json_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "Authorization code is invalid or expired.",
                );
            };

            if pending.client_id != client_id || pending.redirect_uri != redirect_uri {
                return oauth_json_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "client_id or redirect_uri mismatch.",
                );
            }

            let computed_challenge = pkce_s256_challenge(code_verifier);
            if !constant_time_eq(
                computed_challenge.as_bytes(),
                pending.code_challenge.as_bytes(),
            ) {
                return oauth_json_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "PKCE code_verifier does not match code_challenge.",
                );
            }

            (pending.client_id, pending.scope)
        }
        "refresh_token" => {
            let refresh_token = params
                .get("refresh_token")
                .map(String::as_str)
                .unwrap_or("");
            let req_client_id = params.get("client_id").map(String::as_str).unwrap_or("");
            if !refresh_token.starts_with("sm_rt_") {
                return oauth_json_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "Invalid refresh_token.",
                );
            }
            let rt_hash = sha256_hex(refresh_token.as_bytes());
            let storage = state.storage.clone();
            let consumed = tokio::task::spawn_blocking(move || {
                storage.consume_oauth_refresh_token(&rt_hash, now)
            })
            .await
            .ok()
            .and_then(Result::ok)
            .flatten();

            let Some((cid, scope)) = consumed else {
                return oauth_json_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "Refresh token is invalid, expired, or already rotated.",
                );
            };
            if !req_client_id.is_empty() && req_client_id != cid {
                return oauth_json_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "client_id mismatch for refresh_token.",
                );
            }
            (cid, scope)
        }
        _ => {
            return oauth_json_error(
                StatusCode::BAD_REQUEST,
                "unsupported_grant_type",
                "Supported grant_type values are authorization_code and refresh_token.",
            );
        }
    };

    let access_token = random_token("sm_at_");
    let refresh_token = random_token("sm_rt_");
    let at_hash = sha256_hex(access_token.as_bytes());
    let rt_hash = sha256_hex(refresh_token.as_bytes());
    let at_exp = now + state.access_ttl_secs;
    let rt_exp = now + state.refresh_ttl_secs;

    let storage = state.storage.clone();
    let cid_bg = client_id.clone();
    let scope_bg = scope.clone();
    let persisted = tokio::task::spawn_blocking(move || {
        storage.insert_oauth_token(&at_hash, "access", &cid_bg, &scope_bg, at_exp, now)?;
        storage.insert_oauth_token(&rt_hash, "refresh", &cid_bg, &scope_bg, rt_exp, now)?;
        Ok::<(), crate::storage::StorageError>(())
    })
    .await
    .ok()
    .and_then(Result::ok);

    if persisted.is_none() {
        return oauth_json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "Failed to persist OAuth tokens.",
        );
    }

    let mut resp = Json(json!({
        "access_token": access_token,
        "token_type": "Bearer",
        "expires_in": state.access_ttl_secs,
        "refresh_token": refresh_token,
        "scope": scope,
    }))
    .into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    attach_cors_headers(&mut resp);
    resp
}

fn issue_csrf(state: &OAuthState, pending: PendingCsrf) -> String {
    let token = random_token("csrf_");
    let now = Utc::now().timestamp();
    if let Ok(mut map) = state.pending_csrf.lock() {
        if map.len() >= MAX_PENDING_ENTRIES {
            map.retain(|_, v| v.expires_at >= now);
            if map.len() >= MAX_PENDING_ENTRIES {
                if let Some(oldest) = map
                    .iter()
                    .min_by_key(|(_, v)| v.expires_at)
                    .map(|(k, _)| k.clone())
                {
                    map.remove(&oldest);
                }
            }
        }
        map.insert(token.clone(), pending);
    }
    token
}

fn render_consent_page(
    server_label: &str,
    client_name: &str,
    redirect_uri: &str,
    csrf_token: &str,
    error_msg: Option<&str>,
) -> Response {
    let err_html = match error_msg {
        Some(e) => format!("<div class=\"err\" role=\"alert\">{}</div>", escape_html(e)),
        None => String::new(),
    };
    let html = format!(
        r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>Authorize MCP Access | Sentinel-Monitor</title>
<style>
:root {{
  color-scheme: light dark;
  --bg: light-dark(#f8fafc, #090c12);
  --surface: light-dark(#ffffff, #11161f);
  --border: light-dark(#e2e8f0, #222b3a);
  --text: light-dark(#0f172a, #e6edf3);
  --muted: light-dark(#475569, #8b98ab);
  --accent: light-dark(#0369a1, #38bdf8);
  --err-bg: light-dark(#fef2f2, rgba(239,68,68,0.16));
  --err-fg: light-dark(#b91c1c, #fca5a5);
  font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
}}
* {{ box-sizing: border-box; }}
body {{ margin: 0; min-block-size: 100vh; display: grid; place-items: center; background: var(--bg); color: var(--text); padding: 1rem; }}
.card {{ inline-size: min(420px, 100%); background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 1.5rem; box-shadow: 0 12px 32px rgba(0,0,0,0.18); }}
h1 {{ margin: 0 0 0.35rem; font-size: 1.18rem; }}
p {{ margin: 0 0 0.9rem; font-size: 0.88rem; color: var(--muted); line-height: 1.45; }}
.scope {{ padding: 0.65rem 0.8rem; border-radius: 8px; border: 1px solid var(--border); font-size: 0.84rem; margin-bottom: 1rem; }}
.scope strong {{ display: block; margin-bottom: 0.2rem; color: var(--text); }}
.err {{ padding: 0.6rem 0.75rem; border-radius: 8px; background: var(--err-bg); color: var(--err-fg); font-size: 0.84rem; font-weight: 600; margin-bottom: 0.9rem; }}
label {{ display: block; font-size: 0.82rem; font-weight: 600; margin-bottom: 0.35rem; }}
input[type="password"] {{ inline-size: 100%; padding: 0.55rem 0.75rem; border: 1px solid var(--border); border-radius: 8px; background: var(--bg); color: var(--text); font-size: 0.92rem; margin-bottom: 1rem; }}
.actions {{ display: flex; gap: 0.6rem; }}
button {{ flex: 1; padding: 0.55rem 0.9rem; border-radius: 8px; font-size: 0.88rem; font-weight: 600; cursor: pointer; border: 1px solid var(--border); }}
.btn-primary {{ background: var(--accent); color: light-dark(#ffffff, #090c12); border-color: transparent; }}
.btn-secondary {{ background: transparent; color: var(--text); border-color: light-dark(#64748b, #6b7280); }}
.hint {{ font-size: 0.76rem; color: var(--muted); margin: -0.65rem 0 0.9rem; }}
</style>
</head>
<body>
<main class="card">
  <h1>Authorize MCP Access</h1>
  <p><strong>{client}</strong> is requesting read-only MCP access to <strong>{server}</strong>.</p>
  <div class="scope">
    <strong>Granted scope: mcp:read</strong>
    Read-only server metrics, CVE/KEV advisories, EOL lifecycle, and logs. No write, exec, or shell permissions.
    <div style="margin-top:0.4rem;font-size:0.76rem;color:var(--muted);word-break:break-all;">Callback: <code>{callback}</code></div>
  </div>
  {err_html}
  <form method="post" action="/oauth/authorize">
    <input type="hidden" name="csrf_token" value="{csrf}">
    <label for="secret">Authorization passphrase</label>
    <input id="secret" name="secret" type="password" autocomplete="current-password" autofocus required>
    <div class="hint">Set via <code>authorize_secret</code> in <code>hub.toml</code> or <code>config.toml</code>.</div>
    <div class="actions">
      <button type="submit" name="action" value="deny" class="btn-secondary" formnovalidate>Deny</button>
      <button type="submit" name="action" value="approve" class="btn-primary">Approve Access</button>
    </div>
  </form>
</main>
</body>
</html>"##,
        client = escape_html(client_name),
        server = escape_html(server_label),
        callback = escape_html(redirect_uri),
        err_html = err_html,
        csrf = escape_html(csrf_token),
    );
    let mut resp = Html(html).into_response();
    // Omit `form-action` on the OAuth consent page because browsers enforce `form-action`
    // across cross-origin 302 redirects after form submission (blocking the OAuth callback).
    resp.headers_mut().insert(
        HeaderName::from_static("content-security-policy"),
        HeaderValue::from_static(
            "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'",
        ),
    );
    resp
}

fn render_authorize_error(msg: &str) -> Response {
    let html = format!(
        r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>Authorization Error | Sentinel-Monitor</title>
<style>
:root {{ color-scheme: light dark; --bg: light-dark(#f8fafc, #090c12); --surface: light-dark(#ffffff, #11161f); --border: light-dark(#e2e8f0, #222b3a); --text: light-dark(#0f172a, #e6edf3); --muted: light-dark(#475569, #8b98ab); font-family: system-ui, -apple-system, sans-serif; }}
body {{ margin: 0; min-block-size: 100vh; display: grid; place-items: center; background: var(--bg); color: var(--text); padding: 1rem; }}
.card {{ inline-size: min(440px, 100%); background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 1.5rem; }}
h1 {{ margin: 0 0 0.5rem; font-size: 1.15rem; }}
p {{ margin: 0 0 0.75rem; font-size: 0.88rem; color: var(--muted); line-height: 1.45; }}
</style>
</head>
<body>
<main class="card">
<h1>OAuth 2.1 Authorization Error</h1>
<p>{}</p>
<p>Close this tab and restart the connection from your MCP client.</p>
</main>
</body></html>"##,
        escape_html(msg)
    );
    (StatusCode::BAD_REQUEST, Html(html)).into_response()
}

fn redirect_302(location: &str) -> Response {
    let mut resp = StatusCode::FOUND.into_response();
    if let Ok(val) = HeaderValue::from_str(location) {
        resp.headers_mut().insert(header::LOCATION, val);
    }
    resp
}

fn oauth_json_error(status: StatusCode, code: &str, desc: &str) -> Response {
    let mut resp = (
        status,
        Json(json!({
            "error": code,
            "error_description": desc,
        })),
    )
        .into_response();
    attach_cors_headers(&mut resp);
    resp
}

fn is_valid_redirect_uri(uri: &str) -> bool {
    if uri.is_empty()
        || uri.len() > 2048
        || uri.contains('#')
        || uri.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return false;
    }
    let (is_https, rest) = if let Some(r) = uri.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = uri.strip_prefix("http://") {
        (false, r)
    } else {
        return false;
    };
    let authority = rest.split(['/', '?']).next().unwrap_or("");
    // Reject empty authority, userinfo (`user@host`), or backslashes that confuse URL parsers.
    if authority.is_empty() || authority.contains('@') || authority.contains('\\') {
        return false;
    }
    if is_https {
        return !authority.starts_with('.') && !authority.starts_with(':');
    }
    // Non-HTTPS redirect URIs are strictly limited to loopback hosts (RFC 8252 / OAuth 2.1).
    let (host, port_opt) = if let Some(ipv6_rest) = authority.strip_prefix('[') {
        let Some((h, after)) = ipv6_rest.split_once(']') else {
            return false;
        };
        let port = after.strip_prefix(':');
        if !after.is_empty() && port.is_none() {
            return false;
        }
        (h, port)
    } else if let Some((h, p)) = authority.split_once(':') {
        (h, Some(p))
    } else {
        (authority, None)
    };
    if let Some(p) = port_opt {
        if p.parse::<u16>().map(|n| n == 0).unwrap_or(true) {
            return false;
        }
    }
    matches!(host, "127.0.0.1" | "localhost" | "::1")
}

fn is_valid_pkce_token(s: &str) -> bool {
    (43..=128).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~'))
}

fn random_token(prefix: &str) -> String {
    let mut buf = [0u8; 32];
    if aws_rand::fill(&mut buf).is_err() {
        buf[..16].copy_from_slice(Uuid::new_v4().as_bytes());
        buf[16..].copy_from_slice(Uuid::new_v4().as_bytes());
    }
    format!("{prefix}{}", base64url_encode(&buf))
}

fn sha256_hex(data: &[u8]) -> String {
    let d = digest::digest(&digest::SHA256, data);
    hex::encode(d.as_ref())
}

fn pkce_s256_challenge(verifier: &str) -> String {
    let d = digest::digest(&digest::SHA256, verifier.as_bytes());
    base64url_encode(d.as_ref())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn base64url_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        }
    }
    out
}

fn parse_urlencoded(input: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in input.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        map.insert(percent_decode(k), percent_decode(v));
    }
    map
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                    continue;
                }
                out.push(b'%');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn append_query_param(base: &str, key: &str, val: &str) -> String {
    let sep = if base.contains('?') { '&' } else { '?' };
    format!("{base}{sep}{}={}", percent_encode(key), percent_encode(val))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn validates_redirect_uris_strictly() {
        assert!(is_valid_redirect_uri("https://gemini.google.com/callback"));
        assert!(is_valid_redirect_uri("http://127.0.0.1:43210/oauth/cb"));
        assert!(is_valid_redirect_uri("http://localhost:8080/cb"));
        assert!(is_valid_redirect_uri("http://[::1]:5555/cb"));
        assert!(!is_valid_redirect_uri("http://evil.example.com/cb"));
        assert!(!is_valid_redirect_uri(
            "http://127.0.0.1@evil.example.com/cb"
        ));
        assert!(!is_valid_redirect_uri("http://localhost:0/cb"));
        assert!(!is_valid_redirect_uri("javascript:alert(1)"));
        assert!(!is_valid_redirect_uri("https://ok.example.com/cb#frag"));
    }

    #[tokio::test]
    async fn end_to_end_oauth21_pkce_dcr_and_refresh_rotation() {
        let storage = Storage::open_in_memory().unwrap();
        let cfg = OAuthConfig {
            enabled: true,
            issuer_url: Some("https://mcp.example.com".to_string()),
            authorize_secret: Some("super-secret-passphrase".to_string()),
            access_token_ttl_secs: 3600,
            refresh_token_ttl_secs: 86400,
        };
        let state = OAuthState::from_config(storage, &cfg, "Test Fleet").unwrap();
        let router = build_oauth_router(state.clone());

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });

        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let base = format!("http://{addr}");

        // 1. Metadata discovery
        let prm: serde_json::Value = client
            .get(format!("{base}/.well-known/oauth-protected-resource"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(prm["resource"], "https://mcp.example.com/mcp");
        assert_eq!(prm["authorization_servers"][0], "https://mcp.example.com");

        let asm: serde_json::Value = client
            .get(format!("{base}/.well-known/oauth-authorization-server"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(asm["code_challenge_methods_supported"][0], "S256");

        // 2. Dynamic Client Registration
        let reg: serde_json::Value = client
            .post(format!("{base}/oauth/register"))
            .json(&json!({
                "client_name": "Gemini Desktop",
                "redirect_uris": ["http://127.0.0.1:43210/callback"]
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let client_id = reg["client_id"].as_str().unwrap().to_string();
        assert!(client_id.starts_with("sm_"));

        // 3. Authorize GET with PKCE S256
        let verifier = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        let challenge = pkce_s256_challenge(verifier);
        let auth_html = client
            .get(format!(
                "{base}/oauth/authorize?response_type=code&client_id={}&redirect_uri={}&code_challenge={}&code_challenge_method=S256&state=xyz123",
                percent_encode(&client_id),
                percent_encode("http://127.0.0.1:43210/callback"),
                percent_encode(&challenge),
            ))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        let csrf_marker = "name=\"csrf_token\" value=\"";
        let start = auth_html.find(csrf_marker).unwrap() + csrf_marker.len();
        let end = auth_html[start..].find('"').unwrap() + start;
        let csrf = &auth_html[start..end];

        // 4. Approve with valid passphrase -> 302 redirect with code + state
        let post_resp = client
            .post(format!("{base}/oauth/authorize"))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(format!(
                "csrf_token={}&action=approve&secret={}",
                percent_encode(csrf),
                percent_encode("super-secret-passphrase")
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(post_resp.status(), StatusCode::FOUND);
        let loc = post_resp
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap();
        let q = loc.split_once('?').unwrap().1;
        let qmap = parse_urlencoded(q);
        assert_eq!(qmap.get("state").map(String::as_str), Some("xyz123"));
        let code = qmap.get("code").unwrap().clone();

        // 5. Exchange code + PKCE verifier -> access_token + refresh_token
        let tok_resp: serde_json::Value = client
            .post(format!("{base}/oauth/token"))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(format!(
                "grant_type=authorization_code&code={}&client_id={}&redirect_uri={}&code_verifier={}",
                percent_encode(&code),
                percent_encode(&client_id),
                percent_encode("http://127.0.0.1:43210/callback"),
                percent_encode(verifier),
            ))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let access_token = tok_resp["access_token"].as_str().unwrap();
        let refresh_token = tok_resp["refresh_token"].as_str().unwrap();
        assert!(state.verify_access_token(access_token));
        assert!(!state.verify_access_token("sm_at_invalid_token_1234567890123456789012345"));

        // 6. Refresh token rotation
        let rot_resp: serde_json::Value = client
            .post(format!("{base}/oauth/token"))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(format!(
                "grant_type=refresh_token&refresh_token={}&client_id={}",
                percent_encode(refresh_token),
                percent_encode(&client_id),
            ))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let new_access = rot_resp["access_token"].as_str().unwrap();
        assert!(state.verify_access_token(new_access));

        // 7. Reusing old refresh token must fail
        let reuse = client
            .post(format!("{base}/oauth/token"))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(format!(
                "grant_type=refresh_token&refresh_token={}&client_id={}",
                percent_encode(refresh_token),
                percent_encode(&client_id),
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(reuse.status(), StatusCode::BAD_REQUEST);
    }
}
