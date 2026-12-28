use std::time::Duration;

use aws_lc_rs::hmac;
use reqwest::{Client, Method};
use serde_json::json;

use crate::config::{TelegramAlertConfig, WebhookAlertConfig};
use crate::models::AlertPayload;

const MAX_ATTEMPTS: usize = 3;
const INITIAL_BACKOFF_MS: u64 = 250;

/// Compute the `X-Sentinel-Signature-256` header value (`sha256=<lowercase-hex>`)
/// over the exact raw JSON body bytes.
pub fn compute_hmac_signature(secret: &str, raw_body: &[u8]) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
    let tag = hmac::sign(&key, raw_body);
    format!("sha256={}", hex::encode(tag.as_ref()))
}

/// Deliver an alert via Telegram Bot API with exponential backoff retry on 5xx/network errors.
pub async fn send_telegram(
    client: &Client,
    cfg: &TelegramAlertConfig,
    payload: &AlertPayload,
) -> Result<(), String> {
    let url = format!("https://api.telegram.org/bot{}/sendMessage", cfg.bot_token);
    let text = format!(
        "[{}] {} ({})\n{}\nCategory: {} | Event: {}",
        format!("{:?}", payload.severity).to_uppercase(),
        payload.title,
        payload.server,
        payload.summary,
        payload.category.as_str(),
        payload.event_id,
    );

    let body = json!({
        "chat_id": cfg.chat_id,
        "text": text,
        "disable_web_page_preview": true,
    });

    send_with_retry(MAX_ATTEMPTS, INITIAL_BACKOFF_MS, || async {
        let resp = client
            .post(&url)
            .timeout(Duration::from_secs(10))
            .json(&body)
            .send()
            .await
            .map_err(|e| RetryError::Retryable(e.without_url().to_string()))?;

        let status = resp.status();
        if status.is_success() {
            Ok(())
        } else if status.is_server_error() || status.as_u16() == 429 {
            Err(RetryError::Retryable(format!(
                "telegram returned HTTP {}",
                status.as_u16()
            )))
        } else {
            Err(RetryError::Permanent(format!(
                "telegram rejected alert with HTTP {}",
                status.as_u16()
            )))
        }
    })
    .await
}

/// Format webhook body automatically for Slack (`hooks.slack.com`) and Discord
/// (`discord.com/api/webhooks` / `discordapp.com/api/webhooks`) URLs, or emit the
/// standardized Sentinel-Monitor JSON `AlertPayload` for generic/custom webhooks.
fn serialize_webhook_body(url: &str, payload: &AlertPayload) -> Result<Vec<u8>, String> {
    let lower = url.to_ascii_lowercase();
    let sev = format!("{:?}", payload.severity).to_uppercase();
    if lower.contains("hooks.slack.com/") {
        let text = format!(
            "*[{}]* {} (`{}`)\n{}\n_Category: {} | Event: {}_",
            sev,
            payload.title,
            payload.server,
            payload.summary,
            payload.category.as_str(),
            payload.event_id
        );
        serde_json::to_vec(&json!({ "text": text }))
            .map_err(|e| format!("failed to serialize Slack webhook payload: {e}"))
    } else if lower.contains("discord.com/api/webhooks/")
        || lower.contains("discordapp.com/api/webhooks/")
    {
        let content = format!(
            "**[{}]** {} (`{}`)\n{}\n*Category: {} | Event: {}*",
            sev,
            payload.title,
            payload.server,
            payload.summary,
            payload.category.as_str(),
            payload.event_id
        );
        serde_json::to_vec(&json!({ "content": content }))
            .map_err(|e| format!("failed to serialize Discord webhook payload: {e}"))
    } else {
        serde_json::to_vec(payload).map_err(|e| format!("failed to serialize alert payload: {e}"))
    }
}

/// Deliver a standardized JSON alert to a named webhook target with custom headers,
/// optional HMAC-SHA256 signature (`X-Sentinel-Signature-256`), and exponential backoff retries.
pub async fn send_webhook(
    client: &Client,
    cfg: &WebhookAlertConfig,
    payload: &AlertPayload,
) -> Result<(), String> {
    let raw_body = serialize_webhook_body(&cfg.url, payload)?;

    let method = match cfg.method.to_ascii_uppercase().as_str() {
        "PUT" => Method::PUT,
        "PATCH" => Method::PATCH,
        _ => Method::POST,
    };

    let signature = cfg
        .hmac_secret
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(|secret| compute_hmac_signature(secret, &raw_body));

    let timeout = Duration::from_secs(cfg.timeout_secs);

    send_with_retry(MAX_ATTEMPTS, INITIAL_BACKOFF_MS, || {
        let method = method.clone();
        let raw_body = raw_body.clone();
        let signature = signature.clone();
        async move {
            let mut req = client
                .request(method, &cfg.url)
                .timeout(timeout)
                .header("Content-Type", "application/json")
                .body(raw_body);

            for (key, value) in &cfg.headers {
                req = req.header(key.as_str(), value.as_str());
            }

            if let Some(sig) = signature {
                req = req
                    .header("X-Sentinel-Signature-256", &sig)
                    .header("X-Hub-Signature-256", sig);
            }

            let resp = req
                .send()
                .await
                .map_err(|e| RetryError::Retryable(e.without_url().to_string()))?;

            let status = resp.status();
            if status.is_success() {
                Ok(())
            } else if status.is_server_error() || status.as_u16() == 429 {
                Err(RetryError::Retryable(format!(
                    "webhook '{}' returned HTTP {}",
                    cfg.name,
                    status.as_u16()
                )))
            } else {
                Err(RetryError::Permanent(format!(
                    "webhook '{}' rejected alert with HTTP {}",
                    cfg.name,
                    status.as_u16()
                )))
            }
        }
    })
    .await
}

enum RetryError {
    Retryable(String),
    Permanent(String),
}

async fn send_with_retry<F, Fut>(
    max_attempts: usize,
    initial_backoff_ms: u64,
    mut op: F,
) -> Result<(), String>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<(), RetryError>>,
{
    let mut backoff_ms = initial_backoff_ms;
    let mut last_err = String::new();

    for attempt in 1..=max_attempts {
        match op().await {
            Ok(()) => return Ok(()),
            Err(RetryError::Permanent(msg)) => return Err(msg),
            Err(RetryError::Retryable(msg)) => {
                last_err = msg;
                if attempt < max_attempts {
                    tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                    backoff_ms = backoff_ms.saturating_mul(2);
                }
            }
        }
    }

    Err(format!(
        "exhausted {max_attempts} delivery attempts: {last_err}"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };

    use axum::{
        body::Bytes,
        extract::State,
        http::{HeaderMap, StatusCode},
        routing::post,
        Router,
    };
    use tokio::sync::Mutex;

    use crate::config::AlertSeverity;
    use crate::models::AlertCategory;

    #[test]
    fn computes_deterministic_hmac_sha256_signature() {
        let sig = compute_hmac_signature("shared-secret", br#"{"hello":"world"}"#);
        assert!(sig.starts_with("sha256="));
        assert_eq!(sig.len(), 7 + 64);
        // Same inputs always yield the exact same digest
        assert_eq!(
            sig,
            compute_hmac_signature("shared-secret", br#"{"hello":"world"}"#)
        );
        // Different secret yields a different digest
        assert_ne!(
            sig,
            compute_hmac_signature("other-secret", br#"{"hello":"world"}"#)
        );
    }

    #[derive(Clone, Default)]
    struct MockWebhookState {
        attempts: Arc<AtomicUsize>,
        last_signature: Arc<Mutex<Option<String>>>,
        last_auth: Arc<Mutex<Option<String>>>,
        last_body: Arc<Mutex<Vec<u8>>>,
    }

    async fn flaky_webhook_handler(
        State(state): State<MockWebhookState>,
        headers: HeaderMap,
        body: Bytes,
    ) -> StatusCode {
        let n = state.attempts.fetch_add(1, Ordering::SeqCst) + 1;
        *state.last_signature.lock().await = headers
            .get("x-sentinel-signature-256")
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned);
        *state.last_auth.lock().await = headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned);
        *state.last_body.lock().await = body.to_vec();

        // Fail first attempt with 503, succeed on second attempt to verify retry backoff.
        if n == 1 {
            StatusCode::SERVICE_UNAVAILABLE
        } else {
            StatusCode::OK
        }
    }

    #[tokio::test]
    async fn webhook_sends_custom_headers_hmac_signature_and_retries_5xx() {
        let state = MockWebhookState::default();
        let app = Router::new()
            .route("/webhook/sentinel", post(flaky_webhook_handler))
            .with_state(state.clone());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let mut headers = HashMap::new();
        headers.insert(
            "Authorization".to_string(),
            "Bearer WEBHOOK_TEST_TOKEN".to_string(),
        );

        let cfg = WebhookAlertConfig {
            name: "ops-bot".to_string(),
            enabled: true,
            url: format!("http://{addr}/webhook/sentinel"),
            method: "POST".to_string(),
            min_severity: AlertSeverity::Warning,
            timeout_secs: 5,
            cooldown_minutes: 15,
            hmac_secret: Some("webhook-secret".to_string()),
            headers,
        };

        let payload = AlertPayload {
            event_id: "evt-123".to_string(),
            timestamp: "2026-12-26T14:55:00Z".to_string(),
            server: "prod-web-01".to_string(),
            category: AlertCategory::Cve,
            severity: AlertSeverity::Critical,
            title: "New Critical CVE Detected".to_string(),
            summary: "CVE-2026-9999 affects php".to_string(),
            details: json!({"cve_id": "CVE-2026-9999", "package": "php"}),
        };

        let client = Client::new();
        send_webhook(&client, &cfg, &payload)
            .await
            .expect("webhook should succeed on retry");

        assert_eq!(state.attempts.load(Ordering::SeqCst), 2);
        assert_eq!(
            state.last_auth.lock().await.as_deref(),
            Some("Bearer WEBHOOK_TEST_TOKEN")
        );

        let received_body = state.last_body.lock().await.clone();
        let expected_sig = compute_hmac_signature("webhook-secret", &received_body);
        assert_eq!(
            state.last_signature.lock().await.as_deref(),
            Some(expected_sig.as_str())
        );

        server.abort();
    }

    #[tokio::test]
    async fn webhook_transport_errors_strip_secret_urls() {
        // Bind and drop a local port so connection is immediately refused without hitting external DNS.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);

        let secret_token = "SUPER_SECRET_BOT_TOKEN_998877";
        let cfg = WebhookAlertConfig {
            name: "secret-hook".to_string(),
            enabled: true,
            url: format!("http://{addr}/bot{secret_token}/sendMessage?api_key={secret_token}"),
            method: "POST".to_string(),
            min_severity: AlertSeverity::Info,
            timeout_secs: 1,
            cooldown_minutes: 15,
            hmac_secret: None,
            headers: HashMap::new(),
        };

        let payload = AlertPayload {
            event_id: "evt-err".to_string(),
            timestamp: "2026-12-26T14:55:00Z".to_string(),
            server: "node-1".to_string(),
            category: AlertCategory::Endpoint,
            severity: AlertSeverity::Critical,
            title: "Down".to_string(),
            summary: "Endpoint down".to_string(),
            details: json!({}),
        };

        let client = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let err = send_webhook(&client, &cfg, &payload)
            .await
            .expect_err("connection to closed port must fail");

        assert!(
            !err.contains(secret_token),
            "transport error leaked secret URL token: {err}"
        );
        assert!(
            !err.contains("/sendMessage"),
            "transport error leaked URL path: {err}"
        );
    }
}
