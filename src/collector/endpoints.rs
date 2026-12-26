use std::time::{Duration, Instant};

use reqwest::Client;
use tokio::net::TcpStream;
use tokio::task::JoinSet;
use tokio::time::timeout;

use crate::config::EndpointConfig;
use crate::models::EndpointCheckResult;

/// Performs concurrent HTTP/HTTPS and TCP endpoint health checks.
#[derive(Clone)]
pub struct EndpointChecker {
    client: Client,
}

impl EndpointChecker {
    pub fn new() -> Result<Self, reqwest::Error> {
        let client = Client::builder()
            .user_agent(concat!("sentinel-monitor/", env!("CARGO_PKG_VERSION")))
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        Ok(Self { client })
    }

    /// Run health checks for all configured endpoints concurrently and return results
    /// in the same order as `endpoints`.
    pub async fn check_all(&self, endpoints: &[EndpointConfig]) -> Vec<EndpointCheckResult> {
        if endpoints.is_empty() {
            return Vec::new();
        }

        let mut join_set = JoinSet::new();
        for (idx, ep) in endpoints.iter().cloned().enumerate() {
            let checker = self.clone();
            join_set.spawn(async move { (idx, checker.check_one(&ep).await) });
        }

        let mut indexed = Vec::with_capacity(endpoints.len());
        while let Some(res) = join_set.join_next().await {
            if let Ok(item) = res {
                indexed.push(item);
            }
        }
        indexed.sort_by_key(|(idx, _)| *idx);
        indexed.into_iter().map(|(_, result)| result).collect()
    }

    /// Execute a single HTTP/HTTPS or TCP health check.
    pub async fn check_one(&self, ep: &EndpointConfig) -> EndpointCheckResult {
        if let Some(addr) = ep.url.strip_prefix("tcp://") {
            check_tcp_endpoint(ep, addr).await
        } else {
            check_http_endpoint(&self.client, ep).await
        }
    }
}

async fn check_http_endpoint(client: &Client, ep: &EndpointConfig) -> EndpointCheckResult {
    let start = Instant::now();
    let req_timeout = Duration::from_secs(ep.timeout_secs);

    match client.get(&ep.url).timeout(req_timeout).send().await {
        Ok(response) => {
            let latency_ms = start.elapsed().as_millis() as u64;
            let status = response.status().as_u16();
            let healthy = status == ep.expected_status;
            let error_message = if healthy {
                None
            } else {
                Some(format!(
                    "unexpected status code {status} (expected {})",
                    ep.expected_status
                ))
            };
            EndpointCheckResult {
                name: ep.name.clone(),
                url: ep.url.clone(),
                healthy,
                status_code: Some(status),
                latency_ms,
                error_message,
            }
        }
        Err(err) => EndpointCheckResult {
            name: ep.name.clone(),
            url: ep.url.clone(),
            healthy: false,
            status_code: None,
            latency_ms: start.elapsed().as_millis() as u64,
            error_message: Some(err.without_url().to_string()),
        },
    }
}

async fn check_tcp_endpoint(ep: &EndpointConfig, addr: &str) -> EndpointCheckResult {
    let start = Instant::now();
    let req_timeout = Duration::from_secs(ep.timeout_secs);

    match timeout(req_timeout, TcpStream::connect(addr)).await {
        Ok(Ok(_stream)) => EndpointCheckResult {
            name: ep.name.clone(),
            url: ep.url.clone(),
            healthy: true,
            status_code: None,
            latency_ms: start.elapsed().as_millis() as u64,
            error_message: None,
        },
        Ok(Err(io_err)) => EndpointCheckResult {
            name: ep.name.clone(),
            url: ep.url.clone(),
            healthy: false,
            status_code: None,
            latency_ms: start.elapsed().as_millis() as u64,
            error_message: Some(io_err.to_string()),
        },
        Err(_) => EndpointCheckResult {
            name: ep.name.clone(),
            url: ep.url.clone(),
            healthy: false,
            status_code: None,
            latency_ms: start.elapsed().as_millis() as u64,
            error_message: Some(format!("TCP connect timed out after {}s", ep.timeout_secs)),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn tcp_endpoint_check_succeeds_for_listening_loopback_socket() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let ep = EndpointConfig {
            name: "local-tcp".to_string(),
            url: format!("tcp://{addr}"),
            expected_status: 200,
            timeout_secs: 2,
        };

        let checker = EndpointChecker::new().unwrap();
        let result = checker.check_one(&ep).await;
        assert!(result.healthy, "expected healthy tcp check: {result:?}");
        assert!(result.error_message.is_none());
    }

    #[tokio::test]
    async fn tcp_endpoint_check_fails_when_port_is_closed() {
        // Bind and immediately drop to obtain an unused ephemeral port.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);

        let ep = EndpointConfig {
            name: "closed-tcp".to_string(),
            url: format!("tcp://{addr}"),
            expected_status: 200,
            timeout_secs: 2,
        };

        let checker = EndpointChecker::new().unwrap();
        let result = checker.check_one(&ep).await;
        assert!(!result.healthy);
        assert!(result.error_message.is_some());
    }
}
