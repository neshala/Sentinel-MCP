use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use chrono::{NaiveDate, Utc};
use reqwest::Client;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tokio::net::TcpStream;
use tokio::task::JoinSet;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use crate::config::EndpointConfig;
use crate::models::EndpointCheckResult;

type TlsCertCache = Mutex<HashMap<(String, u16), (Instant, i64)>>;

static TLS_CLIENT_CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
static TLS_CERT_CACHE: OnceLock<TlsCertCache> = OnceLock::new();
const TLS_CERT_CACHE_TTL: Duration = Duration::from_secs(3600);
const TLS_CERT_CACHE_MAX_ENTRIES: usize = 512;

fn tls_client_config() -> Arc<ClientConfig> {
    TLS_CLIENT_CONFIG
        .get_or_init(|| {
            let mut roots = RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let cfg = ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .expect("valid default TLS protocol versions")
                .with_root_certificates(roots)
                .with_no_client_auth();
            Arc::new(cfg)
        })
        .clone()
}

/// Performs concurrent HTTP/HTTPS (with pure-Rust TLS cert expiry checks) and TCP endpoint probes.
#[derive(Clone)]
pub struct EndpointChecker {
    client: Client,
}

impl EndpointChecker {
    pub fn new() -> Result<Self, reqwest::Error> {
        let client = Client::builder()
            .use_preconfigured_tls(crate::tls_client_config())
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

    let tls_fut = async {
        if ep.url.starts_with("https://") && ep.tls_expiry_warn_days > 0 {
            probe_tls_cert_days_remaining(&ep.url, req_timeout).await
        } else {
            None
        }
    };

    let (http_res, tls_cert_days_remaining) =
        tokio::join!(client.get(&ep.url).timeout(req_timeout).send(), tls_fut,);

    match http_res {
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
                tls_cert_days_remaining,
            }
        }
        Err(err) => EndpointCheckResult {
            name: ep.name.clone(),
            url: ep.url.clone(),
            healthy: false,
            status_code: None,
            latency_ms: start.elapsed().as_millis() as u64,
            error_message: Some(err.without_url().to_string()),
            tls_cert_days_remaining,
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
            tls_cert_days_remaining: None,
        },
        Ok(Err(io_err)) => EndpointCheckResult {
            name: ep.name.clone(),
            url: ep.url.clone(),
            healthy: false,
            status_code: None,
            latency_ms: start.elapsed().as_millis() as u64,
            error_message: Some(io_err.to_string()),
            tls_cert_days_remaining: None,
        },
        Err(_) => EndpointCheckResult {
            name: ep.name.clone(),
            url: ep.url.clone(),
            healthy: false,
            status_code: None,
            latency_ms: start.elapsed().as_millis() as u64,
            error_message: Some(format!("TCP connect timed out after {}s", ep.timeout_secs)),
            tls_cert_days_remaining: None,
        },
    }
}

/// Perform a pure-Rust `rustls` handshake against an `https://` URL and return the number
/// of days remaining until the leaf X.509 certificate expires (`notAfter`), cached for 1 hour
/// per `(host, port)` to avoid redundant TLS handshakes on every 30s poll tick.
pub async fn probe_tls_cert_days_remaining(url: &str, max_wait: Duration) -> Option<i64> {
    let (host, port) = parse_https_host_port(url)?;
    let cache = TLS_CERT_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let key = (host.clone(), port);
    if let Ok(guard) = cache.lock() {
        if let Some((cached_at, days)) = guard.get(&key) {
            if cached_at.elapsed() < TLS_CERT_CACHE_TTL {
                return Some(*days);
            }
        }
    }

    let server_name = ServerName::try_from(host.clone()).ok()?;
    let tcp = timeout(max_wait, TcpStream::connect((host.as_str(), port)))
        .await
        .ok()?
        .ok()?;
    let connector = TlsConnector::from(tls_client_config());
    let tls_stream = timeout(max_wait, connector.connect(server_name, tcp))
        .await
        .ok()?
        .ok()?;
    let leaf = tls_stream.get_ref().1.peer_certificates()?.first()?;
    let not_after = parse_x509_not_after_timestamp(leaf.as_ref())?;
    let now = Utc::now().timestamp();
    let days = (not_after - now).div_euclid(86_400);

    if let Ok(mut guard) = cache.lock() {
        if guard.len() >= TLS_CERT_CACHE_MAX_ENTRIES && !guard.contains_key(&key) {
            guard.retain(|_, (ts, _)| ts.elapsed() < TLS_CERT_CACHE_TTL);
            if guard.len() >= TLS_CERT_CACHE_MAX_ENTRIES {
                guard.clear();
            }
        }
        guard.insert(key, (Instant::now(), days));
    }

    Some(days)
}

fn parse_https_host_port(url: &str) -> Option<(String, u16)> {
    let rest = url.strip_prefix("https://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    if let Some(bracketed) = host_port.strip_prefix('[') {
        let (host, after) = bracketed.split_once(']')?;
        let port = after
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok())
            .unwrap_or(443);
        return Some((host.to_string(), port));
    }
    if let Some((host, port_str)) = host_port.rsplit_once(':') {
        let port = port_str.parse::<u16>().ok()?;
        Some((host.to_string(), port))
    } else {
        Some((host_port.to_string(), 443))
    }
}

/// Minimal pure-Rust ASN.1 DER parser extracting the `notAfter` Unix timestamp (UTC)
/// from an X.509 v1/v3 certificate (`Certificate -> TBSCertificate -> Validity -> notAfter`).
pub fn parse_x509_not_after_timestamp(der: &[u8]) -> Option<i64> {
    // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
    let (tag, cert_body, _) = read_der_tlv(der)?;
    if tag != 0x30 {
        return None;
    }
    // TBSCertificate ::= SEQUENCE { [0] version OPTIONAL, serialNumber, signature, issuer, validity, ... }
    let (tbs_tag, mut tbs, _) = read_der_tlv(cert_body)?;
    if tbs_tag != 0x30 {
        return None;
    }

    // Optional explicit [0] version tag (0xA0)
    if let Some((first_tag, _, rest)) = read_der_tlv(tbs) {
        if first_tag == 0xA0 {
            tbs = rest;
        }
    }

    // Skip serialNumber (INTEGER), signature (SEQUENCE), issuer (SEQUENCE)
    for _ in 0..3 {
        let (_, _, rest) = read_der_tlv(tbs)?;
        tbs = rest;
    }

    // Validity ::= SEQUENCE { notBefore Time, notAfter Time }
    let (val_tag, val_body, _) = read_der_tlv(tbs)?;
    if val_tag != 0x30 {
        return None;
    }
    let (_, _, after_not_before) = read_der_tlv(val_body)?;
    let (time_tag, time_bytes, _) = read_der_tlv(after_not_before)?;
    let time_str = std::str::from_utf8(time_bytes).ok()?;
    parse_asn1_time(time_tag, time_str)
}

fn read_der_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let &tag = input.first()?;
    let &len_byte = input.get(1)?;
    let (len, header_len) = if len_byte & 0x80 == 0 {
        (len_byte as usize, 2)
    } else {
        let num_bytes = (len_byte & 0x7F) as usize;
        if num_bytes == 0 || num_bytes > 4 || input.len() < 2 + num_bytes {
            return None;
        }
        let mut len = 0usize;
        for &b in &input[2..2 + num_bytes] {
            len = (len << 8) | (b as usize);
        }
        (len, 2 + num_bytes)
    };
    let end = header_len.checked_add(len)?;
    if end > input.len() {
        return None;
    }
    Some((tag, &input[header_len..end], &input[end..]))
}

fn parse_asn1_time(tag: u8, s: &str) -> Option<i64> {
    let s = s.trim_end_matches('Z');
    let (year, rest) = match tag {
        // UTCTime: YYMMDDHHMMSS
        0x17 if s.len() >= 12 => {
            let yy: i32 = s.get(0..2)?.parse().ok()?;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (year, &s[2..])
        }
        // GeneralizedTime: YYYYMMDDHHMMSS
        0x18 if s.len() >= 14 => {
            let year: i32 = s.get(0..4)?.parse().ok()?;
            (year, &s[4..])
        }
        _ => return None,
    };
    let month: u32 = rest.get(0..2)?.parse().ok()?;
    let day: u32 = rest.get(2..4)?.parse().ok()?;
    let hour: u32 = rest.get(4..6)?.parse().ok()?;
    let min: u32 = rest.get(6..8)?.parse().ok()?;
    let sec: u32 = rest.get(8..10)?.parse().ok()?;

    let dt = NaiveDate::from_ymd_opt(year, month, day)?.and_hms_opt(hour, min, sec)?;
    Some(dt.and_utc().timestamp())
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
            tls_expiry_warn_days: 14,
        };

        let checker = EndpointChecker::new().unwrap();
        let result = checker.check_one(&ep).await;
        assert!(result.healthy, "expected healthy tcp check: {result:?}");
        assert!(result.error_message.is_none());
    }

    #[tokio::test]
    async fn tcp_endpoint_check_fails_when_port_is_closed() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);

        let ep = EndpointConfig {
            name: "closed-tcp".to_string(),
            url: format!("tcp://{addr}"),
            expected_status: 200,
            timeout_secs: 2,
            tls_expiry_warn_days: 14,
        };

        let checker = EndpointChecker::new().unwrap();
        let result = checker.check_one(&ep).await;
        assert!(!result.healthy);
        assert!(result.error_message.is_some());
    }

    #[test]
    fn parses_asn1_utctime_and_generalized_time_from_x509_der() {
        assert_eq!(
            parse_asn1_time(0x17, "270615120000Z"),
            Some(
                NaiveDate::from_ymd_opt(2027, 6, 15)
                    .unwrap()
                    .and_hms_opt(12, 0, 0)
                    .unwrap()
                    .and_utc()
                    .timestamp()
            )
        );
        assert_eq!(
            parse_asn1_time(0x18, "20510101000000Z"),
            Some(
                NaiveDate::from_ymd_opt(2051, 1, 1)
                    .unwrap()
                    .and_hms_opt(0, 0, 0)
                    .unwrap()
                    .and_utc()
                    .timestamp()
            )
        );

        // Minimal synthetic DER Certificate containing Validity -> notAfter = 270615120000Z
        let not_before = b"\x17\x0d260615120000Z";
        let not_after = b"\x17\x0d270615120000Z";
        let mut validity = vec![0x30, (not_before.len() + not_after.len()) as u8];
        validity.extend_from_slice(not_before);
        validity.extend_from_slice(not_after);

        let mut tbs_body = Vec::new();
        tbs_body.extend_from_slice(b"\xa0\x03\x02\x01\x02"); // [0] v3
        tbs_body.extend_from_slice(b"\x02\x01\x01"); // serialNumber
        tbs_body.extend_from_slice(b"\x30\x00"); // signature alg
        tbs_body.extend_from_slice(b"\x30\x00"); // issuer
        tbs_body.extend_from_slice(&validity);

        let mut tbs = vec![0x30, tbs_body.len() as u8];
        tbs.extend_from_slice(&tbs_body);

        let mut cert = vec![0x30, tbs.len() as u8];
        cert.extend_from_slice(&tbs);

        let ts = parse_x509_not_after_timestamp(&cert).expect("must parse synthetic X.509");
        assert_eq!(ts, parse_asn1_time(0x17, "270615120000Z").unwrap());
    }

    #[test]
    fn tls_provider_prefers_hybrid_post_quantum_x25519mlkem768() {
        let cfg = tls_client_config();
        let groups: Vec<_> = cfg
            .crypto_provider()
            .kx_groups
            .iter()
            .map(|g| g.name())
            .collect();
        assert_eq!(
            groups.first().copied(),
            Some(rustls::NamedGroup::X25519MLKEM768),
            "aws-lc-rs provider should prefer hybrid X25519MLKEM768 key exchange, got: {groups:?}"
        );
    }
}
