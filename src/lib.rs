pub mod alerts;
pub mod cli;
pub mod collector;
pub mod config;
pub mod fleet;
pub mod logs;
pub mod mcp;
pub mod models;
pub mod report;
pub mod security;
pub mod storage;
pub mod tui;
pub mod updater;

/// Build a self-contained `rustls::ClientConfig` backed by `aws-lc-rs` (with hybrid post-quantum
/// `X25519MLKEM768` preferred by default) and compiled-in Mozilla `webpki-roots` CA certificates,
/// so the static binary works cleanly even in minimal Linux containers without `ca-certificates`.
pub fn tls_client_config() -> rustls::ClientConfig {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("valid default TLS protocol versions")
    .with_root_certificates(roots)
    .with_no_client_auth()
}
