use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use regex::Regex;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Errors produced while loading, parsing, or validating `config.toml`.
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to read config file '{path}': {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("failed to parse TOML configuration: {0}")]
    Parse(#[from] toml::de::Error),

    #[error("configuration validation failed:\n{}", .0.iter().map(|e| format!("  - {e}")).collect::<Vec<_>>().join("\n"))]
    Validation(Vec<String>),
}

/// Top-level Sentinel-Monitor configuration loaded from `config.toml`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Config {
    pub server: ServerConfig,
    pub mcp: McpConfig,
    pub thresholds: ThresholdsConfig,
    pub endpoints: Vec<EndpointConfig>,
    pub databases: Vec<DatabaseConfig>,
    pub logs: Vec<LogSourceConfig>,
    pub security: SecurityConfig,
    pub alerts: AlertsConfig,
    pub fleet: FleetConfig,
}

impl Config {
    /// Load, expand `${ENV_VAR}` references, parse, and validate a configuration file from disk.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        let path = path.as_ref();
        let raw = fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        Self::from_toml_str(&raw)
    }

    /// Expand `${ENV_VAR}` references, parse, and validate a configuration from a TOML string.
    pub fn from_toml_str(input: &str) -> Result<Self, ConfigError> {
        let expanded = expand_env_vars(input);
        let config: Self = toml::from_str(&expanded)?;
        config.validate()?;
        Ok(config)
    }

    /// Validate all configuration invariants and return every violation found.
    pub fn validate(&self) -> Result<(), ConfigError> {
        let mut errors = Vec::new();

        // [server]
        if let Some(ref hostname) = self.server.hostname {
            if hostname.trim().is_empty() {
                errors.push("server.hostname cannot be empty when specified".to_string());
            }
        }
        if self.server.poll_interval_secs == 0 {
            errors.push("server.poll_interval_secs must be greater than 0".to_string());
        }
        if self.server.sqlite_path.as_os_str().is_empty() {
            errors.push("server.sqlite_path cannot be empty".to_string());
        }
        if self.server.retention_days == 0 {
            errors.push("server.retention_days must be greater than 0".to_string());
        }
        if self.server.top_processes_count == 0 {
            errors.push("server.top_processes_count must be greater than 0".to_string());
        }
        if self.server.auto_update && self.server.auto_update_interval_hours == 0 {
            errors.push(
                "server.auto_update_interval_hours must be greater than 0 when server.auto_update = true"
                    .to_string(),
            );
        }

        // [mcp]
        if self.mcp.enabled && self.mcp.transport == McpTransport::Http {
            if self.mcp.bind_address.parse::<SocketAddr>().is_err() {
                errors.push(format!(
                    "mcp.bind_address '{}' is not a valid socket address (expected host:port)",
                    self.mcp.bind_address
                ));
            }
            let token_missing = self
                .mcp
                .bearer_token
                .as_deref()
                .map(|t| t.trim().is_empty())
                .unwrap_or(true);
            if token_missing {
                errors.push(
                    "mcp.bearer_token must be set and non-empty when mcp.enabled = true and mcp.transport = \"http\""
                        .to_string(),
                );
            }
        }

        // [thresholds]
        validate_percentage(
            "thresholds.cpu_percent",
            self.thresholds.cpu_percent,
            &mut errors,
        );
        validate_percentage(
            "thresholds.ram_percent",
            self.thresholds.ram_percent,
            &mut errors,
        );
        validate_percentage(
            "thresholds.disk_percent",
            self.thresholds.disk_percent,
            &mut errors,
        );

        // [[endpoints]]
        let mut endpoint_names = HashSet::new();
        for (idx, ep) in self.endpoints.iter().enumerate() {
            if ep.name.trim().is_empty() {
                errors.push(format!("endpoints[{idx}].name cannot be empty"));
            } else if !endpoint_names.insert(ep.name.clone()) {
                errors.push(format!("duplicate endpoint name '{}'", ep.name));
            }

            if ep.timeout_secs == 0 {
                errors.push(format!(
                    "endpoints[{}] ('{}').timeout_secs must be greater than 0",
                    idx, ep.name
                ));
            }

            let valid_scheme = ep.url.starts_with("http://")
                || ep.url.starts_with("https://")
                || ep.url.starts_with("tcp://");
            if !valid_scheme {
                errors.push(format!(
                    "endpoints[{}] ('{}').url '{}' must start with http://, https://, or tcp://",
                    idx, ep.name, ep.url
                ));
            } else if let Some(addr) = ep.url.strip_prefix("tcp://") {
                if !is_valid_host_port(addr) {
                    errors.push(format!(
                        "endpoints[{}] ('{}').url '{}' must specify host:port for tcp:// endpoints",
                        idx, ep.name, ep.url
                    ));
                }
            } else if ep.expected_status < 100 || ep.expected_status > 599 {
                errors.push(format!(
                    "endpoints[{}] ('{}').expected_status {} must be a valid HTTP status code (100-599)",
                    idx, ep.name, ep.expected_status
                ));
            }
        }

        // [[databases]]
        let mut db_names = HashSet::new();
        for (idx, db) in self.databases.iter().enumerate() {
            if db.name.trim().is_empty() {
                errors.push(format!("databases[{idx}].name cannot be empty"));
            } else if !db_names.insert(db.name.clone()) {
                errors.push(format!("duplicate database name '{}'", db.name));
            }
            if db.timeout_secs == 0 {
                errors.push(format!(
                    "databases[{}] ('{}').timeout_secs must be greater than 0",
                    idx, db.name
                ));
            }
            validate_percentage(
                &format!(
                    "databases[{}] ('{}').max_connection_usage_percent",
                    idx, db.name
                ),
                db.max_connection_usage_percent,
                &mut errors,
            );
            let mut check_names = HashSet::new();
            for (c_idx, check) in db.checks.iter().enumerate() {
                if check.name.trim().is_empty() {
                    errors.push(format!(
                        "databases[{idx}].checks[{c_idx}].name cannot be empty"
                    ));
                } else if !check_names.insert(check.name.clone()) {
                    errors.push(format!(
                        "duplicate database check name '{}' in database '{}'",
                        check.name, db.name
                    ));
                }
                if let Err(reason) = validate_readonly_sql(&check.query) {
                    errors.push(format!(
                        "databases[{}] ('{}').checks[{}] ('{}').query rejected: {reason}",
                        idx, db.name, c_idx, check.name
                    ));
                }
            }
        }

        // [[logs]]
        let mut log_names = HashSet::new();
        for (idx, log) in self.logs.iter().enumerate() {
            if log.name.trim().is_empty() {
                errors.push(format!("logs[{idx}].name cannot be empty"));
            } else if !log_names.insert(log.name.clone()) {
                errors.push(format!("duplicate log source name '{}'", log.name));
            }

            if let Some(ref unit) = log.unit {
                let u = unit.trim();
                let valid_unit = !u.is_empty()
                    && u.len() <= 128
                    && !u.starts_with('-')
                    && u.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'@' | b':')
                    });
                if !valid_unit {
                    errors.push(format!(
                        "logs[{}] ('{}').unit '{}' contains invalid systemd unit characters",
                        idx, log.name, unit
                    ));
                }
            } else if log.path.as_os_str().is_empty() {
                errors.push(format!(
                    "logs[{}] ('{}').path cannot be empty (or set unit = \"<systemd-unit>\" for journald)",
                    idx, log.name
                ));
            }

            if let Err(err) = Regex::new(&log.error_regex) {
                errors.push(format!(
                    "logs[{}] ('{}').error_regex is invalid: {err}",
                    idx, log.name
                ));
            }
        }

        // [security]
        if self.security.scan_interval_hours == 0 {
            errors.push("security.scan_interval_hours must be greater than 0".to_string());
        }

        // [alerts.telegram]
        if let Some(ref tg) = self.alerts.telegram {
            if tg.enabled {
                if tg.bot_token.trim().is_empty() {
                    errors.push(
                        "alerts.telegram.bot_token cannot be empty when telegram alerts are enabled"
                            .to_string(),
                    );
                }
                if tg.chat_id.trim().is_empty() {
                    errors.push(
                        "alerts.telegram.chat_id cannot be empty when telegram alerts are enabled"
                            .to_string(),
                    );
                }
            }
        }

        // [[alerts.webhooks]]
        let mut webhook_names = HashSet::new();
        for (idx, wh) in self.alerts.webhooks.iter().enumerate() {
            if wh.name.trim().is_empty() {
                errors.push(format!("alerts.webhooks[{idx}].name cannot be empty"));
            } else if !webhook_names.insert(wh.name.clone()) {
                errors.push(format!("duplicate webhook name '{}'", wh.name));
            }

            let method_upper = wh.method.to_ascii_uppercase();
            if !matches!(method_upper.as_str(), "POST" | "PUT" | "PATCH") {
                errors.push(format!(
                    "alerts.webhooks[{}] ('{}').method '{}' must be one of POST, PUT, or PATCH",
                    idx, wh.name, wh.method
                ));
            }

            if wh.timeout_secs == 0 {
                errors.push(format!(
                    "alerts.webhooks[{}] ('{}').timeout_secs must be greater than 0",
                    idx, wh.name
                ));
            }

            if wh.enabled && !(wh.url.starts_with("http://") || wh.url.starts_with("https://")) {
                errors.push(format!(
                    "alerts.webhooks[{}] ('{}').url '{}' must start with http:// or https://",
                    idx, wh.name, wh.url
                ));
            }
        }

        // [mcp.oauth] & [fleet.oauth]
        for (section, oauth) in [
            ("mcp.oauth", &self.mcp.oauth),
            ("fleet.oauth", &self.fleet.oauth),
        ] {
            if oauth.enabled {
                let issuer = oauth.issuer_url.as_deref().unwrap_or("").trim();
                let valid_issuer = !issuer.is_empty()
                    && !issuer.contains("${")
                    && (issuer.starts_with("https://")
                        || issuer.starts_with("http://127.0.0.1")
                        || issuer.starts_with("http://localhost"));
                if !valid_issuer {
                    errors.push(format!(
                        "{section}.issuer_url must be a valid https:// URL (or http://127.0.0.1 / http://localhost for local testing) when enabled"
                    ));
                }
                let secret = oauth.authorize_secret.as_deref().unwrap_or("").trim();
                if secret.len() < 8 || secret.contains("${") {
                    errors.push(format!(
                        "{section}.authorize_secret must be at least 8 characters (with no unexpanded ${{...}} placeholders) when enabled"
                    ));
                }
                if oauth.access_token_ttl_secs < 60 || oauth.access_token_ttl_secs > 86_400 {
                    errors.push(format!(
                        "{section}.access_token_ttl_secs must be between 60 and 86400"
                    ));
                }
                if oauth.refresh_token_ttl_secs < 300 {
                    errors.push(format!(
                        "{section}.refresh_token_ttl_secs must be at least 300"
                    ));
                }
            }
        }

        // [fleet]
        if self.fleet.push_enabled {
            let valid_hub_url = self
                .fleet
                .hub_url
                .as_deref()
                .map(|u| u.starts_with("http://") || u.starts_with("https://"))
                .unwrap_or(false);
            if !valid_hub_url {
                errors.push(
                    "fleet.hub_url must start with http:// or https:// when fleet.push_enabled = true"
                        .to_string(),
                );
            }
            let token_missing = self
                .fleet
                .hub_token
                .as_deref()
                .map(|t| t.trim().is_empty())
                .unwrap_or(true);
            if token_missing {
                errors.push(
                    "fleet.hub_token must be set and non-empty when fleet.push_enabled = true"
                        .to_string(),
                );
            }
            if self.fleet.push_interval_secs == 0 {
                errors.push("fleet.push_interval_secs must be greater than 0".to_string());
            }
        }
        if self.fleet.stale_after_secs == 0 {
            errors.push("fleet.stale_after_secs must be greater than 0".to_string());
        }

        if errors.is_empty() {
            Ok(())
        } else {
            Err(ConfigError::Validation(errors))
        }
    }

    /// Resolve the effective server hostname (config override or OS hostname).
    pub fn effective_hostname(&self) -> String {
        if let Some(ref custom) = self.server.hostname {
            let trimmed = custom.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
        sysinfo::System::host_name().unwrap_or_else(|| "unknown".to_string())
    }
}

fn validate_percentage(field: &str, value: f32, errors: &mut Vec<String>) {
    if !value.is_finite() || value <= 0.0 || value > 100.0 {
        errors.push(format!(
            "{field} must be between 0.0 (exclusive) and 100.0 (inclusive), got {value}"
        ));
    }
}

fn is_valid_host_port(addr: &str) -> bool {
    if addr.is_empty() {
        return false;
    }
    // Support bracketed IPv6 [::1]:8080 as well as host:port.
    if let Some(rest) = addr.strip_prefix('[') {
        let Some((host, port_str)) = rest.split_once("]:") else {
            return false;
        };
        return !host.is_empty() && port_str.parse::<u16>().map(|p| p > 0).unwrap_or(false);
    }
    let Some((host, port_str)) = addr.rsplit_once(':') else {
        return false;
    };
    !host.is_empty()
        && !host.contains('/')
        && port_str.parse::<u16>().map(|p| p > 0).unwrap_or(false)
}

/// Expand `${ENV_VAR}` placeholders (uppercase ASCII identifiers matching `[A-Z_][A-Z0-9_]*`)
/// using the current process environment. Unset variables are left untouched so sample templates
/// remain valid TOML.
pub fn expand_env_vars(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'{' {
            if let Some(rel_end) = input[i + 2..].find('}') {
                let var_name = &input[i + 2..i + 2 + rel_end];
                let valid_name = !var_name.is_empty()
                    && var_name
                        .bytes()
                        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
                    && !var_name.as_bytes()[0].is_ascii_digit();

                if valid_name {
                    if let Ok(val) = std::env::var(var_name) {
                        out.push_str(&val);
                        i += 2 + rel_end + 1;
                        continue;
                    }
                }
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct ServerConfig {
    pub hostname: Option<String>,
    pub tags: Vec<String>,
    pub poll_interval_secs: u64,
    pub sqlite_path: PathBuf,
    pub retention_days: u64,
    pub top_processes_count: usize,
    /// Periodically check GitHub Releases and self-update the non-root binary (SHA-256 verified).
    pub auto_update: bool,
    /// Hours between automatic update checks (default: 6).
    pub auto_update_interval_hours: u64,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            hostname: None,
            tags: Vec::new(),
            poll_interval_secs: 30,
            sqlite_path: PathBuf::from("./sentinel.db"),
            retention_days: 7,
            top_processes_count: 10,
            auto_update: false,
            auto_update_interval_hours: 6,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum McpTransport {
    Stdio,
    Http,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct OAuthConfig {
    pub enabled: bool,
    /// Public HTTPS base URL of this MCP server (e.g. "https://mcp.example.com").
    pub issuer_url: Option<String>,
    /// Secret passphrase/PIN required to approve OAuth 2.1 authorization in the browser.
    pub authorize_secret: Option<String>,
    /// Access token TTL in seconds (default: 3600 = 1 hour).
    pub access_token_ttl_secs: u64,
    /// Refresh token TTL in seconds (default: 2592000 = 30 days).
    pub refresh_token_ttl_secs: u64,
}

impl Default for OAuthConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            issuer_url: None,
            authorize_secret: None,
            access_token_ttl_secs: 3600,
            refresh_token_ttl_secs: 2_592_000,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct McpConfig {
    pub enabled: bool,
    pub transport: McpTransport,
    pub bind_address: String,
    pub bearer_token: Option<String>,
    /// Additional Host header values allowed by Streamable HTTP DNS rebinding protection
    /// (e.g. reverse-proxy domain or LAN IP when using static Bearer auth without OAuth).
    pub allowed_hosts: Vec<String>,
    pub oauth: OAuthConfig,
}

impl Default for McpConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            transport: McpTransport::Stdio,
            bind_address: "127.0.0.1:8787".to_string(),
            bearer_token: None,
            allowed_hosts: Vec::new(),
            oauth: OAuthConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct ThresholdsConfig {
    pub cpu_percent: f32,
    pub ram_percent: f32,
    pub disk_percent: f32,
    pub sustained_secs: u64,
}

impl Default for ThresholdsConfig {
    fn default() -> Self {
        Self {
            cpu_percent: 85.0,
            ram_percent: 85.0,
            disk_percent: 90.0,
            sustained_secs: 120,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct EndpointConfig {
    pub name: String,
    pub url: String,
    #[serde(default = "default_expected_status")]
    pub expected_status: u16,
    #[serde(default = "default_endpoint_timeout_secs")]
    pub timeout_secs: u64,
    /// Warn when an `https://` endpoint's TLS certificate expires within this many days (0 disables).
    #[serde(default = "default_tls_expiry_warn_days")]
    pub tls_expiry_warn_days: u64,
}

fn default_expected_status() -> u16 {
    200
}

fn default_endpoint_timeout_secs() -> u64 {
    5
}

fn default_tls_expiry_warn_days() -> u64 {
    14
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LogSourceConfig {
    pub name: String,
    #[serde(default)]
    pub path: PathBuf,
    /// Optional systemd unit name (e.g. `"sshd.service"`). When set (or when `path = "journald"`),
    /// `sentinel-monitor` polls `journalctl` with opaque cursors instead of reading a flat file.
    #[serde(default)]
    pub unit: Option<String>,
    #[serde(default = "default_error_regex")]
    pub error_regex: String,
}

impl LogSourceConfig {
    pub fn is_journald(&self) -> bool {
        self.unit.as_deref().is_some_and(|u| !u.trim().is_empty())
            || self.path == Path::new("journald")
    }
}

fn default_error_regex() -> String {
    "(?i)(error|critical|fatal|panic|oom)".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct SecurityConfig {
    pub scan_interval_hours: u64,
    pub check_eol: bool,
    pub eol_warn_days: u64,
    pub auto_detect_runtimes: bool,
    pub check_nvd: bool,
    pub nvd_api_key: Option<String>,
    pub lockfile_paths: Vec<PathBuf>,
    /// Optional directories to walk non-recursively (bounded by `lockfile_scan_depth`)
    /// to auto-discover `Cargo.lock`, `package-lock.json`, and `composer.lock`.
    pub lockfile_scan_roots: Vec<PathBuf>,
    pub lockfile_scan_depth: usize,
    pub extra_runtime_commands: Vec<String>,
    /// Optional list of CVE/advisory IDs to suppress (accepted risk or distro-backported).
    pub ignore_cves: Vec<String>,
    pub watchlist_keywords: Vec<String>,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            scan_interval_hours: 6,
            check_eol: true,
            eol_warn_days: 90,
            auto_detect_runtimes: true,
            check_nvd: true,
            nvd_api_key: None,
            lockfile_paths: Vec::new(),
            lockfile_scan_roots: Vec::new(),
            lockfile_scan_depth: 3,
            extra_runtime_commands: Vec::new(),
            ignore_cves: Vec::new(),
            watchlist_keywords: vec![
                "mcp".to_string(),
                "model context protocol".to_string(),
                "langchain".to_string(),
                "openai".to_string(),
                "anthropic".to_string(),
                "ollama".to_string(),
                "vllm".to_string(),
                "litellm".to_string(),
                "llama".to_string(),
                "agent".to_string(),
            ],
        }
    }
}

/// Optional Fleet / Hub configuration for multi-server aggregation.
///
/// Agents enable `push_enabled = true` to push compact telemetry & CVE summaries to a
/// central `sentinel-monitor hub` instance over HTTPS without opening inbound agent ports.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct FleetConfig {
    pub push_enabled: bool,
    /// When true (requires `push_enabled = true`), skip external CVE/EOL API calls on this agent
    /// and delegate vulnerability & EOL scanning to the central Fleet Hub using the Hub's shared
    /// CPE cache. Defaults to `false` so standalone agents work with zero Hub dependency.
    pub scan_via_hub: bool,
    pub hub_url: Option<String>,
    pub hub_token: Option<String>,
    pub hmac_secret: Option<String>,
    pub push_interval_secs: u64,
    pub hub_bind_address: String,
    pub hub_bearer_token: Option<String>,
    pub hub_ingest_token: Option<String>,
    pub hub_hmac_secret: Option<String>,
    pub stale_after_secs: u64,
    /// Additional Host header values allowed on `/mcp` for static-Bearer reverse-proxy or LAN setups.
    pub allowed_hosts: Vec<String>,
    pub oauth: OAuthConfig,
}

impl Default for FleetConfig {
    fn default() -> Self {
        Self {
            push_enabled: false,
            scan_via_hub: false,
            hub_url: None,
            hub_token: None,
            hmac_secret: None,
            push_interval_secs: 60,
            hub_bind_address: "127.0.0.1:8790".to_string(),
            hub_bearer_token: None,
            hub_ingest_token: None,
            hub_hmac_secret: None,
            stale_after_secs: 300,
            allowed_hosts: Vec::new(),
            oauth: OAuthConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum DatabaseEngine {
    Mariadb,
    Mysql,
    Postgres,
}

impl DatabaseEngine {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Mariadb => "mariadb",
            Self::Mysql => "mysql",
            Self::Postgres => "postgres",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DatabaseConfig {
    pub name: String,
    pub engine: DatabaseEngine,
    /// Optional path to a MySQL/MariaDB option file (e.g. `~/.my.cnf`) or PostgreSQL `.pgpass`.
    #[serde(default)]
    pub defaults_file: Option<PathBuf>,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub user: Option<String>,
    /// Optional environment variable name holding the read-only DB password.
    #[serde(default)]
    pub password_env: Option<String>,
    #[serde(default)]
    pub database: Option<String>,
    #[serde(default = "default_db_timeout_secs")]
    pub timeout_secs: u64,
    #[serde(default = "default_db_conn_warn_pct")]
    pub max_connection_usage_percent: f32,
    #[serde(default = "default_slow_query_spike")]
    pub slow_query_spike_threshold: u64,
    #[serde(default)]
    pub checks: Vec<DatabaseQueryCheckConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DatabaseQueryCheckConfig {
    pub name: String,
    /// Strictly read-only SQL query returning a single numeric scalar value.
    pub query: String,
    #[serde(default)]
    pub warn_above: Option<f64>,
    #[serde(default)]
    pub critical_above: Option<f64>,
}

fn default_db_timeout_secs() -> u64 {
    5
}

fn default_db_conn_warn_pct() -> f32 {
    80.0
}

fn default_slow_query_spike() -> u64 {
    5
}

/// Strictly validate that a configured database check query is single-statement and read-only.
pub fn validate_readonly_sql(query: &str) -> Result<(), String> {
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return Err("query cannot be empty".to_string());
    }
    if trimmed.contains(';') {
        return Err("semicolons / multi-statement queries are not allowed".to_string());
    }
    if trimmed.contains("--")
        || trimmed.contains("/*")
        || trimmed.contains("*/")
        || trimmed.contains('#')
    {
        return Err("SQL comments are not allowed in check queries".to_string());
    }

    let upper = trimmed.to_ascii_uppercase();
    if !(upper.starts_with("SELECT ") || upper.starts_with("SHOW ")) {
        return Err("query must start with SELECT or SHOW".to_string());
    }

    let forbidden = [
        "INSERT",
        "UPDATE",
        "DELETE",
        "DROP",
        "ALTER",
        "TRUNCATE",
        "CREATE",
        "REPLACE",
        "MERGE",
        "GRANT",
        "REVOKE",
        "SET",
        "CALL",
        "DO",
        "EXEC",
        "EXECUTE",
        "PREPARE",
        "DEALLOCATE",
        "COPY",
        "OUTFILE",
        "DUMPFILE",
        "LOAD_FILE",
        "INTO",
        "LOCK",
        "UNLOCK",
        "FLUSH",
        "RESET",
        "KILL",
        "SHUTDOWN",
        "VACUUM",
        "ANALYZE",
        "REINDEX",
        "CLUSTER",
        "SYSTEM",
        "SLEEP",
        "BENCHMARK",
        "PG_SLEEP",
        "PG_SLEEP_FOR",
        "PG_SLEEP_UNTIL",
        "PG_READ_FILE",
        "PG_READ_BINARY_FILE",
        "PG_LS_DIR",
        "PG_STAT_FILE",
        "PG_TERMINATE_BACKEND",
        "PG_CANCEL_BACKEND",
        "PG_RELOAD_CONF",
        "PG_ROTATE_LOGFILE",
        "LO_IMPORT",
        "LO_EXPORT",
        "LO_PUT",
        "LO_FROM_BYTEA",
        "DBLINK",
        "DBLINK_EXEC",
        "DBLINK_CONNECT",
    ];
    for token in upper.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
        if forbidden.contains(&token) || token.starts_with("XP_") {
            return Err(format!(
                "forbidden SQL keyword or function '{token}' in read-only check"
            ));
        }
    }

    Ok(())
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct AlertsConfig {
    /// When true, alert immediately when a new unexpected TCP/UDP listening port opens
    /// compared to the startup baseline and `allowed_ports`.
    pub watch_listening_ports: bool,
    /// Optional list of expected listening port numbers ignored by `watch_listening_ports`.
    pub allowed_ports: Vec<u16>,
    pub telegram: Option<TelegramAlertConfig>,
    pub webhooks: Vec<WebhookAlertConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct TelegramAlertConfig {
    pub enabled: bool,
    pub bot_token: String,
    pub chat_id: String,
    pub cooldown_minutes: u64,
}

impl Default for TelegramAlertConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            bot_token: String::new(),
            chat_id: String::new(),
            cooldown_minutes: 15,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum AlertSeverity {
    Info,
    Warning,
    High,
    Critical,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WebhookAlertConfig {
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub url: String,
    #[serde(default = "default_webhook_method")]
    pub method: String,
    #[serde(default = "default_min_severity")]
    pub min_severity: AlertSeverity,
    #[serde(default = "default_webhook_timeout_secs")]
    pub timeout_secs: u64,
    #[serde(default = "default_cooldown_minutes")]
    pub cooldown_minutes: u64,
    #[serde(default)]
    pub hmac_secret: Option<String>,
    #[serde(default)]
    pub headers: HashMap<String, String>,
}

fn default_true() -> bool {
    true
}

fn default_webhook_method() -> String {
    "POST".to_string()
}

fn default_min_severity() -> AlertSeverity {
    AlertSeverity::Warning
}

fn default_webhook_timeout_secs() -> u64 {
    10
}

fn default_cooldown_minutes() -> u64 {
    15
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_empty_config_with_valid_defaults() {
        let cfg = Config::from_toml_str("").expect("empty TOML should produce valid defaults");
        assert_eq!(cfg.server.poll_interval_secs, 30);
        assert_eq!(cfg.server.retention_days, 7);
        assert_eq!(cfg.server.sqlite_path, PathBuf::from("./sentinel.db"));
        assert_eq!(cfg.mcp.transport, McpTransport::Stdio);
        assert_eq!(cfg.thresholds.cpu_percent, 85.0);
        assert!(cfg.endpoints.is_empty());
        assert!(cfg.logs.is_empty());
        assert!(cfg.alerts.webhooks.is_empty());
    }

    #[test]
    fn parses_example_config_file() {
        let example_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("config.example.toml");
        let cfg = Config::from_file(&example_path)
            .expect("config.example.toml must always parse and validate cleanly");

        assert!(cfg.server.hostname.is_none());
        assert!(cfg.security.auto_detect_runtimes);
        assert_eq!(cfg.mcp.transport, McpTransport::Http);
        assert_eq!(cfg.mcp.bind_address, "127.0.0.1:8787");
        assert_eq!(cfg.endpoints.len(), 2);
        assert_eq!(cfg.logs.len(), 1);
        assert_eq!(cfg.alerts.webhooks.len(), 1);

        let webhook = &cfg.alerts.webhooks[0];
        assert_eq!(webhook.name, "ops-bot");
        assert!(!webhook.enabled);
        assert_eq!(webhook.method, "POST");
        assert_eq!(webhook.min_severity, AlertSeverity::Warning);
        assert_eq!(webhook.timeout_secs, 10);
        assert_eq!(webhook.cooldown_minutes, 15);
        assert_eq!(
            webhook.hmac_secret.as_deref(),
            Some("optional-shared-secret")
        );
        assert_eq!(
            webhook.headers.get("Authorization").map(String::as_str),
            Some("Bearer YOUR_WEBHOOK_TOKEN")
        );
        assert_eq!(
            webhook.headers.get("Content-Type").map(String::as_str),
            Some("application/json")
        );
    }

    #[test]
    fn parses_multiple_named_webhooks_with_defaults_and_overrides() {
        let raw = r#"
[[alerts.webhooks]]
name = "ops-bot"
enabled = true
url = "https://hooks.example.com/hook"
min_severity = "warning"
timeout_secs = 10
cooldown_minutes = 15
hmac_secret = "shared-secret"

[alerts.webhooks.headers]
Authorization = "Bearer token123"
X-API-Key = "abc"

[[alerts.webhooks]]
name = "discord-critical"
url = "https://discord.com/api/webhooks/1/2"
min_severity = "critical"
"#;

        let cfg = Config::from_toml_str(raw).expect("valid multi-webhook config");
        assert_eq!(cfg.alerts.webhooks.len(), 2);

        let first = &cfg.alerts.webhooks[0];
        assert_eq!(first.name, "ops-bot");
        assert_eq!(first.method, "POST");
        assert_eq!(first.headers.len(), 2);

        let second = &cfg.alerts.webhooks[1];
        assert_eq!(second.name, "discord-critical");
        assert!(second.enabled);
        assert_eq!(second.min_severity, AlertSeverity::Critical);
        assert_eq!(second.timeout_secs, 10);
        assert_eq!(second.cooldown_minutes, 15);
        assert!(second.hmac_secret.is_none());
        assert!(second.headers.is_empty());
    }

    #[test]
    fn severity_ordering_is_monotonic() {
        assert!(AlertSeverity::Info < AlertSeverity::Warning);
        assert!(AlertSeverity::Warning < AlertSeverity::High);
        assert!(AlertSeverity::High < AlertSeverity::Critical);
    }

    #[test]
    fn rejects_http_mcp_without_bearer_token() {
        let raw = r#"
[mcp]
enabled = true
transport = "http"
bind_address = "127.0.0.1:8787"
"#;
        let err = Config::from_toml_str(raw).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("mcp.bearer_token"), "unexpected error: {msg}");
    }

    #[test]
    fn rejects_invalid_regex_and_duplicate_names_and_bad_thresholds() {
        let raw = r#"
[server]
poll_interval_secs = 0
retention_days = 0

[thresholds]
cpu_percent = 120.0
ram_percent = 0.0

[[endpoints]]
name = "api"
url = "ftp://invalid.local"

[[endpoints]]
name = "api"
url = "tcp://missing-port"

[[logs]]
name = "app"
path = "/var/log/app.log"
error_regex = "[unclosed"

[alerts.telegram]
enabled = true
bot_token = ""
chat_id = ""

[[alerts.webhooks]]
name = "hook1"
enabled = true
url = "not-a-url"
method = "DELETE"
timeout_secs = 0

[[alerts.webhooks]]
name = "hook1"
enabled = false
url = "https://example.com"
"#;
        let err = Config::from_toml_str(raw).unwrap_err();
        let ConfigError::Validation(list) = err else {
            panic!("expected validation error, got {err:?}");
        };
        let joined = list.join("\n");
        assert!(joined.contains("poll_interval_secs"));
        assert!(joined.contains("retention_days"));
        assert!(joined.contains("cpu_percent"));
        assert!(joined.contains("ram_percent"));
        assert!(joined.contains("must start with http://"));
        assert!(joined.contains("duplicate endpoint name 'api'"));
        assert!(joined.contains("must specify host:port"));
        assert!(joined.contains("error_regex is invalid"));
        assert!(joined.contains("alerts.telegram.bot_token"));
        assert!(joined.contains("alerts.telegram.chat_id"));
        assert!(joined.contains("method 'DELETE'"));
        assert!(joined.contains("duplicate webhook name 'hook1'"));
    }

    #[test]
    fn accepts_ipv6_tcp_endpoint() {
        let raw = r#"
[[endpoints]]
name = "local-v6"
url = "tcp://[::1]:5432"
timeout_secs = 2
"#;
        let cfg = Config::from_toml_str(raw).expect("IPv6 tcp endpoint should be valid");
        assert_eq!(cfg.endpoints[0].url, "tcp://[::1]:5432");
    }

    #[test]
    fn effective_hostname_prefers_override() {
        let mut cfg = Config::default();
        cfg.server.hostname = Some("custom-node".to_string());
        assert_eq!(cfg.effective_hostname(), "custom-node");
    }

    #[test]
    fn allows_disabled_webhook_with_placeholder_url_and_reports_missing_file() {
        let raw = r#"
[[alerts.webhooks]]
name = "disabled-bot"
enabled = false
url = ""
"#;
        let cfg = Config::from_toml_str(raw).expect("disabled webhook should not require URL");
        assert_eq!(cfg.alerts.webhooks.len(), 1);
        assert!(!cfg.alerts.webhooks[0].enabled);

        let missing = Config::from_file("/nonexistent/path/sentinel-config.toml");
        assert!(matches!(missing, Err(ConfigError::Io { .. })));
    }

    #[test]
    fn expands_env_vars_and_validates_fleet_config() {
        std::env::set_var("SENTINEL_TEST_TOKEN_VAR", "my-secret-hub-token");
        let raw = r#"
[server]
tags = ["prod", "eu-west"]

[fleet]
push_enabled = true
hub_url = "https://hub.example.com/api/v1/ingest"
hub_token = "${SENTINEL_TEST_TOKEN_VAR}"
push_interval_secs = 45
"#;
        let cfg = Config::from_toml_str(raw).expect("valid fleet config with env var");
        assert_eq!(cfg.server.tags, vec!["prod", "eu-west"]);
        assert!(cfg.fleet.push_enabled);
        assert_eq!(cfg.fleet.hub_token.as_deref(), Some("my-secret-hub-token"));
        assert_eq!(cfg.fleet.push_interval_secs, 45);
        std::env::remove_var("SENTINEL_TEST_TOKEN_VAR");

        // Unset env var remains untouched
        assert_eq!(
            expand_env_vars("token=${SENTINEL_UNSET_XYZ_123}"),
            "token=${SENTINEL_UNSET_XYZ_123}"
        );
    }
}
