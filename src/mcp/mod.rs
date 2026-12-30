pub mod http;
pub mod oauth;

use rmcp::{
    handler::server::{router::tool::ToolRouter, wrapper::Parameters},
    model::{CallToolResult, ContentBlock, ServerCapabilities, ServerConfig},
    schemars, tool, tool_handler, tool_router, ServerHandler, ServiceExt,
};
use serde::Deserialize;
use serde_json::json;

use crate::collector::proc_net;
use crate::collector::system::SystemCollector;
use crate::config::Config;
use crate::logs::{self, LogQuery};
use crate::models::SystemSnapshot;
use crate::security::SecurityScanner;
use crate::storage::Storage;

/// Parameters for `get_top_processes`.
#[derive(Debug, Default, Deserialize, schemars::JsonSchema)]
pub struct TopProcessesParams {
    /// Sort order: "cpu" (default) or "memory".
    #[serde(default)]
    pub sort_by: Option<String>,
    /// Maximum number of processes to return (default 10, max 50).
    #[serde(default)]
    pub limit: Option<usize>,
}

/// Parameters for `query_logs`.
#[derive(Debug, Default, Deserialize, schemars::JsonSchema)]
pub struct QueryLogsParams {
    /// Optional configured log source name from [[logs]] in config.toml.
    #[serde(default)]
    pub source: Option<String>,
    /// Optional regex pattern to filter matching log lines.
    #[serde(default)]
    pub pattern: Option<String>,
    /// Optional case-insensitive keyword filter.
    #[serde(default)]
    pub keyword: Option<String>,
    /// When true, return only lines matching the configured error_regex.
    #[serde(default)]
    pub errors_only: Option<bool>,
    /// Maximum number of redacted lines to return (default 100, max 500).
    #[serde(default)]
    pub max_lines: Option<usize>,
}

/// Parameters for `get_cve_report`.
#[derive(Debug, Default, Deserialize, schemars::JsonSchema)]
pub struct CveReportParams {
    /// Optional severity filter: CRITICAL, HIGH, MEDIUM, or LOW.
    #[serde(default)]
    pub severity: Option<String>,
    /// When true, return only CISA KEV (Known Exploited Vulnerabilities) matches.
    #[serde(default)]
    pub kev_only: Option<bool>,
}

/// Parameters for `get_recent_alerts`.
#[derive(Debug, Default, Deserialize, schemars::JsonSchema)]
pub struct RecentAlertsParams {
    /// Maximum number of alert records to return (default 25, max 200).
    #[serde(default)]
    pub limit: Option<usize>,
}

/// Parameters for `get_outdated_software`.
#[derive(Debug, Default, Deserialize, schemars::JsonSchema)]
pub struct OutdatedSoftwareParams {
    /// When true, return only EOL, EOL_SOON, or OUTDATED components.
    #[serde(default)]
    pub only_issues: Option<bool>,
}

/// Strictly read-only MCP server exposing host health, redacted logs,
/// CVE findings, and alert history.
#[derive(Clone)]
pub struct SentinelMcpServer {
    config: Config,
    storage: Storage,
    scanner: SecurityScanner,
    #[allow(dead_code)]
    tool_router: ToolRouter<Self>,
}

impl SentinelMcpServer {
    pub fn new(config: Config, storage: Storage, scanner: SecurityScanner) -> Self {
        Self {
            config,
            storage,
            scanner,
            tool_router: Self::tool_router(),
        }
    }

    pub(crate) fn config(&self) -> &Config {
        &self.config
    }

    pub(crate) fn storage(&self) -> &Storage {
        &self.storage
    }

    pub(crate) async fn load_or_collect_snapshot(&self) -> SystemSnapshot {
        let storage = self.storage.clone();
        if let Ok(Ok(Some(snap))) =
            tokio::task::spawn_blocking(move || storage.latest_snapshot()).await
        {
            return snap;
        }
        let mut sys = SystemCollector::new(
            self.config.server.hostname.clone(),
            self.config.server.top_processes_count,
        );
        sys.collect().await
    }
}

#[tool_router]
impl SentinelMcpServer {
    #[tool(
        description = "Get current non-root server health: CPU, RAM, swap, mounted disks, load average, uptime, and endpoint check status."
    )]
    async fn get_system_health(&self) -> CallToolResult {
        let storage = self.storage.clone();
        let (snapshot, db_pair) = tokio::join!(
            self.load_or_collect_snapshot(),
            tokio::task::spawn_blocking(move || {
                let endpoints = storage.latest_endpoint_checks().unwrap_or_default();
                let databases = storage.latest_database_checks().unwrap_or_default();
                (endpoints, databases)
            })
        );
        let (endpoints, databases) = db_pair.unwrap_or_default();

        let payload = json!({
            "hostname": snapshot.hostname,
            "recorded_at": snapshot.recorded_at,
            "uptime_secs": snapshot.uptime_secs,
            "cpu_usage_percent": snapshot.cpu_usage_percent,
            "load_average": {
                "1m": snapshot.load_avg_1m,
                "5m": snapshot.load_avg_5m,
                "15m": snapshot.load_avg_15m,
            },
            "memory": {
                "used_bytes": snapshot.ram_used_bytes,
                "total_bytes": snapshot.ram_total_bytes,
                "used_percent": snapshot.ram_usage_percent(),
                "swap_used_bytes": snapshot.swap_used_bytes,
                "swap_total_bytes": snapshot.swap_total_bytes,
            },
            "disks": snapshot.disks,
            "endpoints": endpoints,
            "databases": databases,
        });

        ok_json(&payload)
    }

    #[tool(
        description = "Get top N processes visible to the non-root user, sorted by CPU or memory usage."
    )]
    async fn get_top_processes(
        &self,
        Parameters(params): Parameters<TopProcessesParams>,
    ) -> CallToolResult {
        let snapshot = self.load_or_collect_snapshot().await;
        let sort_by = params
            .sort_by
            .as_deref()
            .unwrap_or("cpu")
            .trim()
            .to_ascii_lowercase();
        let limit = params
            .limit
            .unwrap_or(self.config.server.top_processes_count)
            .clamp(1, 50);

        let processes = if sort_by == "memory" || sort_by == "ram" || sort_by == "mem" {
            snapshot
                .top_memory_processes
                .into_iter()
                .take(limit)
                .collect::<Vec<_>>()
        } else {
            snapshot
                .top_cpu_processes
                .into_iter()
                .take(limit)
                .collect::<Vec<_>>()
        };

        ok_json(&json!({
            "hostname": snapshot.hostname,
            "recorded_at": snapshot.recorded_at,
            "sort_by": sort_by,
            "processes": processes,
        }))
    }

    #[tool(
        description = "List listening TCP/UDP ports parsed from /proc/net/* without root, including best-effort PID and process name for user-owned sockets."
    )]
    async fn get_open_ports(&self) -> CallToolResult {
        let storage = self.storage.clone();
        let ports = tokio::task::spawn_blocking(move || match storage.latest_listening_ports() {
            Ok(Some(ports)) => ports,
            _ => proc_net::collect_listening_ports(),
        })
        .await
        .unwrap_or_default();

        ok_json(&json!({
            "hostname": self.config.effective_hostname(),
            "count": ports.len(),
            "listening_ports": ports,
        }))
    }

    #[tool(
        description = "Query recent lines strictly from allowlisted [[logs]] files in config.toml with optional regex or keyword filtering. All secrets and PII are automatically redacted."
    )]
    async fn query_logs(&self, Parameters(params): Parameters<QueryLogsParams>) -> CallToolResult {
        let req = LogQuery {
            source: params.source,
            pattern: params.pattern,
            keyword: params.keyword,
            max_lines: params.max_lines,
            errors_only: params.errors_only.unwrap_or(false),
        };

        match logs::query_logs_async(self.config.logs.clone(), req).await {
            Ok(result) => ok_json(&result),
            Err(err) => CallToolResult::error(vec![ContentBlock::text(err.to_string())]),
        }
    }

    #[tool(
        description = "List active cached CVE findings and distro security advisories (OSV.dev, NVD 2.0, CISA KEV, DNF/YUM, APT) affecting this server, filterable by severity (CRITICAL, HIGH, MEDIUM, LOW) and CISA KEV status."
    )]
    async fn get_cve_report(
        &self,
        Parameters(params): Parameters<CveReportParams>,
    ) -> CallToolResult {
        let kev_only = params.kev_only.unwrap_or(false);
        let severity = params.severity;
        let storage = self.storage.clone();
        match tokio::task::spawn_blocking(move || {
            storage.query_cve_findings(severity.as_deref(), kev_only)
        })
        .await
        {
            Ok(Ok(findings)) => ok_json(&json!({
                "hostname": self.config.effective_hostname(),
                "count": findings.len(),
                "findings": findings,
            })),
            Ok(Err(err)) => CallToolResult::error(vec![ContentBlock::text(err.to_string())]),
            Err(err) => CallToolResult::error(vec![ContentBlock::text(err.to_string())]),
        }
    }

    #[tool(description = "Retrieve recent alert delivery history stored in SQLite.")]
    async fn get_recent_alerts(
        &self,
        Parameters(params): Parameters<RecentAlertsParams>,
    ) -> CallToolResult {
        let limit = params.limit.unwrap_or(25).clamp(1, 200);
        let storage = self.storage.clone();
        match tokio::task::spawn_blocking(move || storage.recent_alerts(limit)).await {
            Ok(Ok(alerts)) => ok_json(&json!({
                "hostname": self.config.effective_hostname(),
                "count": alerts.len(),
                "alerts": alerts,
            })),
            Ok(Err(err)) => CallToolResult::error(vec![ContentBlock::text(err.to_string())]),
            Err(err) => CallToolResult::error(vec![ContentBlock::text(err.to_string())]),
        }
    }

    #[tool(
        description = "Get latest read-only database health metrics (connections, slow queries, uptime, database size, and custom read-only SQL checks)."
    )]
    async fn get_database_health(&self) -> CallToolResult {
        let storage = self.storage.clone();
        match tokio::task::spawn_blocking(move || storage.latest_database_checks()).await {
            Ok(Ok(databases)) => ok_json(&json!({
                "hostname": self.config.effective_hostname(),
                "count": databases.len(),
                "databases": databases,
            })),
            Ok(Err(err)) => CallToolResult::error(vec![ContentBlock::text(err.to_string())]),
            Err(err) => CallToolResult::error(vec![ContentBlock::text(err.to_string())]),
        }
    }

    #[tool(
        description = "Check OS and runtime lifecycle/patch freshness (PHP, MariaDB, OpenSSL, Nginx, Python, Node, OS distro) cached from endoflife.date."
    )]
    async fn get_outdated_software(
        &self,
        Parameters(params): Parameters<OutdatedSoftwareParams>,
    ) -> CallToolResult {
        let only_issues = params.only_issues.unwrap_or(false);
        let storage = self.storage.clone();
        match tokio::task::spawn_blocking(move || storage.query_eol_findings(only_issues)).await {
            Ok(Ok(items)) => ok_json(&json!({
                "hostname": self.config.effective_hostname(),
                "count": items.len(),
                "components": items,
            })),
            Ok(Err(err)) => CallToolResult::error(vec![ContentBlock::text(err.to_string())]),
            Err(err) => CallToolResult::error(vec![ContentBlock::text(err.to_string())]),
        }
    }

    #[tool(
        description = "Trigger an immediate, rate-limited non-root software inventory, CVE (OSV.dev, NVD 2.0, CISA KEV), DNF/YUM & APT security advisory, and endoflife.date EOL refresh."
    )]
    async fn run_security_scan(&self) -> CallToolResult {
        match self.scanner.run_scan(true).await {
            Ok(report) => ok_json(&report),
            Err(err) => CallToolResult::error(vec![ContentBlock::text(err.to_string())]),
        }
    }
}

#[tool_handler]
impl ServerHandler for SentinelMcpServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build()).with_instructions(
            "Sentinel-Monitor is a strictly read-only server monitoring and security triage assistant. \
             All log outputs are redacted for secrets and PII.",
        )
    }
}

fn ok_json<T: serde::Serialize>(value: &T) -> CallToolResult {
    match serde_json::to_string(value) {
        Ok(text) => CallToolResult::success(vec![ContentBlock::text(text)]),
        Err(err) => CallToolResult::error(vec![ContentBlock::text(format!(
            "failed to serialize response: {err}"
        ))]),
    }
}

/// Serve the read-only MCP server over stdio (JSON-RPC on stdin/stdout; logs must stay on stderr).
pub async fn serve_stdio(server: SentinelMcpServer) -> anyhow::Result<()> {
    let service = server.serve(rmcp::transport::stdio()).await?;
    service.waiting().await?;
    Ok(())
}
