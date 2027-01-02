use std::path::PathBuf;

use clap::{Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(
    name = "sentinel-monitor",
    version,
    about = "Lightweight, non-root Linux server monitor and security triage daemon"
)]
pub struct Cli {
    /// Path to configuration file (TOML). Defaults to ./config.toml or ~/.config/sentinel-monitor/config.toml.
    #[arg(short, long, global = true, env = "SENTINEL_CONFIG")]
    pub config: Option<PathBuf>,

    #[command(subcommand)]
    pub command: Command,
}

impl Cli {
    /// Resolve the configuration file path: explicit `--config` / `SENTINEL_CONFIG`,
    /// otherwise `./config.toml` if present, otherwise `$XDG_CONFIG_HOME/sentinel-monitor/config.toml`
    /// or `$HOME/.config/sentinel-monitor/config.toml`.
    pub fn resolve_config_path(&self) -> PathBuf {
        if let Some(ref explicit) = self.config {
            return explicit.clone();
        }
        let local = PathBuf::from("config.toml");
        if local.exists() {
            return local;
        }
        if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
            let candidate = PathBuf::from(xdg)
                .join("sentinel-monitor")
                .join("config.toml");
            if candidate.exists() {
                return candidate;
            }
        }
        if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
            let candidate = PathBuf::from(home)
                .join(".config")
                .join("sentinel-monitor")
                .join("config.toml");
            if candidate.exists() {
                return candidate;
            }
        }
        local
    }
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Start the non-root monitoring daemon (collector, alerting, CVE scanner, and MCP server)
    Run,

    /// Run a one-shot non-root collection and display current server status
    Status {
        /// Output collected status as pretty-printed JSON
        #[arg(long)]
        json: bool,
    },

    /// Parse and validate config.toml without starting the daemon
    CheckConfig,

    /// Start the strictly read-only MCP server on stdio (for local AI agent integration)
    Mcp,

    /// Run a one-shot non-root software inventory and CVE scan against OSV.dev and CISA KEV
    Scan {
        /// Output scan report as pretty-printed JSON
        #[arg(long)]
        json: bool,
    },

    /// Generate a full self-contained HTML (or JSON) health, CVE, EOL, DB, and log report
    Report {
        /// Output file path (writes to stdout if omitted)
        #[arg(short, long)]
        output: Option<PathBuf>,

        /// Output format: "html" (default) or "json"
        #[arg(short, long, default_value = "html")]
        format: String,

        /// Force a fresh non-root CVE & EOL scan before generating the report
        #[arg(long)]
        refresh_scan: bool,
    },

    /// Open an interactive terminal dashboard (TUI) for live server, DB, CVE, EOL, and log inspection
    #[command(visible_aliases = ["ui", "dashboard"])]
    Tui {
        /// Auto-refresh interval in seconds (minimum 2s)
        #[arg(long, default_value_t = 5)]
        refresh_secs: u64,
    },

    /// Run a central Fleet Hub server aggregating reports from multiple Sentinel-Monitor agents
    /// with a unified Fleet HTML dashboard (`/report`), JSON API (`/api/v1/nodes`), and read-only Fleet MCP (`/mcp`)
    Hub,

    /// Check for and install the latest Ed25519-signed Sentinel-Monitor release in-place
    #[command(visible_alias = "self-update")]
    Update {
        /// Only check if a newer version is available without installing
        #[arg(long)]
        check: bool,
    },

    /// Alerting utilities (e.g. `sentinel-monitor alert test`)
    Alert {
        #[command(subcommand)]
        action: AlertCommand,
    },

    /// Manage OAuth 2.1 remote MCP clients and tokens (list / revoke)
    Oauth {
        #[command(subcommand)]
        action: OAuthCommand,
    },

    /// Display version, author, and GitHub repository information
    About,
}

#[derive(Debug, Subcommand)]
pub enum OAuthCommand {
    /// List registered OAuth 2.1 clients and active token counts
    List,
    /// Revoke OAuth 2.1 tokens (and client registration) for a client ID or --all
    Revoke {
        /// Specific client_id to revoke (from `sentinel-monitor oauth list`)
        client_id: Option<String>,
        /// Revoke all registered OAuth 2.1 clients and active tokens
        #[arg(long)]
        all: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum AlertCommand {
    /// Send a test alert to all enabled Telegram and webhook channels in config.toml
    Test {
        /// Optionally test only a specific channel ("telegram" or a webhook name)
        #[arg(long)]
        channel: Option<String>,
    },
}
