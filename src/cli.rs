use std::path::PathBuf;

use clap::{Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(
    name = "sentinel-monitor",
    version,
    about = "Lightweight, non-root Linux server monitor and security triage daemon"
)]
pub struct Cli {
    /// Path to configuration file (TOML)
    #[arg(
        short,
        long,
        global = true,
        env = "SENTINEL_CONFIG",
        default_value = "config.toml"
    )]
    pub config: PathBuf,

    #[command(subcommand)]
    pub command: Command,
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
}
