# Project Specification: Sentinel-Monitor (Non-Root Rust Server Monitor & Security Agent)

## 1. Overview & Goals
Build a lightweight, single-binary, **non-root** Linux server monitoring and security triage daemon written in **Rust**.
The tool must:
1. Continuously monitor server health, logs, and endpoints **strictly without root/sudo privileges**.
2. Detect anomalies, threshold breaches, and service failures, and send deduplicated alerts (Telegram, named Webhooks).
3. Track installed software/packages and scan them against **CVE databases (OSV.dev, CISA KEV)** with a focus on server runtimes and emerging AI/MCP/supply-chain threats.
4. Expose a built-in, strictly **read-only MCP (Model Context Protocol) server** so AI agents can inspect server health, triage logs, and review CVE reports safely.

## 2. Hard Constraints (Non-Negotiable)
- **Zero Root Access Required:** Must run as a standard unprivileged Linux user. Never invoke `sudo`, privileged eBPF, or root-only syscalls.
  - System metrics: read from `/proc` and `/sys` (via `sysinfo` crate).
  - Network/Ports: parse `/proc/net/tcp`, `/proc/net/tcp6`, `/proc/net/udp`, and `/proc/net/udp6` gracefully (handle unreadable PIDs without crashing).
  - Logs: tail only user-readable log files defined in `config.toml` (plus optional `journalctl --user` if available).
  - Package/Runtime inventory: read world-readable package lists (e.g., `/var/lib/dpkg/status`, `rpm -qa`) and user-space binary versions (`php -v`, `node -v`, `lighttpd -v`, etc.) plus optional lockfile scanning (`composer.lock`, `package-lock.json`, `Cargo.lock`).
- **Read-Only Security Posture:** The MCP server must NEVER execute arbitrary shell commands or modify system state.
- **Secret Redaction:** All log snippets and outputs returned via MCP or alerts must pass through a regex redaction pipeline (masking Bearer tokens, API keys, passwords, private keys, emails/PII).
- **Single Static Binary:** Easy to deploy on any Linux server without Python/Node dependencies.

## 3. Tech Stack (Rust)
- **Async Runtime:** `tokio` (full)
- **MCP Server:** `rmcp` (official Rust MCP SDK) supporting:
  - `stdio` transport (for local agent testing)
  - `Streamable HTTP` transport via `axum` (for remote access behind Tailscale/Cloudflare Tunnel, protected by static Bearer token from `config.toml`)
- **System Metrics:** `sysinfo`
- **Storage:** Embedded SQLite (`rusqlite` with `bundled` feature) for metric history, alert cooldowns, and CVE cache
- **HTTP Client:** `reqwest` (`rustls-tls`, no OpenSSL system dependency)
- **Config & Logging:** `serde`, `toml`, `tracing`, `tracing-subscriber`, `regex`, `clap`

## 4. Core Modules

### A. Collector Module (`src/collector/`)
- Polls every N seconds (configurable, default 30s):
  - CPU usage, load average (1m/5m/15m), RAM & swap usage.
  - Disk usage & inodes for mounted partitions.
  - Top N processes by CPU and RAM.
  - Listening TCP/UDP ports (from `/proc/net/*`).
  - Custom HTTP/HTTPS & TCP endpoint health checks (status code, latency).
- Stores rolling metrics in SQLite with configurable retention (default 7 days).

### B. Log Triage & Redaction (`src/logs/`)
- Watches configured log file paths (handling log rotation gracefully).
- Provides filtered tailing (by time window, severity regex, or keyword).
- Applies mandatory secret/PII redaction before returning any line.

### C. CVE & AI Threat Scanner (`src/security/`)
- Runs on a configurable schedule (default every 6 hours) plus on-demand via MCP.
- Collects local inventory without root:
  - OS packages (`/var/lib/dpkg/status` or `rpm -qa`).
  - Configured runtimes/binaries (e.g., PHP, Node, ClickHouse, MariaDB, lighttpd, Docker, OpenSSL).
  - Optional project lockfiles (`Cargo.lock`, `package-lock.json`, `composer.lock`).
- Queries **OSV.dev API** (batch endpoint) and **CISA KEV** JSON feed.
- Tracks AI-specific / agentic / MCP / supply-chain CVEs (configurable keyword/ecosystem watchlist).
- Caches results in SQLite and flags newly discovered `HIGH` or `CRITICAL` vulnerabilities.

### D. Alerting Engine (`src/alerts/`)
- Evaluates rules after each collection / CVE scan:
  - CPU/RAM/Disk threshold breaches (with sustained duration to avoid spikes).
  - Endpoint down / high latency.
  - Critical log pattern spikes (e.g., sudden 5xx errors or OOM kills).
  - New `CRITICAL`/`HIGH` CVE or CISA KEV match on local inventory.
- Channels (all optional, enabled independently in `config.toml`):
  - **Telegram Bot API** (bot token + chat ID).
  - **Multiple Named Webhooks (`[[alerts.webhooks]]`)**: designed for custom bots, Discord, Slack, or automation pipelines:
    - Configurable per-webhook `enabled`, `name`, `url`, HTTP `method` (default `POST`), `timeout_secs`.
    - Custom HTTP headers (e.g., `Authorization: Bearer ...` or `X-API-Key`).
    - Optional `hmac_secret` to attach an `X-Sentinel-Signature-256` header (HMAC-SHA256 of the raw JSON body) so the receiving bot can verify authenticity.
    - Optional severity filter per webhook (`min_severity`: `"info" | "warning" | "high" | "critical"`).
    - Retry with exponential backoff (e.g., 3 attempts) on 5xx / network errors, without blocking the collector loop.
    - Standardized JSON payload:
      ```json
      {
        "event_id": "uuid-v4",
        "timestamp": "2026-12-26T14:55:00Z",
        "server": "prod-web-01",
        "category": "metric | endpoint | log | cve",
        "severity": "critical",
        "title": "New Critical CVE Detected",
        "summary": "Human-readable alert summary",
        "details": {
          "cve_id": "CVE-2026-XXXX",
          "package": "php",
          "redacted_snippet": "..."
        }
      }
      ```
- Includes deduplication and per-rule/per-channel cooldowns stored in SQLite.

### E. Built-in MCP Server (`src/mcp/`)
Expose the following strictly **read-only** MCP tools:
1. `get_system_health`: Current CPU, RAM, disk, load average, uptime, and endpoint status.
2. `get_top_processes`: Top N processes sorted by CPU or memory.
3. `get_open_ports`: Listening TCP/UDP sockets and accessible process info.
4. `query_logs`: Fetch recent log lines from allowed paths with optional regex filter (always redacted).
5. `get_cve_report`: List active CVEs affecting this server, filterable by severity (`CRITICAL`, `HIGH`, `MEDIUM`) and KEV status.
6. `get_recent_alerts`: History of triggered alerts and their status.
7. `run_security_scan`: Trigger an immediate non-root inventory & CVE refresh (rate-limited).

## 5. Configuration (`config.toml`)
Provide a clean `config.example.toml` covering:
- `[server]`: `hostname` (override), poll interval, SQLite path, retention days, top processes count.
- `[mcp]`: enabled, transport (`stdio` | `http`), bind address (`127.0.0.1:8787`), bearer token.
- `[thresholds]`: CPU %, RAM %, Disk %, sustained seconds.
- `[[endpoints]]`: name, url, expected status, timeout.
- `[[logs]]`: name, path, error regex.
- `[security]`: scan interval hours, lockfile paths, extra runtime commands, AI/CVE watchlist keywords.
- `[alerts.telegram]`: `enabled`, `bot_token`, `chat_id`, `cooldown_minutes`.
- `[[alerts.webhooks]]`: repeatable array of optional webhook targets (`name`, `enabled`, `url`, `method`, `min_severity`, `timeout_secs`, `cooldown_minutes`, `hmac_secret`, `[alerts.webhooks.headers]`).

Example webhook configuration for a custom alert bot:
```toml
[[alerts.webhooks]]
name = "ops-bot"
enabled = true
url = "https://hooks.example.com/webhook/sentinel"
min_severity = "warning"
timeout_secs = 10
cooldown_minutes = 15
hmac_secret = "optional-shared-secret"

[alerts.webhooks.headers]
Authorization = "Bearer YOUR_WEBHOOK_TOKEN"
Content-Type = "application/json"
```

## 6. Phased Implementation Plan
Build strictly in phases. Do not move to the next phase until the current phase compiles cleanly and passes unit tests:

- **Phase 1 (MVP Core):** Cargo workspace/project setup, `config.toml` parser, SQLite schema, non-root `collector` module, and CLI subcommands (`run`, `status`, `check-config`).
- **Phase 2 (MCP Server):** Integrate `rmcp` with `stdio` and `Streamable HTTP` (Bearer auth). Implement `get_system_health`, `get_top_processes`, `get_open_ports`, and `query_logs` with secret redaction.
- **Phase 3 (Alerting):** Implement rule engine, SQLite cooldowns, Telegram and named Webhook notifiers (with HMAC signing and retries).
- **Phase 4 (CVE & AI Threat Scanner):** Implement non-root inventory collector, OSV.dev batch client, CISA KEV fetcher, and `get_cve_report` / `run_security_scan` MCP tools.
- **Phase 5 (Packaging):** Finalize `systemd --user` service template (non-root), GitHub Actions CI/CD for Linux `x86_64` / `aarch64` release binaries, and polished `README.md`.

## 7. Static Build, CI/CD & Non-Root Deployment

### A. Cargo Build Requirements (`Cargo.toml`)
Ensure the binary compiles into a **fully static Linux executable** with zero runtime dependencies (no `glibc`, no system `OpenSSL`, no system `libsqlite3`):
- Use `rustls` exclusively for TLS (`reqwest` with `default-features = false, features = ["rustls-tls", "json"]`).
- Use `rusqlite` with `features = ["bundled"]`.
- Include an optimized release profile in `Cargo.toml`:
  ```toml
  [profile.release]
  opt-level = 3
  lto = true
  codegen-units = 1
  strip = true
  panic = "abort"
  ```

### B. GitHub Actions Workflow (`.github/workflows/release.yml`)
Create a GitHub Actions workflow that builds static Linux binaries automatically without requiring Rust on target servers:
- **Triggers:**
  - Push of version tags matching `v*` (e.g., `v0.1.0`): builds and publishes a GitHub Release (works on private repos too).
  - Manual trigger via `workflow_dispatch`: builds and uploads binaries as downloadable workflow artifacts.
- **Targets:**
  - Primary: `x86_64-unknown-linux-musl` (standard Linux servers).
  - Secondary: `aarch64-unknown-linux-musl` (ARM64 servers / VPS).
- **Build Steps:**
  - Run `cargo clippy` and `cargo test` before building release binaries.
  - Use `taiki-e/setup-cross-toolchain-action` to compile cleanly for `musl`.
  - Package each binary as `sentinel-monitor-<target>.tar.gz` containing the binary and `config.example.toml`.
  - Generate `SHA256SUMS.txt` for all release archives.
  - Upload archives and checksums as workflow artifacts (and to the GitHub Release on tag pushes).

### C. Non-Root Server Deployment (`deploy/sentinel-monitor.service`)
Provide a `systemd --user` unit file template so the binary runs as a persistent background daemon under a regular unprivileged Linux user (no `sudo` required):
- Binary path: `%h/.local/bin/sentinel-monitor`
- Config path: `%h/.config/sentinel-monitor/config.toml`
- Data/SQLite path: `%h/.local/share/sentinel-monitor/sentinel.db`
- `Restart=on-failure`, `RestartSec=5s`
- Include `DEPLOY.md` showing how to download the binary, place `config.toml`, and enable it with `systemctl --user enable --now sentinel-monitor` (noting `loginctl enable-linger $USER` if available, or `nohup` / `cron @reboot` fallback if lingering is restricted).
