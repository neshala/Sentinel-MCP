<p align="center">
  <img src="docs/assets/logo.png" alt="Sentinel-Monitor - Non-Root Rust CVE Watcher & Read-Only MCP" width="760">
</p>

<p align="center">
  <a href="https://crates.io/crates/sentinel-monitor"><img src="https://img.shields.io/crates/v/sentinel-monitor?style=flat-square" alt="crates.io"></a>
  <a href="https://github.com/neshala/sentinel-monitor/releases"><img src="https://img.shields.io/github/v/release/neshala/sentinel-monitor?style=flat-square" alt="Release"></a>
  <a href="https://github.com/neshala/sentinel-monitor/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/neshala/sentinel-monitor/ci.yml?branch=main&style=flat-square&label=CI" alt="CI"></a>
  <a href="https://github.com/neshala/sentinel-monitor/actions/workflows/release.yml"><img src="https://img.shields.io/github/actions/workflow/status/neshala/sentinel-monitor/release.yml?style=flat-square&label=static%20musl%20build" alt="Static musl build"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue?style=flat-square" alt="License: MIT"></a>
  <a href="https://www.rust-lang.org/"><img src="https://img.shields.io/badge/rust-1.88%2B-orange?style=flat-square" alt="Rust"></a>
  <a href="DEPLOY.md"><img src="https://img.shields.io/badge/linux-x86__64%20%7C%20aarch64%20(musl)-lightgrey?style=flat-square" alt="Platform"></a>
</p>

**Sentinel-Monitor** is a lightweight (~13 MiB static binary / ~6 MiB compressed, ~11-18 MiB RAM), single-binary, **strictly non-root** Linux server monitor and **real-time CVE / security watcher** written in **Rust**.

> **Built for the era of AI-driven exploits:** Autonomous scanners and AI-assisted attackers weaponize newly disclosed CVEs within hours. Sentinel-Monitor continuously tracks your OS packages, project lockfiles (`Cargo.lock`, `package-lock.json`, `composer.lock`), and server runtimes against **OSV.dev**, **CISA KEV** (Known Exploited Vulnerabilities), distro **DNF security advisories**, **endoflife.date**, and a customizable **AI/MCP supply-chain watchlist**, firing instant deduplicated alerts (Telegram & HMAC-signed Webhooks) the moment a `CRITICAL`, `HIGH`, or actively exploited CVE hits your server, while exposing a **strictly read-only MCP server** for safe AI-assisted triage.

### Quick Install (Non-Root Linux, SHA-256 Verified, No `sudo`)

```bash
curl -fsSL https://raw.githubusercontent.com/neshala/sentinel-monitor/main/scripts/install.sh | sh
```

Quick start right after install:

```bash
sentinel-monitor tui                              # interactive SSH dashboard (auto-scans CVEs & EOL)
sentinel-monitor status                           # instant CPU, RAM, disk, and non-root port check
sentinel-monitor scan                             # on-demand CVE, CISA KEV, DNF/APT/NVD & EOL scan
sentinel-monitor report -o report.html            # generate a standalone HTML security report
```

Install binary + enable persistent non-root `systemd --user` daemon in one line:

```bash
curl -fsSL https://raw.githubusercontent.com/neshala/sentinel-monitor/main/scripts/install.sh | SENTINEL_SERVICE=1 sh
```

#### Run 24/7 as a Non-Root Background Daemon

If you already installed the binary and want Sentinel-Monitor to run continuously (surviving SSH logout and server reboots):

- **Option 1: `systemd --user` (recommended):**
  ```bash
  curl -fsSL https://raw.githubusercontent.com/neshala/sentinel-monitor/main/scripts/install.sh | SENTINEL_SERVICE=1 sh
  systemctl --user status sentinel-monitor
  journalctl --user -u sentinel-monitor -f
  ```
  If your server stops user services on SSH logout, enable lingering once: `loginctl enable-linger "$USER"`.

- **Option 2: Fallback without `systemd --user` (`nohup` + `crontab @reboot`):**
  ```bash
  nohup ~/.local/bin/sentinel-monitor run >> "/tmp/sentinel-monitor-${USER}.log" 2>&1 &
  ```
  Add to `crontab -e` so it starts automatically after reboot:
  ```cron
  @reboot /bin/sh -c 'nohup "$HOME/.local/bin/sentinel-monitor" run >> "/tmp/sentinel-monitor-$USER.log" 2>&1 &'
  ```

Or install from crates.io (Rust users):

```bash
cargo install sentinel-monitor
# Or fast prebuilt binary via cargo-binstall:
cargo binstall sentinel-monitor
```

> Supports `x86_64` and `aarch64` static `musl` Linux binaries with zero runtime dependencies. See [DEPLOY.md](DEPLOY.md) for manual downloads, `systemd --user`, and `nohup`/`cron @reboot` setup.

---

## Interactive Terminal Dashboard (`sentinel-monitor tui`)

Inspect live CPU/RAM gauges, non-root listening ports, MariaDB/PostgreSQL health, critical CVE/KEV/DNF advisories, EOL runtimes, and redacted logs directly over SSH:

![Sentinel-Monitor Interactive Terminal Dashboard](docs/screenshots/tui-demo.gif)

---

## Why Sentinel-Monitor?

| Feature | Sentinel-Monitor | Prometheus + Exporters | Netdata | SSH-based MCP Servers |
| :--- | :---: | :---: | :---: | :---: |
| **Zero Root / Zero `sudo`** | Yes (strict) | Partial | Often root / caps | Depends on SSH user |
| **Memory Footprint** | **~11-18 MiB RAM** (Hub ~12 MiB) | 150-500+ MiB | 100-300+ MiB | Low |
| **Single Static Binary (musl)** | **Yes (~8.6-10 MiB / ~4.1-4.5 MiB .tar.gz)** | Multi-service stack | Agent + plugins | Usually Node/Python |
| **Critical CVE + CISA KEV + AI Watchlist Alerts** | **Built-in** | External | External | Manual |
| **Strictly Read-Only MCP** | **Yes (9 tools, no shell)** | No | No | Arbitrary shell risk |
| **Mandatory Secret Redaction** | **Built-in pipeline** | Manual | Manual | Rare |
| **Interactive SSH TUI + HTML Report** | **Built-in** | Grafana needed | Web UI | No |

---

## Real-World MCP Agent Session

Once connected over `stdio` or `Streamable HTTP` (`/mcp` with Bearer auth), an AI assistant can triage production incidents and critical CVE exposure strictly read-only without ever touching SSH or running shell commands:

> **User:** *"Check why load spiked on `prod-web-01` and whether we have any critical CVEs or outdated runtimes."*
>
> **Agent tool calls (read-only):**
> 1. `get_system_health()` -> CPU `18.4%`, Load `0.42 / 0.38 / 0.31`, RAM `42.6%`, MariaDB `18/151` connections (`slow=0`, `14ms`).
> 2. `get_top_processes({ "sort_by": "cpu", "limit": 5 })` -> `php-fpm` (`8.6% CPU`, `182 MiB`), `mariadbd` (`3.1% CPU`, `612 MiB`).
> 3. `query_logs({ "source": "nginx-error", "errors_only": true, "max_lines": 10 })` -> returns redacted lines (tokens and emails automatically masked as `[REDACTED_TOKEN]` / `[REDACTED_EMAIL]`), spotting `upstream timed out` at `16:14:22 UTC`.
> 4. `get_cve_report({ "severity": "CRITICAL" })` -> `1` critical CISA KEV + AI watchlist match (`CVE-2026-0412` on `@mcp/example-bridge 1.2.0`).
> 5. `get_outdated_software({ "only_issues": true })` -> `nodejs 18.20.4` (**EOL** since `2025-04-30`), plus minor patch updates available for `php` (`8.5.13 -> 8.5.14`), `openssl` (`4.0.3 -> 4.0.4`), and `nginx` (`1.30.7 -> 1.30.9`).
>
> **Agent summary:** *"Load has already recovered (`0.42`); the brief spike correlates with a `php-fpm` upstream timeout in `nginx-error` at 16:14 UTC while MariaDB remained healthy (`14ms`, 0 slow queries). Priority security actions: patch `CVE-2026-0412` (CISA KEV), upgrade EOL `nodejs 18.20.4`, and apply the pending `php`/`openssl`/`nginx` patch updates."*

---

## Report Previews

Sentinel-Monitor generates self-contained, zero-CDN HTML reports (`sentinel-monitor report --output report.html` or `GET /report`) and a multi-server **Fleet Hub Dashboard** (`sentinel-monitor hub`) with automatic Light/Dark mode, historical telemetry charts, sortable server tables, instant CVE search and severity filtering, EOL/outdated runtime tracking, read-only database health, non-root socket attribution, and redacted log snippets.

### Multi-Server Fleet Hub Dashboard (Historical Chart, Sortable Nodes & Controls)
![Sentinel-Monitor Fleet Hub Dashboard](docs/screenshots/fleet-dashboard.png)

### Security Findings, CVE Advisories & Lifecycle Status (Dark Mode)
![Sentinel-Monitor HTML Report Overview (Dark Mode)](docs/screenshots/report-overview-dark.png)

### Read-Only Databases, Listening Ports, Redacted Logs & Alerts (Light Mode)
![Sentinel-Monitor HTML Report Details (Light Mode)](docs/screenshots/report-details-light.png)

> Preview the interactive HTML report locally without a server:
> ```bash
> cargo run --example demo_report > demo-report.html
> ```

---

## Core Design Guarantees

- **Zero Root Access Required:** Runs as a standard unprivileged Linux user. Never invokes `sudo`, privileged eBPF, or root-only syscalls. Unreadable root-owned `/proc/<pid>/fd` entries degrade gracefully without crashing.
- **Strictly Read-Only MCP Server:** AI agents can inspect health, triage redacted logs, query database status, and review CVE/EOL findings, but can never run arbitrary shell commands or mutate server state.
- **Mandatory Secret & PII Redaction:** Every log line and error snippet exposed via MCP, alerts, HTML reports, or the TUI passes through a regex redaction pipeline (masking Bearer/Basic tokens, JWTs, API keys, PEM private keys, database passwords, and email addresses).
- **Single Static Binary (musl):** Built exclusively with `rustls` and bundled SQLite (`rusqlite`), with zero runtime dependencies (no `glibc`, no system OpenSSL, no Python/Node).

---

## Key Capabilities

| Area | Highlights |
| :--- | :--- |
| **CVE, Advisory & EOL Scanner** | Non-root OS package inventory (`dpkg` / `rpm` / Alpine `apk`), lockfiles (`Cargo.lock`, `package-lock.json`, `composer.lock` + auto-discovery roots), **OSV.dev** batch API, **NVD 2.0 CPE** runtime scanner (with Linux OS-relevance filtering), **CISA KEV** correlation, non-root **DNF/YUM** & **APT** security advisories, AI/MCP watchlist matching, and **endoflife.date** lifecycle checks. |
| **Fleet / Hub Mode (`hub`)** | Aggregate 10-200+ heterogeneous Linux servers into one central non-root Hub over HTTPS (Bearer + HMAC-SHA256 push, zero inbound ports on agents) with a unified Fleet HTML dashboard (`/report`), JSON API (`/api/v1/nodes`), read-only Fleet MCP (`/mcp`), `${ENV_VAR}` config expansion, and a ready-to-use non-root Ansible playbook (`deploy/ansible/`). |
| **Alerting Engine** | Instant deduplicated alerts for new `CRITICAL`/`HIGH`/CISA KEV CVEs, EOL runtimes, expiring TLS certificates, sustained CPU/RAM/Disk breaches, endpoint/DB outages, and log error spikes. Supports **Telegram Bot API** and **multiple named Webhooks** with custom headers, `min_severity` filtering, `X-Sentinel-Signature-256` (HMAC-SHA256), exponential backoff retries, and SQLite cooldowns. |
| **System & Network Collector** | CPU, load average, RAM/swap, disks & inodes (`statvfs`), top processes, non-root `/proc/net/{tcp,tcp6,udp,udp6}` socket parsing with best-effort PID/process attribution, HTTP/HTTPS & TCP endpoint probes. |
| **Read-Only Database Monitor** | Non-root health checks for **MariaDB**, **MySQL**, and **PostgreSQL** (latency, connections vs `max_connections`, slow query spikes, database size, plus strictly validated read-only `SELECT` threshold checks). |
| **Log Triage & Redaction** | Rotation-aware (`inode` + truncation) log tailing strictly limited to allowlisted `[[logs]]` paths in `config.toml`, with mandatory secret/PII redaction. |
| **Interactive TUI (`tui`)** | Pure-Rust `ratatui` + `crossterm` terminal dashboard with 7 views, live background refresh, async CVE/EOL scans, severity filters, and one-key HTML report export. |
| **HTML & JSON Reports** | Self-contained HTML/JSON reports via CLI (`sentinel-monitor report`) or Bearer-protected `GET /report`. |

---

## Built-in Read-Only MCP Tools (`rmcp`)

Sentinel-Monitor supports both **`stdio`** (local AI clients) and **`Streamable HTTP`** via `axum` (`/mcp`, protected by a constant-time static Bearer token):

| Tool | Description |
| :--- | :--- |
| `get_system_health` | Current CPU, RAM, swap, disks/inodes, load average, uptime, endpoints, and database summary. |
| `get_top_processes` | Top N visible processes sorted by CPU or memory usage. |
| `get_open_ports` | Listening TCP/UDP sockets parsed from `/proc/net/*` with accessible non-root PID/process info. |
| `query_logs` | Recent lines strictly from allowlisted `[[logs]]` files with regex/keyword filtering (always redacted). |
| `get_cve_report` | Active CVEs and distro security advisories (OSV.dev, NVD 2.0, CISA KEV, DNF/YUM, APT) cached in SQLite, filterable by severity and CISA KEV status. |
| `get_database_health` | Latest read-only MariaDB/MySQL/PostgreSQL metrics and custom read-only SQL check results. |
| `get_outdated_software` | Cached OS and runtime EOL / patch freshness checks from `endoflife.date`. |
| `get_recent_alerts` | Recent alert delivery history stored in SQLite. |
| `run_security_scan` | Rate-limited on-demand non-root inventory, CVE (OSV.dev, NVD 2.0, CISA KEV), DNF/YUM & APT advisory, and EOL refresh. |

---

## Usage & CLI Commands

By default, `sentinel-monitor` automatically loads `~/.config/sentinel-monitor/config.toml` (falling back to `./config.toml`, or built-in defaults if neither exists). Pass `--config <path>` only when pointing to a custom config file (such as `hub.toml`).

```bash
# Validate configuration
sentinel-monitor check-config

# One-shot non-root status (shows active config path; human-readable or JSON)
sentinel-monitor status
sentinel-monitor status --json

# One-shot non-root CVE, DNF/APT advisory, and EOL scan
sentinel-monitor scan

# Generate a standalone HTML or JSON report
sentinel-monitor report --output report.html
sentinel-monitor report --refresh-scan --format json

# Open the interactive terminal dashboard (aliases: ui, dashboard)
sentinel-monitor tui

# Run the full background monitoring daemon + MCP HTTP server + GET /report
sentinel-monitor run

# Run a central Fleet Hub aggregating multiple servers (/api/v1/ingest, /api/v1/nodes, /report, /mcp)
sentinel-monitor --config ~/.config/sentinel-monitor/hub.toml hub

# Run the read-only MCP server over stdio directly
sentinel-monitor mcp
```

### Interactive TUI Hotkeys (`sentinel-monitor tui`)

- `1`..`7` or `Tab` / `Left` / `Right`: Switch between Overview, Security/CVEs, EOL/Outdated, DB/Endpoints, Ports/Processes, Logs, and Alerts
- `j` / `k` / `Up` / `Down` / `PgUp` / `PgDn`: Scroll rows
- `f` (Security tab): Cycle CVE filter (`ALL` / `CRITICAL` / `HIGH` / `MEDIUM` / `LOW` / `KEV ONLY`)
- `e` / `l` (Logs tab): Toggle errors-only mode and cycle configured log sources
- `m` (Ports tab): Toggle top process sort between CPU and Memory
- `r`: Refresh live metrics now | `s`: Trigger background CVE/EOL scan | `h`: Export HTML report | `q`: Quit

---

## MCP Client Configuration

### Streamable HTTP (Recommended for Remote Servers Behind Tailscale or SSH Tunnel)

Keep `bind_address = "127.0.0.1:8787"` on the server, forward over SSH (`ssh -N -L 8787:127.0.0.1:8787 user@server`) or Tailscale, and point your MCP client to:

```json
{
  "mcpServers": {
    "sentinel-prod-web-01": {
      "url": "http://127.0.0.1:8787/mcp",
      "headers": {
        "Authorization": "Bearer YOUR_BEARER_TOKEN_FROM_CONFIG_TOML"
      }
    }
  }
}
```

### Stdio (Local Agent Execution)

```json
{
  "mcpServers": {
    "sentinel-local": {
      "command": "/home/user/.local/bin/sentinel-monitor",
      "args": ["--config", "/home/user/.config/sentinel-monitor/config.toml", "mcp"]
    }
  }
}
```

---

## Multi-Server Fleet & Hub Setup

Monitor 10, 50, or 200+ heterogeneous Linux servers from a **single central non-root Hub** without opening inbound firewall ports on individual agents. Every agent pushes compact, Bearer + HMAC-SHA256 signed telemetry and CVE/EOL summaries to the Hub over private LAN, Tailscale, or HTTPS.

### 1. Generate Fleet Secrets

Generate three independent 32-byte random keys once:

```bash
openssl rand -hex 32   # HUB_READ_TOKEN   (for /report, /api/v1/nodes, and /mcp)
openssl rand -hex 32   # HUB_INGEST_TOKEN (for agents pushing to /api/v1/ingest)
openssl rand -hex 32   # HUB_HMAC_SECRET  (for X-Sentinel-Signature-256 verification)
```

### 2. Configure and Start the Central Hub

On your chosen Hub server, create `~/.config/sentinel-monitor/hub.toml` (`chmod 600`):

```toml
[server]
sqlite_path = "/tmp/sentinel-monitor-hub/fleet-hub.db"

[fleet]
# Bind to a private LAN/Tailscale IP (e.g. "10.0.0.10:8790") or "127.0.0.1:8790" behind an HTTPS reverse proxy.
hub_bind_address = "127.0.0.1:8790"
hub_bearer_token = "${SENTINEL_HUB_READ_TOKEN}"
hub_ingest_token = "${SENTINEL_HUB_INGEST_TOKEN}"
hub_hmac_secret = "${SENTINEL_HUB_HMAC_SECRET}"
stale_after_secs = 300
```

Run the Hub as a persistent non-root `systemd --user` unit (`~/.config/systemd/user/sentinel-hub.service`):

```ini
[Unit]
Description=Sentinel-Monitor Central Fleet Hub (Non-Root)
After=network-online.target
# Optional on shared NFS $HOME clusters so only the master host launches the Hub:
# ConditionHost=hub-master*

[Service]
Type=simple
UMask=0077
ExecStart=%h/.local/bin/sentinel-monitor --config %h/.config/sentinel-monitor/hub.toml hub
Restart=on-failure
RestartSec=5s

[Install]
WantedBy=default.target
```

Enable and start the Hub:

```bash
systemctl --user daemon-reload
systemctl --user enable --now sentinel-hub
loginctl enable-linger "$USER"
```

### 3. Point Agents at the Hub

On each monitored server, add `[fleet]` to `~/.config/sentinel-monitor/config.toml` (leave `hostname` commented out so every host reports its own OS hostname automatically; servers sharing an NFS `$HOME` automatically isolate their SQLite DB locally):

```toml
[server]
tags = ["prod", "linux"]

[fleet]
push_enabled = true
hub_url = "http://10.0.0.10:8790/api/v1/ingest"   # or https://hub.example.com/api/v1/ingest
hub_token = "${SENTINEL_HUB_INGEST_TOKEN}"
hmac_secret = "${SENTINEL_HUB_HMAC_SECRET}"
push_interval_secs = 60
```

Start each agent continuously (`systemd --user` via `SENTINEL_SERVICE=1`, or `nohup ~/.local/bin/sentinel-monitor run >> /tmp/sentinel-monitor-$USER.log 2>&1 &` + `@reboot` cron). For automated multi-server rollout, see [deploy/ansible/README.md](deploy/ansible/README.md).

### 4. View the Fleet Dashboard & Connect Fleet MCP

- **Unified Fleet HTML Dashboard (with optional 30s auto-refresh that pauses when the tab is hidden):**
  ```bash
  curl -H "Authorization: Bearer <HUB_READ_TOKEN>" http://10.0.0.10:8790/report -o fleet.html
  ```
- **Live Fleet JSON API:**
  ```bash
  curl -H "Authorization: Bearer <HUB_READ_TOKEN>" http://10.0.0.10:8790/api/v1/nodes
  ```
- **Single Read-Only Fleet MCP Server (`/mcp`):**
  Point your AI client to `http://127.0.0.1:8790/mcp` (via SSH tunnel `ssh -N -L 8790:10.0.0.10:8790 user@hub` or HTTPS proxy) with `Authorization: Bearer <HUB_READ_TOKEN>` to use all 4 fleet-wide tools:
  - `list_fleet_nodes`: List all servers (`online`/`stale`), tags, CPU/RAM/disk, and CVE/KEV/EOL counts.
  - `get_fleet_node_details`: Inspect full CVEs, EOL runtimes, databases, and endpoints for one host.
  - `search_fleet_cves`: Search `CRITICAL` / `CISA KEV` / package CVEs across the entire fleet.
  - `get_fleet_eol_summary`: Find every EOL or outdated OS/runtime across all servers.
- **Standard OAuth 2.1 for Remote MCP Clients (Gemini Desktop, Claude, etc.):**
  Enable `[fleet.oauth]` in `hub.toml` (or `[mcp.oauth]` in `config.toml` for single-host MCP) to expose RFC 9728 Protected Resource Metadata, RFC 8414 Authorization Server Metadata, RFC 7591 Dynamic Client Registration (`/oauth/register`), PKCE `S256` browser consent (`/oauth/authorize`), and rotating refresh tokens (`/oauth/token`). OAuth tokens are strictly scoped to read-only `/mcp` access and persisted as SHA-256 hashes in SQLite.

  ```toml
  [fleet.oauth]
  enabled = true
  issuer_url = "https://mcp.example.com"
  authorize_secret = "${SENTINEL_OAUTH_SECRET}"
  ```

### 5. Fleet Control Helper Script

Use [scripts/sentinel-fleet.sh](scripts/sentinel-fleet.sh) to manage your Hub and agents from your workstation over SSH without storing hostnames or tokens in git. Create `~/.config/sentinel-fleet.env` (`chmod 600`):

```bash
HUB_SSH="my-hub-host"
HUB_BIND="10.0.0.10:8790"
LOCAL_PORT="8790"
WEB_PORT="8791"
FLEET_HOSTS="my-hub-host web01 web02 db01"
```

Then run:

```bash
./scripts/sentinel-fleet.sh init            # Interactive step-by-step Fleet Hub + nodes setup wizard
./scripts/sentinel-fleet.sh status          # Live fleet table in terminal
./scripts/sentinel-fleet.sh web             # Open live 30s auto-refreshing dashboard via loopback proxy
./scripts/sentinel-fleet.sh all-start       # Start Hub + all agents
./scripts/sentinel-fleet.sh all-stop        # Stop all agents + Hub
./scripts/sentinel-fleet.sh onboard web03   # Install, configure Fleet push, and start a new host
```

---

## Quick Docker Fleet Demo

Want to try the Fleet Hub dashboard locally without touching production servers? Spin up a 1-Hub + 2-agent stack with Docker Compose:

```bash
cd examples/docker-demo
docker compose up -d
# Open the live Fleet Hub dashboard (Bearer token is configured in docker-compose.yml):
curl -H "Authorization: Bearer demo-read-token" http://127.0.0.1:8790/api/v1/nodes
```

Stop and clean up with `docker compose down -v`. See [examples/docker-demo/docker-compose.yml](examples/docker-demo/docker-compose.yml) to customize tokens, tags, or webhooks.

---

## Development & Testing

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
```

## Documentation

- [DEPLOY.md](DEPLOY.md): Non-root Linux deployment (`systemd --user`, `linger`, `nohup`/`cron`)
- [SPEC.md](SPEC.md): Full architecture and module specification
- [SECURITY.md](SECURITY.md): Security posture, redaction guarantees, and vulnerability reporting
- [CONTRIBUTING.md](CONTRIBUTING.md): Contribution guidelines and PR checklist
- [CHANGELOG.md](CHANGELOG.md): Release history

## License

MIT License. See [LICENSE](LICENSE) for details.
