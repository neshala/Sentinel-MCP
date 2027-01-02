# Changelog

All notable changes to Sentinel-Monitor are documented in this file.

## [0.6.30] - 2027-01-02

### Added
- **Cursor-Polled `systemd-journald` Log Ingestion (`src/config.rs`, `src/logs/mod.rs`, `config.example.toml`):** Supports `unit = "sshd.service"` (or `path = "journald"`) in `[[logs]]` using non-interactive `journalctl --after-cursor=...` polling with zero new dependencies, no persistent child processes, strict unit-name validation, and full multi-line secret redaction.
- **Unexpected Listening Port Alerts (`src/config.rs`, `src/alerts/rules.rs`, `src/alerts/mod.rs`, `config.example.toml`):** Added opt-in `[alerts] watch_listening_ports = true` and `allowed_ports = [...]` to emit immediate `CRITICAL` (public bind) or `WARNING` (loopback bind) alerts when an unexpected TCP/UDP listening port opens compared to the startup baseline.
- **OAuth 2.1 CLI Management (`src/cli.rs`, `src/main.rs`, `src/storage/mod.rs`):** Added `sentinel-monitor oauth list` and `sentinel-monitor oauth revoke <client_id | --all>` to inspect registered remote MCP clients and revoke active tokens directly from the CLI.
- **Fleet `DB/EP` Hover Tooltips (`src/fleet/hub/html.rs`, `src/fleet/hub/mod.rs`):** Added descriptive hover tooltips on the `DB/EP` column header and every cell showing exact failed vs. configured database and endpoint counts.

### Improved & Fixed
- **Non-Blocking OAuth Verification & UI Contrast (`src/fleet/hub/mod.rs`, `src/mcp/http.rs`, `src/mcp/oauth.rs`):** Offloaded SQLite OAuth access token verification to `tokio::task::spawn_blocking`, improved dark-mode contrast on the OAuth consent button, added a configuration hint for `authorize_secret`, and styled the OAuth error page for light and dark themes.
- **Single-Query CVE Upsert & Batched `dpkg`/`apk` Ownership Checks (`src/storage/mod.rs`, `src/security/inventory.rs`):** Consolidated `upsert_cve_findings` into a single `INSERT ... ON CONFLICT DO UPDATE` statement per finding and batched `dpkg -S` / `apk info --who-owns` checks across all detected runtime binaries into one subprocess call.

## [0.6.29] - 2026-12-31

### Added
- **Top Disk I/O Processes Section on Node Detail (`src/collector/system.rs`, `src/models.rs`, `src/storage/`, `src/fleet/hub/html.rs`):** Collects per-process read/write throughput and cumulative totals from Linux `/proc/<pid>/io` (zero external dependencies), persists the top 10 processes in SQLite and `FleetNodeReport`, and adds a `Disk I/O (N)` jump pill and collapsible `Top Disk I/O Processes` table right next to `Listening Ports` on each Node Detail page.
- **Configurable `allowed_hosts` for Non-OAuth Remote MCP (`src/config.rs`, `src/mcp/http.rs`, `src/fleet/hub/mod.rs`):** Added `allowed_hosts` under `[mcp]` and `[fleet]` (plus automatic inclusion of non-unspecified bind IP addresses) so static-Bearer reverse-proxy and LAN MCP setups work without `403 Forbidden`.

### Fixed & Security
- **Net & Disk I/O SQLite Persistence (`src/storage/schema.rs`, `src/storage/mod.rs`):** Added `net_rx_bytes_per_sec`, `net_tx_bytes_per_sec`, `disk_read_bytes_per_sec`, `disk_write_bytes_per_sec`, and `top_io_processes_json` columns to `system_snapshots` with automatic `ALTER TABLE` migration so live throughput rates persist across snapshots instead of resetting to `0 B/s`.
- **OAuth 2.1 Hardening (`src/mcp/oauth.rs`, `src/storage/mod.rs`):** Hardened `is_valid_redirect_uri` to reject `@` userinfo and invalid ports, enforced hard entry caps on `pending_csrf`/`pending_codes`, protected OAuth clients with active tokens from 256-client eviction, displayed the callback `redirect_uri` on the consent screen, and added `<main>`/`<h1>` landmarks to the error page.
- **Fleet & Node Detail UI Polish + Ansible Fix (`src/fleet/hub/html.rs`, `deploy/ansible/playbook.yml`):** Aligned Node CVE filter button counts to rendered `top_cves` rows, added immediate info toast on 0-queued Hub rescans, surfaced `fetchHistory` errors in `#chart-sub`, replaced the sample webhook name with `ops-alerts`, and removed undefined `ansible_env.HOME` references when `gather_facts: false`.

## [0.6.28] - 2026-12-30

### Fixed
- **Remote MCP & OAuth 2.1 Compatibility for Gemini Desktop / Cloud MCP Clients (`src/mcp/oauth.rs`, `src/fleet/hub/mod.rs`, `src/mcp/http.rs`):**
  - Automatically adds the configured `oauth.issuer_url` hostname to `rmcp`'s `StreamableHttpServerConfig::allowed_hosts` so reverse-proxied public HTTPS hostnames are accepted instead of returning `403 Forbidden: Host header is not allowed`.
  - Switched Streamable HTTP MCP servers to stateless JSON responses (`legacy_session_mode = false`, `json_response = true`) and normalized `Accept` headers on `POST /mcp` so remote clients sending `Accept: application/json` or `*/*` never hit `406 Not Acceptable`.
  - Removed `form-action 'self'` from the `/oauth/authorize` consent page CSP so browsers allow cross-origin `302` redirects to OAuth client callback URLs, and raised OAuth `state` (8 KiB) and `redirect_uri` (2 KiB) caps for long encrypted provider state tokens.

## [0.6.27] - 2026-12-30

### Added
- **Standard OAuth 2.1 + PKCE + Dynamic Client Registration for Remote MCP (`src/mcp/oauth.rs`, `src/fleet/hub/mod.rs`, `src/mcp/http.rs`, `src/config.rs`, `src/storage/`):**
  - Opt-in `[fleet.oauth]` (Fleet Hub) and `[mcp.oauth]` (standalone single-host HTTP MCP) support with zero new crate dependencies.
  - Implements RFC 9728 Protected Resource Metadata (`/.well-known/oauth-protected-resource`), RFC 8414 Authorization Server Metadata (`/.well-known/oauth-authorization-server`), RFC 7591 Dynamic Client Registration (`POST /oauth/register`), browser consent with CSRF protection and constant-time passphrase verification (`GET/POST /oauth/authorize`), and `POST /oauth/token` with mandatory PKCE `S256` and rotating refresh tokens.
  - Persists registered clients and SHA-256 hashed access/refresh tokens in SQLite (`oauth_clients`, `oauth_tokens`) so remote MCP clients such as Gemini Desktop or Claude remain signed in across restarts and upgrades.
  - Strictly isolates OAuth 2.1 tokens to read-only `/mcp` routes (never granting access to `/api/v1/ingest`, node deletion, or admin controls) while preserving full backward compatibility with static Bearer tokens.

## [0.6.26] - 2026-12-30

### Added
- **Overdue Security Scan Indicator (`src/models.rs`, `src/fleet/`, `src/storage/mod.rs`, `src/fleet/hub/html.rs`):** Propagates `last_security_scan_at` and `scan_interval_hours` in `FleetNodeReport` so both the Fleet Overview table (`Scan delayed` badge with hover tooltip) and Node Detail view (amber overdue banner + `overdue` badge next to `Last scan`) immediately highlight servers whose security scan is past `scan_interval_hours + 1h`. Also enables `Last scan` and live rescan completion polling on clean 0-CVE / 0-EOL hosts.
- **Lightweight Network & Disk I/O Telemetry (`src/collector/system.rs`, `src/models.rs`, `src/storage/mod.rs`, `src/main.rs`, `src/fleet/hub/html.rs`):** Collects RX/TX network throughput from `/proc/net/dev` and disk read/write throughput from `/proc/diskstats` with zero external dependencies, displaying rates in CLI `status` and Node Detail KPI cards.
- **Python & Go Lockfile Scanning (`src/security/inventory.rs`, `config.example.toml`):** Scans `requirements.txt`, `poetry.lock`, and `go.mod` dependencies against OSV.dev alongside existing Node/Rust/PHP lockfiles.
- **In-Memory OSV Vulnerability Detail Cache (`src/security/osv.rs`):** Caches `/v1/vulns/{id}` responses in memory for `security.scan_interval_hours` (capped at 1,024 entries, bypassed for local test mocks) so multi-node Hub scans avoid repeating up to 60 HTTP requests per node.

### Fixed
- **Settings GUI `[[endpoints]]` TOML Serialization (`src/fleet/hub/html.rs`):** Aligned endpoint form fields and TOML serialization with `EndpointConfig` (`url`, `expected_status`, `timeout_secs`, `tls_expiry_warn_days`) instead of mismatched `kind`/`target`/`tls_warn_days`.
- **Fleet HTML Export Scan Errors & Fix Versions (`src/fleet/hub/html.rs`):** `render_fleet_export_html` now displays `Feed Error` / `Scanning` states instead of false-zero CVE counts, surfaces `scan_error` warnings per node, and includes `fixed_version` and `AI` watchlist badges in exported CVE tables.
- **Fleet Search, Node AI Filter & Clean 0-CVE State (`src/fleet/hub/html.rs`):** Fleet table search now matches node status (`online`, `stale`, `offline`); Node Detail adds an `AI` filter button when AI watchlist findings exist and renders a clean empty row when no CVEs are present.
- **Skip Redundant Advisory Deduplication on Unchanged Hub-Scanned Heartbeats (`src/fleet/hub/mod.rs`):** Sets `security_unchanged = true` when preserving unchanged Hub-scanned findings on 60s heartbeats.
- **Docker Demo Quickstart Token, Dead UI Cleanup & CI JS Checks (`README.md`, `src/fleet/hub/html.rs`, `.github/workflows/ci.yml`):** Aligned the Docker demo Bearer token with `docker-compose.yml` (`demo-read-token`), removed unused `#ctrl-output-wrap` and `#node-rescan-banner` leftovers, and added `SHARED_UI_JS` and `REPORT_INLINE_SCRIPT` to CI `node --check`.

## [0.6.25] - 2026-12-29

### Added
- **Real Completion Polling for Node Detail Rescan (`src/fleet/hub/html.rs`):** Replaced the fixed 12s reload timer with live polling of `/api/v1/nodes/{hostname}` every 4s (up to 150s) until a fresher scan timestamp arrives, showing elapsed time while scanning and an accurate success/error toast only when the scan actually finishes.
- **Node Header `Last scan` with Per-Feed Breakdown Tooltip (`src/fleet/hub/html.rs`, `src/report/mod.rs`):** Displays `Last scan: <age>` in each Node Detail header; hovering reveals a structured two-column tooltip showing exact relative ages for each scanned upstream feed (`NVD 2.0`, `OSV.dev`, `Distro (DNF/APT)`, `CISA KEV`, `endoflife.date`) and `Source: Fleet Hub` when Hub-scanned.
- **CVE Publication Date (`published_at`) & Hover Tooltip (`src/models.rs`, `src/security/nvd.rs`, `src/security/osv.rs`, `src/storage/`):** Extracts upstream publication dates (`YYYY-MM-DD`) directly from NVD 2.0 and OSV.dev responses, persists `published_at` in SQLite `cve_cache` (with automatic migration), and displays `Published` (with years/months age, e.g. `1y 3mo ago`), `First seen`, and `Last checked` on CVE link hover.
- **Minimalist KPI Card Icons & Hover Descriptions (`src/fleet/hub/html.rs`):** Added subtle themed stroke icons (neutral/white for Nodes, soft red for Critical CVEs, purple for CISA KEV, amber for EOL / Outdated) and explanatory hover tooltips on all 4 Fleet Overview KPI cards.

### Fixed
- **Non-Blocking Tooltips & Readable Timestamps (`src/report/mod.rs`, `src/fleet/hub/html.rs`):** Set `pointer-events: none` on `.ui-tooltip` so tooltips never block hovering adjacent elements, softened light-mode tooltip colors, and formatted `Updated` header tooltips as readable local date/time instead of raw ISO strings.
- **Prevent Version Flicker After Per-Row Upgrade (`src/fleet/hub/html.rs`):** Added a 90s grace window (`recentlyUpgraded`) and follow-up refreshes at `2.5s` and `10s` so upgraded server rows do not briefly flash back to the previous version before the restarted agent pushes its first heartbeat.

## [0.6.24] - 2026-12-29

### Added
- **CLI `about` Command (`sentinel-monitor about`):** Displays version, project description, author (`Nenad Milosavljevic`), GitHub profile, repository URL, and license.
- **Quick Docker Fleet Demo in README (`README.md`):** Added a concise quick-start section showing how to spin up the local 1-Hub + 2-agent Docker Compose demo in `examples/docker-demo/docker-compose.yml`.

### Fixed
- **Clear Sticky Hub Scan Banner on Online Nodes (`src/fleet/hub/mod.rs`, `src/fleet/hub/html.rs`):** Delta heartbeats (`security_unchanged = true`) no longer keep `scan_source = "hub"` stuck permanently after a transient NVD rate limit; once a node completes a clean local scan with internet access, the Hub clears its cached offline inventory and restores local Rescan mode.
- **Hub-Side `ignore_cves` Enforcement (`src/security/mod.rs`, `src/fleet/hub/mod.rs`, `config.example.toml`):** Hub-scanned offline nodes now respect the Hub's `[security] ignore_cves` suppression list, and `ignore_cves` is documented in `config.example.toml`.
- **Single-Host Upgrade Button Toast & Narrow-Viewport Controls (`src/fleet/hub/html.rs`):** Removed the stale `#ctrl-output-wrap` panel opening from the per-row upgrade button (now toast-only) and added `flex-wrap: wrap` to `.refresh-controls` for narrow viewports.
- **Updated Default Ansible Playbook Version (`deploy/ansible/playbook.yml`):** Updated default `sentinel_version` to `v0.6.24`.

## [0.6.23] - 2026-12-29

### Added
- **Toast Feedback for Fleet Actions & Post-Reload Node Rescan (`src/fleet/hub/html.rs`):** Fleet toolbar and row actions (`Hub Status`, `Rescan`, `Restart`, `Upgrade`, etc.) now display non-blocking toast notifications with live spinners, color-coded `OK`/`Failed` states, and collapsible `Details` for multi-line output instead of shifting the dashboard layout. Node Detail rescans persist status across the page reload via `sessionStorage` and display a completion toast once fresh findings load.
- **Custom Styled Hover Tooltips (`src/report/mod.rs`, `src/fleet/hub/html.rs`):** Replaced delayed native browser `title` popups with instant, theme-aware CSS/JS tooltips (hoverable, viewport-clamped, dismissible via `Escape`) across Fleet Overview, Node Detail, and Standalone Reports.
- **CVE Suppression List (`[security] ignore_cves`):** Added `security.ignore_cves = ["CVE-..."]` in `config.toml` to silence accepted-risk or distro-backported CVEs across CLI, TUI, Web UI, and alerts.
- **In-Memory CISA KEV & `endoflife.date` Caches (`src/security/kev.rs`, `src/security/eol.rs`):** Cached successful upstream KEV and EOL product responses for `security.scan_interval_hours` so multi-node Hub scans do not re-download them per host.

### Fixed & Security
- **SSH Noise Filtering in Web UI Controls (`scripts/sentinel-fleet.sh`):** Strips repetitive SSH MOTD and host-key/post-quantum warning boilerplate from successful Web UI control outputs so toast summaries stay clean and readable.
- **HMAC Secret Out of `argv` (`scripts/sentinel-fleet.sh`):** Passed `hmac_sec` to `python3` via `SENTINEL_HMAC_SECRET` environment variable instead of `sys.argv` in `cmd_hub_rescan`.
- **Bounded Hub Offline Inventories & Alert Cooldown Pruning (`src/fleet/hub/mod.rs`, `src/storage/mod.rs`):** Capped `offline_inventory` at 2,000 packages per host on ingest, pruned expired `alert_cooldowns` rows in `prune_before()`, and included alert/event deletions in the `incremental_vacuum` + `wal_checkpoint(TRUNCATE)` trigger.
- **CI Guardrails (`.github/workflows/ci.yml`):** Added `concurrency`, `timeout-minutes`, `bash -n scripts/sentinel-fleet.sh`, and automated `node --check` syntax verification on all inline dashboard JS scripts.

## [0.6.22] - 2026-12-29

### Fixed
- **Fleet Dashboard JS Syntax Hotfix (`src/fleet/hub/html.rs`):** Removed a duplicate `catch` clause introduced in `v0.6.21` inside `FLEET_OVERVIEW_SCRIPT` that prevented the Fleet Overview inline script (historical chart, live refresh, and controls) from executing.

## [0.6.21] - 2026-12-29

### Fixed
- **Non-Systemd Async Rescan Self-Kill Fix (`scripts/sentinel-fleet.sh`):** Replaced `pkill -f "sentinel-monitor.* run"` with `pkill -x sentinel-monitor` inside the background `rescan` wrapper so non-systemd hosts no longer terminate their own `sh -c` restart script before relaunching the daemon.
- **Fleet Alerts Panel Visibility & Mark-All-Read (`src/fleet/hub/mod.rs`, `src/fleet/hub/html.rs`):**
  - Stale/offline transitions (`Fleet node offline/stale`) and recoveries (`Fleet node back online`) are now recorded directly in `fleet_events` so they appear immediately at the top of **Recent Events**.
  - Urgent active issues are now sorted to the top of **Active Fleet Issues**, and clicking **Mark all read** acknowledges currently visible urgent issue keys in addition to recent events so the header badge clears cleanly.
- **Persistent `/var/tmp` Fallback for NFS SQLite (`src/storage/mod.rs`):** When `sqlite_path` resides on an NFS/SMB mount, local fallback now prefers persistent `/var/tmp/sentinel-monitor-<uid>` over RAM-backed `/tmp` so metrics and alert history survive server reboots.

## [0.6.20] - 2026-12-29

### Fixed & Security
- **Non-Blocking Web UI Rescan & Hub-Scanned Node Support:** `sentinel-fleet.sh rescan` now launches remote scans asynchronously in the background so reverse proxies (such as Cloudflare Tunnel's 100s timeout) never drop HTTP rescan requests. Node Detail pages for Hub-scanned hosts now trigger `hub-rescan` directly, and error states cleanly hide the loading spinner.
- **Adblocker-Safe CVE Links:** Renamed `.adv-link` to `.cve-ref-link` on Node Detail pages so cosmetic adblocker rules (`##.adv-link`) no longer hide the `Advisory / CVE` column.
- **Process-Global NVD 2.0 Rolling-Window Rate Limiter & Hub API Key Support:** Replaced per-task NVD delays with a shared rolling-window limiter (5 req / 30.5s unauthenticated, 45 req / 30.5s with API key) across concurrent and consecutive scans, and threaded `security.nvd_api_key` into Hub-side offline scans.
- **`scan_via_hub = true` Cache Preservation & RAII In-Flight Guards:** Agents with `fleet.scan_via_hub = true` no longer overwrite Hub-side results with stale local SQLite caches, and `in_flight_hub_scans` now uses a `Drop` guard with accurate `skipped_in_flight` reporting on `POST /api/v1/hub-rescan`.
- **TLS Expiry (<24h) & Delta Heartbeat Deduplication:** Certificates with `< 24h` remaining now report `"expires within 24 hours"` instead of `"expired 0 day(s) ago"`, and `tls:*` expiry alerts are deduplicated on every heartbeat including delta heartbeats.
- **Settings GUI, Alerts Panel & Chart Fixes:** Fixed `.gui-endpoint-card` being serialized as a webhook, hardened the GUI TOML parser against `[[array]]` headers, inline `#` comments, and empty `tags = []`, fixed Safari `focusout` dismissal on the Alerts panel, cleared stale chart mouse/keyboard listeners on empty states, and percent-encoded SSR node report links.
- **Fleet Script & Installer Hardening:** Fixed `sentinel-fleet.sh hub-rescan <host>` dropping the target host argument, validated hostnames before remote SSH interpolation, added `openssl`/`crontab` fallbacks in `cmd_onboard`, and replaced GNU-only `sha256sum --ignore-missing` in `scripts/install.sh` for Alpine/BusyBox compatibility.

## [0.6.19] - 2026-12-28

### Added
- **Opt-In Hub-Delegated Scanning (`fleet.scan_via_hub = true`):** Fleet agents sharing an outbound NAT IP (or running without internet access) can optionally delegate all external CVE/EOL lookups to the central Fleet Hub and its shared CPE cache. Defaults to `false` so standalone non-Hub deployments remain 100% independent.
- **`Fixed in` Versions on CVE Findings:** Extracts patched/fixed versions from OSV.dev and APT advisories, persists `fixed_version` in SQLite `cve_cache` (with automatic schema migration), and surfaces it in Fleet Node Detail HTML, Single-Host Reports, TUI, and alert summaries.
- **CLI Alert Test Command (`sentinel-monitor alert test [--channel <name>]`):** Send a real test notification to configured Telegram and webhook channels (including native Slack/Discord formatting and HMAC signing) directly from the terminal.
- **Endpoints & SSL Expiry GUI Editor + Automatic Hub SSL Expiry Alerts:** Manage `[[endpoints]]` checks and `tls_warn_days` from the Settings GUI modal, and receive automatic deduplicated Fleet Hub alerts when any monitored TLS/SSL certificate is expiring (<= 14d) or expired.
- **Alert Recovery Notifications:** Emits `info` recovery events when failing endpoints or databases return to healthy.
- **Quick Local Docker Compose Fleet Demo (`examples/docker-demo/docker-compose.yml`):** Spin up a live 1-Hub + 2-node demo locally in seconds.

### Fixed & Security
- **Patched CVE Cleanup (`cve_cache`):** Automatically purges resolved/patched CVEs from `cve_cache` after every complete, error-free security scan.
- **HMAC & Cooldown Hardening on Hub Admin Routes:** Enforces `X-Sentinel-Signature-256` verification (when `hub_hmac_secret` is configured) on `POST /api/v1/hub-rescan` and `DELETE /api/v1/nodes/{hostname}`, adds a 30s per-host manual rescan cooldown, and cleans up deleted hosts from all in-memory Hub maps and `fleet_seen_advisories`.
- **Web UI JS Feedback Fixes:** Fixed `showErrorBanner` -> `showError` and `refreshAlerts` -> `fetchAlerts` in the Fleet Dashboard script, and pre-serialized full Fleet ingest payloads outside the SQLite writer lock.

## [0.6.18] - 2026-12-28

### Fixed
- **NVD 2.0 Rate-Limit Handling & Config-Driven CPE Cache:** Added an in-memory CPE result cache whose TTL is driven by `security.scan_interval_hours` (default `6h`, up to 512 entries), paced unauthenticated requests within NVD's 5 req / 30s rolling window (`1` concurrent, `6.2s` spacing after burst), and extended backoff retries (`7s -> 14s -> 22s` or `Retry-After`) for HTTP `429`, `403`, and `5xx`.
- **Zero Alerts on Incomplete / Rate-Limited Scans:** Both local agents and the Fleet Hub now suppress security alert notifications whenever external CVE/KEV feeds fail or are rate-limited (`scan_error.is_some()` or partial Hub-side scan), preventing false or noisy notifications.

## [0.6.17] - 2026-12-28

### Fixed
- **Eliminated Duplicate & Flapping Fleet Alert Storms:** Added persistent per-host advisory memory (`fleet_seen_advisories` in SQLite) so CVEs, CISA KEVs, and EOL issues never re-alert after transient NVD 2.0 rate limits, node restarts, or Hub-side rescans. First-time Hub-side scans (`None -> Some("hub")`) now seed baseline advisories without firing an alert flood.
- **Consolidated Security Alerts (1 per Host per Scan):** Combined newly discovered KEV, CRITICAL, HIGH, and EOL findings for a host into a single readable alert notification instead of firing up to 4 separate webhooks per scan.
- **Explicit External Feed Error Reporting Across CLI, TUI & Web UI:** Tracked every external feed (`CISA KEV`, `OSV.dev`, `endoflife.date`, `NVD 2.0`), persisted `last_scan_error` in SQLite `app_meta`, printed `ERROR:` to `stderr` in `sentinel-monitor scan`, displayed error panels in TUI Overview/Security/EOL tabs, and showed `Feed Error` / `Err` indicators in the Fleet Web UI.

### Security & Performance
- **Serialized Hub-Side Offline Scans (`Semaphore(1)` + In-Flight Guard):** Prevents concurrent offline node rescans on the Hub from hammering NVD 2.0 concurrently and triggering HTTP 429 throttling.
- **Strict OS Slug Validation:** Validated `offline_os_target` product and version slugs against a strict allowlist before querying `endoflife.date`.
- **Native Slack & Discord Webhook Test Support:** Updated `scripts/sentinel-fleet.sh` `_handle_webhook_test` to send native `{"text": ...}` (Slack) and `{"content": ...}` (Discord) test payloads matching `src/alerts/channels.rs`.
- **Bounded Alert & Event Retention:** Added `alert_history` and `fleet_events` cleanup to `Storage::prune_before()`.

## [0.6.16] - 2026-12-28

### Fixed
- **Hub-Side Scan Persistence for Offline/Air-Gapped Nodes:** Fixed a race where restarting an offline/air-gapped node sent a pre-scan or stale-cache heartbeat that overwrote the Fleet Hub's Hub-side CVE/EOL scan results, leaving the node locked out by the 6-hour scan cooldown.
- **README & MCP Tool Description Consistency:** Aligned `get_cve_report` and `run_security_scan` descriptions across `README.md` and `src/mcp/mod.rs` to reflect OSV.dev, NVD 2.0, CISA KEV, DNF/YUM, APT, and `endoflife.date`, and updated measured binary footprint numbers.

### Added
- **On-Demand `Rescan by Hub` (`POST /api/v1/hub-rescan`, `sentinel-fleet.sh hub-rescan`, and Web UI button):** Trigger an immediate Hub-side CVE & EOL rescan for all offline/air-gapped nodes (or a single host) bypassing the 6-hour cooldown.
- **Native Slack & Discord Webhook Formatting:** Automatically formats Slack (`hooks.slack.com`) and Discord (`discord.com/api/webhooks`) alert payloads so pasting a Slack/Discord webhook URL works out of the box without HTTP 400 errors.

### Performance & Security
- **Bounded `last_hub_scan` & `offline_inventories` Maps:** Capped Hub-side scan tracking maps to 512 nodes with oldest-entry eviction.
- **SQL-Level History Downsampling:** Bucketed 7-day Fleet and per-node history queries in SQLite (`GROUP BY bucket`) instead of loading 10,000+ 1-minute rows into memory before downsampling.
- **Unchanged Heartbeat Optimization:** Skips re-querying and cloning SQLite CVE/EOL tables in `fleet_push_task` when `last_security_scan_at` has not changed.
- **Subprocess Hardening:** Batched `dpkg -S` runtime lookups into a single subprocess call and enabled `.kill_on_drop(true)` on MySQL/PostgreSQL check subprocesses.

## [0.6.15] - 2026-12-28

### Added
- **CLI Self-Update (`sentinel-monitor update` / `self-update`):** Upgrade any instance directly from the CLI (or check with `--check`) with full Ed25519 signature and SHA-256 checksum verification.
- **Offline / Air-Gapped Node Detection & Hub-Assisted Scanning:** Nodes without external DNS/internet display a clear offline/feed-error status instead of false `C:0` counts, forward compact package inventories to the Hub, and let the Hub scan them automatically.
- **Per-Server Rescan & `Rescan All` in Fleet Web UI:** Trigger fresh CVE/EOL scans per server or across the entire fleet with automatic post-rescan UI refresh.
- **Full Process Names in Listening Ports:** Reads `/proc/<pid>/cmdline` argv[0] basename before falling back to `/proc/<pid>/comm` (fixing Linux's 15-character `comm` truncation).

### Improved & Security
- **~25% Smaller Static Binaries (`8.6-10.0 MiB` unpacked, `4.1-4.5 MiB` `.tar.gz`):** Switched release profile to `opt-level = "s"`, trimmed `tokio` features, and consolidated HMAC-SHA256 / SHA-256 onto `aws-lc-rs` (removing `hmac` and `sha2`).
- **Admin Auth on Node Deletion:** Separated `DELETE /api/v1/nodes/{hostname}` from read-only `hub_bearer_token` onto admin/ingest authentication (`hub_ingest_token`).
- **Settings Modal & UI Polish:** Enlarged Settings modal (~1.5x), inline discard-changes confirmation bar on Escape/Close, larger `24x24px` Fleet Hub Master star indicator, and cleaner focus styling.

## [0.6.13] - [0.6.14] - 2026-12-28

### Added
- **5-Distro Container Smoke Tests in Release CI:** Automated release verification on `debian:12-slim`, `ubuntu:24.04`, `alpine:3.21`, `fedora:41`, and `rockylinux:9-minimal`.
- **Interactive Fleet Setup Wizard (`sentinel-fleet.sh init`):** Step-by-step non-root setup for the central Fleet Hub and client onboarding.
- **Listening Ports in Fleet Node Detail Reports** and fleet-prefixed report export filenames.

### Fixed
- **Embedded `webpki-roots` CA Bundle:** Compiled Mozilla root CAs into the static binary via `aws-lc-rs` so minimal Debian/Ubuntu containers without `ca-certificates` work out of the box.
- **README `SENTINEL_SERVICE=1` Pipe Order:** Placed `SENTINEL_SERVICE=1` after the pipe before `sh`.

## [0.6.10] - [0.6.12] - 2026-12-27

### Added
- **Distro-Aware Backport Filtering & Debian Point-Release EOL:** Skips raw upstream NVD CPE scans for distro-managed binaries on Debian/Ubuntu/Alpine where OSV distro feeds track backports; reads `/etc/debian_version` for exact Debian point-release EOL checks; avoids misidentifying MariaDB as Oracle MySQL.
- **Remove Node (`DELETE /api/v1/nodes/{hostname}`):** Remove decommissioned servers and their history from the Fleet Hub UI.

### Fixed
- **Installer Ed25519 Public Key & Fail-Closed Verification:** Fixed `RELEASE_PUBKEY_DER_B64` mismatch in `scripts/install.sh` with a unit test enforcing parity with `src/updater.rs`.

## [0.6.0] - [0.6.9] - 2026-12-27

### Added
- **Post-Quantum Hybrid TLS (`aws-lc-rs` / `X25519MLKEM768`):** Migrated the entire TLS stack from `ring` to `aws-lc-rs`.
- **Ed25519 Release Signing & Opt-In Auto-Updater:** Signed `SHA256SUMS.txt.sig` in Release CI and added opt-in `auto_update = false` (default off) with pinned compile-time Ed25519 verification.
- **Fleet Hub Webhooks, GUI Webhook Editor & Test Button:** Configure and test Fleet-wide outbound webhooks directly from the Hub Settings modal.
- **Full Fleet Report Export Modal (HTML & JSON)** with server selection and theme matching, per-node historical telemetry charts, and `flock`-based single-instance protection.

## [0.5.5] - [0.5.8] - 2026-12-27

### Added
- **Fleet Historical Line Charts** (`Avg`, `All`, or per-server CPU/RAM/Disk/CVEs/KEV over `1h`/`6h`/`24h`/`7d`).
- **Sortable Fleet Table & In-Browser Settings/MCP Modal** (`Raw` / `GUI` toggle) with live `check-config` validation.
- **Modernized Single-Host HTML Reports** aligned with the Fleet Dashboard design and WCAG 2.2 AA accessibility.

## [0.5.4] - 2026-12-27

### Added
- **Local Web Fleet Controls (`my-fleet web`):** Control your entire fleet directly from the browser dashboard when opened via `scripts/sentinel-fleet.sh web` (`hub-status`, `all-start`, `all-stop`, `restart`, per-server `start`/`stop`/`restart` buttons in every row, and `onboard <host>`), backed by a loopback-only (`127.0.0.1`) per-session CSRF-protected bridge (`subprocess.run` without shell) while keeping the remote Rust Hub strictly read-only.
- **System / Light / Dark Theme Switcher & Modernized Fleet UI:** Added a FOUC-free 3-state color theme toggle (`System | Light | Dark`, synced across tabs via `localStorage` and pinned under SHA-256 CSP) plus refreshed WCAG 2.2 AA elevated cards, sticky table headers, and color-coded KPI accents on both Fleet Overview and per-host detail pages.
- **Dynamic Release Binary Size Metrics:** GitHub Actions release workflow now measures and appends exact `.tar.gz` and unpacked static musl binary sizes (`x86_64` and `aarch64`) directly into every GitHub Release.

### Improved
- **CVE-First Per-Host Fleet Reports:** Reordered `/report/node/{hostname}` so **Security Findings & CVEs** appears immediately at the top below the KPI summary, accompanied by a section jump bar.
- **Hub Scalability & Modularization:** Split `src/fleet/hub.rs` into clean submodules (`hub/mod.rs`, `hub/events.rs`, `hub/html.rs`), added a lightweight SQLite `json_extract` node summary query (`list_fleet_node_summaries`) for `GET /api/v1/alerts`, added `latest_listening_ports()` for MCP `get_open_ports`, and reduced `prune_before` frequency to hourly.
- **Accurate Footprint Documentation:** Updated `README.md` to reflect real-world measured binary (`~13 MiB` unpacked / `~6 MiB` `.tar.gz`) and memory (`~11-18 MiB RAM`) footprint.

### Security
- **Hidden Bearer Tokens in Fleet CLI:** Switched `scripts/sentinel-fleet.sh` `status` and `open` commands to pass `Authorization: Bearer` via `curl -K -` over stdin so tokens never appear in remote `ps` command lines.
- **Expanded Security Test Coverage (65 tests):** Added direct tests verifying `SecurityScanner` blocks HTTP 3xx redirects without forwarding `apiKey`, strict security headers and SHA-256 CSP on `/report/node/{hostname}`, and all `detect_fleet_events` edge cases.

## [0.5.3] - 2026-12-26

### Added
- **Live Fleet Alert Notifications (`GET /api/v1/alerts`, Corner Red Badge, Drawer & Toasts):** Central Fleet Hub now diffs every incoming node report against the previous snapshot and persists new CISA KEVs, Critical/High CVEs, EOL transitions, and endpoint/database failures in SQLite (`fleet_events`). The Fleet Dashboard displays a top-right **Alerts** button with an unread red counter badge (and browser tab counter), a slide-down notifications drawer with **Mark all read** and active CISA KEV / stale-host summaries, and accessible bottom-right `popover="manual"` toast notifications for newly arriving events.

### Improved
- **Low-Thread Footprint on High-Core Servers:** Capped Tokio async worker threads to `4` (`#[tokio::main(worker_threads = 4)]`) so 40-192 core servers run with ~6-10 threads instead of 80-200 idle worker threads.
- **Linger-Aware Persistence in `scripts/sentinel-fleet.sh`:** Automatically checks `Linger=yes` before using `systemd --user` and falls back to `nohup` + `crontab @reboot` when user lingering is disabled, plus forwards `/api/v1/alerts` in `sentinel-fleet.sh web`.

## [0.5.2] - 2026-12-26

### Added
- **Clickable Per-Host Fleet Reports (`GET /report/node/{hostname}` & `GET /api/v1/nodes/{hostname}`):** Click any hostname in the Fleet Dashboard to open a full, interactive, WCAG 2.2 AA per-host report with KPI cards, endpoints/TLS status, database health, EOL/outdated runtimes, and filterable CVE & CISA KEV tables with direct advisory links.
- **Zero-Overhead Live Fleet Auto-Refresh:** Fleet HTML Dashboard automatically refreshes every 30 seconds via `GET /api/v1/nodes` without page flicker, pausing automatically when the tab is hidden (`document.hidden`) or off-screen (`contentvisibilityautostatechange`), with manual **Refresh now** and **Auto-refresh: ON/PAUSED** controls.
- **Generic Non-Root Fleet Control Helper (`scripts/sentinel-fleet.sh`):** Manage a multi-server Hub and agent fleet over SSH (`status`, `web` live loopback dashboard proxy, `open`, `tunnel`, `all-start`, `all-stop`, `start`/`stop`/`restart`, `upgrade`, `onboard`) using external `~/.config/sentinel-fleet.env` with zero secrets in git.

### Improved
- **Aligned `CRIT / HIGH / KEV` Columns:** Fixed-width tabular CSS grid slots align Critical, High, and KEV badges vertically across every server row on the Fleet Dashboard.
- **Accurate Startup CPU Metrics:** Delayed the initial background security scan by 3 seconds on daemon startup so the first CPU measurement is no longer skewed by startup `rpm`/`dnf`/runtime inventory subprocesses.

### Security
- **Verified Local NFS SQLite Fallback & Private Sidecars:** Prefer `$XDG_RUNTIME_DIR` or `lstat`-verified `0700` owner-only local fallback directories, pre-create SQLite `.db` files with `0600` + `O_NOFOLLOW`, enforce `0600` on `-wal`/`-shm` sidecars, and eliminate `0644` TOCTOU windows when writing HTML/JSON reports.
- **Strict HTTP Security Headers & Hash-Pinned CSP:** Added `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, and SHA-256 script-hash `Content-Security-Policy` middleware across both agent HTTP MCP and Fleet Hub routers.
- **Fleet Hub Rate-Limiter Eviction & Anti-Replay Ingest:** Bounded Hub failed-auth rate limiter with oldest-entry eviction under fresh-IP floods; validated hostnames, enforced timestamp freshness windows, capped total tracked nodes (`MAX_FLEET_NODES`), and switched `upsert_fleet_node` to monotonic `last_seen_at` ordering.
- **Redirect, Installer & Ansible Hardening:** Disabled HTTP redirects (`Policy::none()`) on `SecurityScanner` to prevent NVD `apiKey` leakage; made `scripts/install.sh` fail closed when checksum tools are absent; pinned Ansible `install.sh` downloads to version tags with `no_log: true` and `mode: "0600"`; and hardened `scripts/sentinel-fleet.sh` with `umask 077` + `mktemp` and pinned release tags.

## [0.5.1] - 2026-12-26

### Added
- **Expanded Runtime & Tool Inventory (NVD CPE + EOL):** Automatically detects and tracks `git`, `svn` (Subversion), `java` (OpenJDK), `perl`, `composer`, `npm`, `sqlite3`, `postfix`, and `varnishd` alongside `go`, `nodejs`, `php`, `openssl`, `openssh`, `mariadb`, `mysql`, `postgresql`, `nginx`, `httpd`/`apache2`, `python3`, `redis`, `memcached`, `haproxy`, `caddy`, `ruby`, `docker`, and `clickhouse-server`. Prioritizes network-facing server runtimes first for NVD CPE queries.
- **Automated Human-Readable GitHub Release Notes:** Release workflow now extracts the matching `CHANGELOG.md` section into GitHub Releases and bundles `deploy/sentinel-monitor.service` inside each SHA-256 verified release archive.
- **24/7 Daemon & Multi-Server Fleet Documentation:** Added step-by-step non-root 24/7 background daemon instructions and a complete Multi-Server Fleet & Hub setup guide to `README.md`.

### Fixed
- **TUI Scan Layout Corruption:** Disabled `stderr` tracing output in `sentinel-monitor tui` so background scan or storage warnings never overwrite the `ratatui` screen, added `Ctrl+L` manual screen redraw, and removed the invalid `curl` `endoflife.date` lookup.
- **Fleet & Installer Hardening + Accessibility:** Enforced `Policy::none()` redirect protection on Fleet agent push clients via `build_fleet_http_client()`, verified `SENTINEL_SERVICE=1` unit installation from the checksummed tarball (or pinned release tag fallback), and added a `Skip to main content` link plus `role="status" aria-live="polite"` filter announcements to the Fleet HTML Dashboard.

## [0.5.0] - 2026-12-26

### Added
- **Central Fleet / Hub Mode (`sentinel-monitor hub` & `[fleet]` push):** Run a single non-root Hub server that aggregates telemetry, CVE/KEV counts, and EOL status pushed by dozens or hundreds of Linux agents over HTTPS (Bearer + optional HMAC-SHA256 signature, zero open inbound ports on agents). Includes a unified Fleet HTML Dashboard (`GET /report`), JSON API (`GET /api/v1/nodes`), and a strictly read-only **Fleet MCP Server** (`/mcp`) with 4 fleet-wide tools (`list_fleet_nodes`, `get_fleet_node_details`, `search_fleet_cves`, `get_fleet_eol_summary`).
- **Pure-Rust TLS Certificate Expiry Monitoring:** Automatically inspects leaf X.509 certificate `notAfter` dates on `https://` endpoints via `rustls` (zero OpenSSL) and alerts when certificates expire within `tls_expiry_warn_days` (default 14 days).
- **Broader Linux Distribution & Runtime Coverage:** Added Alpine Linux (`/lib/apk/db/installed`) inventory, Debian/Ubuntu non-root simulated security upgrade scanning (`apt-get -s -o Debug::NoLocking=true upgrade`), bounded lockfile auto-discovery (`lockfile_scan_roots`), and additional auto-detected runtimes (`openssh`, `curl`, `haproxy`, `caddy`, `go`, `ruby`, `memcached`, `clickhouse-server`).
- **Config Environment Variable Expansion (`${ENV_VAR}`) & Server Tags:** Supports `${VAR_NAME}` substitution in `config.toml` so fleet configs can be shared without embedding secrets, plus `[server].tags` for fleet grouping.
- **One-Line Service Installer & Non-Root Ansible Playbook:** Added `SENTINEL_SERVICE=1` support to `scripts/install.sh` (`systemd --user` + `linger` auto-setup) and a non-root multi-server Ansible playbook in `deploy/ansible/`.

### Improved
- **Linux OS-Relevance Filtering for NVD CVEs:** Filters out Windows-only and macOS-only NVD records (such as Windows PHP-CGI CVEs like `CVE-2024-4577`) on Linux hosts to eliminate false positives.
- **HTML Report Polish:** Added `white-space: nowrap` and direct clickable links (NVD, GitHub Advisories, Fedora Bodhi, Red Hat/AlmaLinux Errata) on CVE/advisory IDs, explanatory tooltips and a legend for `KEV` and `AI` badges, and a dedicated Endpoints table displaying TLS certificate days remaining.
- **Clean `Ctrl+C` Exit & Automatic Config Discovery:** Fixed `Ctrl+C` shutdown in `stdio` MCP mode so Tokio's blocking `stdin` reader never stalls process exit, and auto-discover `~/.config/sentinel-monitor/config.toml` when `--config` is omitted.

## [0.4.3] - 2026-12-26

### Added
- **Zero-Config NVD 2.0 CPE Runtime CVE Scanner (`src/security/nvd.rs`):** Automatically maps discovered user-space runtimes (`php`, `openssl`, `httpd`/`apache2`, `nginx`, `lighttpd`, `mariadb`, `mysql`, `postgresql`, `python`, `node`, `redis`, `docker`) to official CPE 2.3 identifiers and queries NVD 2.0 (no API key required, optional `security.nvd_api_key` supported) to surface upstream `CRITICAL`/`HIGH`/`MEDIUM` CVEs and CISA KEV matches even on EOL distributions or source-compiled binaries.

### Fixed
- **NFS/SMB-Safe SQLite Storage:** Detects network filesystems (`NFS`, `SMB`/`CIFS`, `FUSE`, `Lustre`, `Ceph`) on Linux via `libc::statfs` and automatically relocates SQLite to a private per-host local path (`/tmp/sentinel-monitor-<uid>/`, mode `0700`/`0600`) with `DELETE` journal fallback, eliminating `disk I/O error` and cross-host database collisions on shared NFS `$HOME` directories.
- **MariaDB & PHP Runtime Version Extraction:** Correctly extracts `10.6.12` (instead of client protocol `15.1`) from `Ver 15.1 Distrib 10.6.12-MariaDB` and prefers stdout over stderr so PHP extension warnings do not interfere with version detection.
- **Fast Cached DNF/YUM Advisory Scanning:** Prefers `--cacheonly` (`-C`) first so EOL distributions and slow mirrors return pending security advisories in ~1s instead of stalling on repo metadata refreshes.

## [0.4.2] - 2026-12-26

### Security
- Redact full multi-line log buffers before splitting or applying caller filters (eliminating secret-extraction boolean oracles and multi-line/truncated PEM key leaks).
- Open log files with Unix `O_NOFOLLOW`, regular-file verification, and bounded `Read::take` reads to prevent symlink disclosure.
- Enforce caller regex length and DFA/size limits in `query_logs` and execute log queries off Tokio worker threads via `spawn_blocking`.
- Disable outbound HTTP redirects (`Policy::none()`) on alert channels and endpoint probes, and sanitize `reqwest::Error` with `without_url()` so Telegram bot tokens and webhook secrets never leak to logs.
- Replace Bearer token verification with fixed-length constant-time HMAC-SHA256 digest checks and bounded per-IP failed-auth rate limiting (`429 Too Many Requests`).
- Harden `validate_readonly_sql` against MySQL `#` comments and side-effecting SQL functions, and enforce read-only sessions (`SET SESSION TRANSACTION READ ONLY;` / `PGOPTIONS="-c default_transaction_read_only=on"`).
- Restrict permissions on SQLite databases, generated reports (`0600`), newly created parent directories (`0700`), and systemd service (`UMask=0077`).
- Pin all GitHub Actions in `ci.yml` and `release.yml` to 40-character commit SHAs with minimal `contents: read` top-level permissions and `persist-credentials: false`.

### Performance
- Add a 3-connection read-only SQLite pool with `busy_timeout`, offload DB and collector I/O via `spawn_blocking`, and move JSON serialization outside lock guards.
- Add composite `(name, id DESC)` indexes with recursive CTE loose index scans, SQL `WHERE` pushdown for CVE queries, and transactional batch alert cooldown/history operations.
- Parallelize security scan stages (`tokio::join!`) and OSV/EOL HTTP fetches (`JoinSet` + `Semaphore`), merge MySQL size lookup, cache DB binary paths, and run custom SQL checks concurrently.
- Optimize `/proc/net` parsing to skip non-listening sockets before hex decoding with lazy `/proc/<pid>/comm` reads, use minimal `sysinfo` process refresh specifics with bounded `statvfs` timeouts, and pre-filter redaction rules with `RegexSet` + `Cow::Borrowed`.

### Accessibility & UX
- Resolve all WCAG 2.2 AA findings in standalone HTML reports (4.5:1+ badge/active-button contrast, skip link, `<nav>`/`<main>` landmarks, keyboard-scrollable `.log-box`, visible search `<label>`, ARIA live filter status, and >= 3:1 control borders + `:focus-visible` outlines).
- Auto-trigger an initial background CVE & EOL scan in `sentinel-monitor tui` on fresh installs with clear in-tab loading indicators.
- Auto-detect common user-space runtimes by default (`auto_detect_runtimes = true`), add `dnf`/`yum updateinfo` fallback for EL7/EL8/CentOS, and comment out `hostname` in `config.example.toml` so OS hostname is detected automatically.
- Format uptime with years (e.g. `3y 287d 22h 26m`) and memory with `GiB`/`TiB` across TUI, HTML reports, and CLI `status`.

## [0.4.1] - 2026-12-26

### Changed
- Rebranded crate, binary, GitHub repository, `systemd --user` service, and release archives to **`sentinel-monitor`** (`Sentinel-Monitor`) for `crates.io` readiness.
- Added non-root POSIX one-line installer (`scripts/install.sh`) with automatic SHA-256 verification.
- Added GitHub Actions `CI` workflow (`rustfmt`, `clippy`, unit tests, installer syntax lint) and upgraded `actions/checkout` to `v7`.
- Added MCP Registry (`server.json`) and Glama (`glama.json`) directory manifests.
- Widened TUI severity column so `CRITICAL [KEV]` badges render without clipping.

## [0.4.0] - 2026-12-26

### Added
- **Interactive Terminal Dashboard (`sentinel-monitor tui` / `ui` / `dashboard`):** Pure-Rust `ratatui` + `crossterm` TUI with 7 views (Overview, Security & CVEs, EOL/Outdated, Databases & Endpoints, Ports & Processes, Redacted Logs, Alerts), async live refresh, background CVE/EOL scan trigger, severity filters, and one-key HTML report export.
- **Standalone HTML & JSON Report Generator (`sentinel-monitor report` and `GET /report`):** Self-contained, zero-CDN HTML report with light/dark mode support, responsive tables, instant client-side CVE search and severity filtering, and strict HTML escaping.
- **Read-Only Database Health Monitor (`[[databases]]`):** Non-root health checks for MariaDB, MySQL, and PostgreSQL (latency, connections, slow queries, database size, and strictly validated read-only `SELECT` checks) plus `get_database_health` MCP tool.
- **OS & Runtime Lifecycle Checker (`endoflife.date`):** Detects EOL, nearing-EOL, and outdated patch versions across Linux distributions and runtimes (PHP, MariaDB, MySQL, PostgreSQL, OpenSSL, Nginx, Node.js, Python, Docker, Redis) plus `get_outdated_software` MCP tool.
- **Non-Root DNF Security Advisories:** Automatically surfaces pending security advisories on Fedora, RHEL, AlmaLinux, and Rocky Linux via non-root `dnf advisory list`, complementing OSV.dev batch scanning and CISA KEV correlation.
- **Open-Source Readiness:** Added `LICENSE` (MIT), `SECURITY.md`, `CONTRIBUTING.md`, GitHub issue templates, sanitized example configs, and anonymized HTML report screenshots in `README.md`.

### Core Foundation
- Non-root system collector (CPU, load average, RAM/swap, disks & inodes, top processes, HTTP/HTTPS & TCP endpoint probes).
- Non-root `/proc/net/{tcp,tcp6,udp,udp6}` socket parser with best-effort PID/process attribution.
- Rotation-aware log tailer with mandatory secret/PII redaction pipeline.
- Built-in strictly read-only MCP server (`rmcp`) supporting `stdio` and `Streamable HTTP` with constant-time Bearer token authentication (9 tools total).
- Deduplicated alerting engine with SQLite cooldowns, Telegram Bot API, and multiple named HMAC-SHA256 signed webhooks with exponential backoff retries.
- Static Linux musl release CI/CD (`x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl`) and `systemd --user` service template.
