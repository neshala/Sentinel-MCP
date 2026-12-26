# Changelog

All notable changes to Sentinel-Monitor are documented in this file.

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
