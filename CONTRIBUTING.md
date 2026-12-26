# Contributing to Sentinel-Monitor

Thank you for considering contributing to Sentinel-Monitor!

## Core Project Rules

Before opening a pull request, make sure your changes preserve these design guarantees:

1. **No Root Access Required:** All collectors, log tailers, database monitors, and vulnerability scanners must work as an unprivileged Linux user and fail gracefully on `PermissionDenied`.
2. **Strictly Read-Only MCP Surface:** Do not add MCP tools that execute arbitrary commands or modify host state.
3. **Static musl Compatibility:** Avoid adding native C or OpenSSL dependencies. Prefer pure-Rust crates (`rustls`, bundled `rusqlite`, `ratatui`/`crossterm`).
4. **Redaction First:** Any new log or error surface exposed over MCP, alerts, reports, or TUI must pass through `sentinel_monitor::logs::redact_text`.

## Local Development Workflow

```bash
# Format code
cargo fmt --all

# Lint (CI enforces zero warnings)
cargo clippy --all-targets -- -D warnings

# Run unit and integration tests
cargo test
```

## Pull Request Checklist

- [ ] Code compiles cleanly with `cargo clippy --all-targets -- -D warnings`
- [ ] Unit tests added or updated and `cargo test` passes
- [ ] `config.example.toml` updated if configuration fields changed
- [ ] No hardcoded hostnames, tokens, credentials, or personal paths in code or tests
