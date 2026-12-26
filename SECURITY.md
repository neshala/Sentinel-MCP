# Security Policy

## Security Posture

Sentinel-Monitor is built around three non-negotiable security invariants:

1. **Zero Root Privileges:** The daemon runs strictly as an unprivileged Linux user. It never invokes `sudo`, `su`, `pkexec`, eBPF, or root-only syscalls.
2. **Strictly Read-Only MCP Interface:** Every MCP tool is read-only. Sentinel-Monitor never exposes arbitrary shell execution or system mutation over MCP.
3. **Mandatory Secret & PII Redaction:** All log snippets and error strings returned through MCP tools, alerts, HTML reports, and the TUI pass through a regex redaction pipeline before leaving the process.

### Additional Hardening Notes

- Keep `[mcp].bind_address` bound to loopback (`127.0.0.1:8787`) and expose remote access only through an authenticated overlay or tunnel (such as Tailscale, WireGuard, or SSH port forwarding) alongside a strong random `bearer_token`.
- Protect `config.toml` and any `~/.my.cnf` database credential files with `chmod 0600`.
- Custom `[[databases.checks]]` queries are strictly restricted to single-statement `SELECT` or `SHOW` statements with no comments or mutating keywords, and should always run under a dedicated read-only database user.

## Reporting a Vulnerability

If you discover a security vulnerability in Sentinel-Monitor, please report it privately using GitHub Security Advisories on this repository rather than opening a public issue. Include:

- A clear description of the vulnerability and potential impact
- Steps to reproduce or a minimal proof of concept
- Affected version and platform details

We will acknowledge reports promptly and coordinate a fix before public disclosure.
