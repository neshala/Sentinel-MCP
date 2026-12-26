use std::fmt::Write;

use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::logs::LogQueryResult;
use crate::models::{
    format_memory_pair, format_uptime, AlertRecord, CveFinding, DatabaseCheckResult,
    EndpointCheckResult, EolCheckResult, EolStatus, SystemSnapshot,
};

/// Inline client-side script embedded in standalone and per-node HTML reports for CVE filtering.
pub const REPORT_INLINE_SCRIPT: &str = r#"
(() => {
  const input = document.getElementById('cve-search');
  const buttons = Array.from(document.querySelectorAll('.filter-btn'));
  const rows = Array.from(document.querySelectorAll('#cve-table tbody tr[data-sev]'));
  const emptyRow = document.getElementById('cve-empty-row');
  const counter = document.getElementById('cve-visible-count');
  const statusEl = document.getElementById('cve-filter-status');
  if (!input || !rows.length) return;
  let activeSev = 'ALL';
  let statusTimer = null;

  function announceStatus(shown) {
    if (!statusEl) return;
    if (shown === 0) {
      statusEl.textContent = 'No security findings match the active filter.';
    } else {
      statusEl.textContent = `Showing ${shown} of ${rows.length} findings.`;
    }
  }

  function applyFilter(immediateStatus) {
    const q = input.value.trim().toLowerCase();
    let shown = 0;
    for (const row of rows) {
      const sev = row.dataset.sev || '';
      const isKev = row.dataset.kev === '1';
      const sevOk = activeSev === 'ALL' || (activeSev === 'KEV' ? isKev : sev === activeSev);
      const textOk = !q || row.textContent.toLowerCase().includes(q);
      const visible = sevOk && textOk;
      row.hidden = !visible;
      if (visible) shown++;
    }
    if (emptyRow) emptyRow.hidden = shown !== 0;
    if (counter) counter.textContent = String(shown);
    if (statusTimer) clearTimeout(statusTimer);
    if (immediateStatus) {
      announceStatus(shown);
    } else {
      statusTimer = setTimeout(() => announceStatus(shown), 150);
    }
  }

  input.addEventListener('input', () => applyFilter(false));
  for (const btn of buttons) {
    btn.addEventListener('click', () => {
      activeSev = btn.dataset.sev || 'ALL';
      for (const b of buttons) b.setAttribute('aria-pressed', String(b === btn));
      applyFilter(true);
    });
  }
})();
"#;

/// Compute a strict Content-Security-Policy `'sha256-...'` source token for an inline `<script>`.
pub fn csp_sha256_source(script_body: &str) -> String {
    let digest = Sha256::digest(script_body.as_bytes());
    format!("'sha256-{}'", base64_encode(&digest))
}

fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Complete point-in-time host, database, security, EOL, alert, and redacted log report.
#[derive(Debug, Clone, Serialize)]
pub struct ReportData {
    pub generated_at: String,
    pub sentinel_version: String,
    pub hostname: String,
    pub snapshot: SystemSnapshot,
    pub endpoints: Vec<EndpointCheckResult>,
    pub databases: Vec<DatabaseCheckResult>,
    pub cve_findings: Vec<CveFinding>,
    pub eol_findings: Vec<EolCheckResult>,
    pub recent_alerts: Vec<AlertRecord>,
    pub recent_log_errors: LogQueryResult,
}

/// Escape HTML special characters so untrusted log lines, package names, or CVE summaries
/// can never break document structure or inject script content.
pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Render a self-contained, zero-CDN, WCAG 2.2 AA accessible interactive HTML report for `ReportData`.
pub fn render_html(data: &ReportData) -> String {
    let mut critical_cves = 0usize;
    let mut high_cves = 0usize;
    let mut medium_cves = 0usize;
    let mut low_cves = 0usize;
    let mut kev_cves = 0usize;

    for f in &data.cve_findings {
        if f.in_kev {
            kev_cves += 1;
        }
        match f.severity.to_ascii_uppercase().as_str() {
            "CRITICAL" => critical_cves += 1,
            "HIGH" => high_cves += 1,
            "MEDIUM" => medium_cves += 1,
            "LOW" => low_cves += 1,
            _ => {}
        }
    }

    let eol_issues = data
        .eol_findings
        .iter()
        .filter(|e| e.status.is_issue())
        .count();
    let unhealthy_endpoints = data.endpoints.iter().filter(|e| !e.healthy).count();
    let unhealthy_dbs = data.databases.iter().filter(|d| !d.healthy).count();

    let mut html = String::with_capacity(36 * 1024);

    let _ = write!(
        html,
        r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>Sentinel-Monitor Report: {hostname}</title>
<style>
:root {{
  --bg-light: #f6f8fa;
  --bg-dark: #0d1117;
  --surface-light: #ffffff;
  --surface-dark: #161b22;
  --surface-alt-light: #f0f3f7;
  --surface-alt-dark: #1f2630;
  --border-light: #d0d7de;
  --border-dark: #30363d;
  --control-border-light: #767676;
  --control-border-dark: #8b949e;
  --text-light: #1f2328;
  --text-dark: #e6edf3;
  --muted-light: #59636e;
  --muted-dark: #8b949e;
  --accent-light: #0969da;
  --accent-dark: #58a6ff;
  --accent-solid-bg-light: #0969da;
  --accent-solid-bg-dark: #1d64c8;
  --accent-solid-fg: #ffffff;

  --bg: var(--bg-light);
  --surface: var(--surface-light);
  --surface-alt: var(--surface-alt-light);
  --border: var(--border-light);
  --control-border: var(--control-border-light);
  --text: var(--text-light);
  --muted: var(--muted-light);
  --accent: var(--accent-light);
  --accent-solid-bg: var(--accent-solid-bg-light);

  color-scheme: light dark;
  font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
}}

@media (prefers-color-scheme: dark) {{
  :root {{
    --bg: var(--bg-dark);
    --surface: var(--surface-dark);
    --surface-alt: var(--surface-alt-dark);
    --border: var(--border-dark);
    --control-border: var(--control-border-dark);
    --text: var(--text-dark);
    --muted: var(--muted-dark);
    --accent: var(--accent-dark);
    --accent-solid-bg: var(--accent-solid-bg-dark);
  }}
}}

@supports (color: light-dark(white, black)) {{
  :root {{
    --bg: light-dark(var(--bg-light), var(--bg-dark));
    --surface: light-dark(var(--surface-light), var(--surface-dark));
    --surface-alt: light-dark(var(--surface-alt-light), var(--surface-alt-dark));
    --border: light-dark(var(--border-light), var(--border-dark));
    --control-border: light-dark(var(--control-border-light), var(--control-border-dark));
    --text: light-dark(var(--text-light), var(--text-dark));
    --muted: light-dark(var(--muted-light), var(--muted-dark));
    --accent: light-dark(var(--accent-light), var(--accent-dark));
    --accent-solid-bg: light-dark(var(--accent-solid-bg-light), var(--accent-solid-bg-dark));
  }}
}}

* {{ box-sizing: border-box; }}
body {{
  margin: 0;
  background: var(--bg);
  color: var(--text);
  line-height: 1.5;
}}
.skip-link {{
  position: absolute;
  inset-block-start: -100px;
  inset-inline-start: 1rem;
  z-index: 100;
  padding: 0.55rem 0.9rem;
  border-radius: 8px;
  background: var(--accent-solid-bg);
  color: var(--accent-solid-fg);
  font-weight: 700;
  text-decoration: none;
}}
.skip-link:focus-visible {{
  inset-block-start: 0.75rem;
}}
a:focus-visible,
button:focus-visible,
input:focus-visible,
.table-wrapper:focus-visible,
.log-box:focus-visible,
#main-content:focus-visible {{
  outline: 2px solid var(--accent);
  outline-offset: 2px;
  box-shadow: 0 0 0 4px var(--surface);
}}
.container {{
  max-inline-size: 1280px;
  margin-inline: auto;
  padding: 1.5rem 1.25rem 3rem;
}}
header.hero {{
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: baseline;
  gap: 1rem;
  border-bottom: 1px solid var(--border);
  padding-bottom: 1rem;
  margin-bottom: 0.9rem;
}}
header.hero h1 {{
  margin: 0;
  font-size: 1.65rem;
  letter-spacing: -0.02em;
}}
.meta {{
  color: var(--muted);
  font-size: 0.9rem;
}}
nav.section-nav {{
  display: flex;
  flex-wrap: wrap;
  gap: 0.45rem;
  margin-bottom: 1.4rem;
}}
nav.section-nav a {{
  display: inline-block;
  padding: 0.3rem 0.65rem;
  border: 1px solid var(--control-border);
  border-radius: 8px;
  background: var(--surface);
  color: var(--text);
  font-size: 0.84rem;
  font-weight: 600;
  text-decoration: none;
}}
nav.section-nav a:hover {{
  background: var(--surface-alt);
}}
.kpi-grid {{
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
  gap: 0.9rem;
  margin-bottom: 1.75rem;
}}
.card {{
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 1rem 1.1rem;
}}
.kpi-label {{
  font-size: 0.8rem;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  color: var(--muted);
}}
.kpi-value {{
  font-size: 1.55rem;
  font-weight: 700;
  margin-top: 0.25rem;
}}
.kpi-sub {{
  font-size: 0.82rem;
  color: var(--muted);
  margin-top: 0.2rem;
}}
section {{
  margin-top: 2rem;
}}
section h2 {{
  font-size: 1.15rem;
  margin: 0 0 0.75rem;
  display: flex;
  align-items: center;
  gap: 0.5rem;
}}
.badge {{
  display: inline-block;
  padding: 0.14rem 0.55rem;
  border: 1px solid transparent;
  border-radius: 999px;
  font-size: 0.75rem;
  font-weight: 700;
  letter-spacing: 0.03em;
  white-space: nowrap;
}}
.sev-critical, .st-eol, .st-fail {{ background: #cf222e; color: #ffffff; }}
.sev-high, .st-eol_soon {{ background: #b84a00; color: #ffffff; }}
.sev-medium, .sev-warning, .st-outdated, .st-warning {{ background: #8a6800; color: #ffffff; }}
.sev-low, .sev-info {{ background: #1d64c8; color: #ffffff; }}
.st-current, .st-ok {{ background: #1a7f37; color: #ffffff; }}
.st-unknown, .sev-unknown {{ background: #59636e; color: #ffffff; }}
.kev-tag {{ background: #8250df; color: #ffffff; margin-left: 0.25rem; }}

.toolbar {{
  display: flex;
  flex-wrap: wrap;
  gap: 0.55rem;
  align-items: flex-end;
  margin-bottom: 0.5rem;
}}
.search-field {{
  display: flex;
  flex-direction: column;
  gap: 0.25rem;
  flex: 1 1 260px;
}}
.search-label {{
  font-size: 0.82rem;
  font-weight: 600;
  color: var(--text);
}}
.toolbar input[type="search"] {{
  width: 100%;
  padding: 0.5rem 0.75rem;
  border: 1px solid var(--control-border);
  border-radius: 8px;
  background: var(--surface);
  color: var(--text);
  font-size: 0.92rem;
}}
.filter-group {{
  display: flex;
  flex-wrap: wrap;
  gap: 0.4rem;
}}
.filter-btn {{
  padding: 0.44rem 0.75rem;
  border: 1px solid var(--control-border);
  border-radius: 8px;
  background: var(--surface);
  color: var(--text);
  cursor: pointer;
  font-size: 0.82rem;
  font-weight: 600;
}}
.filter-btn[aria-pressed="true"] {{
  background: var(--accent-solid-bg);
  color: var(--accent-solid-fg);
  border-color: var(--accent-solid-bg);
}}
.filter-status {{
  margin: 0 0 0.6rem;
  font-size: 0.84rem;
  color: var(--muted);
}}

.table-wrapper {{
  overflow: auto;
  max-inline-size: 100%;
  max-block-size: min(560px, 75vh);
  border: 1px solid var(--border);
  border-radius: 10px;
  background: var(--surface);
  container-type: inline-size;
}}
table {{
  width: 100%;
  border-collapse: separate;
  border-spacing: 0;
  font-size: 0.88rem;
}}
caption {{
  text-align: left;
  padding: 0.65rem 0.9rem;
  font-weight: 600;
  color: var(--muted);
  border-bottom: 1px solid var(--border);
  background: var(--surface-alt);
}}
thead {{
  position: sticky;
  inset-block-start: 0;
  z-index: 2;
}}
th {{
  text-align: left;
  padding: 0.65rem 0.85rem;
  background: var(--surface-alt);
  border-bottom: 1px solid var(--border);
  font-weight: 600;
  white-space: nowrap;
}}
td {{
  padding: 0.55rem 0.85rem;
  border-bottom: 1px solid var(--border);
  vertical-align: top;
}}
tbody tr:last-child td {{ border-bottom: none; }}
tbody tr:hover {{ background: var(--surface-alt); }}
.empty-cell {{
  text-align: center;
  color: var(--muted);
  font-style: italic;
  padding: 1rem;
}}
code {{
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 0.84em;
}}
.advisory-cell {{
  white-space: nowrap;
}}
.advisory-cell a {{
  color: var(--accent);
  text-decoration: none;
  font-weight: 600;
}}
.advisory-cell a:hover {{
  text-decoration: underline;
}}
.badge-legend {{
  margin: -0.3rem 0 0.8rem;
  font-size: 0.84rem;
  color: var(--muted);
}}
.log-box {{
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 0.85rem 1rem;
  overflow: auto;
  max-block-size: 360px;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 0.8rem;
  white-space: pre;
}}
.empty {{
  color: var(--muted);
  font-style: italic;
  padding: 0.75rem 1rem;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
}}
@container (width < 600px) {{
  table {{ font-size: 0.8rem; }}
  th, td {{ padding: 0.45rem 0.55rem; }}
}}
</style>
</head>
<body>
<a class="skip-link" href="#main-content">Skip to main content</a>
<div class="container">
<header class="hero">
  <div>
    <h1>Sentinel-Monitor Report: <code>{hostname}</code></h1>
    <div class="meta">Generated {generated_at} | Sentinel-Monitor v{version} | Non-root read-only report</div>
  </div>
  <div class="meta">Uptime: {uptime} | Load: {l1:.2} / {l5:.2} / {l15:.2}</div>
</header>

<nav class="section-nav" aria-label="Report sections">
  <a href="#cves">Security Findings ({total_cves})</a>
  <a href="#eol">EOL / Lifecycle ({eol_issues})</a>
  <a href="#databases">Databases ({db_total})</a>
  <a href="#system">Disks &amp; Ports ({ports_count})</a>
  <a href="#logs">Logs ({log_count})</a>
  <a href="#alerts">Alerts ({alert_count})</a>
</nav>

<main id="main-content" tabindex="-1">
<div class="kpi-grid">
  <div class="card">
    <div class="kpi-label">CPU &amp; Memory</div>
    <div class="kpi-value">{cpu:.1}% / {ram_pct:.1}%</div>
    <div class="kpi-sub">RAM {ram_pair}</div>
  </div>
  <div class="card">
    <div class="kpi-label">Security Findings</div>
    <div class="kpi-value">{total_cves}</div>
    <div class="kpi-sub">CRIT {critical_cves} | HIGH {high_cves} | MED {medium_cves} | LOW {low_cves} | KEV {kev_cves}</div>
  </div>
  <div class="card">
    <div class="kpi-label">EOL / Outdated</div>
    <div class="kpi-value">{eol_issues} / {eol_total}</div>
    <div class="kpi-sub">OS &amp; runtime lifecycle checks</div>
  </div>
  <div class="card">
    <div class="kpi-label">Databases</div>
    <div class="kpi-value">{db_ok} / {db_total} OK</div>
    <div class="kpi-sub">{unhealthy_dbs} unhealthy</div>
  </div>
  <div class="card">
    <div class="kpi-label">Endpoints &amp; Ports</div>
    <div class="kpi-value">{ep_ok} / {ep_total} OK</div>
    <div class="kpi-sub">{ports_count} listening sockets | {unhealthy_endpoints} failed</div>
  </div>
</div>
"##,
        hostname = escape_html(&data.hostname),
        generated_at = escape_html(&data.generated_at),
        version = escape_html(&data.sentinel_version),
        uptime = format_uptime(data.snapshot.uptime_secs),
        l1 = data.snapshot.load_avg_1m,
        l5 = data.snapshot.load_avg_5m,
        l15 = data.snapshot.load_avg_15m,
        cpu = data.snapshot.cpu_usage_percent,
        ram_pct = data.snapshot.ram_usage_percent(),
        ram_pair = format_memory_pair(data.snapshot.ram_used_bytes, data.snapshot.ram_total_bytes),
        total_cves = data.cve_findings.len(),
        critical_cves = critical_cves,
        high_cves = high_cves,
        medium_cves = medium_cves,
        low_cves = low_cves,
        kev_cves = kev_cves,
        eol_issues = eol_issues,
        eol_total = data.eol_findings.len(),
        db_ok = data.databases.len().saturating_sub(unhealthy_dbs),
        db_total = data.databases.len(),
        unhealthy_dbs = unhealthy_dbs,
        ep_ok = data.endpoints.len().saturating_sub(unhealthy_endpoints),
        ep_total = data.endpoints.len(),
        ports_count = data.snapshot.listening_ports.len(),
        log_count = data.recent_log_errors.lines.len(),
        alert_count = data.recent_alerts.len(),
        unhealthy_endpoints = unhealthy_endpoints,
    );

    // Section 1: Security & CVE Advisories (interactive filterable table)
    html.push_str(
        "<section id=\"cves\" aria-labelledby=\"cves-heading\"><h2 id=\"cves-heading\">Security Findings &amp; Advisories</h2>\
         <p class=\"badge-legend\"><span class=\"badge kev-tag\" title=\"CISA Known Exploited Vulnerability: actively exploited in the wild\">KEV</span> Actively exploited in the wild (CISA KEV catalog) &nbsp;|&nbsp; <span class=\"badge kev-tag\" title=\"Matches configured AI/MCP supply-chain watchlist\">AI</span> AI/MCP watchlist match</p>",
    );
    if data.cve_findings.is_empty() {
        html.push_str(
            "<div class=\"empty\">No active CVE or security advisory findings cached.</div>",
        );
    } else {
        let _ = write!(
            html,
            r#"<div class="toolbar">
  <div class="search-field">
    <label class="search-label" for="cve-search">Filter security findings</label>
    <input id="cve-search" type="search" placeholder="Search advisory ID, package, ecosystem, or summary...">
  </div>
  <div class="filter-group" role="group" aria-label="Filter by severity">
    <button type="button" class="filter-btn" data-sev="ALL" aria-pressed="true">All ({total})</button>
    <button type="button" class="filter-btn" data-sev="CRITICAL" aria-pressed="false">Critical ({crit})</button>
    <button type="button" class="filter-btn" data-sev="HIGH" aria-pressed="false">High ({high})</button>
    <button type="button" class="filter-btn" data-sev="MEDIUM" aria-pressed="false">Medium ({med})</button>
    <button type="button" class="filter-btn" data-sev="LOW" aria-pressed="false">Low ({low})</button>
    <button type="button" class="filter-btn" data-sev="KEV" aria-pressed="false">KEV ({kev})</button>
  </div>
</div>
<p id="cve-filter-status" class="filter-status" role="status" aria-live="polite" aria-atomic="true">Showing {total} of {total} findings.</p>
<div tabindex="0" role="region" aria-labelledby="cve-caption" class="table-wrapper">
<table id="cve-table">
<caption id="cve-caption">Cached CVEs and distribution security advisories (<span id="cve-visible-count">{total}</span> shown)</caption>
<thead><tr><th scope="col">Severity</th><th scope="col">Advisory / CVE</th><th scope="col">Package</th><th scope="col">Version</th><th scope="col">Ecosystem</th><th scope="col">Summary</th></tr></thead>
<tbody>
"#,
            total = data.cve_findings.len(),
            crit = critical_cves,
            high = high_cves,
            med = medium_cves,
            low = low_cves,
            kev = kev_cves,
        );

        for f in &data.cve_findings {
            let sev_upper = f.severity.to_ascii_uppercase();
            let sev_class = match sev_upper.as_str() {
                "CRITICAL" => "sev-critical",
                "HIGH" => "sev-high",
                "MEDIUM" => "sev-medium",
                "LOW" => "sev-low",
                _ => "sev-unknown",
            };
            let kev_badge = if f.in_kev {
                "<span class=\"badge kev-tag\" title=\"CISA Known Exploited Vulnerability: actively exploited in the wild\">KEV</span>"
            } else {
                ""
            };
            let ai_badge = if f.ai_watchlist_match {
                "<span class=\"badge kev-tag\" title=\"Matches configured AI/MCP supply-chain watchlist\">AI</span>"
            } else {
                ""
            };
            let id_html = if let Some(url) = advisory_reference_url(&f.cve_id) {
                format!(
                    "<a href=\"{url}\" target=\"_blank\" rel=\"noopener noreferrer\"><code>{id}</code></a>",
                    url = escape_html(&url),
                    id = escape_html(&f.cve_id),
                )
            } else {
                format!("<code>{}</code>", escape_html(&f.cve_id))
            };
            let _ = writeln!(
                html,
                "<tr data-sev=\"{sev}\" data-kev=\"{kev}\"><td><span class=\"badge {sev_class}\">{sev}</span>{kev_badge}{ai_badge}</td><td class=\"advisory-cell\">{id_html}</td><td><code>{pkg}</code></td><td><code>{ver}</code></td><td>{eco}</td><td>{summary}</td></tr>",
                sev = escape_html(&sev_upper),
                kev = if f.in_kev { "1" } else { "0" },
                sev_class = sev_class,
                kev_badge = kev_badge,
                ai_badge = ai_badge,
                id_html = id_html,
                pkg = escape_html(&f.package_name),
                ver = escape_html(&f.package_version),
                eco = escape_html(&f.ecosystem),
                summary = escape_html(&f.summary),
            );
        }
        html.push_str(
            "<tr id=\"cve-empty-row\" hidden><td colspan=\"6\" class=\"empty-cell\">No security findings match the active filter.</td></tr>\
             </tbody></table></div>",
        );
    }
    html.push_str("</section>");

    // Section 2: OS & Runtime EOL / Outdated Status
    html.push_str(
        "<section id=\"eol\" aria-labelledby=\"eol-heading\"><h2 id=\"eol-heading\">OS &amp; Runtime Lifecycle (endoflife.date)</h2>",
    );
    if data.eol_findings.is_empty() {
        html.push_str("<div class=\"empty\">No EOL lifecycle checks recorded yet.</div>");
    } else {
        html.push_str(
            "<div tabindex=\"0\" role=\"region\" aria-labelledby=\"eol-caption\" class=\"table-wrapper\">\
             <table><caption id=\"eol-caption\">Installed software versions compared against release cycles</caption>\
             <thead><tr><th scope=\"col\">Status</th><th scope=\"col\">Product</th><th scope=\"col\">Installed</th><th scope=\"col\">Cycle</th><th scope=\"col\">Latest in Cycle</th><th scope=\"col\">EOL Date</th><th scope=\"col\">Details</th></tr></thead><tbody>",
        );
        for item in &data.eol_findings {
            let st_class = match item.status {
                EolStatus::Eol => "st-eol",
                EolStatus::EolSoon => "st-eol_soon",
                EolStatus::Outdated => "st-outdated",
                EolStatus::Current => "st-current",
                EolStatus::Unknown => "st-unknown",
            };
            let _ = writeln!(
                html,
                "<tr><td><span class=\"badge {st_class}\">{st}</span></td><td><strong>{prod}</strong></td><td><code>{inst}</code></td><td><code>{cyc}</code></td><td><code>{lat}</code></td><td>{eol}</td><td>{sum}</td></tr>",
                st_class = st_class,
                st = escape_html(item.status.as_str()),
                prod = escape_html(&item.product),
                inst = escape_html(&item.installed_version),
                cyc = escape_html(item.cycle.as_deref().unwrap_or("-")),
                lat = escape_html(item.latest_in_cycle.as_deref().unwrap_or("-")),
                eol = escape_html(item.eol_date.as_deref().unwrap_or("-")),
                sum = escape_html(&item.summary),
            );
        }
        html.push_str("</tbody></table></div>");
    }
    html.push_str("</section>");

    // Section 3: Databases
    html.push_str(
        "<section id=\"databases\" aria-labelledby=\"databases-heading\"><h2 id=\"databases-heading\">Databases (Read-Only Health)</h2>",
    );
    if data.databases.is_empty() {
        html.push_str("<div class=\"empty\">No databases configured in config.toml.</div>");
    } else {
        html.push_str(
            "<div tabindex=\"0\" role=\"region\" aria-labelledby=\"db-caption\" class=\"table-wrapper\">\
             <table><caption id=\"db-caption\">Configured database instances</caption>\
             <thead><tr><th scope=\"col\">Status</th><th scope=\"col\">Name</th><th scope=\"col\">Engine / Version</th><th scope=\"col\">Latency</th><th scope=\"col\">Connections</th><th scope=\"col\">Slow Queries</th><th scope=\"col\">Size</th><th scope=\"col\">Notes</th></tr></thead><tbody>",
        );
        for db in &data.databases {
            let (st_class, st_label) = if db.healthy {
                ("st-ok", "OK")
            } else {
                ("st-fail", "FAIL")
            };
            let conns = match (db.threads_connected, db.max_connections) {
                (Some(c), Some(m)) => format!("{c} / {m}"),
                _ => "-".to_string(),
            };
            let size = db
                .database_size_bytes
                .map(|b| format!("{:.1} MiB", b as f64 / (1024.0 * 1024.0)))
                .unwrap_or_else(|| "-".to_string());
            let ver = db.server_version.as_deref().unwrap_or("-");
            let notes = db.error_message.as_deref().unwrap_or("healthy");
            let _ = writeln!(
                html,
                "<tr><td><span class=\"badge {st_class}\">{st_label}</span></td><td><strong>{name}</strong></td><td><code>{eng}</code> / <code>{ver}</code></td><td>{lat}ms</td><td>{conns}</td><td>{slow}</td><td>{size}</td><td>{notes}</td></tr>",
                st_class = st_class,
                st_label = st_label,
                name = escape_html(&db.name),
                eng = escape_html(&db.engine),
                ver = escape_html(ver),
                lat = db.latency_ms,
                conns = escape_html(&conns),
                slow = db.slow_queries.map(|v| v.to_string()).unwrap_or_else(|| "-".to_string()),
                size = escape_html(&size),
                notes = escape_html(notes),
            );
        }
        html.push_str("</tbody></table></div>");
    }
    html.push_str("</section>");

    // Section 4: Disks & Listening Ports
    html.push_str(
        "<section id=\"system\" aria-labelledby=\"system-heading\"><h2 id=\"system-heading\">Disks &amp; Listening Ports</h2>",
    );
    html.push_str(
        "<div tabindex=\"0\" role=\"region\" aria-labelledby=\"disk-caption\" class=\"table-wrapper\" style=\"margin-bottom:1rem\">\
         <table><caption id=\"disk-caption\">Mounted filesystems</caption>\
         <thead><tr><th scope=\"col\">Mount</th><th scope=\"col\">FS</th><th scope=\"col\">Used %</th><th scope=\"col\">Used / Total</th><th scope=\"col\">Inodes Free / Total</th></tr></thead><tbody>",
    );
    for d in &data.snapshot.disks {
        let inodes = match (d.inodes_free, d.inodes_total) {
            (Some(free), Some(total)) => format!("{free} / {total}"),
            _ => "-".to_string(),
        };
        let _ = writeln!(
            html,
            "<tr><td><code>{mp}</code></td><td>{fs}</td><td>{pct:.1}%</td><td>{used:.1} / {tot:.1} GiB</td><td>{inodes}</td></tr>",
            mp = escape_html(&d.mount_point),
            fs = escape_html(&d.file_system),
            pct = d.used_percent,
            used = d.used_bytes as f64 / (1024.0 * 1024.0 * 1024.0),
            tot = d.total_bytes as f64 / (1024.0 * 1024.0 * 1024.0),
            inodes = escape_html(&inodes),
        );
    }
    html.push_str("</tbody></table></div>");

    if !data.endpoints.is_empty() {
        html.push_str(
            "<div tabindex=\"0\" role=\"region\" aria-labelledby=\"endpoints-caption\" class=\"table-wrapper\" style=\"margin-bottom:1rem\">\
             <table><caption id=\"endpoints-caption\">Configured HTTP/HTTPS &amp; TCP endpoints</caption>\
             <thead><tr><th scope=\"col\">Status</th><th scope=\"col\">Name</th><th scope=\"col\">URL</th><th scope=\"col\">HTTP</th><th scope=\"col\">Latency</th><th scope=\"col\">TLS Cert</th><th scope=\"col\">Detail</th></tr></thead><tbody>",
        );
        for ep in &data.endpoints {
            let (st_class, st_label) = if ep.healthy {
                ("st-ok", "OK")
            } else {
                ("st-fail", "FAIL")
            };
            let tls_str = match ep.tls_cert_days_remaining {
                Some(d) if d <= 0 => format!("EXPIRED ({d}d)"),
                Some(d) => format!("{d}d left"),
                None => "-".to_string(),
            };
            let _ = writeln!(
                html,
                "<tr><td><span class=\"badge {st_class}\">{st_label}</span></td><td><strong>{name}</strong></td><td><code>{url}</code></td><td>{code}</td><td>{lat}ms</td><td>{tls}</td><td>{detail}</td></tr>",
                st_class = st_class,
                st_label = st_label,
                name = escape_html(&ep.name),
                url = escape_html(&ep.url),
                code = ep.status_code.map(|c| c.to_string()).unwrap_or_else(|| "-".to_string()),
                lat = ep.latency_ms,
                tls = escape_html(&tls_str),
                detail = escape_html(ep.error_message.as_deref().unwrap_or("healthy")),
            );
        }
        html.push_str("</tbody></table></div>");
    }

    if !data.snapshot.listening_ports.is_empty() {
        html.push_str(
            "<div tabindex=\"0\" role=\"region\" aria-labelledby=\"ports-caption\" class=\"table-wrapper\">\
             <table><caption id=\"ports-caption\">Listening TCP/UDP sockets (non-root /proc/net)</caption>\
             <thead><tr><th scope=\"col\">Proto</th><th scope=\"col\">Address</th><th scope=\"col\">Port</th><th scope=\"col\">State</th><th scope=\"col\">UID</th><th scope=\"col\">Process</th></tr></thead><tbody>",
        );
        for p in &data.snapshot.listening_ports {
            let proc_str = match (&p.pid, &p.process_name) {
                (Some(pid), Some(name)) => format!("{name} (pid {pid})"),
                (Some(pid), None) => format!("pid {pid}"),
                _ => "unreadable/non-owned".to_string(),
            };
            let _ = writeln!(
                html,
                "<tr><td><code>{proto}</code></td><td><code>{addr}</code></td><td><strong>{port}</strong></td><td>{st}</td><td>{uid}</td><td>{proc_str}</td></tr>",
                proto = escape_html(p.protocol.as_str()),
                addr = escape_html(&p.local_addr.to_string()),
                port = p.local_port,
                st = escape_html(&p.state),
                uid = p.uid,
                proc_str = escape_html(&proc_str),
            );
        }
        html.push_str("</tbody></table></div>");
    }
    html.push_str("</section>");

    // Section 5: Redacted Log Errors
    html.push_str(
        "<section id=\"logs\" aria-labelledby=\"logs-heading\"><h2 id=\"logs-heading\">Recent Log Errors (Redacted)</h2>",
    );
    if data.recent_log_errors.lines.is_empty() {
        html.push_str(
            "<div class=\"empty\">No recent error lines matched configured [[logs]] sources.</div>",
        );
    } else {
        html.push_str("<div class=\"log-box\" tabindex=\"0\" role=\"region\" aria-labelledby=\"logs-heading\">");
        for entry in &data.recent_log_errors.lines {
            let _ = writeln!(
                html,
                "[{}] {}",
                escape_html(&entry.source),
                escape_html(&entry.line)
            );
        }
        html.push_str("</div>");
    }
    html.push_str("</section>");

    // Section 6: Recent Alerts
    html.push_str(
        "<section id=\"alerts\" aria-labelledby=\"alerts-heading\"><h2 id=\"alerts-heading\">Recent Alert History</h2>",
    );
    if data.recent_alerts.is_empty() {
        html.push_str("<div class=\"empty\">No alerts triggered yet.</div>");
    } else {
        html.push_str(
            "<div tabindex=\"0\" role=\"region\" aria-labelledby=\"alerts-caption\" class=\"table-wrapper\">\
             <table><caption id=\"alerts-caption\">Most recent alerts recorded in SQLite</caption>\
             <thead><tr><th scope=\"col\">Severity</th><th scope=\"col\">Channel</th><th scope=\"col\">Title</th><th scope=\"col\">Summary</th><th scope=\"col\">Delivered</th></tr></thead><tbody>",
        );
        for a in &data.recent_alerts {
            let _ = writeln!(
                html,
                "<tr><td><span class=\"badge sev-{sev_l}\">{sev}</span></td><td><code>{ch}</code></td><td>{title}</td><td>{sum}</td><td>{deliv}</td></tr>",
                sev_l = escape_html(&a.severity.to_ascii_lowercase()),
                sev = escape_html(&a.severity.to_ascii_uppercase()),
                ch = escape_html(&a.channel),
                title = escape_html(&a.title),
                sum = escape_html(&a.summary),
                deliv = if a.delivered { "yes" } else { "no" },
            );
        }
        html.push_str("</tbody></table></div>");
    }
    html.push_str("</section>");

    // Minimal vanilla JS for instant CVE table search + severity filtering with debounced ARIA status updates
    html.push_str("</main>\n</div>\n<script>");
    html.push_str(REPORT_INLINE_SCRIPT);
    html.push_str("</script>\n</body>\n</html>\n");

    html
}

pub fn advisory_reference_url(id: &str) -> Option<String> {
    let trimmed = id.trim();
    if trimmed.starts_with("CVE-") {
        Some(format!("https://nvd.nist.gov/vuln/detail/{trimmed}"))
    } else if trimmed.starts_with("GHSA-") {
        Some(format!("https://github.com/advisories/{trimmed}"))
    } else if trimmed.starts_with("FEDORA-") {
        Some(format!("https://bodhi.fedoraproject.org/updates/{trimmed}"))
    } else if trimmed.starts_with("RHSA-") {
        Some(format!("https://access.redhat.com/errata/{trimmed}"))
    } else if trimmed.starts_with("ALSA-") {
        Some("https://errata.almalinux.org/".to_string())
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::logs::LogLine;

    #[test]
    fn renders_wcag_accessible_html_report_and_escapes_untrusted_content() {
        let data = ReportData {
            generated_at: "2026-12-26T16:30:00Z".to_string(),
            sentinel_version: "0.4.1".to_string(),
            hostname: "prod-web-01".to_string(),
            snapshot: SystemSnapshot {
                recorded_at: 1_700_000_000,
                hostname: "prod-web-01".to_string(),
                cpu_usage_percent: 12.5,
                load_avg_1m: 0.1,
                load_avg_5m: 0.2,
                load_avg_15m: 0.3,
                ram_used_bytes: 59_949 * 1024 * 1024,
                ram_total_bytes: 515_581 * 1024 * 1024,
                swap_used_bytes: 0,
                swap_total_bytes: 0,
                uptime_secs: 1382 * 86_400 + 22 * 3_600 + 26 * 60,
                disks: vec![],
                top_cpu_processes: vec![],
                top_memory_processes: vec![],
                listening_ports: vec![],
            },
            endpoints: vec![],
            databases: vec![],
            cve_findings: vec![CveFinding {
                cve_id: "FEDORA-2026-TEST".to_string(),
                package_name: "grub2".to_string(),
                package_version: "2.12".to_string(),
                ecosystem: "Fedora".to_string(),
                severity: "HIGH".to_string(),
                in_kev: false,
                ai_watchlist_match: false,
                summary: "Injection test <script>alert(1)</script>".to_string(),
                first_seen_at: 1000,
                last_seen_at: 1000,
            }],
            eol_findings: vec![EolCheckResult {
                product: "php".to_string(),
                installed_version: "8.5.13".to_string(),
                cycle: Some("8.5".to_string()),
                latest_in_cycle: Some("8.5.14".to_string()),
                latest_overall: Some("8.6.1".to_string()),
                eol_date: Some("2029-12-31".to_string()),
                days_until_eol: Some(1100),
                status: EolStatus::Outdated,
                summary: "php 8.5.13 is behind 8.5.14".to_string(),
                checked_at: 1000,
            }],
            recent_alerts: vec![],
            recent_log_errors: LogQueryResult {
                lines: vec![LogLine {
                    source: "app".to_string(),
                    line: "ERROR sample failure".to_string(),
                }],
                skipped_sources: vec![],
                total_matched: 1,
            },
        };

        let html = render_html(&data);
        assert!(html.contains("<!DOCTYPE html>"));
        assert!(html.contains("<meta name=\"color-scheme\" content=\"light dark\">"));
        assert!(html.contains("FEDORA-2026-TEST"));
        assert!(html.contains("php 8.5.13 is behind 8.5.14"));
        assert!(!html.contains("<script>alert(1)</script>"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));

        // Uptime with years & RAM in GiB
        assert!(html.contains("3y 287d 22h 26m"));
        assert!(html.contains("58.5 / 503.5 GiB"));

        // WCAG 2.2 accessibility guarantees
        assert!(
            html.contains("<a class=\"skip-link\" href=\"#main-content\">Skip to main content</a>")
        );
        assert!(html.contains("<nav class=\"section-nav\" aria-label=\"Report sections\">"));
        assert!(html.contains("<main id=\"main-content\" tabindex=\"-1\">"));
        assert!(html.contains(
            "<label class=\"search-label\" for=\"cve-search\">Filter security findings</label>"
        ));
        assert!(html.contains("role=\"group\" aria-label=\"Filter by severity\""));
        assert!(html.contains("<button type=\"button\" class=\"filter-btn\""));
        assert!(html.contains("id=\"cve-filter-status\""));
        assert!(html.contains("role=\"status\" aria-live=\"polite\" aria-atomic=\"true\""));
        assert!(html.contains("<div class=\"log-box\" tabindex=\"0\" role=\"region\" aria-labelledby=\"logs-heading\">"));
        assert!(html.contains("--control-border-light"));
        assert!(html.contains("--accent-solid-bg"));
    }
}
