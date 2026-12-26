use std::fmt::Write;

use serde::Serialize;

use crate::logs::LogQueryResult;
use crate::models::{
    AlertRecord, CveFinding, DatabaseCheckResult, EndpointCheckResult, EolCheckResult, EolStatus,
    SystemSnapshot,
};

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

/// Render a self-contained, zero-CDN interactive HTML report for `ReportData`.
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

    let mut html = String::with_capacity(32 * 1024);

    let _ = write!(
        html,
        r#"<!DOCTYPE html>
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
  --text-light: #1f2328;
  --text-dark: #e6edf3;
  --muted-light: #59636e;
  --muted-dark: #8b949e;
  --accent-light: #0969da;
  --accent-dark: #58a6ff;

  --bg: var(--bg-light);
  --surface: var(--surface-light);
  --surface-alt: var(--surface-alt-light);
  --border: var(--border-light);
  --text: var(--text-light);
  --muted: var(--muted-light);
  --accent: var(--accent-light);

  color-scheme: light dark;
  font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
}}

@media (prefers-color-scheme: dark) {{
  :root {{
    --bg: var(--bg-dark);
    --surface: var(--surface-dark);
    --surface-alt: var(--surface-alt-dark);
    --border: var(--border-dark);
    --text: var(--text-dark);
    --muted: var(--muted-dark);
    --accent: var(--accent-dark);
  }}
}}

@supports (color: light-dark(white, black)) {{
  :root {{
    --bg: light-dark(var(--bg-light), var(--bg-dark));
    --surface: light-dark(var(--surface-light), var(--surface-dark));
    --surface-alt: light-dark(var(--surface-alt-light), var(--surface-alt-dark));
    --border: light-dark(var(--border-light), var(--border-dark));
    --text: light-dark(var(--text-light), var(--text-dark));
    --muted: light-dark(var(--muted-light), var(--muted-dark));
    --accent: light-dark(var(--accent-light), var(--accent-dark));
  }}
}}

* {{ box-sizing: border-box; }}
body {{
  margin: 0;
  background: var(--bg);
  color: var(--text);
  line-height: 1.5;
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
  margin-bottom: 1.5rem;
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
  border-radius: 999px;
  font-size: 0.75rem;
  font-weight: 700;
  letter-spacing: 0.03em;
  white-space: nowrap;
}}
.sev-critical, .st-eol, .st-fail {{ background: #cf222e; color: #fff; }}
.sev-high, .st-eol_soon {{ background: #d95f02; color: #fff; }}
.sev-medium, .st-outdated, .st-warning {{ background: #b08800; color: #fff; }}
.sev-low {{ background: #2b7de9; color: #fff; }}
.st-current, .st-ok {{ background: #1a7f37; color: #fff; }}
.st-unknown, .sev-unknown {{ background: #6e7781; color: #fff; }}
.kev-tag {{ background: #8250df; color: #fff; margin-left: 0.25rem; }}

.toolbar {{
  display: flex;
  flex-wrap: wrap;
  gap: 0.5rem;
  align-items: center;
  margin-bottom: 0.75rem;
}}
.toolbar input[type="search"] {{
  flex: 1 1 260px;
  padding: 0.5rem 0.75rem;
  border: 1px solid var(--border);
  border-radius: 8px;
  background: var(--surface);
  color: var(--text);
  font-size: 0.92rem;
}}
.filter-btn {{
  padding: 0.42rem 0.75rem;
  border: 1px solid var(--border);
  border-radius: 8px;
  background: var(--surface);
  color: var(--text);
  cursor: pointer;
  font-size: 0.82rem;
  font-weight: 600;
}}
.filter-btn[aria-pressed="true"] {{
  background: var(--accent);
  color: #fff;
  border-color: var(--accent);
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
code {{
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 0.84em;
}}
.log-box {{
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 0.85rem 1rem;
  overflow-x: auto;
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
<div class="container">
<header class="hero">
  <div>
    <h1>Sentinel-Monitor Report: <code>{hostname}</code></h1>
    <div class="meta">Generated {generated_at} | Sentinel-Monitor v{version} | Non-root read-only report</div>
  </div>
  <div class="meta">Uptime: {uptime} | Load: {l1:.2} / {l5:.2} / {l15:.2}</div>
</header>

<div class="kpi-grid">
  <div class="card">
    <div class="kpi-label">CPU &amp; Memory</div>
    <div class="kpi-value">{cpu:.1}% / {ram_pct:.1}%</div>
    <div class="kpi-sub">RAM {ram_used_mb} / {ram_total_mb} MiB</div>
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
"#,
        hostname = escape_html(&data.hostname),
        generated_at = escape_html(&data.generated_at),
        version = escape_html(&data.sentinel_version),
        uptime = format_uptime(data.snapshot.uptime_secs),
        l1 = data.snapshot.load_avg_1m,
        l5 = data.snapshot.load_avg_5m,
        l15 = data.snapshot.load_avg_15m,
        cpu = data.snapshot.cpu_usage_percent,
        ram_pct = data.snapshot.ram_usage_percent(),
        ram_used_mb = data.snapshot.ram_used_bytes / (1024 * 1024),
        ram_total_mb = data.snapshot.ram_total_bytes / (1024 * 1024),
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
        unhealthy_endpoints = unhealthy_endpoints,
    );

    // Section 1: Security & CVE Advisories (interactive filterable table)
    html.push_str("<section id=\"cves\"><h2>Security Findings &amp; Advisories</h2>");
    if data.cve_findings.is_empty() {
        html.push_str(
            "<div class=\"empty\">No active CVE or security advisory findings cached.</div>",
        );
    } else {
        let _ = write!(
            html,
            r#"<div class="toolbar">
  <input id="cve-search" type="search" placeholder="Filter by advisory ID, package, ecosystem, or summary..." aria-label="Filter security findings">
  <button class="filter-btn" data-sev="ALL" aria-pressed="true">All ({total})</button>
  <button class="filter-btn" data-sev="CRITICAL" aria-pressed="false">Critical ({crit})</button>
  <button class="filter-btn" data-sev="HIGH" aria-pressed="false">High ({high})</button>
  <button class="filter-btn" data-sev="MEDIUM" aria-pressed="false">Medium ({med})</button>
  <button class="filter-btn" data-sev="LOW" aria-pressed="false">Low ({low})</button>
  <button class="filter-btn" data-sev="KEV" aria-pressed="false">KEV ({kev})</button>
</div>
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
                "<span class=\"badge kev-tag\">KEV</span>"
            } else {
                ""
            };
            let ai_badge = if f.ai_watchlist_match {
                "<span class=\"badge kev-tag\">AI</span>"
            } else {
                ""
            };
            let _ = writeln!(
                html,
                "<tr data-sev=\"{sev}\" data-kev=\"{kev}\"><td><span class=\"badge {sev_class}\">{sev}</span>{kev_badge}{ai_badge}</td><td><code>{id}</code></td><td><code>{pkg}</code></td><td><code>{ver}</code></td><td>{eco}</td><td>{summary}</td></tr>",
                sev = escape_html(&sev_upper),
                kev = if f.in_kev { "1" } else { "0" },
                sev_class = sev_class,
                kev_badge = kev_badge,
                ai_badge = ai_badge,
                id = escape_html(&f.cve_id),
                pkg = escape_html(&f.package_name),
                ver = escape_html(&f.package_version),
                eco = escape_html(&f.ecosystem),
                summary = escape_html(&f.summary),
            );
        }
        html.push_str("</tbody></table></div>");
    }
    html.push_str("</section>");

    // Section 2: OS & Runtime EOL / Outdated Status
    html.push_str("<section id=\"eol\"><h2>OS &amp; Runtime Lifecycle (endoflife.date)</h2>");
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
    html.push_str("<section id=\"databases\"><h2>Databases (Read-Only Health)</h2>");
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
    html.push_str("<section id=\"system\"><h2>Disks &amp; Listening Ports</h2>");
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
    html.push_str("<section id=\"logs\"><h2>Recent Log Errors (Redacted)</h2>");
    if data.recent_log_errors.lines.is_empty() {
        html.push_str(
            "<div class=\"empty\">No recent error lines matched configured [[logs]] sources.</div>",
        );
    } else {
        html.push_str("<div class=\"log-box\">");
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
    html.push_str("<section id=\"alerts\"><h2>Recent Alert History</h2>");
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

    // Minimal vanilla JS for instant CVE table search + severity filtering
    html.push_str(
        r#"</div>
<script>
(() => {
  const input = document.getElementById('cve-search');
  const buttons = Array.from(document.querySelectorAll('.filter-btn'));
  const rows = Array.from(document.querySelectorAll('#cve-table tbody tr'));
  const counter = document.getElementById('cve-visible-count');
  if (!input || !rows.length) return;
  let activeSev = 'ALL';

  function applyFilter() {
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
    if (counter) counter.textContent = String(shown);
  }

  input.addEventListener('input', applyFilter);
  for (const btn of buttons) {
    btn.addEventListener('click', () => {
      activeSev = btn.dataset.sev || 'ALL';
      for (const b of buttons) b.setAttribute('aria-pressed', String(b === btn));
      applyFilter();
    });
  }
})();
</script>
</body>
</html>
"#,
    );

    html
}

fn format_uptime(secs: u64) -> String {
    let days = secs / 86_400;
    let hours = (secs % 86_400) / 3_600;
    let mins = (secs % 3_600) / 60;
    if days > 0 {
        format!("{days}d {hours}h {mins}m")
    } else if hours > 0 {
        format!("{hours}h {mins}m")
    } else {
        format!("{mins}m")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_html_report_and_escapes_untrusted_content() {
        let data = ReportData {
            generated_at: "2026-12-26T16:30:00Z".to_string(),
            sentinel_version: "0.3.0".to_string(),
            hostname: "prod-web-01".to_string(),
            snapshot: SystemSnapshot {
                recorded_at: 1_700_000_000,
                hostname: "prod-web-01".to_string(),
                cpu_usage_percent: 12.5,
                load_avg_1m: 0.1,
                load_avg_5m: 0.2,
                load_avg_15m: 0.3,
                ram_used_bytes: 512 * 1024 * 1024,
                ram_total_bytes: 2048 * 1024 * 1024,
                swap_used_bytes: 0,
                swap_total_bytes: 0,
                uptime_secs: 90_000,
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
                lines: vec![],
                skipped_sources: vec![],
                total_matched: 0,
            },
        };

        let html = render_html(&data);
        assert!(html.contains("<!DOCTYPE html>"));
        assert!(html.contains("<meta name=\"color-scheme\" content=\"light dark\">"));
        assert!(html.contains("FEDORA-2026-TEST"));
        assert!(html.contains("php 8.5.13 is behind 8.5.14"));
        assert!(!html.contains("<script>alert(1)</script>"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    }
}
