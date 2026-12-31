use std::fmt::Write;

use aws_lc_rs::digest;
use serde::Serialize;

use crate::logs::LogQueryResult;
use crate::models::{
    format_memory_pair, format_uptime, AlertRecord, CveFinding, DatabaseCheckResult,
    EndpointCheckResult, EolCheckResult, EolStatus, SystemSnapshot,
};

const REPORT_SHIELD_SVG: &str = r##"<svg class="brand-shield" viewBox="0 0 64 64" width="32" height="32" fill="none" aria-hidden="true"><defs><linearGradient id="sm-r-grad" x1="10" y1="8" x2="54" y2="56" gradientUnits="userSpaceOnUse"><stop offset="0%" stop-color="#f97316"/><stop offset="52%" stop-color="#94a3b8"/><stop offset="100%" stop-color="#38bdf8"/></linearGradient><clipPath id="sm-r-inner"><path d="M32 12L14 19v13c0 11.4 7.7 20.5 18 23.6 10.3-3.1 18-12.2 18-23.6V19L32 12z"/></clipPath></defs><path d="M32 4L9 13v18c0 14.8 9.9 26.6 23 30.5C45.1 57.6 55 45.8 55 31V13L32 4z" fill="#0d131d" stroke="url(#sm-r-grad)" stroke-width="2.6" stroke-linejoin="round"/><path d="M32 9.5L13.5 16.8v14.2c0 11.8 7.9 21.3 18.5 24.5 10.6-3.2 18.5-12.7 18.5-24.5V16.8L32 9.5z" fill="#0b111b" stroke="url(#sm-r-grad)" stroke-width="1.6" stroke-linejoin="round"/><g clip-path="url(#sm-r-inner)"><path d="M32 33L52 13v39H14l18-19z" fill="#38bdf8" fill-opacity="0.14"/><circle cx="32" cy="33" r="8" stroke="#38bdf8" stroke-opacity="0.55" stroke-width="1.5"/><circle cx="32" cy="33" r="14.5" stroke="#38bdf8" stroke-opacity="0.38" stroke-width="1.4"/><circle cx="32" cy="33" r="21" stroke="#38bdf8" stroke-opacity="0.24" stroke-width="1.3"/><line x1="32" y1="33" x2="47" y2="18" stroke="#f97316" stroke-width="2.4" stroke-linecap="round"/><path d="M18.5 23.5l5.5 4.2-5.5 4.2" stroke="#f97316" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"/><line x1="25.5" y1="32.5" x2="31" y2="32.5" stroke="#f97316" stroke-width="2.4" stroke-linecap="round"/></g></svg>"##;

/// Shared inline UI helpers (theme toggle icon + local timezone formatting) reused across
/// standalone reports, Fleet Overview, Fleet Node Detail, and Fleet Full Export HTML documents.
pub const SHARED_UI_JS: &str = r#"
(() => {
  const THEME_KEY = 'color-scheme';
  const metaScheme = document.querySelector('meta[name="color-scheme"]');
  const themeToggleBtn = document.getElementById('theme-toggle-btn');

  function getStoredTheme() {
    try {
      const v = window.localStorage.getItem(THEME_KEY);
      return v === 'light' || v === 'dark' ? v : null;
    } catch (_e) {
      return null;
    }
  }

  function isEffectiveDark() {
    const stored = getStoredTheme();
    if (stored === 'dark') return true;
    if (stored === 'light') return false;
    if (metaScheme && metaScheme.content === 'dark') return true;
    if (metaScheme && metaScheme.content === 'light') return false;
    return window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches;
  }

  function renderThemeIcon(dark) {
    if (!themeToggleBtn) return;
    const label = dark ? 'Switch to light theme' : 'Switch to dark theme';
    themeToggleBtn.title = label;
    themeToggleBtn.setAttribute('aria-label', label);
    const ns = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(ns, 'svg');
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('width', '15');
    svg.setAttribute('height', '15');
    svg.setAttribute('fill', 'none');
    svg.setAttribute('stroke', 'currentColor');
    svg.setAttribute('stroke-width', '2');
    svg.setAttribute('stroke-linecap', 'round');
    svg.setAttribute('stroke-linejoin', 'round');
    svg.setAttribute('aria-hidden', 'true');
    if (dark) {
      const c = document.createElementNS(ns, 'circle');
      c.setAttribute('cx', '12'); c.setAttribute('cy', '12'); c.setAttribute('r', '4');
      svg.appendChild(c);
      for (const [x1, y1, x2, y2] of [[12,2,12,4],[12,20,12,22],[4.93,4.93,6.34,6.34],[17.66,17.66,19.07,19.07],[2,12,4,12],[20,12,22,12],[6.34,17.66,4.93,19.07],[19.07,6.34,17.66,4.93]]) {
        const l = document.createElementNS(ns, 'line');
        l.setAttribute('x1', String(x1)); l.setAttribute('y1', String(y1));
        l.setAttribute('x2', String(x2)); l.setAttribute('y2', String(y2));
        svg.appendChild(l);
      }
    } else {
      const p = document.createElementNS(ns, 'path');
      p.setAttribute('d', 'M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z');
      svg.appendChild(p);
    }
    themeToggleBtn.replaceChildren(svg);
  }

  function applyTheme(mode, persist) {
    if (metaScheme && (persist || mode === 'light' || mode === 'dark')) {
      metaScheme.content = mode === 'light' || mode === 'dark' ? mode : 'light dark';
    }
    if (persist) {
      try {
        if (mode === 'light' || mode === 'dark') window.localStorage.setItem(THEME_KEY, mode);
        else window.localStorage.removeItem(THEME_KEY);
      } catch (_e) {}
    }
    renderThemeIcon(isEffectiveDark());
  }

  applyTheme(getStoredTheme(), false);
  if (themeToggleBtn) {
    themeToggleBtn.addEventListener('click', () => {
      applyTheme(isEffectiveDark() ? 'light' : 'dark', true);
    });
  }
  window.addEventListener('storage', (ev) => {
    if (ev.key === THEME_KEY) applyTheme(getStoredTheme(), false);
  });

  function formatRelativeAge(dateObj) {
    const secs = Math.max(0, Math.floor((Date.now() - dateObj.getTime()) / 1000));
    if (secs < 60) return 'just now';
    if (secs < 3600) return `${Math.floor(secs / 60)}m ago`;
    if (secs < 86400) {
      const h = Math.floor(secs / 3600);
      const m = Math.floor((secs % 3600) / 60);
      return m > 0 ? `${h}h ${m}m ago` : `${h}h ago`;
    }
    const totalDays = Math.floor(secs / 86400);
    if (totalDays < 7) {
      const h = Math.floor((secs % 86400) / 3600);
      return h > 0 ? `${totalDays}d ${h}h ago` : `${totalDays}d ago`;
    }
    if (totalDays < 30) return `${totalDays}d ago`;
    if (totalDays < 365) {
      const mo = Math.floor(totalDays / 30);
      const remD = totalDays % 30;
      return remD > 0 ? `${mo}mo ${remD}d ago` : `${mo}mo ago`;
    }
    const y = Math.floor(totalDays / 365);
    const mo = Math.floor((totalDays % 365) / 30);
    return mo > 0 ? `${y}y ${mo}mo ago` : `${y}y ago`;
  }

  function localizeTimeElements(root) {
    const scope = root || document;
    for (const el of scope.querySelectorAll('time[data-iso]')) {
      const iso = el.getAttribute('data-iso');
      if (!iso) continue;
      const d = new Date(iso);
      if (Number.isNaN(d.getTime())) continue;
      if (el.dataset.format === 'relative') {
        el.textContent = formatRelativeAge(d);
        const lines = [`Last scan: ${d.toLocaleString()} (${formatRelativeAge(d)})`];
        if (el.dataset.feeds) {
          try {
            const feeds = JSON.parse(el.dataset.feeds);
            if (Array.isArray(feeds)) {
              for (const entry of feeds) {
                if (Array.isArray(entry) && entry.length === 2) {
                  const fd = new Date(Number(entry[1]) * 1000);
                  if (!Number.isNaN(fd.getTime())) {
                    lines.push(`• ${entry[0]}: ${formatRelativeAge(fd)} (${fd.toLocaleTimeString()})`);
                  }
                }
              }
            }
          } catch (_e) {}
        }
        if (el.dataset.scanVia) {
          lines.push(`Scanned by: ${el.dataset.scanVia}`);
        }
        const tip = lines.join('\n');
        if (el.hasAttribute('data-tip')) el.setAttribute('data-tip', tip);
        else el.title = tip;
      } else {
        el.textContent = el.dataset.format === 'time' ? d.toLocaleTimeString() : d.toLocaleString();
        el.title = `${d.toLocaleString()} (${formatRelativeAge(d)})`;
      }
    }
  }
  window.__sentinelLocalizeTime = localizeTimeElements;
  localizeTimeElements();

  // Lightweight styled hover/focus tooltips replacing delayed native `title` popups
  // (WCAG 1.4.13 compliant: hoverable, dismissible via Escape, viewport-clamped).
  const tipEl = document.createElement('div');
  tipEl.id = 'sentinel-ui-tooltip';
  tipEl.className = 'ui-tooltip';
  tipEl.setAttribute('role', 'tooltip');
  tipEl.hidden = true;
  document.body.appendChild(tipEl);

  let activeTipTarget = null;
  let hideTipTimer = null;

  function cancelTipHide() {
    if (hideTipTimer) {
      window.clearTimeout(hideTipTimer);
      hideTipTimer = null;
    }
  }

  function hideTooltip() {
    cancelTipHide();
    tipEl.hidden = true;
    tipEl.classList.remove('ui-tooltip-visible');
    activeTipTarget = null;
  }

  function scheduleTipHide() {
    cancelTipHide();
    hideTipTimer = window.setTimeout(hideTooltip, 110);
  }

  function positionTooltip(target) {
    const rect = target.getBoundingClientRect();
    const pad = 8;
    const vw = window.innerWidth;
    const vh = window.innerHeight;
    tipEl.style.left = '0px';
    tipEl.style.top = '0px';
    const tw = tipEl.offsetWidth;
    const th = tipEl.offsetHeight;
    let top = rect.top - th - 8;
    let placedBelow = false;
    if (top < pad) {
      top = rect.bottom + 8;
      placedBelow = true;
    }
    if (top + th > vh - pad) {
      top = Math.max(pad, vh - th - pad);
    }
    let left = rect.left + (rect.width - tw) / 2;
    if (left < pad) left = pad;
    if (left + tw > vw - pad) left = Math.max(pad, vw - tw - pad);
    tipEl.style.left = `${Math.round(left)}px`;
    tipEl.style.top = `${Math.round(top)}px`;
    tipEl.dataset.pos = placedBelow ? 'bottom' : 'top';
  }

  function showTooltip(target) {
    if (!target) return;
    const nativeTitle = target.getAttribute('title');
    if (nativeTitle) {
      target.setAttribute('data-tip', nativeTitle);
      target.removeAttribute('title');
    }
    const feedsAttr = target.getAttribute('data-feeds');
    const firstSeenAttr = target.getAttribute('data-first-seen');
    const text = (target.getAttribute('data-tip') || '').trim();
    if (!feedsAttr && !firstSeenAttr && !text) return;

    cancelTipHide();
    activeTipTarget = target;
    tipEl.replaceChildren();

    if (feedsAttr) {
      const iso = target.getAttribute('data-iso') || '';
      const d = iso ? new Date(iso) : null;
      const head = document.createElement('div');
      head.className = 'tip-head';
      const titleSpan = document.createElement('strong');
      titleSpan.textContent = 'Last Security Scan';
      head.appendChild(titleSpan);
      if (d && !Number.isNaN(d.getTime())) {
        const tsSpan = document.createElement('span');
        tsSpan.className = 'tip-muted';
        tsSpan.textContent = d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
        head.appendChild(tsSpan);
      }
      tipEl.appendChild(head);

      try {
        const feeds = JSON.parse(feedsAttr);
        if (Array.isArray(feeds) && feeds.length > 0) {
          const list = document.createElement('div');
          list.className = 'tip-grid';
          for (const entry of feeds) {
            if (!Array.isArray(entry) || entry.length !== 2) continue;
            const fd = new Date(Number(entry[1]) * 1000);
            if (Number.isNaN(fd.getTime())) continue;
            const row = document.createElement('div');
            row.className = 'tip-row';
            const k = document.createElement('span');
            k.className = 'tip-key';
            k.textContent = String(entry[0]);
            const v = document.createElement('span');
            v.className = 'tip-val';
            v.textContent = formatRelativeAge(fd);
            row.append(k, v);
            list.appendChild(row);
          }
          tipEl.appendChild(list);
        }
      } catch (_e) {}

      const via = target.getAttribute('data-scan-via');
      if (via) {
        const foot = document.createElement('div');
        foot.className = 'tip-foot';
        foot.textContent = `Source: ${via}`;
        tipEl.appendChild(foot);
      }
    } else if (firstSeenAttr) {
      const pub = target.getAttribute('data-published') || '';
      const fs = Number(firstSeenAttr);
      const ls = Number(target.getAttribute('data-last-seen') || '0');
      const list = document.createElement('div');
      list.className = 'tip-grid';
      if (pub) {
        const pd = new Date(`${pub}T00:00:00Z`);
        const row = document.createElement('div');
        row.className = 'tip-row';
        const k = document.createElement('span');
        k.className = 'tip-key';
        k.textContent = 'Published';
        const v = document.createElement('span');
        v.className = 'tip-val';
        v.textContent = !Number.isNaN(pd.getTime()) ? `${pub} (${formatRelativeAge(pd)})` : pub;
        row.append(k, v);
        list.appendChild(row);
      }
      if (fs > 0) {
        const fd = new Date(fs * 1000);
        const row = document.createElement('div');
        row.className = 'tip-row';
        const k = document.createElement('span');
        k.className = 'tip-key';
        k.textContent = 'First seen';
        const v = document.createElement('span');
        v.className = 'tip-val';
        v.textContent = `${formatRelativeAge(fd)} (${fd.toLocaleDateString()})`;
        row.append(k, v);
        list.appendChild(row);
      }
      if (ls > 0) {
        const ld = new Date(ls * 1000);
        const row = document.createElement('div');
        row.className = 'tip-row';
        const k = document.createElement('span');
        k.className = 'tip-key';
        k.textContent = 'Last checked';
        const v = document.createElement('span');
        v.className = 'tip-val';
        v.textContent = formatRelativeAge(ld);
        row.append(k, v);
        list.appendChild(row);
      }
      tipEl.appendChild(list);
    } else {
      tipEl.textContent = text;
    }

    tipEl.hidden = false;
    positionTooltip(target);
    tipEl.classList.add('ui-tooltip-visible');
  }

  function findTipHost(node) {
    if (!node || !(node instanceof Element)) return null;
    return node.closest('[title], [data-tip], [data-feeds], [data-first-seen]');
  }

  document.addEventListener('mouseover', (ev) => {
    if (ev.target === tipEl || tipEl.contains(ev.target)) {
      cancelTipHide();
      return;
    }
    const host = findTipHost(ev.target);
    if (host) showTooltip(host);
    else if (activeTipTarget) scheduleTipHide();
  });
  document.addEventListener('mouseout', (ev) => {
    const host = findTipHost(ev.target);
    if (host && host === activeTipTarget) {
      const next = ev.relatedTarget;
      if (next && (next === tipEl || tipEl.contains(next) || host.contains(next))) return;
      scheduleTipHide();
    }
  });
  tipEl.addEventListener('mouseenter', cancelTipHide);
  tipEl.addEventListener('mouseleave', scheduleTipHide);
  document.addEventListener('focusin', (ev) => {
    const host = findTipHost(ev.target);
    if (host) showTooltip(host);
  });
  document.addEventListener('focusout', (ev) => {
    if (activeTipTarget && ev.target === activeTipTarget) hideTooltip();
  });
  document.addEventListener('keydown', (ev) => {
    if (ev.key === 'Escape' && !tipEl.hidden) hideTooltip();
  });
  window.addEventListener('scroll', hideTooltip, { passive: true, capture: true });
})();
"#;

/// Inline client-side script embedded in standalone HTML reports for CVE filtering and expandable
/// summaries (paired with `SHARED_UI_JS`).
pub const REPORT_INLINE_SCRIPT: &str = r#"
(() => {
  const cveTable = document.getElementById('cve-table');
  if (cveTable) {
    cveTable.addEventListener('click', (ev) => {
      const btn = ev.target.closest('.summary-toggle');
      if (!btn) return;
      const cell = btn.closest('.summary-cell');
      if (!cell) return;
      const shortEl = cell.querySelector('.summary-short');
      const fullEl = cell.querySelector('.summary-full');
      const expanded = btn.getAttribute('aria-expanded') === 'true';
      if (shortEl) shortEl.hidden = !expanded;
      if (fullEl) fullEl.hidden = expanded;
      btn.setAttribute('aria-expanded', String(!expanded));
      btn.textContent = expanded ? 'Show all' : 'Show less';
    });
  }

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
    let hash = digest::digest(&digest::SHA256, script_body.as_bytes());
    format!("'sha256-{}'", base64_encode(hash.as_ref()))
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
  --bg-light: #f8fafc;
  --bg-dark: #090c12;
  --surface-light: #ffffff;
  --surface-dark: #11161f;
  --surface-alt-light: #f1f5f9;
  --surface-alt-dark: #171e2b;
  --border-light: #e2e8f0;
  --border-dark: #222b3a;
  --control-border-light: #64748b;
  --control-border-dark: #6b7280;
  --text-light: #0f172a;
  --text-dark: #e6edf3;
  --muted-light: #475569;
  --muted-dark: #8b98ab;
  --accent-light: #0369a1;
  --accent-dark: #38bdf8;
  --accent-solid-bg-light: #e2e8f0;
  --accent-solid-bg-dark: #334155;
  --accent-solid-fg: light-dark(#0f172a, #f8fafc);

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
:root:has(> head > meta[name="color-scheme"][content="dark"]) {{ color-scheme: dark; }}
:root:has(> head > meta[name="color-scheme"][content="light"]) {{ color-scheme: light; }}
[hidden] {{ display: none !important; }}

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
.ui-tooltip {{
  position: fixed;
  z-index: 120;
  max-inline-size: min(300px, 86vw);
  padding: 0.36rem 0.62rem;
  border-radius: 7px;
  background: light-dark(#334155, #1e293b);
  color: #f8fafc;
  border: 1px solid light-dark(rgba(51,65,85,0.22), rgba(148,163,184,0.28));
  box-shadow: 0 8px 22px rgba(0, 0, 0, 0.26);
  font-size: 0.75rem;
  font-weight: 500;
  line-height: 1.4;
  white-space: pre-line;
  pointer-events: none;
  opacity: 0;
  transform: translateY(3px);
  transition: opacity 0.12s ease, transform 0.12s ease;
}}
.ui-tooltip.ui-tooltip-visible {{ opacity: 1; transform: translateY(0); }}
.tip-head {{ display: flex; justify-content: space-between; align-items: baseline; gap: 1rem; padding-bottom: 0.3rem; margin-bottom: 0.3rem; border-bottom: 1px solid rgba(148,163,184,0.22); font-size: 0.76rem; }}
.tip-muted {{ color: #94a3b8; font-size: 0.71rem; font-variant-numeric: tabular-nums; }}
.tip-grid {{ display: flex; flex-direction: column; gap: 0.2rem; }}
.tip-row {{ display: flex; justify-content: space-between; align-items: baseline; gap: 1rem; }}
.tip-key {{ color: #cbd5e1; }}
.tip-val {{ color: #93c5fd; font-weight: 600; font-variant-numeric: tabular-nums; white-space: nowrap; }}
.tip-foot {{ margin-top: 0.32rem; padding-top: 0.28rem; border-top: 1px solid rgba(148,163,184,0.22); color: #fcd34d; font-size: 0.71rem; font-weight: 600; }}
@media (prefers-reduced-motion: reduce) {{ .ui-tooltip {{ transition: none; transform: none; }} }}
a:focus,
a:focus-visible,
button:focus,
button:focus-visible,
input:focus,
input:focus-visible,
.table-wrapper:focus,
.table-wrapper:focus-visible,
.log-box:focus,
.log-box:focus-visible,
#main-content:focus,
#main-content:focus-visible {{
  outline: none;
  box-shadow: none;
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
  padding: 0.1rem 0.5rem;
  border: 1px solid transparent;
  border-radius: 6px;
  font-size: 0.74rem;
  font-weight: 700;
  letter-spacing: 0.03em;
  white-space: nowrap;
}}
.sev-critical, .st-eol, .st-fail {{ background: light-dark(#fef2f2, rgba(239, 68, 68, 0.16)); color: light-dark(#b91c1c, #fca5a5); border-color: light-dark(#fecaca, rgba(239, 68, 68, 0.35)); }}
.sev-high, .st-eol_soon {{ background: light-dark(#fff7ed, rgba(249, 115, 22, 0.16)); color: light-dark(#9a3412, #fdba74); border-color: light-dark(#fed7aa, rgba(249, 115, 22, 0.35)); }}
.sev-medium, .sev-warning, .st-outdated, .st-warning {{ background: light-dark(#fffbeb, rgba(245, 158, 11, 0.16)); color: light-dark(#92400e, #fcd34d); border-color: light-dark(#fde68a, rgba(245, 158, 11, 0.34)); }}
.sev-low, .sev-info {{ background: var(--surface-alt); color: var(--text); border-color: var(--border); }}
.st-current, .st-ok {{ background: light-dark(#f0fdf4, rgba(34, 197, 94, 0.15)); color: light-dark(#15803d, #86efac); border-color: light-dark(#bbf7d0, rgba(34, 197, 94, 0.32)); }}
.st-unknown, .sev-unknown {{ background: var(--surface-alt); color: var(--muted); border-color: var(--border); }}
.kev-tag {{ background: light-dark(#f5f3ff, rgba(139, 92, 246, 0.18)); color: light-dark(#6d28d9, #c4b5fd); border-color: light-dark(#ddd6fe, rgba(139, 92, 246, 0.38)); margin-left: 0.25rem; }}
.brand-row {{ display: flex; align-items: center; gap: 0.65rem; }}
.brand-shield {{ flex-shrink: 0; display: block; }}
.header-right {{ display: flex; align-items: center; gap: 0.7rem; flex-wrap: wrap; }}
.theme-icon-btn {{ inline-size: 30px; block-size: 30px; padding: 0; border: 1px solid var(--control-border); border-radius: 7px; background: var(--surface); color: var(--muted); display: inline-flex; align-items: center; justify-content: center; cursor: pointer; }}
.theme-icon-btn:hover {{ background: var(--surface-alt); color: var(--text); }}
.summary-toggle {{ margin-inline-start: 0.35rem; padding: 0; border: none; background: transparent; color: var(--accent); font-size: 0.78rem; font-weight: 500; text-decoration: underline; text-underline-offset: 2px; cursor: pointer; }}
.summary-toggle:hover {{ opacity: 0.8; }}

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
  border-color: var(--accent);
  box-shadow: inset 0 -2px 0 var(--accent);
}}
.filter-status {{
  margin: 0 0 0.6rem;
  font-size: 0.84rem;
  color: var(--muted);
}}

.table-wrapper {{
  overflow: auto;
  max-inline-size: 100%;
  scroll-padding-top: 2.5rem;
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
  <div class="brand-row">
    {shield_svg}
    <div>
      <h1>Sentinel-Monitor Report: <code>{hostname}</code></h1>
      <div class="meta">Generated <time data-iso="{generated_at}">{generated_at}</time> · Sentinel-Monitor v{version} · Non-root read-only report</div>
    </div>
  </div>
  <div class="header-right">
    <div class="meta">Uptime: {uptime} · Load: {l1:.2} / {l5:.2} / {l15:.2}</div>
    <button id="theme-toggle-btn" class="theme-icon-btn" type="button" aria-label="Toggle color theme" title="Toggle color theme"></button>
  </div>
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
        shield_svg = REPORT_SHIELD_SVG,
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
<div tabindex="0" aria-label="Security findings table" class="table-wrapper">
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
            let ver_html = if let Some(ref fix) = f.fixed_version {
                format!(
                    "<code>{}</code><div class=\"muted\">fix: {}</div>",
                    escape_html(&f.package_version),
                    escape_html(fix)
                )
            } else {
                format!("<code>{}</code>", escape_html(&f.package_version))
            };
            let _ = writeln!(
                html,
                "<tr data-sev=\"{sev}\" data-kev=\"{kev}\"><td><span class=\"badge {sev_class}\">{sev}</span>{kev_badge}{ai_badge}</td><td class=\"advisory-cell\">{id_html}</td><td><code>{pkg}</code></td><td>{ver_html}</td><td>{eco}</td><td>{summary}</td></tr>",
                sev = escape_html(&sev_upper),
                kev = if f.in_kev { "1" } else { "0" },
                sev_class = sev_class,
                kev_badge = kev_badge,
                ai_badge = ai_badge,
                id_html = id_html,
                pkg = escape_html(&f.package_name),
                ver_html = ver_html,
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
        "<div tabindex=\"0\" aria-label=\"Mounted filesystems table\" class=\"table-wrapper\" style=\"margin-bottom:1rem\">\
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
            "<div tabindex=\"0\" aria-label=\"Configured endpoints table\" class=\"table-wrapper\" style=\"margin-bottom:1rem\">\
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
            "<div tabindex=\"0\" aria-label=\"Listening ports table\" class=\"table-wrapper\">\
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
        html.push_str("<div class=\"log-box\" tabindex=\"0\" aria-label=\"Redacted log errors\">");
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

    // Minimal vanilla JS for theme switching, localized timestamps, and instant CVE search/filtering
    html.push_str("</main>\n</div>\n<script>");
    html.push_str(SHARED_UI_JS);
    html.push_str("</script>\n<script>");
    html.push_str(REPORT_INLINE_SCRIPT);
    html.push_str("</script>\n</body>\n</html>\n");

    html
}

pub fn advisory_reference_url(id: &str) -> Option<String> {
    let trimmed = id.trim();
    if trimmed.len() < 3
        || trimmed.len() > 64
        || trimmed.contains("..")
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return None;
    }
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
                net_rx_bytes_per_sec: 0.0,
                net_tx_bytes_per_sec: 0.0,
                disk_read_bytes_per_sec: 0.0,
                disk_write_bytes_per_sec: 0.0,
                top_io_processes: vec![],
            },
            endpoints: vec![],
            databases: vec![],
            cve_findings: vec![CveFinding {
                cve_id: "FEDORA-2026-TEST".to_string(),
                package_name: "grub2".to_string(),
                package_version: "2.12".to_string(),
                fixed_version: None,
                ecosystem: "Fedora".to_string(),
                severity: "HIGH".to_string(),
                in_kev: false,
                ai_watchlist_match: false,
                summary: "Injection test <script>alert(1)</script>".to_string(),
                published_at: None,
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
        assert!(html
            .contains("<div class=\"log-box\" tabindex=\"0\" aria-label=\"Redacted log errors\">"));
        assert!(html.contains("--control-border-light"));
        assert!(html.contains("--accent-solid-bg"));
    }
}
