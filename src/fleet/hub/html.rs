use std::fmt::Write as _;

use chrono::Utc;

use crate::models::{
    format_memory_pair, format_rate_bytes_per_sec, format_uptime, EolStatus, FleetNodeReport,
};
use crate::report::{advisory_reference_url, escape_html, SHARED_UI_JS};

/// Percent-encode a single URL path segment (RFC 3986 unreserved characters pass through).
fn encode_url_segment(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// Minimal inline script placed immediately after `<meta name="color-scheme">` to apply any
/// stored user theme override before first paint (zero FOUC, pinned by SHA-256 CSP).
pub(super) const THEME_INIT_SCRIPT: &str = r#"try{const s=localStorage.getItem('color-scheme');if(s==='light'||s==='dark'){document.querySelector('meta[name="color-scheme"]').content=s;}}catch(_e){}"#;

/// Crisp inline SVG matching the Sentinel-Monitor GitHub shield emblem (orange-to-cyan double
/// shield outline, `>_` terminal prompt, diagonal radar sweep, concentric cyan radar arcs).
const SHIELD_LOGO_SVG: &str = r##"<svg class="brand-shield" viewBox="0 0 64 64" width="32" height="32" fill="none" aria-hidden="true"><defs><linearGradient id="sm-grad" x1="10" y1="8" x2="54" y2="56" gradientUnits="userSpaceOnUse"><stop offset="0%" stop-color="#f97316"/><stop offset="52%" stop-color="#94a3b8"/><stop offset="100%" stop-color="#38bdf8"/></linearGradient><clipPath id="sm-inner"><path d="M32 12L14 19v13c0 11.4 7.7 20.5 18 23.6 10.3-3.1 18-12.2 18-23.6V19L32 12z"/></clipPath></defs><path d="M32 4L9 13v18c0 14.8 9.9 26.6 23 30.5C45.1 57.6 55 45.8 55 31V13L32 4z" fill="#0d131d" stroke="url(#sm-grad)" stroke-width="2.6" stroke-linejoin="round"/><path d="M32 9.5L13.5 16.8v14.2c0 11.8 7.9 21.3 18.5 24.5 10.6-3.2 18.5-12.7 18.5-24.5V16.8L32 9.5z" fill="#0b111b" stroke="url(#sm-grad)" stroke-width="1.6" stroke-linejoin="round"/><g clip-path="url(#sm-inner)"><path d="M32 33L52 13v39H14l18-19z" fill="#38bdf8" fill-opacity="0.14"/><circle cx="32" cy="33" r="8" stroke="#38bdf8" stroke-opacity="0.55" stroke-width="1.5"/><circle cx="32" cy="33" r="14.5" stroke="#38bdf8" stroke-opacity="0.38" stroke-width="1.4"/><circle cx="32" cy="33" r="21" stroke="#38bdf8" stroke-opacity="0.24" stroke-width="1.3"/><line x1="32" y1="33" x2="47" y2="18" stroke="#f97316" stroke-width="2.4" stroke-linecap="round"/><path d="M18.5 23.5l5.5 4.2-5.5 4.2" stroke="#f97316" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"/><line x1="25.5" y1="32.5" x2="31" y2="32.5" stroke="#f97316" stroke-width="2.4" stroke-linecap="round"/></g></svg>"##;

/// URL-encoded data URI of the shield emblem for the browser tab favicon.
const SHIELD_FAVICON_DATA_URI: &str = "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64' fill='none'%3E%3Cdefs%3E%3ClinearGradient id='g' x1='10' y1='8' x2='54' y2='56' gradientUnits='userSpaceOnUse'%3E%3Cstop offset='0%25' stop-color='%23f97316'/%3E%3Cstop offset='52%25' stop-color='%2394a3b8'/%3E%3Cstop offset='100%25' stop-color='%2338bdf8'/%3E%3C/linearGradient%3E%3C/defs%3E%3Cpath d='M32 4L9 13v18c0 14.8 9.9 26.6 23 30.5C45.1 57.6 55 45.8 55 31V13L32 4z' fill='%230d131d' stroke='url(%23g)' stroke-width='3' stroke-linejoin='round'/%3E%3Cpath d='M19 24l6 4.5-6 4.5' stroke='%23f97316' stroke-width='3' stroke-linecap='round' stroke-linejoin='round'/%3E%3Cline x1='32' y1='33' x2='47' y2='18' stroke='%23f97316' stroke-width='3' stroke-linecap='round'/%3E%3Ccircle cx='32' cy='33' r='11' stroke='%2338bdf8' stroke-opacity='0.6' stroke-width='2'/%3E%3C/svg%3E";

/// Inline client-side script embedded in the Fleet Overview dashboard (`/report`).
pub(super) const FLEET_OVERVIEW_SCRIPT: &str = r#"
(() => {
  const REFRESH_MS = 30000;
  function localizeTimeElements() {
    if (typeof window.__sentinelLocalizeTime === 'function') {
      window.__sentinelLocalizeTime();
    }
  }

  const input = document.getElementById('fleet-search');
  const tbody = document.querySelector('#fleet-table tbody');
  const emptyRow = document.getElementById('fleet-empty-row');
  const statusEl = document.getElementById('fleet-filter-status');
  const liveControls = document.getElementById('fleet-live-controls');
  const rescanAllBtn = document.getElementById('fleet-rescan-all');
  const hubRescanBtn = document.getElementById('fleet-hub-rescan-all');
  const refreshBtn = document.getElementById('fleet-refresh-now');
  const toggleBtn = document.getElementById('fleet-autorefresh-toggle');
  const exportBtn = document.getElementById('fleet-export-btn');
  const exportDialog = document.getElementById('export-dialog');
  const exportCloseBtn = document.getElementById('export-close');
  const exportFormatSelect = document.getElementById('export-format-select');
  const exportHostsList = document.getElementById('export-hosts-list');
  const exportSelectAllBtn = document.getElementById('export-select-all');
  const exportClearAllBtn = document.getElementById('export-clear-all');
  const exportCountEl = document.getElementById('export-selected-count');
  const exportStatusEl = document.getElementById('export-status');
  const exportDownloadBtn = document.getElementById('export-download-btn');
  const tableRegion = document.getElementById('fleet-table-region');
  const loadingEl = document.getElementById('fleet-loading');
  const errorBanner = document.getElementById('fleet-error-banner');
  const errorText = document.getElementById('fleet-error-text');
  const errorRetryBtn = document.getElementById('fleet-error-retry');
  const HUB_VERSION = (document.body.dataset.hubVersion || '').trim();

  function parseSemver(v) {
    const m = String(v || '').trim().replace(/^v/, '').match(/^(\d+)\.(\d+)\.(\d+)/);
    return m ? [Number(m[1]), Number(m[2]), Number(m[3])] : null;
  }

  function isOlderVersion(cur, target) {
    const a = parseSemver(cur);
    const b = parseSemver(target);
    if (!a || !b) return false;
    for (let i = 0; i < 3; i++) {
      if (a[i] < b[i]) return true;
      if (a[i] > b[i]) return false;
    }
    return false;
  }

  function currentThemeMode() {
    const meta = document.querySelector('meta[name="color-scheme"]');
    if (meta && (meta.content === 'dark' || meta.content === 'light')) return meta.content;
    return window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
  }

  function makeUpgradeIcon(size) {
    const ns = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(ns, 'svg');
    svg.setAttribute('viewBox', '0 0 16 16');
    svg.setAttribute('width', String(size || 12));
    svg.setAttribute('height', String(size || 12));
    svg.setAttribute('fill', 'none');
    svg.setAttribute('stroke', 'currentColor');
    svg.setAttribute('stroke-width', '2');
    svg.setAttribute('stroke-linecap', 'round');
    svg.setAttribute('stroke-linejoin', 'round');
    svg.setAttribute('aria-hidden', 'true');
    const l = document.createElementNS(ns, 'line');
    l.setAttribute('x1', '8'); l.setAttribute('y1', '13'); l.setAttribute('x2', '8'); l.setAttribute('y2', '3');
    const p = document.createElementNS(ns, 'polyline');
    p.setAttribute('points', '4 7 8 3 12 7');
    svg.append(l, p);
    return svg;
  }

  function updateExportCount() {
    if (!exportHostsList || !exportCountEl) return;
    const all = Array.from(exportHostsList.querySelectorAll('input[type="checkbox"]'));
    const checked = all.filter((c) => c.checked).length;
    exportCountEl.textContent = checked === all.length
      ? `All ${all.length} servers selected`
      : `${checked} of ${all.length} servers selected`;
    if (exportDownloadBtn) exportDownloadBtn.disabled = checked === 0;
  }

  function openExportDialog() {
    if (!exportDialog || !exportHostsList) return;
    const hosts = Array.from(new Set(
      dataRows().map((r) => r.dataset.hostname || '').filter(Boolean)
    )).sort();
    const frag = document.createDocumentFragment();
    for (const h of hosts) {
      const lbl = document.createElement('label');
      lbl.className = 'export-host-item';
      const cb = document.createElement('input');
      cb.type = 'checkbox';
      cb.value = h;
      cb.checked = true;
      cb.addEventListener('change', updateExportCount);
      const code = document.createElement('code');
      code.textContent = h;
      code.title = h;
      lbl.append(cb, code);
      frag.appendChild(lbl);
    }
    exportHostsList.replaceChildren(frag);
    if (exportStatusEl) exportStatusEl.textContent = '';
    updateExportCount();
    if (typeof exportDialog.showModal === 'function') exportDialog.showModal();
    else exportDialog.setAttribute('open', '');
  }

  async function runExportDownload() {
    if (!exportHostsList || !exportDownloadBtn) return;
    const all = Array.from(exportHostsList.querySelectorAll('input[type="checkbox"]'));
    const chosen = all.filter((c) => c.checked).map((c) => c.value);
    if (chosen.length === 0) return;
    const fmt = exportFormatSelect ? exportFormatSelect.value : 'html';
    const params = new URLSearchParams({ format: fmt, theme: currentThemeMode() });
    if (chosen.length < all.length) params.set('hosts', chosen.join(','));

    exportDownloadBtn.disabled = true;
    if (exportStatusEl) {
      const sp = document.createElement('span');
      sp.className = 'spinner';
      sp.setAttribute('aria-hidden', 'true');
      const txt = document.createElement('span');
      txt.textContent = ` Generating ${fmt.toUpperCase()} report for ${chosen.length} server(s)...`;
      exportStatusEl.replaceChildren(sp, txt);
    }
    try {
      const resp = await fetch(`/api/v1/export?${params.toString()}`, { cache: 'no-store' });
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const disp = resp.headers.get('Content-Disposition') || '';
      const fnMatch = disp.match(/filename="([^"]+)"/);
      const filename = fnMatch ? fnMatch[1] : `sentinel-fleet-report.${fmt}`;
      const blob = await resp.blob();
      const objUrl = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = objUrl;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      window.setTimeout(() => URL.revokeObjectURL(objUrl), 4000);
      if (exportStatusEl) exportStatusEl.textContent = `Downloaded ${filename}`;
    } catch (err) {
      if (exportStatusEl) exportStatusEl.textContent = `Export failed: ${err.message || err}`;
    } finally {
      exportDownloadBtn.disabled = false;
    }
  }

  if (exportBtn) exportBtn.addEventListener('click', openExportDialog);
  if (exportCloseBtn && exportDialog) {
    exportCloseBtn.addEventListener('click', () => exportDialog.close());
  }
  if (exportSelectAllBtn && exportHostsList) {
    exportSelectAllBtn.addEventListener('click', () => {
      for (const cb of exportHostsList.querySelectorAll('input[type="checkbox"]')) cb.checked = true;
      updateExportCount();
    });
  }
  if (exportClearAllBtn && exportHostsList) {
    exportClearAllBtn.addEventListener('click', () => {
      for (const cb of exportHostsList.querySelectorAll('input[type="checkbox"]')) cb.checked = false;
      updateExportCount();
    });
  }
  if (exportDownloadBtn) {
    exportDownloadBtn.addEventListener('click', () => { void runExportDownload(); });
  }

  let filterTimer = null;
  let pollTimer = null;
  let autoEnabled = true;
  let inFlight = false;
  let tableSkipped = false;
  let sortKey = 'hostname';
  let sortDir = 'asc';

  // Historical line chart state
  let historyPoints = [];
  let historySeries = {};
  let historyHours = 24;
  let historyMetric = 'avg_cpu';
  let historyScope = 'avg'; // 'avg' | 'all' | '<hostname>'
  let hiddenHosts = new Set();
  const chartSvg = document.getElementById('fleet-history-svg');
  const chartHeadline = document.getElementById('chart-headline');
  const chartSub = document.getElementById('chart-sub');
  const chartTooltip = document.getElementById('chart-tooltip');
  const chartWrap = document.getElementById('fleet-chart-wrap');
  const chartLegend = document.getElementById('chart-legend');
  const chartScopeSelect = document.getElementById('chart-scope-select');
  const chartMetricBtns = Array.from(document.querySelectorAll('.chart-metric-btn'));
  const chartRangeBtns = Array.from(document.querySelectorAll('.chart-range-btn'));
  const sortButtons = Array.from(document.querySelectorAll('.sort-btn'));

  // Local workstation Fleet Controls + Config/MCP modal state (enabled only via `sentinel-fleet.sh web`).
  let controlMeta = null;
  let controlBusy = false;
  const ctrlPanel = document.getElementById('fleet-controls-panel');
  const ctrlHostSelect = document.getElementById('ctrl-host-select');
  const ctrlOnboardInput = document.getElementById('ctrl-onboard-host');
  const ctrlColHeader = document.getElementById('ctrl-col-header');
  const hubSettingsBtn = document.getElementById('ctrl-hub-settings');

  // Settings / Config (Raw <-> GUI toggle) + MCP Dialog elements
  const settingsDialog = document.getElementById('settings-dialog');
  const settingsTitle = document.getElementById('settings-title');
  const settingsSub = document.getElementById('settings-sub');
  const settingsCloseBtn = document.getElementById('settings-close');
  const settingsTabConfig = document.getElementById('settings-tab-config');
  const settingsTabMcp = document.getElementById('settings-tab-mcp');
  const settingsModeToggle = document.getElementById('settings-mode-toggle');
  const settingsPaneConfig = document.getElementById('settings-pane-config');
  const settingsPaneRaw = document.getElementById('settings-pane-raw');
  const settingsPaneGui = document.getElementById('settings-pane-gui');
  const settingsPaneMcp = document.getElementById('settings-pane-mcp');
  const settingsGuiForm = document.getElementById('settings-gui-form');
  const settingsEditor = document.getElementById('settings-editor');
  const settingsRestartChk = document.getElementById('settings-restart-chk');
  const settingsSaveBtn = document.getElementById('settings-save');
  const settingsReloadBtn = document.getElementById('settings-reload');
  const settingsStatus = document.getElementById('settings-status');
  const settingsFooter = document.getElementById('settings-modal-footer');
  const settingsDiscardBar = document.getElementById('settings-discard-bar');
  const settingsDiscardCancelBtn = document.getElementById('settings-discard-cancel');
  const settingsDiscardConfirmBtn = document.getElementById('settings-discard-confirm');
  const mcpSnippetPre = document.getElementById('mcp-snippet-pre');
  const mcpTunnelPre = document.getElementById('mcp-tunnel-pre');
  const mcpCopyBtn = document.getElementById('mcp-copy-btn');
  const mcpRevealBtn = document.getElementById('mcp-reveal-btn');

  let activeSettingsTarget = { host: '', kind: 'agent' };
  let activeSettingsTab = 'config'; // 'config' | 'mcp'
  let configEditorMode = 'raw'; // 'raw' | 'gui'
  let activeMcpData = null;
  let mcpRevealToken = false;
  let lastScopeHostsKey = '';
  let lastControlTrigger = null;
  let settingsOpenerEl = null;
  let loadedConfigSnapshot = '';
  let settingsLoading = false;
  let settingsDirty = false;
  const settingsLoadingEl = document.getElementById('settings-loading');

  function setLoading(active) {
    if (loadingEl) loadingEl.hidden = !active;
    if (refreshBtn) refreshBtn.disabled = active;
  }

  function showError(msg) {
    if (!errorBanner || !errorText) return;
    errorText.textContent = msg;
    errorBanner.hidden = false;
  }

  function clearError() {
    if (errorBanner) errorBanner.hidden = true;
  }

  function dataRows() {
    return Array.from(document.querySelectorAll('#fleet-table tbody tr:not(#fleet-empty-row)'));
  }

  function announce(shown, total) {
    if (!statusEl) return;
    statusEl.textContent = shown === 0
      ? 'No servers match.'
      : `${shown}/${total} servers`;
  }

  function applyFilter(immediate, announceLive = true) {
    if (!input) return;
    const q = input.value.trim().toLowerCase();
    const rows = dataRows();
    let shown = 0;
    for (const r of rows) {
      const statusText = r.dataset.status === '1' ? 'online' : 'stale offline';
      const visible = !q || r.textContent.toLowerCase().includes(q) || statusText.includes(q);
      r.hidden = !visible;
      if (visible) shown++;
    }
    if (emptyRow) emptyRow.hidden = shown !== 0;
    if (!announceLive) return;
    if (filterTimer) clearTimeout(filterTimer);
    if (immediate) {
      announce(shown, rows.length);
    } else {
      filterTimer = setTimeout(() => announce(shown, rows.length), 150);
    }
  }

  if (input) {
    input.addEventListener('input', () => applyFilter(false));
  }

  // --- Client-side table sorting (persists across 30s auto-refresh) ---
  const NUMERIC_SORT_KEYS = new Set(['cpu', 'ram', 'disk', 'uptime', 'cve', 'eol', 'checks', 'status']);

  function getRowSortVal(tr, key) {
    const raw = tr.dataset[key] ?? '';
    if (NUMERIC_SORT_KEYS.has(key)) {
      const n = Number(raw);
      return Number.isFinite(n) ? n : 0;
    }
    return String(raw).toLowerCase();
  }

  function applySort() {
    if (!tbody) return;
    const rows = dataRows();
    const mult = sortDir === 'asc' ? 1 : -1;
    rows.sort((a, b) => {
      const va = getRowSortVal(a, sortKey);
      const vb = getRowSortVal(b, sortKey);
      if (va < vb) return -1 * mult;
      if (va > vb) return 1 * mult;
      const ha = (a.dataset.hostname || '').toLowerCase();
      const hb = (b.dataset.hostname || '').toLowerCase();
      return ha.localeCompare(hb);
    });
    const frag = document.createDocumentFragment();
    for (const r of rows) frag.appendChild(r);
    if (emptyRow) frag.appendChild(emptyRow);
    tbody.replaceChildren(frag);

    for (const btn of sortButtons) {
      const th = btn.closest('th');
      const isActive = btn.dataset.sortKey === sortKey;
      const ind = btn.querySelector('.sort-ind');
      if (th) {
        th.setAttribute('aria-sort', isActive ? (sortDir === 'asc' ? 'ascending' : 'descending') : 'none');
      }
      if (ind) {
        ind.textContent = isActive ? (sortDir === 'asc' ? '↑' : '↓') : '⇅';
      }
    }
  }

  for (const btn of sortButtons) {
    btn.addEventListener('click', () => {
      const key = btn.dataset.sortKey || 'hostname';
      if (sortKey === key) {
        sortDir = sortDir === 'asc' ? 'desc' : 'asc';
      } else {
        sortKey = key;
        sortDir = NUMERIC_SORT_KEYS.has(key) ? 'desc' : 'asc';
      }
      applySort();
    });
  }

  // --- Minimalist 100%-width historical SVG line chart (Fleet Avg, Single Host, or Multi-Host) ---
  const METRIC_META = {
    avg_cpu: { label: 'CPU', avgLabel: 'Avg CPU', nodeKey: 'cpu', unit: '%', color: '#38bdf8', decimals: 1, minMax: 10 },
    avg_ram: { label: 'RAM', avgLabel: 'Avg RAM', nodeKey: 'ram', unit: '%', color: '#22c55e', decimals: 1, minMax: 10 },
    max_disk: { label: 'Disk', avgLabel: 'Max Disk', nodeKey: 'disk', unit: '%', color: '#f59e0b', decimals: 1, minMax: 10 },
    total_critical: { label: 'Critical CVEs', avgLabel: 'Critical CVEs', nodeKey: 'critical_cves', unit: '', color: '#ef4444', decimals: 0, minMax: 5 },
    total_kev: { label: 'CISA KEV', avgLabel: 'CISA KEV', nodeKey: 'kev_cves', unit: '', color: '#a855f7', decimals: 0, minMax: 5 },
  };

  const SERIES_PALETTE = [
    '#38bdf8', '#22c55e', '#f59e0b', '#a855f7', '#ef4444', '#14b8a6',
    '#f97316', '#ec4899', '#6366f1', '#84cc16', '#06b6d4', '#eab308',
  ];

  function hostColor(idx) {
    return SERIES_PALETTE[idx % SERIES_PALETTE.length];
  }

  function shortHost(h) {
    return String(h || '').split('.')[0] || h;
  }

  function syncChartScopeOptions() {
    if (!chartScopeSelect) return;
    const hosts = Array.from(new Set(
      dataRows().map((r) => r.dataset.hostname || '').filter(Boolean)
    )).sort();
    const key = hosts.join('\n');
    if (key === lastScopeHostsKey && chartScopeSelect.options.length > 0) {
      return;
    }
    lastScopeHostsKey = key;
    const prev = historyScope;
    const frag = document.createDocumentFragment();
    const optAvg = document.createElement('option');
    optAvg.value = 'avg';
    optAvg.textContent = 'Fleet Avg';
    const optAll = document.createElement('option');
    optAll.value = 'all';
    optAll.textContent = `All Servers (${hosts.length})`;
    frag.append(optAvg, optAll);
    for (const h of hosts) {
      const opt = document.createElement('option');
      opt.value = h;
      opt.textContent = shortHost(h);
      frag.appendChild(opt);
    }
    chartScopeSelect.replaceChildren(frag);
    if (prev === 'avg' || prev === 'all' || hosts.includes(prev)) {
      chartScopeSelect.value = prev;
    } else {
      historyScope = 'avg';
      chartScopeSelect.value = 'avg';
    }
  }

  function formatMetricVal(val, meta) {
    const num = Number(val || 0);
    return meta.decimals > 0 ? `${num.toFixed(meta.decimals)}${meta.unit}` : `${Math.round(num)}${meta.unit}`;
  }

  function formatTsShort(tsSec) {
    const d = new Date(Number(tsSec) * 1000);
    if (historyHours > 24) {
      return d.toLocaleDateString([], { month: 'short', day: 'numeric' }) + ' ' +
        d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    }
    return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  }

  function setChartTooltip(text) {
    if (!chartTooltip) return;
    if (text) {
      chartTooltip.textContent = text;
      chartTooltip.classList.add('active');
    } else {
      chartTooltip.textContent = '';
      chartTooltip.classList.remove('active');
    }
  }

  function renderChartLegend(hostNames) {
    if (!chartLegend) return;
    if (historyScope !== 'all' || hostNames.length === 0) {
      chartLegend.hidden = true;
      chartLegend.replaceChildren();
      return;
    }
    chartLegend.hidden = false;
    const frag = document.createDocumentFragment();
    hostNames.forEach((h, idx) => {
      const btn = document.createElement('button');
      btn.type = 'button';
      const isOff = hiddenHosts.has(h);
      btn.className = isOff ? 'legend-chip legend-off' : 'legend-chip';
      btn.setAttribute('aria-pressed', String(!isOff));
      btn.title = isOff ? `Show ${h}` : `Hide ${h} (click to toggle)`;
      const sw = document.createElement('span');
      sw.className = 'legend-dot';
      sw.style.background = hostColor(idx);
      btn.append(sw, document.createTextNode(shortHost(h)));
      btn.addEventListener('click', () => {
        if (hiddenHosts.has(h)) hiddenHosts.delete(h);
        else hiddenHosts.add(h);
        renderHistoryChart();
      });
      frag.appendChild(btn);
    });
    if (hiddenHosts.size > 0) {
      const resetBtn = document.createElement('button');
      resetBtn.type = 'button';
      resetBtn.className = 'legend-chip';
      resetBtn.textContent = 'Show all';
      resetBtn.addEventListener('click', () => {
        hiddenHosts.clear();
        renderHistoryChart();
      });
      frag.appendChild(resetBtn);
    }
    chartLegend.replaceChildren(frag);
  }

  function renderHistoryChart() {
    if (!chartSvg) return;
    const meta = METRIC_META[historyMetric] || METRIC_META.avg_cpu;
    const ns = 'http://www.w3.org/2000/svg';
    const W = 1000;
    const H = 112;
    const padL = 38;
    const padR = 12;
    const padT = 10;
    const padB = 20;
    const plotW = W - padL - padR;
    const plotH = H - padT - padB;

    chartSvg.replaceChildren();
    chartSvg.onmousemove = null;
    chartSvg.onmouseleave = null;
    chartSvg.onkeydown = null;
    chartSvg.onfocus = null;
    chartSvg.onblur = null;
    setChartTooltip('');

    const drawGrid = (yMin, ySpan) => {
      for (const frac of [0, 0.5, 1]) {
        const y = padT + plotH * (1 - frac);
        const line = document.createElementNS(ns, 'line');
        line.setAttribute('x1', String(padL));
        line.setAttribute('x2', String(W - padR));
        line.setAttribute('y1', y.toFixed(1));
        line.setAttribute('y2', y.toFixed(1));
        line.setAttribute('stroke', 'currentColor');
        line.setAttribute('stroke-opacity', frac === 0 ? '0.18' : '0.09');
        line.setAttribute('stroke-dasharray', frac === 0 ? '' : '3 4');
        chartSvg.appendChild(line);

        const lbl = document.createElementNS(ns, 'text');
        lbl.setAttribute('x', String(padL - 6));
        lbl.setAttribute('y', (y + 3.5).toFixed(1));
        lbl.setAttribute('text-anchor', 'end');
        lbl.setAttribute('fill', 'currentColor');
        lbl.setAttribute('fill-opacity', '0.55');
        lbl.setAttribute('font-size', '10');
        lbl.textContent = formatMetricVal(yMin + ySpan * frac, meta);
        chartSvg.appendChild(lbl);
      }
    };

    const drawXLabels = (minTs, maxTs) => {
      const firstLbl = document.createElementNS(ns, 'text');
      firstLbl.setAttribute('x', String(padL));
      firstLbl.setAttribute('y', String(H - 3));
      firstLbl.setAttribute('fill', 'currentColor');
      firstLbl.setAttribute('fill-opacity', '0.5');
      firstLbl.setAttribute('font-size', '10');
      firstLbl.textContent = formatTsShort(minTs);
      chartSvg.appendChild(firstLbl);

      if (maxTs > minTs) {
        const lastLbl = document.createElementNS(ns, 'text');
        lastLbl.setAttribute('x', String(W - padR));
        lastLbl.setAttribute('y', String(H - 3));
        lastLbl.setAttribute('text-anchor', 'end');
        lastLbl.setAttribute('fill', 'currentColor');
        lastLbl.setAttribute('fill-opacity', '0.5');
        lastLbl.setAttribute('font-size', '10');
        lastLbl.textContent = formatTsShort(maxTs);
        chartSvg.appendChild(lastLbl);
      }
    };

    if (historyScope === 'avg') {
      renderChartLegend([]);
      const pts = Array.isArray(historyPoints) ? historyPoints : [];
      if (pts.length === 0) {
        if (chartHeadline) chartHeadline.textContent = `${meta.avgLabel}: -`;
        if (chartSub) chartSub.textContent = 'Waiting for fleet telemetry...';
        return;
      }

      const vals = pts.map((p) => Number(p[historyMetric] || 0));
      const latest = vals[vals.length - 1];
      const minRaw = Math.min(...vals);
      const maxRaw = Math.max(...vals);
      const yMax = Math.max(meta.minMax, maxRaw * 1.15);
      const yMin = meta.unit === '%' ? 0 : Math.max(0, Math.floor(minRaw * 0.85));
      const ySpan = Math.max(0.001, yMax - yMin);

      if (chartHeadline) chartHeadline.textContent = `${meta.avgLabel}: ${formatMetricVal(latest, meta)}`;
      if (chartSub) {
        chartSub.textContent = pts.length > 1
          ? `min ${formatMetricVal(minRaw, meta)} · max ${formatMetricVal(maxRaw, meta)} · ${pts.length} pts`
          : 'Collecting 1m samples...';
      }

      const defs = document.createElementNS(ns, 'defs');
      const grad = document.createElementNS(ns, 'linearGradient');
      grad.setAttribute('id', 'fleet-chart-fill');
      grad.setAttribute('x1', '0');
      grad.setAttribute('y1', '0');
      grad.setAttribute('x2', '0');
      grad.setAttribute('y2', '1');
      const s1 = document.createElementNS(ns, 'stop');
      s1.setAttribute('offset', '0%');
      s1.setAttribute('stop-color', meta.color);
      s1.setAttribute('stop-opacity', '0.24');
      const s2 = document.createElementNS(ns, 'stop');
      s2.setAttribute('offset', '100%');
      s2.setAttribute('stop-color', meta.color);
      s2.setAttribute('stop-opacity', '0.01');
      grad.append(s1, s2);
      defs.appendChild(grad);
      chartSvg.appendChild(defs);

      drawGrid(yMin, ySpan);

      const coords = pts.map((p, i) => {
        const x = pts.length === 1 ? padL + plotW / 2 : padL + (i / (pts.length - 1)) * plotW;
        const y = padT + plotH * (1 - (Number(p[historyMetric] || 0) - yMin) / ySpan);
        return { x, y, p };
      });

      if (coords.length > 1) {
        const linePath = coords.map((c, i) => `${i === 0 ? 'M' : 'L'}${c.x.toFixed(1)},${c.y.toFixed(1)}`).join(' ');
        const areaPath = `${linePath} L${coords[coords.length - 1].x.toFixed(1)},${(padT + plotH).toFixed(1)} L${coords[0].x.toFixed(1)},${(padT + plotH).toFixed(1)} Z`;
        const area = document.createElementNS(ns, 'path');
        area.setAttribute('d', areaPath);
        area.setAttribute('fill', 'url(#fleet-chart-fill)');
        chartSvg.appendChild(area);

        const stroke = document.createElementNS(ns, 'path');
        stroke.setAttribute('d', linePath);
        stroke.setAttribute('fill', 'none');
        stroke.setAttribute('stroke', meta.color);
        stroke.setAttribute('stroke-width', '2');
        stroke.setAttribute('stroke-linejoin', 'round');
        stroke.setAttribute('stroke-linecap', 'round');
        chartSvg.appendChild(stroke);
      }

      const lastC = coords[coords.length - 1];
      const dot = document.createElementNS(ns, 'circle');
      dot.setAttribute('cx', lastC.x.toFixed(1));
      dot.setAttribute('cy', lastC.y.toFixed(1));
      dot.setAttribute('r', '3.5');
      dot.setAttribute('fill', meta.color);
      chartSvg.appendChild(dot);

      drawXLabels(pts[0].ts, pts[pts.length - 1].ts);

      const hoverLine = document.createElementNS(ns, 'line');
      hoverLine.setAttribute('y1', String(padT));
      hoverLine.setAttribute('y2', String(padT + plotH));
      hoverLine.setAttribute('stroke', meta.color);
      hoverLine.setAttribute('stroke-opacity', '0.45');
      hoverLine.setAttribute('stroke-dasharray', '2 3');
      hoverLine.setAttribute('visibility', 'hidden');

      const hoverDot = document.createElementNS(ns, 'circle');
      hoverDot.setAttribute('r', '4');
      hoverDot.setAttribute('fill', meta.color);
      hoverDot.setAttribute('visibility', 'hidden');
      chartSvg.append(hoverLine, hoverDot);

      let kbIdx = coords.length - 1;
      const highlightIdx = (idx) => {
        const best = coords[Math.max(0, Math.min(coords.length - 1, idx))];
        if (!best) return;
        hoverLine.setAttribute('x1', best.x.toFixed(1));
        hoverLine.setAttribute('x2', best.x.toFixed(1));
        hoverLine.setAttribute('visibility', 'visible');
        hoverDot.setAttribute('cx', best.x.toFixed(1));
        hoverDot.setAttribute('cy', best.y.toFixed(1));
        hoverDot.setAttribute('visibility', 'visible');
        const valStr = formatMetricVal(best.p[historyMetric], meta);
        setChartTooltip(`${formatTsShort(best.p.ts)} · ${meta.avgLabel}: ${valStr} (${best.p.nodes_online}/${best.p.nodes_total} online)`);
      };
      chartSvg.onmousemove = (ev) => {
        const rect = chartSvg.getBoundingClientRect();
        if (!rect.width) return;
        const svgX = ((ev.clientX - rect.left) / rect.width) * W;
        let bestIdx = 0;
        let bestDist = Infinity;
        for (let i = 0; i < coords.length; i++) {
          const d = Math.abs(coords[i].x - svgX);
          if (d < bestDist) { bestDist = d; bestIdx = i; }
        }
        kbIdx = bestIdx;
        highlightIdx(bestIdx);
      };
      chartSvg.onkeydown = (ev) => {
        if (ev.key === 'ArrowLeft') {
          ev.preventDefault();
          kbIdx = Math.max(0, kbIdx - 1);
          highlightIdx(kbIdx);
        } else if (ev.key === 'ArrowRight') {
          ev.preventDefault();
          kbIdx = Math.min(coords.length - 1, kbIdx + 1);
          highlightIdx(kbIdx);
        } else if (ev.key === 'Escape') {
          hoverLine.setAttribute('visibility', 'hidden');
          hoverDot.setAttribute('visibility', 'hidden');
          setChartTooltip('');
        }
      };
      chartSvg.onfocus = () => highlightIdx(kbIdx);
      chartSvg.onblur = () => {
        hoverLine.setAttribute('visibility', 'hidden');
        hoverDot.setAttribute('visibility', 'hidden');
        setChartTooltip('');
      };
      chartSvg.onmouseleave = () => {
        hoverLine.setAttribute('visibility', 'hidden');
        hoverDot.setAttribute('visibility', 'hidden');
        setChartTooltip('');
      };
      return;
    }

    // Per-host or All-servers comparison mode
    const allHostNames = Object.keys(historySeries || {}).sort();
    renderChartLegend(allHostNames);

    const activeHosts = historyScope === 'all'
      ? allHostNames.filter((h) => !hiddenHosts.has(h))
      : allHostNames.filter((h) => h === historyScope);

    const seriesList = activeHosts
      .map((h) => ({ host: h, color: hostColor(allHostNames.indexOf(h)), pts: historySeries[h] || [] }))
      .filter((s) => s.pts.length > 0);

    if (seriesList.length === 0) {
      if (chartHeadline) {
        chartHeadline.textContent = historyScope === 'all'
          ? `${meta.label} (All Servers)`
          : `${shortHost(historyScope)} · ${meta.label}: -`;
      }
      if (chartSub) chartSub.textContent = 'Collecting per-server 1m samples...';
      return;
    }

    let minTs = Infinity;
    let maxTs = -Infinity;
    let minVal = Infinity;
    let maxVal = -Infinity;
    for (const s of seriesList) {
      for (const p of s.pts) {
        if (p.ts < minTs) minTs = p.ts;
        if (p.ts > maxTs) maxTs = p.ts;
        const v = Number(p[meta.nodeKey] || 0);
        if (v < minVal) minVal = v;
        if (v > maxVal) maxVal = v;
      }
    }
    const yMax = Math.max(meta.minMax, maxVal * 1.15);
    const yMin = meta.unit === '%' ? 0 : Math.max(0, Math.floor(minVal * 0.85));
    const ySpan = Math.max(0.001, yMax - yMin);
    const tsSpan = Math.max(1, maxTs - minTs);

    if (seriesList.length === 1) {
      const only = seriesList[0];
      const latestVal = Number(only.pts[only.pts.length - 1][meta.nodeKey] || 0);
      if (chartHeadline) chartHeadline.textContent = `${shortHost(only.host)} · ${meta.label}: ${formatMetricVal(latestVal, meta)}`;
      if (chartSub) {
        chartSub.textContent = only.pts.length > 1
          ? `min ${formatMetricVal(minVal, meta)} · max ${formatMetricVal(maxVal, meta)} · ${only.pts.length} pts`
          : 'Collecting 1m samples...';
      }
    } else {
      if (chartHeadline) chartHeadline.textContent = `${meta.label} · ${seriesList.length} servers`;
      if (chartSub) chartSub.textContent = `range ${formatMetricVal(minVal, meta)} - ${formatMetricVal(maxVal, meta)} (click legend to toggle)`;
    }

    drawGrid(yMin, ySpan);

    const renderedSeries = seriesList.map((s) => {
      const coords = s.pts.map((p) => {
        const x = maxTs === minTs ? padL + plotW / 2 : padL + ((p.ts - minTs) / tsSpan) * plotW;
        const val = Number(p[meta.nodeKey] || 0);
        const y = padT + plotH * (1 - (val - yMin) / ySpan);
        return { x, y, ts: p.ts, val };
      });
      if (coords.length > 1) {
        const linePath = coords.map((c, i) => `${i === 0 ? 'M' : 'L'}${c.x.toFixed(1)},${c.y.toFixed(1)}`).join(' ');
        const stroke = document.createElementNS(ns, 'path');
        stroke.setAttribute('d', linePath);
        stroke.setAttribute('fill', 'none');
        stroke.setAttribute('stroke', s.color);
        stroke.setAttribute('stroke-width', seriesList.length === 1 ? '2.2' : '1.6');
        stroke.setAttribute('stroke-opacity', seriesList.length === 1 ? '1' : '0.88');
        stroke.setAttribute('stroke-linejoin', 'round');
        stroke.setAttribute('stroke-linecap', 'round');
        chartSvg.appendChild(stroke);
      }
      const lastC = coords[coords.length - 1];
      const dot = document.createElementNS(ns, 'circle');
      dot.setAttribute('cx', lastC.x.toFixed(1));
      dot.setAttribute('cy', lastC.y.toFixed(1));
      dot.setAttribute('r', seriesList.length === 1 ? '3.5' : '2.6');
      dot.setAttribute('fill', s.color);
      chartSvg.appendChild(dot);
      return { host: s.host, color: s.color, coords };
    });

    drawXLabels(minTs, maxTs);

    const hoverLine = document.createElementNS(ns, 'line');
    hoverLine.setAttribute('y1', String(padT));
    hoverLine.setAttribute('y2', String(padT + plotH));
    hoverLine.setAttribute('stroke', 'currentColor');
    hoverLine.setAttribute('stroke-opacity', '0.35');
    hoverLine.setAttribute('stroke-dasharray', '2 3');
    hoverLine.setAttribute('visibility', 'hidden');
    chartSvg.appendChild(hoverLine);

    const uniqueTs = Array.from(new Set(renderedSeries.flatMap((s) => s.coords.map((c) => c.ts)))).sort((a, b) => a - b);
    let multiKbIdx = Math.max(0, uniqueTs.length - 1);

    const inspectAtTs = (targetTs, xOverride) => {
      const xPos = typeof xOverride === 'number'
        ? xOverride
        : (maxTs === minTs ? padL + plotW / 2 : padL + ((targetTs - minTs) / tsSpan) * plotW);
      const clampedX = Math.max(padL, Math.min(W - padR, xPos));
      hoverLine.setAttribute('x1', clampedX.toFixed(1));
      hoverLine.setAttribute('x2', clampedX.toFixed(1));
      hoverLine.setAttribute('visibility', 'visible');

      const hits = [];
      for (const s of renderedSeries) {
        let best = s.coords[0];
        let bestD = Infinity;
        for (const c of s.coords) {
          const d = Math.abs(c.ts - targetTs);
          if (d < bestD) { bestD = d; best = c; }
        }
        hits.push({ host: shortHost(s.host), val: best.val, ts: best.ts });
      }
      hits.sort((a, b) => b.val - a.val);
      const tsStr = formatTsShort(hits[0].ts);
      const topSummary = hits.slice(0, 5).map((h) => `${h.host}: ${formatMetricVal(h.val, meta)}`).join(' · ');
      const suffix = hits.length > 5 ? ` (+${hits.length - 5} more)` : '';
      setChartTooltip(`${tsStr} · ${topSummary}${suffix}`);
    };

    chartSvg.onmousemove = (ev) => {
      const rect = chartSvg.getBoundingClientRect();
      if (!rect.width) return;
      const svgX = ((ev.clientX - rect.left) / rect.width) * W;
      const targetTs = maxTs === minTs ? minTs : minTs + ((svgX - padL) / plotW) * tsSpan;
      inspectAtTs(targetTs, svgX);
    };
    chartSvg.onkeydown = (ev) => {
      if (!uniqueTs.length) return;
      if (ev.key === 'ArrowLeft') {
        ev.preventDefault();
        multiKbIdx = Math.max(0, multiKbIdx - 1);
        inspectAtTs(uniqueTs[multiKbIdx]);
      } else if (ev.key === 'ArrowRight') {
        ev.preventDefault();
        multiKbIdx = Math.min(uniqueTs.length - 1, multiKbIdx + 1);
        inspectAtTs(uniqueTs[multiKbIdx]);
      } else if (ev.key === 'Escape') {
        hoverLine.setAttribute('visibility', 'hidden');
        setChartTooltip('');
      }
    };
    chartSvg.onfocus = () => {
      if (uniqueTs.length) inspectAtTs(uniqueTs[multiKbIdx]);
    };
    chartSvg.onblur = () => {
      hoverLine.setAttribute('visibility', 'hidden');
      setChartTooltip('');
    };
    chartSvg.onmouseleave = () => {
      hoverLine.setAttribute('visibility', 'hidden');
      setChartTooltip('');
    };
  }

  async function fetchHistory() {
    try {
      const hostsQs = historyScope === 'avg' ? '' : `&hosts=${encodeURIComponent(historyScope)}`;
      const resp = await fetch(`/api/v1/history?hours=${historyHours}${hostsQs}`, { cache: 'no-store' });
      if (!resp.ok) {
        if (chartSub) chartSub.textContent = `History unavailable (HTTP ${resp.status})`;
        return;
      }
      const data = await resp.json();
      historyPoints = Array.isArray(data.points) ? data.points : [];
      if (data.series && typeof data.series === 'object') {
        historySeries = data.series;
      }
      renderHistoryChart();
    } catch (_e) {
      if (chartSub) chartSub.textContent = 'History unavailable (network error)';
    }
  }

  if (chartScopeSelect) {
    syncChartScopeOptions();
    chartScopeSelect.addEventListener('change', () => {
      historyScope = chartScopeSelect.value || 'avg';
      hiddenHosts.clear();
      void fetchHistory();
    });
  }

  for (const btn of chartMetricBtns) {
    btn.addEventListener('click', () => {
      historyMetric = btn.dataset.metric || 'avg_cpu';
      for (const b of chartMetricBtns) b.setAttribute('aria-pressed', String(b === btn));
      renderHistoryChart();
    });
  }
  for (const btn of chartRangeBtns) {
    btn.addEventListener('click', () => {
      historyHours = Number(btn.dataset.hours || '24') || 24;
      for (const b of chartRangeBtns) b.setAttribute('aria-pressed', String(b === btn));
      void fetchHistory();
    });
  }

  if (!window.location.protocol.startsWith('http') || !tbody) {
    return;
  }

  if (liveControls) liveControls.hidden = false;

  function makeChip(cls, text) {
    const span = document.createElement('span');
    span.className = `chip ${cls}`;
    span.textContent = text;
    return span;
  }

  function makeSlot(childOrText, extraClass) {
    const slot = document.createElement('span');
    slot.className = extraClass ? `cve-slot ${extraClass}` : 'cve-slot';
    if (typeof childOrText === 'string') {
      slot.textContent = childOrText;
    } else if (childOrText) {
      slot.appendChild(childOrText);
    }
    return slot;
  }

  function matchSshAlias(hostname) {
    if (!controlMeta) return null;
    const lower = String(hostname || '').toLowerCase();
    const shortName = lower.split('.')[0];
    if (controlMeta.host_aliases && typeof controlMeta.host_aliases === 'object') {
      if (controlMeta.host_aliases[lower]) return controlMeta.host_aliases[lower];
      if (controlMeta.host_aliases[shortName]) return controlMeta.host_aliases[shortName];
    }
    if (!Array.isArray(controlMeta.hosts)) return null;
    for (const alias of controlMeta.hosts) {
      const a = String(alias).toLowerCase();
      if (a === lower || a === shortName || lower.startsWith(`${a}.`) || shortName.endsWith(`-${a}`)) {
        return alias;
      }
    }
    return null;
  }

  function isHubHost(hostname) {
    if (!controlMeta || !controlMeta.hub_ssh) return false;
    const hub = String(controlMeta.hub_ssh).toLowerCase();
    const lower = String(hostname || '').toLowerCase();
    const shortName = lower.split('.')[0];
    return hub === lower || hub === shortName || lower.startsWith(`${hub}.`);
  }

  // Crisp mechanical cogwheel / gear SVG icon (distinct from a sun icon).
  function makeGearIcon(size) {
    const s = String(size || 14);
    const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('width', s);
    svg.setAttribute('height', s);
    svg.setAttribute('fill', 'none');
    svg.setAttribute('stroke', 'currentColor');
    svg.setAttribute('stroke-width', '2');
    svg.setAttribute('stroke-linecap', 'round');
    svg.setAttribute('stroke-linejoin', 'round');
    svg.setAttribute('aria-hidden', 'true');
    const c = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
    c.setAttribute('cx', '12');
    c.setAttribute('cy', '12');
    c.setAttribute('r', '3');
    const p = document.createElementNS('http://www.w3.org/2000/svg', 'path');
    p.setAttribute('d', 'M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09a1.65 1.65 0 0 0-1-1.51 1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09a1.65 1.65 0 0 0 1.51-1 1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33h.01a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51h.01a1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82v.01a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z');
    svg.append(c, p);
    return svg;
  }

  function makeHubBadge(alias) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'hub-star-btn';
    btn.title = `Fleet Hub Master - click to edit hub.toml & Fleet MCP on ${alias}`;
    btn.setAttribute('aria-label', `Fleet Hub Master (${alias}) - edit Hub settings`);

    const star = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
    star.setAttribute('viewBox', '0 0 16 16');
    star.setAttribute('width', '16');
    star.setAttribute('height', '16');
    star.setAttribute('fill', 'currentColor');
    star.setAttribute('aria-hidden', 'true');
    const path = document.createElementNS('http://www.w3.org/2000/svg', 'path');
    path.setAttribute('d', 'M8 1.8l1.8 3.7 4.1.6-3 2.9.7 4.1L8 11.2l-3.6 1.9.7-4.1-3-2.9 4.1-.6L8 1.8z');
    star.appendChild(path);

    btn.appendChild(star);
    btn.addEventListener('click', (ev) => {
      ev.preventDefault();
      ev.stopPropagation();
      void loadHostSettings(alias, 'hub', btn);
    });
    return btn;
  }

  function setControlsDisabled(disabled) {
    controlBusy = disabled;
    const btns = document.querySelectorAll('[data-ctrl-action], .row-ctrl-btn, .ver-upgrade-btn, #fleet-rescan-all, #fleet-hub-rescan-all');
    for (const b of btns) {
      b.disabled = disabled || b.dataset.stateDisabled === '1';
    }
  }

  async function runFleetAction(action, host) {
    if (!controlMeta || controlBusy) return;
    if (action === 'all-stop') {
      if (!window.confirm('Stop ALL fleet agents and the central Hub?')) return;
    } else if (action === 'upgrade' && !host) {
      if (!window.confirm('Force upgrade ALL fleet servers (and Hub) to the latest release?')) return;
    } else if (action === 'rescan' && !host) {
      if (!window.confirm('Trigger a fresh CVE & EOL security scan on ALL fleet servers?')) return;
    } else if (action === 'hub-rescan' && !host) {
      if (!window.confirm('Trigger an immediate Hub-side CVE & EOL rescan for all offline/air-gapped nodes?')) return;
    } else if (action === 'stop' && host) {
      if (!window.confirm(`Stop sentinel-monitor agent on "${host}"?`)) return;
    } else if (action === 'onboard') {
      const target = (host || '').trim();
      const errEl = document.getElementById('ctrl-onboard-error');
      if (!target) {
        if (ctrlOnboardInput) {
          ctrlOnboardInput.setAttribute('aria-invalid', 'true');
          ctrlOnboardInput.focus();
        }
        if (errEl) {
          errEl.textContent = 'Enter an SSH host alias (e.g. web-02) before onboarding.';
          errEl.hidden = false;
        }
        return;
      }
      if (ctrlOnboardInput) ctrlOnboardInput.removeAttribute('aria-invalid');
      if (errEl) { errEl.textContent = ''; errEl.hidden = true; }
      host = target;
    }
    lastControlTrigger = document.activeElement instanceof HTMLElement ? document.activeElement : null;

    setControlsDisabled(true);
    const labelCmd = host ? `${action} ${host}` : action;
    const actionToast = showActionToast('info', `Running ${labelCmd}...`, 'Executing over SSH...', true);
    let succeeded = false;
    try {
      const resp = await fetch('/local/control/action', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Fleet-Control-Token': controlMeta.csrf_token || '',
        },
        body: JSON.stringify({ action, host: host || '' }),
      });
      const data = await resp.json().catch(() => ({ ok: false, output: `HTTP ${resp.status}` }));
      succeeded = Boolean(data.ok);
      const cleanOut = (data.output || '').trim();
      const firstLine = cleanOut.split(/\r?\n/)[0] || (data.ok ? 'Completed successfully.' : 'Command failed.');
      const titleText = data.ok
        ? `OK: ${labelCmd}`
        : `Failed (${data.exit_code ?? resp.status}): ${labelCmd}`;
      updateActionToast(actionToast, data.ok ? 'ok' : 'err', titleText, firstLine, cleanOut);
      if (action === 'onboard' && data.ok && ctrlOnboardInput) {
        if (host && !controlMeta.hosts.includes(host)) {
          controlMeta.hosts.push(host);
          populateHostSelect();
        }
        ctrlOnboardInput.value = '';
      }
      if (action === 'rescan' || action === 'hub-rescan') {
        for (const delay of [2500, 10000, 25000]) {
          window.setTimeout(() => {
            void refreshNodes(false);
            void fetchAlerts();
            void fetchHistory();
          }, delay);
        }
      } else if (action === 'upgrade') {
        for (const delay of [2500, 10000]) {
          window.setTimeout(() => { void refreshNodes(false); }, delay);
        }
      } else if (action !== 'all-stop' && action !== 'hub-status') {
        window.setTimeout(() => { void refreshNodes(false); }, 1800);
      }
    } catch (err) {
      updateActionToast(actionToast, 'err', `Error: ${labelCmd}`, String(err && err.message ? err.message : err), '');
    } finally {
      setControlsDisabled(false);
    }
    return succeeded;
  }

  // --- Lightweight section-aware TOML helpers for GUI <-> Raw TOML sync ---
  function stripTomlInlineComment(raw) {
    const s = String(raw || '');
    let inDouble = false;
    let inSingle = false;
    let escaped = false;
    for (let i = 0; i < s.length; i++) {
      const ch = s[i];
      if (inDouble) {
        if (escaped) escaped = false;
        else if (ch === '\\') escaped = true;
        else if (ch === '"') inDouble = false;
      } else if (inSingle) {
        if (ch === "'") inSingle = false;
      } else if (ch === '"') {
        inDouble = true;
      } else if (ch === "'") {
        inSingle = true;
      } else if (ch === '#') {
        return s.slice(0, i).trim();
      }
    }
    return s.trim();
  }

  function readTomlVal(toml, section, key) {
    const lines = String(toml || '').split(/\r?\n/);
    let cur = '';
    const keyRe = new RegExp(`^\\s*${key}\\s*=\\s*(.+?)\\s*$`);
    for (const line of lines) {
      if (/^\s*\[\[/.test(line)) {
        cur = '';
        continue;
      }
      const secMatch = line.match(/^\s*\[([^\[\]]+)\]\s*(?:#.*)?$/);
      if (secMatch) {
        cur = secMatch[1].trim();
        continue;
      }
      if (cur === section) {
        const km = line.match(keyRe);
        if (km) {
          const val = stripTomlInlineComment(km[1]);
          if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
            return decodeTomlString(val);
          }
          if (val.startsWith('[') && val.endsWith(']')) {
            return val.slice(1, -1).split(',').map((s) => decodeTomlString(s.trim())).filter(Boolean).join(', ');
          }
          return val;
        }
      }
    }
    return null;
  }

  function writeTomlVal(toml, section, key, rawFormatted) {
    const lines = String(toml || '').split(/\r?\n/);
    let cur = '';
    let secStart = -1;
    let secEnd = lines.length;
    const keyRe = new RegExp(`^\\s*#?\\s*${key}\\s*=`);
    const activeKeyRe = new RegExp(`^\\s*${key}\\s*=`);

    for (let i = 0; i < lines.length; i++) {
      if (/^\s*\[\[/.test(lines[i])) {
        if (cur === section && secEnd === lines.length) secEnd = i;
        cur = '';
        continue;
      }
      const secMatch = lines[i].match(/^\s*\[([^\[\]]+)\]\s*(?:#.*)?$/);
      if (secMatch) {
        if (cur === section && secEnd === lines.length) secEnd = i;
        cur = secMatch[1].trim();
        if (cur === section) secStart = i;
        continue;
      }
      if (cur === section && activeKeyRe.test(lines[i])) {
        lines[i] = `${key} = ${rawFormatted}`;
        return lines.join('\n');
      }
    }
    if (secStart !== -1) {
      for (let i = secStart + 1; i < secEnd; i++) {
        if (keyRe.test(lines[i])) {
          lines[i] = `${key} = ${rawFormatted}`;
          return lines.join('\n');
        }
      }
      lines.splice(secEnd, 0, `${key} = ${rawFormatted}`);
      return lines.join('\n');
    }
    if (lines.length && lines[lines.length - 1].trim() !== '') lines.push('');
    lines.push(`[${section}]`, `${key} = ${rawFormatted}`);
    return lines.join('\n');
  }

  function formatTomlValue(type, raw) {
    if (type === 'bool') return raw ? 'true' : 'false';
    if (type === 'number') return String(Number(raw) || 0);
    if (type === 'tags') {
      const items = String(raw || '').split(',').map((s) => s.trim()).filter(Boolean);
      return `[${items.map((s) => JSON.stringify(s)).join(', ')}]`;
    }
    return JSON.stringify(String(raw ?? ''));
  }

  const AGENT_GUI_SCHEMA = [
    {
      group: 'Server, Storage & Auto-Update',
      fields: [
        { section: 'server', key: 'tags', label: 'Tags (comma separated)', type: 'tags', def: 'prod' },
        { section: 'server', key: 'poll_interval_secs', label: 'Poll interval (s)', type: 'number', def: '30' },
        { section: 'server', key: 'retention_days', label: 'Retention (days)', type: 'number', def: '7' },
        { section: 'server', key: 'auto_update', label: 'Enable automatic self-updates', type: 'bool', def: 'false' },
        { section: 'server', key: 'auto_update_interval_hours', label: 'Update check interval (h)', type: 'number', def: '6' },
      ],
    },
    {
      group: 'MCP Server (Read-Only)',
      fields: [
        { section: 'mcp', key: 'enabled', label: 'Enable MCP server', type: 'bool', def: 'true' },
        { section: 'mcp', key: 'transport', label: 'Transport', type: 'select', options: ['http', 'stdio'], def: 'http' },
        { section: 'mcp', key: 'bind_address', label: 'Bind address', type: 'text', def: '127.0.0.1:8787' },
        { section: 'mcp', key: 'bearer_token', label: 'MCP Bearer token', type: 'secret', def: '' },
      ],
    },
    {
      group: 'Alert Thresholds',
      fields: [
        { section: 'thresholds', key: 'cpu_percent', label: 'CPU %', type: 'number', def: '85.0' },
        { section: 'thresholds', key: 'ram_percent', label: 'RAM %', type: 'number', def: '85.0' },
        { section: 'thresholds', key: 'disk_percent', label: 'Disk %', type: 'number', def: '90.0' },
        { section: 'thresholds', key: 'sustained_secs', label: 'Sustained (s)', type: 'number', def: '120' },
      ],
    },
    {
      group: 'Security & CVE Scanner',
      fields: [
        { section: 'security', key: 'scan_interval_hours', label: 'Scan interval (h)', type: 'number', def: '6' },
        { section: 'security', key: 'check_eol', label: 'Check OS/runtime EOL', type: 'bool', def: 'true' },
        { section: 'security', key: 'auto_detect_runtimes', label: 'Auto-detect runtimes', type: 'bool', def: 'true' },
        { section: 'security', key: 'check_nvd', label: 'Query NVD 2.0 CPE', type: 'bool', def: 'true' },
      ],
    },
    {
      group: 'Fleet Hub Push',
      fields: [
        { section: 'fleet', key: 'push_enabled', label: 'Push reports to Hub', type: 'bool', def: 'true' },
        { section: 'fleet', key: 'scan_via_hub', label: 'Delegate CVE/EOL scans to Hub', type: 'bool', def: 'false' },
        { section: 'fleet', key: 'hub_url', label: 'Hub ingest URL', type: 'text', def: '' },
        { section: 'fleet', key: 'push_interval_secs', label: 'Push interval (s)', type: 'number', def: '60' },
      ],
    },
    {
      group: 'Telegram Alerts',
      fields: [
        { section: 'alerts.telegram', key: 'enabled', label: 'Enable Telegram alerts', type: 'bool', def: 'false' },
        { section: 'alerts.telegram', key: 'bot_token', label: 'Telegram Bot Token', type: 'secret', def: '' },
        { section: 'alerts.telegram', key: 'chat_id', label: 'Telegram Chat ID', type: 'text', def: '' },
        { section: 'alerts.telegram', key: 'cooldown_minutes', label: 'Cooldown (min)', type: 'number', def: '15' },
      ],
    },
  ];

  const HUB_GUI_SCHEMA = [
    {
      group: 'Fleet Hub Server & Auto-Update',
      fields: [
        { section: 'fleet', key: 'hub_bind_address', label: 'Hub bind address (LAN IP:port)', type: 'text', def: '127.0.0.1:8790' },
        { section: 'fleet', key: 'stale_after_secs', label: 'Mark node stale after (s)', type: 'number', def: '300' },
        { section: 'server', key: 'sqlite_path', label: 'Hub SQLite DB path', type: 'text', def: '/tmp/sentinel-monitor-hub/fleet-hub.db' },
        { section: 'server', key: 'auto_update', label: 'Enable automatic self-updates', type: 'bool', def: 'false' },
        { section: 'server', key: 'auto_update_interval_hours', label: 'Update check interval (h)', type: 'number', def: '6' },
      ],
    },
    {
      group: 'Authentication & Secrets',
      fields: [
        { section: 'fleet', key: 'hub_bearer_token', label: 'Read / MCP Bearer token', type: 'secret', def: '' },
        { section: 'fleet', key: 'hub_ingest_token', label: 'Agent Ingest token', type: 'secret', def: '' },
        { section: 'fleet', key: 'hub_hmac_secret', label: 'HMAC-SHA256 secret', type: 'secret', def: '' },
      ],
    },
    {
      group: 'Fleet Telegram Alerts (All Servers)',
      fields: [
        { section: 'alerts.telegram', key: 'enabled', label: 'Enable Telegram alerts', type: 'bool', def: 'false' },
        { section: 'alerts.telegram', key: 'bot_token', label: 'Telegram Bot Token', type: 'secret', def: '' },
        { section: 'alerts.telegram', key: 'chat_id', label: 'Telegram Chat ID', type: 'text', def: '' },
        { section: 'alerts.telegram', key: 'cooldown_minutes', label: 'Cooldown (min)', type: 'number', def: '15' },
      ],
    },
  ];

  function decodeTomlString(raw) {
    const trimmed = String(raw || '').trim();
    if (trimmed.startsWith('"') && trimmed.endsWith('"')) {
      try {
        return JSON.parse(trimmed);
      } catch (_e) {
        return trimmed.slice(1, -1);
      }
    }
    if (trimmed.startsWith("'") && trimmed.endsWith("'")) {
      return trimmed.slice(1, -1);
    }
    return trimmed;
  }

  function parseNonNegInt(raw, fallback) {
    const n = Number(raw);
    return Number.isFinite(n) && n >= 0 ? Math.floor(n) : fallback;
  }

  function parseWebhooksFromToml(toml) {
    const lines = String(toml || '').split(/\r?\n/);
    const hooks = [];
    let cur = null;
    let inHeaders = false;
    for (const line of lines) {
      const trimmed = line.trim();
      if (/^\[\[alerts\.webhooks\]\]$/.test(trimmed)) {
        cur = { name: '', enabled: true, url: '', method: 'POST', min_severity: 'warning', timeout_secs: 10, cooldown_minutes: 15, hmac_secret: '', auth_header: '', extra_headers: [] };
        hooks.push(cur);
        inHeaders = false;
        continue;
      }
      if (/^\[alerts\.webhooks\.headers\]$/.test(trimmed)) {
        inHeaders = Boolean(cur);
        continue;
      }
      if (/^\[/.test(trimmed)) {
        cur = null;
        inHeaders = false;
        continue;
      }
      if (!cur || !trimmed || trimmed.startsWith('#')) continue;
      const m = trimmed.match(/^([A-Za-z0-9_-]+)\s*=\s*(.+)$/);
      if (!m) continue;
      const k = m[1];
      let v = m[2].trim();
      if (!v.startsWith('"') && !v.startsWith("'")) v = v.split('#')[0].trim();
      v = decodeTomlString(v);
      if (inHeaders) {
        if (k.toLowerCase() === 'authorization') cur.auth_header = v;
        else cur.extra_headers.push([k, v]);
      } else if (k === 'enabled') {
        cur.enabled = v.toLowerCase() === 'true';
      } else if (k === 'timeout_secs') {
        cur.timeout_secs = Math.max(1, parseNonNegInt(v, 10));
      } else if (k === 'cooldown_minutes') {
        cur.cooldown_minutes = parseNonNegInt(v, 15);
      } else if (k in cur) {
        cur[k] = v;
      }
    }
    return hooks;
  }

  function replaceWebhooksInToml(toml, hooks) {
    const lines = String(toml || '').split(/\r?\n/);
    const kept = [];
    let skipping = false;
    for (const line of lines) {
      const trimmed = line.trim();
      if (/^\[\[alerts\.webhooks\]\]$/.test(trimmed) || /^\[alerts\.webhooks\.headers\]$/.test(trimmed)) {
        skipping = true;
        continue;
      }
      if (/^\[/.test(trimmed)) {
        skipping = false;
      }
      if (!skipping) kept.push(line);
    }
    while (kept.length > 0 && kept[kept.length - 1].trim() === '') kept.pop();
    for (const wh of hooks) {
      if (!wh.name.trim() && !wh.url.trim()) continue;
      kept.push('');
      kept.push('[[alerts.webhooks]]');
      kept.push(`name = ${JSON.stringify(wh.name.trim() || 'webhook')}`);
      kept.push(`enabled = ${wh.enabled ? 'true' : 'false'}`);
      kept.push(`url = ${JSON.stringify(wh.url.trim())}`);
      if (wh.method && wh.method.toUpperCase() !== 'POST') {
        kept.push(`method = ${JSON.stringify(wh.method.toUpperCase())}`);
      }
      kept.push(`min_severity = ${JSON.stringify(wh.min_severity || 'warning')}`);
      kept.push(`timeout_secs = ${Math.max(1, parseNonNegInt(wh.timeout_secs, 10))}`);
      kept.push(`cooldown_minutes = ${parseNonNegInt(wh.cooldown_minutes, 15)}`);
      if (wh.hmac_secret && wh.hmac_secret.trim()) {
        kept.push(`hmac_secret = ${JSON.stringify(wh.hmac_secret.trim())}`);
      }
      const hasExtra = Array.isArray(wh.extra_headers) && wh.extra_headers.length > 0;
      if ((wh.auth_header && wh.auth_header.trim()) || hasExtra) {
        kept.push('[alerts.webhooks.headers]');
        if (wh.auth_header && wh.auth_header.trim()) {
          kept.push(`Authorization = ${JSON.stringify(wh.auth_header.trim())}`);
        }
        if (hasExtra) {
          for (const [hk, hv] of wh.extra_headers) {
            kept.push(`${hk} = ${JSON.stringify(hv)}`);
          }
        }
      }
    }
    return kept.join('\n') + '\n';
  }

  function normalizeAuthHeader(raw) {
    return String(raw || '').trim().replace(/^authorization\s*:\s*/i, '').trim();
  }

  function renderWebhookCard(wh, container) {
    const card = document.createElement('div');
    card.className = 'gui-webhook-card';
    card.dataset.whExtraHeaders = JSON.stringify(wh.extra_headers || []);

    const top = document.createElement('div');
    top.className = 'gui-webhook-top';
    const enLbl = document.createElement('label');
    enLbl.className = 'gui-field gui-field-check';
    const enCb = document.createElement('input');
    enCb.type = 'checkbox';
    enCb.checked = Boolean(wh.enabled);
    enCb.dataset.whField = 'enabled';
    const enSp = document.createElement('span');
    enSp.textContent = 'Enabled';
    enLbl.append(enCb, enSp);

    const actions = document.createElement('div');
    actions.className = 'modal-actions';
    const testStatus = document.createElement('span');
    testStatus.className = 'meta';
    testStatus.setAttribute('role', 'status');
    testStatus.setAttribute('aria-live', 'polite');

    const testBtn = document.createElement('button');
    testBtn.type = 'button';
    testBtn.className = 'ctrl-btn';
    testBtn.textContent = 'Test';
    testBtn.addEventListener('click', async () => {
      if (!controlMeta) return;
      const get = (k) => card.querySelector(`[data-wh-field="${k}"]`);
      const url = (get('url')?.value || '').trim();
      if (!url) {
        testStatus.textContent = 'Enter webhook URL first.';
        return;
      }
      testBtn.disabled = true;
      testStatus.textContent = 'Sending test...';
      try {
        const resp = await fetch('/local/webhook/test', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-Fleet-Control-Token': controlMeta.csrf_token || '',
          },
          body: JSON.stringify({
            name: (get('name')?.value || 'webhook').trim(),
            url,
            method: (get('method')?.value || 'POST').toUpperCase(),
            hmac_secret: (get('hmac_secret')?.value || '').trim(),
            auth_header: normalizeAuthHeader(get('auth_header')?.value),
          }),
        });
        const data = await resp.json().catch(() => ({ ok: false, error: `HTTP ${resp.status}` }));
        testStatus.textContent = data.ok
          ? `Test OK (HTTP ${data.status || 200})`
          : `Failed: ${data.error || `HTTP ${data.status || resp.status}`}`;
      } catch (err) {
        testStatus.textContent = `Error: ${err.message || err}`;
      } finally {
        testBtn.disabled = false;
      }
    });

    const rmBtn = document.createElement('button');
    rmBtn.type = 'button';
    rmBtn.className = 'ctrl-btn ctrl-btn-danger';
    rmBtn.textContent = 'Remove';
    rmBtn.addEventListener('click', () => {
      settingsDirty = true;
      card.remove();
    });
    actions.append(testStatus, testBtn, rmBtn);
    top.append(enLbl, actions);
    card.appendChild(top);

    const grid = document.createElement('div');
    grid.className = 'gui-grid';
    const defs = [
      ['name', 'Webhook name (e.g. ops-alerts)', 'text', wh.name || '', null, ''],
      ['url', 'Webhook URL (https://...)', 'text', wh.url || '', null, 'https://...'],
      ['method', 'HTTP method', 'select', (wh.method || 'POST').toUpperCase(), ['POST', 'PUT', 'PATCH'], ''],
      ['min_severity', 'Min severity', 'select', wh.min_severity || 'warning', ['info', 'warning', 'high', 'critical'], ''],
      ['cooldown_minutes', 'Cooldown (min)', 'number', String(wh.cooldown_minutes ?? 15), null, ''],
      ['timeout_secs', 'Timeout (s)', 'number', String(wh.timeout_secs ?? 10), null, ''],
      ['hmac_secret', 'HMAC-SHA256 secret (optional)', 'password', wh.hmac_secret || '', null, 'Shared signing secret'],
      ['auth_header', 'Authorization header (optional)', 'password', wh.auth_header || '', null, 'Bearer <WEBHOOK_KEY>'],
    ];
    let whFieldCounter = container.children.length;
    for (const [key, lblText, ftype, val, opts, ph] of defs) {
      if (ftype === 'password') {
        const fieldId = `wh-${key}-${whFieldCounter}-${Math.random().toString(36).slice(2, 7)}`;
        const wrap = document.createElement('div');
        wrap.className = 'gui-field';
        const lbl = document.createElement('label');
        lbl.className = 'gui-label';
        lbl.htmlFor = fieldId;
        lbl.textContent = lblText;
        wrap.appendChild(lbl);
        const inp = document.createElement('input');
        inp.id = fieldId;
        inp.className = 'gui-input';
        inp.type = 'password';
        inp.value = val;
        if (ph) inp.placeholder = ph;
        inp.dataset.whField = key;
        const row = document.createElement('div');
        row.className = 'gui-secret-row';
        const eye = document.createElement('button');
        eye.type = 'button';
        eye.className = 'ctrl-btn';
        eye.textContent = 'Show';
        eye.setAttribute('aria-pressed', 'false');
        eye.setAttribute('aria-label', `Show ${lblText}`);
        eye.addEventListener('click', () => {
          const isPwd = inp.type === 'password';
          inp.type = isPwd ? 'text' : 'password';
          eye.textContent = isPwd ? 'Hide' : 'Show';
          eye.setAttribute('aria-pressed', String(isPwd));
          eye.setAttribute('aria-label', `${isPwd ? 'Hide' : 'Show'} ${lblText}`);
        });
        row.append(inp, eye);
        wrap.appendChild(row);
        grid.appendChild(wrap);
        continue;
      }
      const wrap = document.createElement('label');
      wrap.className = 'gui-field';
      const sp = document.createElement('span');
      sp.className = 'gui-label';
      sp.textContent = lblText;
      wrap.appendChild(sp);
      if (ftype === 'select') {
        const sel = document.createElement('select');
        sel.className = 'gui-input';
        sel.dataset.whField = key;
        for (const optVal of (opts || [])) {
          const opt = document.createElement('option');
          opt.value = optVal;
          opt.textContent = optVal;
          if (optVal === val) opt.selected = true;
          sel.appendChild(opt);
        }
        wrap.appendChild(sel);
      } else {
        const inp = document.createElement('input');
        inp.className = 'gui-input';
        inp.type = ftype;
        inp.value = val;
        if (ph) inp.placeholder = ph;
        inp.dataset.whField = key;
        wrap.appendChild(inp);
      }
      grid.appendChild(wrap);
    }
    card.appendChild(grid);
    container.appendChild(card);
  }

  function buildGuiFormFromToml(toml, kind) {
    if (!settingsGuiForm) return;
    const schema = kind === 'hub' ? HUB_GUI_SCHEMA : AGENT_GUI_SCHEMA;
    const frag = document.createDocumentFragment();

    for (const grp of schema) {
      const fs = document.createElement('fieldset');
      fs.className = 'gui-group';
      const leg = document.createElement('legend');
      leg.textContent = grp.group;
      fs.appendChild(leg);

      const grid = document.createElement('div');
      grid.className = 'gui-grid';

      for (const f of grp.fields) {
        const parsedVal = readTomlVal(toml, f.section, f.key);
        const curVal = parsedVal !== null ? parsedVal : f.def;
        if (f.type === 'secret') {
          const fieldId = `gui-${f.section}-${f.key}`.replace(/[^a-zA-Z0-9_-]/g, '-');
          const wrap = document.createElement('div');
          wrap.className = 'gui-field';
          const lbl = document.createElement('label');
          lbl.className = 'gui-label';
          lbl.htmlFor = fieldId;
          lbl.textContent = f.label;
          wrap.appendChild(lbl);

          const inp = document.createElement('input');
          inp.id = fieldId;
          inp.className = 'gui-input';
          inp.type = 'password';
          inp.value = curVal;
          inp.dataset.section = f.section;
          inp.dataset.key = f.key;
          inp.dataset.ftype = f.type;
          const row = document.createElement('div');
          row.className = 'gui-secret-row';
          const eye = document.createElement('button');
          eye.type = 'button';
          eye.className = 'ctrl-btn';
          eye.textContent = 'Show';
          eye.setAttribute('aria-pressed', 'false');
          eye.setAttribute('aria-label', `Show ${f.label}`);
          eye.addEventListener('click', () => {
            const isPwd = inp.type === 'password';
            inp.type = isPwd ? 'text' : 'password';
            eye.textContent = isPwd ? 'Hide' : 'Show';
            eye.setAttribute('aria-pressed', String(isPwd));
            eye.setAttribute('aria-label', `${isPwd ? 'Hide' : 'Show'} ${f.label}`);
          });
          row.append(inp, eye);
          wrap.appendChild(row);
          grid.appendChild(wrap);
          continue;
        }
        const wrap = document.createElement('label');
        wrap.className = f.type === 'bool' ? 'gui-field gui-field-check' : 'gui-field';

        if (f.type === 'bool') {
          const cb = document.createElement('input');
          cb.type = 'checkbox';
          cb.checked = String(curVal).toLowerCase() === 'true';
          cb.dataset.section = f.section;
          cb.dataset.key = f.key;
          cb.dataset.ftype = f.type;
          const sp = document.createElement('span');
          sp.textContent = f.label;
          wrap.append(cb, sp);
        } else {
          const sp = document.createElement('span');
          sp.className = 'gui-label';
          sp.textContent = f.label;
          wrap.appendChild(sp);

          if (f.type === 'select') {
            const sel = document.createElement('select');
            sel.className = 'gui-input';
            sel.dataset.section = f.section;
            sel.dataset.key = f.key;
            sel.dataset.ftype = 'text';
            for (const optVal of f.options || []) {
              const opt = document.createElement('option');
              opt.value = optVal;
              opt.textContent = optVal;
              if (optVal === curVal) opt.selected = true;
              sel.appendChild(opt);
            }
            wrap.appendChild(sel);
          } else {
            const inp = document.createElement('input');
            inp.className = 'gui-input';
            inp.type = f.type === 'number' ? 'number' : 'text';
            if (f.type === 'number') inp.step = 'any';
            inp.value = curVal;
            inp.dataset.section = f.section;
            inp.dataset.key = f.key;
            inp.dataset.ftype = f.type;
            wrap.appendChild(inp);
          }
        }
        grid.appendChild(wrap);
      }
      fs.appendChild(grid);
      frag.appendChild(fs);
    }

    // Interactive Webhooks section ([[alerts.webhooks]] for GrokBot, Discord, Slack, etc.)
    const whFs = document.createElement('fieldset');
    whFs.className = 'gui-group';
    const whLeg = document.createElement('legend');
    whLeg.textContent = kind === 'hub'
      ? 'Fleet Webhooks (GrokBot / Discord / Slack - All Servers)'
      : 'Webhooks (GrokBot / Discord / Slack)';
    whFs.appendChild(whLeg);

    const whList = document.createElement('div');
    whList.id = 'gui-webhooks-list';
    whList.className = 'gui-webhooks-list';
    for (const wh of parseWebhooksFromToml(toml)) {
      renderWebhookCard(wh, whList);
    }
    const addWhBtn = document.createElement('button');
    addWhBtn.type = 'button';
    addWhBtn.className = 'ctrl-btn';
    addWhBtn.textContent = '+ Add Webhook';
    addWhBtn.addEventListener('click', () => {
      settingsDirty = true;
      renderWebhookCard({
        name: 'ops-alerts',
        enabled: true,
        url: '',
        method: 'POST',
        min_severity: 'warning',
        timeout_secs: 10,
        cooldown_minutes: 15,
        hmac_secret: '',
        auth_header: '',
        extra_headers: [],
      }, whList);
    });
    whFs.append(whList, addWhBtn);
    frag.appendChild(whFs);

    // Interactive Endpoints & SSL Certificate Expiry Checks ([[endpoints]]) for agents
    if (kind !== 'hub') {
      const epFs = document.createElement('fieldset');
      epFs.className = 'gui-group';
      const epLeg = document.createElement('legend');
      epLeg.textContent = 'Endpoints & SSL Certificate Expiry Checks ([[endpoints]])';
      epFs.appendChild(epLeg);
      const epList = document.createElement('div');
      epList.id = 'gui-endpoints-list';
      epList.className = 'gui-webhooks-list';
      for (const ep of parseEndpointsFromToml(toml)) {
        renderEndpointCard(ep, epList);
      }
      const addEpBtn = document.createElement('button');
      addEpBtn.type = 'button';
      addEpBtn.className = 'ctrl-btn';
      addEpBtn.textContent = '+ Add Endpoint / SSL Check';
      addEpBtn.addEventListener('click', () => {
        settingsDirty = true;
        renderEndpointCard({
          name: 'main-site',
          url: 'https://example.com',
          expected_status: 200,
          timeout_secs: 5,
          tls_expiry_warn_days: 14,
        }, epList);
      });
      epFs.append(epList, addEpBtn);
      frag.appendChild(epFs);
    }

    settingsGuiForm.replaceChildren(frag);
  }

  function parseEndpointsFromToml(toml) {
    const lines = String(toml || '').split(/\r?\n/);
    const items = [];
    let cur = null;
    for (const line of lines) {
      const trimmed = line.trim();
      if (/^\[\[\s*endpoints\s*\]\]$/.test(trimmed)) {
        cur = { name: '', url: '', expected_status: 200, timeout_secs: 5, tls_expiry_warn_days: 14 };
        items.push(cur);
        continue;
      }
      if (/^\[/.test(trimmed)) {
        cur = null;
        continue;
      }
      if (!cur || !trimmed || trimmed.startsWith('#')) continue;
      const m = trimmed.match(/^([A-Za-z0-9_]+)\s*=\s*(.+)$/);
      if (!m) continue;
      const k = m[1];
      const v = m[2].trim();
      if (k === 'name') cur.name = decodeTomlString(v);
      else if (k === 'url' || k === 'target') cur.url = decodeTomlString(v);
      else if (k === 'expected_status') cur.expected_status = Math.max(100, parseNonNegInt(v, 200));
      else if (k === 'timeout_secs') cur.timeout_secs = Math.max(1, parseNonNegInt(v, 5));
      else if (k === 'tls_expiry_warn_days' || k === 'tls_warn_days') cur.tls_expiry_warn_days = parseNonNegInt(v, 14);
    }
    return items;
  }

  function renderEndpointCard(ep, container) {
    const card = document.createElement('div');
    card.className = 'gui-webhook-card gui-endpoint-card';
    const top = document.createElement('div');
    top.className = 'gui-webhook-top';
    const lbl = document.createElement('strong');
    lbl.textContent = ep.name || 'New Endpoint / SSL Check';
    const rmBtn = document.createElement('button');
    rmBtn.type = 'button';
    rmBtn.className = 'ctrl-btn';
    rmBtn.textContent = 'Remove';
    rmBtn.addEventListener('click', () => {
      settingsDirty = true;
      card.remove();
    });
    top.append(lbl, rmBtn);
    card.appendChild(top);

    const grid = document.createElement('div');
    grid.className = 'gui-grid';
    const fields = [
      ['name', 'Check name', 'text', ep.name || '', 'e.g. prod-https'],
      ['url', 'URL (https:// or http://)', 'text', ep.url || '', 'https://example.com'],
      ['expected_status', 'Expected HTTP status', 'number', String(ep.expected_status ?? 200), '200'],
      ['tls_expiry_warn_days', 'SSL alert days before expiry', 'number', String(ep.tls_expiry_warn_days ?? 14), '14'],
      ['timeout_secs', 'Timeout (s)', 'number', String(ep.timeout_secs ?? 5), '5'],
    ];
    for (const [key, lblText, ftype, val, ph] of fields) {
      const wrap = document.createElement('label');
      wrap.className = 'gui-field';
      const sp = document.createElement('span');
      sp.className = 'gui-label';
      sp.textContent = lblText;
      wrap.appendChild(sp);
      const inp = document.createElement('input');
      inp.className = 'gui-input';
      inp.type = ftype;
      inp.value = val;
      if (ph) inp.placeholder = ph;
      inp.dataset.epField = key;
      wrap.appendChild(inp);
      grid.appendChild(wrap);
    }
    card.appendChild(grid);
    container.appendChild(card);
  }

  function replaceEndpointsInToml(toml, endpoints) {
    const lines = String(toml || '').split(/\r?\n/);
    const kept = [];
    let skipping = false;
    for (const line of lines) {
      const trimmed = line.trim();
      if (/^\[\[\s*endpoints\s*\]\]$/.test(trimmed)) {
        skipping = true;
        continue;
      }
      if (/^\[/.test(trimmed)) {
        skipping = false;
      }
      if (!skipping) kept.push(line);
    }
    while (kept.length > 0 && kept[kept.length - 1].trim() === '') kept.pop();
    for (const ep of endpoints) {
      if (!ep.url) continue;
      kept.push('');
      kept.push('[[endpoints]]');
      kept.push(`name = ${JSON.stringify(ep.name || 'endpoint')}`);
      kept.push(`url = ${JSON.stringify(ep.url)}`);
      kept.push(`expected_status = ${Math.max(100, parseNonNegInt(ep.expected_status, 200))}`);
      kept.push(`timeout_secs = ${Math.max(1, parseNonNegInt(ep.timeout_secs, 5))}`);
      kept.push(`tls_expiry_warn_days = ${parseNonNegInt(ep.tls_expiry_warn_days, 14)}`);
    }
    return `${kept.join('\n')}\n`;
  }

  function applyGuiFormToToml() {
    if (!settingsEditor || !settingsGuiForm) return;
    let toml = settingsEditor.value || '';
    const controls = settingsGuiForm.querySelectorAll('[data-section][data-key]');
    for (const el of controls) {
      const section = el.dataset.section;
      const key = el.dataset.key;
      const ftype = el.dataset.ftype || 'text';
      const val = ftype === 'bool' ? el.checked : el.value;
      if (ftype === 'secret' && !String(val || '').trim()) continue;
      if (section === 'alerts.telegram' && key === 'chat_id' && !String(val || '').trim()) continue;
      toml = writeTomlVal(toml, section, key, formatTomlValue(ftype, val));
    }

    const whCards = settingsGuiForm.querySelectorAll('.gui-webhook-card:not(.gui-endpoint-card)');
    const hooks = [];
    for (const card of whCards) {
      const get = (k) => card.querySelector(`[data-wh-field="${k}"]`);
      const enEl = get('enabled');
      let extraHeaders = [];
      try { extraHeaders = JSON.parse(card.dataset.whExtraHeaders || '[]'); } catch (_e) {}
      hooks.push({
        name: (get('name')?.value || '').trim(),
        enabled: Boolean(enEl && enEl.checked),
        url: (get('url')?.value || '').trim(),
        method: (get('method')?.value || 'POST').toUpperCase(),
        min_severity: get('min_severity')?.value || 'warning',
        cooldown_minutes: parseNonNegInt(get('cooldown_minutes')?.value, 15),
        timeout_secs: Math.max(1, parseNonNegInt(get('timeout_secs')?.value, 10)),
        hmac_secret: (get('hmac_secret')?.value || '').trim(),
        auth_header: normalizeAuthHeader(get('auth_header')?.value),
        extra_headers: extraHeaders,
      });
    }
    toml = replaceWebhooksInToml(toml, hooks);
    if (activeSettingsTarget.kind !== 'hub') {
      const epCards = settingsGuiForm.querySelectorAll('.gui-endpoint-card');
      const eps = [];
      for (const card of epCards) {
        const get = (k) => card.querySelector(`[data-ep-field="${k}"]`);
        eps.push({
          name: (get('name')?.value || '').trim(),
          url: (get('url')?.value || '').trim(),
          expected_status: Math.max(100, parseNonNegInt(get('expected_status')?.value, 200)),
          tls_expiry_warn_days: parseNonNegInt(get('tls_expiry_warn_days')?.value, 14),
          timeout_secs: Math.max(1, parseNonNegInt(get('timeout_secs')?.value, 5)),
        });
      }
      toml = replaceEndpointsInToml(toml, eps);
    }
    settingsEditor.value = toml;
  }

  function renderMcpSnippet() {
    if (!mcpSnippetPre || !mcpTunnelPre || !activeMcpData) return;
    const rawTok = activeMcpData.token || '<TOKEN>';
    const displayTok = mcpRevealToken
      ? rawTok
      : (rawTok.length > 10 ? `${rawTok.slice(0, 6)}...${rawTok.slice(-4)}` : '********');
    const serverName = activeMcpData.kind === 'hub'
      ? 'sentinel-fleet'
      : `sentinel-${activeMcpData.host}`;
    const snippetObj = {
      mcpServers: {
        [serverName]: {
          httpUrl: activeMcpData.mcp_url,
          headers: {
            Authorization: `Bearer ${displayTok}`,
          },
        },
      },
    };
    mcpSnippetPre.textContent = JSON.stringify(snippetObj, null, 2);
    mcpTunnelPre.textContent = activeMcpData.tunnel_cmd || '';
    if (mcpRevealBtn) {
      mcpRevealBtn.textContent = mcpRevealToken ? 'Hide token' : 'Reveal token';
    }
  }

  function setConfigEditorMode(mode) {
    if (configEditorMode === 'gui' && mode === 'raw') {
      applyGuiFormToToml();
    } else if (configEditorMode === 'raw' && mode === 'gui' && settingsEditor) {
      buildGuiFormFromToml(settingsEditor.value, activeSettingsTarget.kind);
    }
    configEditorMode = mode;
    if (settingsPaneRaw) settingsPaneRaw.hidden = mode !== 'raw';
    if (settingsPaneGui) settingsPaneGui.hidden = mode !== 'gui';
    if (settingsModeToggle) {
      const isGui = mode === 'gui';
      settingsModeToggle.textContent = isGui ? 'Raw TOML' : 'GUI';
      settingsModeToggle.setAttribute('aria-pressed', String(isGui));
      settingsModeToggle.title = isGui ? 'Switch to Raw TOML editor' : 'Switch to GUI form editor';
    }
  }

  function switchSettingsTab(tab, moveFocus = false) {
    if (activeSettingsTab === 'config' && configEditorMode === 'gui' && tab !== 'config') {
      applyGuiFormToToml();
    }
    activeSettingsTab = tab;
    const isCfg = tab === 'config';
    if (settingsTabConfig) {
      settingsTabConfig.setAttribute('aria-selected', String(isCfg));
      settingsTabConfig.tabIndex = isCfg ? 0 : -1;
      if (moveFocus && isCfg) settingsTabConfig.focus();
    }
    if (settingsTabMcp) {
      settingsTabMcp.setAttribute('aria-selected', String(!isCfg));
      settingsTabMcp.tabIndex = !isCfg ? 0 : -1;
      if (moveFocus && !isCfg) settingsTabMcp.focus();
    }
    if (settingsPaneConfig) settingsPaneConfig.hidden = !isCfg;
    if (settingsPaneMcp) settingsPaneMcp.hidden = isCfg;
    if (settingsModeToggle) settingsModeToggle.hidden = !isCfg;
    if (settingsFooter) settingsFooter.hidden = !isCfg;
  }

  function hasUnsavedSettingsChanges() {
    if (settingsLoading || !settingsEditor || settingsEditor.disabled) return false;
    return settingsDirty;
  }

  function hideDiscardBar() {
    if (settingsDiscardBar) settingsDiscardBar.hidden = true;
  }

  function showDiscardBar() {
    if (!settingsDiscardBar) return;
    settingsDiscardBar.hidden = false;
    if (settingsDiscardCancelBtn) settingsDiscardCancelBtn.focus({ preventScroll: true });
  }

  function forceCloseSettings() {
    hideDiscardBar();
    settingsDirty = false;
    if (!settingsDialog) return;
    if (typeof settingsDialog.close === 'function') settingsDialog.close();
    else settingsDialog.hidden = true;
  }

  function requestCloseSettings() {
    if (!settingsDialog) return;
    if (hasUnsavedSettingsChanges()) {
      showDiscardBar();
      return;
    }
    forceCloseSettings();
  }

  async function loadHostSettings(host, kind, openerEl) {
    if (!controlMeta || !settingsDialog) return;
    const candidate = openerEl instanceof HTMLElement
      ? openerEl
      : (document.activeElement instanceof HTMLElement ? document.activeElement : null);
    settingsOpenerEl = (candidate && candidate !== tableRegion && candidate !== document.body) ? candidate : null;
    activeSettingsTarget = { host, kind };
    activeSettingsTab = 'config';
    configEditorMode = 'raw';
    loadedConfigSnapshot = '';
    settingsLoading = true;
    settingsDirty = false;
    hideDiscardBar();
    mcpRevealToken = false;
    setConfigEditorMode('raw');
    switchSettingsTab('config');

    if (settingsTitle) {
      settingsTitle.textContent = kind === 'hub' ? `Hub Settings (${host})` : `Server Settings (${host})`;
    }
    if (settingsSub) {
      settingsSub.textContent = kind === 'hub'
        ? '~/.config/sentinel-monitor/hub.toml + Fleet MCP setup'
        : '~/.config/sentinel-monitor/config.toml + Agent MCP setup';
    }
    if (settingsLoadingEl) {
      settingsLoadingEl.hidden = false;
      const lbl = settingsLoadingEl.querySelector('span:last-child');
      if (lbl) lbl.textContent = `Loading configuration from ${host} over SSH...`;
    }
    if (settingsPaneRaw) settingsPaneRaw.hidden = true;
    if (settingsPaneGui) settingsPaneGui.hidden = true;
    if (settingsGuiForm) settingsGuiForm.textContent = '';
    if (settingsEditor) {
      settingsEditor.value = '';
      settingsEditor.disabled = true;
    }
    if (settingsSaveBtn) settingsSaveBtn.disabled = true;
    if (settingsStatus) settingsStatus.textContent = 'Fetching config...';

    if (typeof settingsDialog.showModal === 'function') {
      if (!settingsDialog.open) settingsDialog.showModal();
    } else {
      settingsDialog.hidden = false;
    }

    try {
      const qs = `host=${encodeURIComponent(host)}&kind=${encodeURIComponent(kind)}`;
      const resp = await fetch(`/local/config?${qs}`, {
        cache: 'no-store',
        headers: { 'X-Fleet-Control-Token': controlMeta.csrf_token || '' },
      });
      const data = await resp.json().catch(() => ({ ok: false, error: `HTTP ${resp.status}` }));
      if (!resp.ok || !data.ok) {
        throw new Error(data.error || `HTTP ${resp.status}`);
      }
      loadedConfigSnapshot = data.content || '';
      if (settingsEditor) {
        settingsEditor.value = loadedConfigSnapshot;
        settingsEditor.disabled = false;
      }
      buildGuiFormFromToml(loadedConfigSnapshot, kind);
      if (settingsSaveBtn) settingsSaveBtn.disabled = false;
      if (settingsStatus) settingsStatus.textContent = `Loaded ${data.path || 'config.toml'}`;
      activeMcpData = data.mcp || null;
      renderMcpSnippet();
    } catch (err) {
      if (settingsGuiForm) settingsGuiForm.textContent = '';
      if (settingsEditor) settingsEditor.value = '';
      if (settingsStatus) settingsStatus.textContent = `Failed to load config: ${err.message || err}`;
    } finally {
      settingsLoading = false;
      if (settingsLoadingEl) settingsLoadingEl.hidden = true;
      setConfigEditorMode(configEditorMode);
    }
  }

  async function saveHostSettings() {
    if (!controlMeta || !settingsEditor || !settingsSaveBtn) return;
    if (activeSettingsTab === 'config' && configEditorMode === 'gui') {
      applyGuiFormToToml();
    }
    settingsSaveBtn.disabled = true;
    if (settingsStatus) settingsStatus.textContent = 'Validating with check-config and saving...';
    try {
      const resp = await fetch('/local/config', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Fleet-Control-Token': controlMeta.csrf_token || '',
        },
        body: JSON.stringify({
          host: activeSettingsTarget.host,
          kind: activeSettingsTarget.kind,
          content: settingsEditor.value,
          restart: Boolean(settingsRestartChk && settingsRestartChk.checked),
        }),
      });
      const data = await resp.json().catch(() => ({ ok: false, error: `HTTP ${resp.status}` }));
      if (!resp.ok || !data.ok) {
        throw new Error(data.error || `HTTP ${resp.status}`);
      }
      if (settingsStatus) settingsStatus.textContent = data.message || 'Saved and validated.';
      loadedConfigSnapshot = settingsEditor.value;
      settingsDirty = false;
      hideDiscardBar();
      activeMcpData = data.mcp || activeMcpData;
      renderMcpSnippet();
      window.setTimeout(() => { void refreshNodes(false); }, 1500);
    } catch (err) {
      if (settingsStatus) settingsStatus.textContent = `Save failed: ${err.message || err}`;
    } finally {
      settingsSaveBtn.disabled = false;
    }
  }

  if (settingsTabConfig) settingsTabConfig.addEventListener('click', () => switchSettingsTab('config'));
  if (settingsTabMcp) settingsTabMcp.addEventListener('click', () => switchSettingsTab('mcp'));
  if (settingsEditor) {
    settingsEditor.addEventListener('input', () => {
      settingsDirty = settingsEditor.value !== loadedConfigSnapshot;
    });
  }
  if (settingsGuiForm) {
    settingsGuiForm.addEventListener('input', () => { settingsDirty = true; });
    settingsGuiForm.addEventListener('change', () => { settingsDirty = true; });
  }
  if (settingsModeToggle) {
    settingsModeToggle.addEventListener('click', () => {
      setConfigEditorMode(configEditorMode === 'raw' ? 'gui' : 'raw');
    });
  }
  const settingsTabList = document.querySelector('.modal-tabs[role="tablist"]');
  if (settingsTabList) {
    settingsTabList.addEventListener('keydown', (ev) => {
      if (ev.key === 'ArrowRight' || ev.key === 'ArrowLeft') {
        ev.preventDefault();
        switchSettingsTab(activeSettingsTab === 'config' ? 'mcp' : 'config', true);
      } else if (ev.key === 'Home') {
        ev.preventDefault();
        switchSettingsTab('config', true);
      } else if (ev.key === 'End') {
        ev.preventDefault();
        switchSettingsTab('mcp', true);
      }
    });
  }
  if (settingsSaveBtn) settingsSaveBtn.addEventListener('click', () => { void saveHostSettings(); });
  if (settingsReloadBtn) {
    settingsReloadBtn.addEventListener('click', () => {
      void loadHostSettings(activeSettingsTarget.host, activeSettingsTarget.kind);
    });
  }
  if (settingsDiscardCancelBtn) {
    settingsDiscardCancelBtn.addEventListener('click', () => {
      hideDiscardBar();
      if (settingsEditor && configEditorMode === 'raw') settingsEditor.focus({ preventScroll: true });
    });
  }
  if (settingsDiscardConfirmBtn) {
    settingsDiscardConfirmBtn.addEventListener('click', () => forceCloseSettings());
  }
  if (settingsCloseBtn && settingsDialog) {
    settingsCloseBtn.addEventListener('click', () => requestCloseSettings());
    settingsDialog.addEventListener('cancel', (ev) => {
      if (hasUnsavedSettingsChanges()) {
        ev.preventDefault();
        if (settingsDiscardBar && !settingsDiscardBar.hidden) {
          hideDiscardBar();
        } else {
          showDiscardBar();
        }
      }
    });
    settingsDialog.addEventListener('close', () => {
      hideDiscardBar();
      const clearFocus = () => {
        if (document.activeElement instanceof HTMLElement && document.activeElement !== document.body) {
          document.activeElement.blur();
        }
      };
      clearFocus();
      window.requestAnimationFrame(clearFocus);
    });
  }
  if (mcpRevealBtn) {
    mcpRevealBtn.addEventListener('click', () => {
      mcpRevealToken = !mcpRevealToken;
      renderMcpSnippet();
    });
  }
  if (mcpCopyBtn) {
    mcpCopyBtn.addEventListener('click', async () => {
      if (!activeMcpData) return;
      const serverName = activeMcpData.kind === 'hub'
        ? 'sentinel-fleet'
        : `sentinel-${activeMcpData.host}`;
      const fullJson = JSON.stringify({
        mcpServers: {
          [serverName]: {
            httpUrl: activeMcpData.mcp_url,
            headers: { Authorization: `Bearer ${activeMcpData.token || ''}` },
          },
        },
      }, null, 2);
      try {
        await navigator.clipboard.writeText(fullJson);
        mcpCopyBtn.textContent = 'Copied!';
        window.setTimeout(() => { mcpCopyBtn.textContent = 'Copy JSON'; }, 1600);
      } catch (_e) {
        mcpRevealToken = true;
        renderMcpSnippet();
      }
    });
  }
  if (hubSettingsBtn) {
    hubSettingsBtn.addEventListener('click', () => {
      if (controlMeta && controlMeta.hub_ssh) {
        void loadHostSettings(controlMeta.hub_ssh, 'hub', hubSettingsBtn);
      }
    });
  }

  function populateHostSelect() {
    if (!ctrlHostSelect || !controlMeta || !Array.isArray(controlMeta.hosts)) return;
    const prev = ctrlHostSelect.value;
    const frag = document.createDocumentFragment();
    for (const h of controlMeta.hosts) {
      const opt = document.createElement('option');
      opt.value = h;
      opt.textContent = h;
      frag.appendChild(opt);
    }
    ctrlHostSelect.replaceChildren(frag);
    if (prev && controlMeta.hosts.includes(prev)) ctrlHostSelect.value = prev;
  }

  function makePlayIcon(size) {
    const s = String(size || 13);
    const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('width', s);
    svg.setAttribute('height', s);
    svg.setAttribute('fill', 'currentColor');
    svg.setAttribute('aria-hidden', 'true');
    const poly = document.createElementNS('http://www.w3.org/2000/svg', 'polygon');
    poly.setAttribute('points', '6,4 20,12 6,20');
    svg.appendChild(poly);
    return svg;
  }

  function makeRestartIcon(size) {
    const s = String(size || 13);
    const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('width', s);
    svg.setAttribute('height', s);
    svg.setAttribute('fill', 'none');
    svg.setAttribute('stroke', 'currentColor');
    svg.setAttribute('stroke-width', '2.2');
    svg.setAttribute('stroke-linecap', 'round');
    svg.setAttribute('stroke-linejoin', 'round');
    svg.setAttribute('aria-hidden', 'true');
    const p1 = document.createElementNS('http://www.w3.org/2000/svg', 'path');
    p1.setAttribute('d', 'M21 12a9 9 0 1 1-2.64-6.36');
    const p2 = document.createElementNS('http://www.w3.org/2000/svg', 'polyline');
    p2.setAttribute('points', '21 3 21 9 15 9');
    svg.append(p1, p2);
    return svg;
  }

  function makeStopIcon(size) {
    const s = String(size || 12);
    const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('width', s);
    svg.setAttribute('height', s);
    svg.setAttribute('fill', 'currentColor');
    svg.setAttribute('aria-hidden', 'true');
    const rect = document.createElementNS('http://www.w3.org/2000/svg', 'rect');
    rect.setAttribute('x', '5');
    rect.setAttribute('y', '5');
    rect.setAttribute('width', '14');
    rect.setAttribute('height', '14');
    rect.setAttribute('rx', '2');
    svg.appendChild(rect);
    return svg;
  }

  function makeTrashIcon(size = 13) {
    const ns = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(ns, 'svg');
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('width', String(size));
    svg.setAttribute('height', String(size));
    svg.setAttribute('fill', 'none');
    svg.setAttribute('stroke', 'currentColor');
    svg.setAttribute('stroke-width', '2');
    svg.setAttribute('stroke-linecap', 'round');
    svg.setAttribute('stroke-linejoin', 'round');
    svg.setAttribute('aria-hidden', 'true');
    const p1 = document.createElementNS(ns, 'polyline');
    p1.setAttribute('points', '3 6 5 6 21 6');
    const p2 = document.createElementNS(ns, 'path');
    p2.setAttribute('d', 'M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6');
    const p3 = document.createElementNS(ns, 'path');
    p3.setAttribute('d', 'M10 11v6M14 11v6M9 6V4a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2');
    svg.append(p1, p2, p3);
    return svg;
  }

  async function removeFleetNode(hostname, btn) {
    if (!controlMeta || !hostname) return;
    if (!window.confirm(`Remove "${hostname}" and its history from the Fleet Hub?\n\nNote: if the agent is still running on that host, stop it first or it will reappear on the next heartbeat.`)) {
      return;
    }
    if (btn) btn.disabled = true;
    try {
      const resp = await fetch(`/api/v1/nodes/${encodeURIComponent(hostname)}`, {
        method: 'DELETE',
        headers: { 'X-Fleet-Control-Token': controlMeta.csrf_token },
      });
      if (!resp.ok) {
        let msg = `Failed to remove ${hostname} (HTTP ${resp.status})`;
        try {
          const err = await resp.json();
          if (err && err.error) msg = err.error;
        } catch (_e) {}
        showError(msg);
        if (btn) btn.disabled = false;
        return;
      }
      const tr = btn ? btn.closest('tr') : null;
      if (tr) tr.remove();
      applyFilter(false);
      await refreshNodes(false);
      void fetchHistory();
    } catch (_e) {
      showError(`Network error removing ${hostname}`);
      if (btn) btn.disabled = false;
    }
  }

  function makeScanIcon(size = 13) {
    const ns = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(ns, 'svg');
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('width', String(size));
    svg.setAttribute('height', String(size));
    svg.setAttribute('fill', 'none');
    svg.setAttribute('stroke', 'currentColor');
    svg.setAttribute('stroke-width', '2');
    svg.setAttribute('stroke-linecap', 'round');
    svg.setAttribute('stroke-linejoin', 'round');
    svg.setAttribute('aria-hidden', 'true');
    const c = document.createElementNS(ns, 'circle');
    c.setAttribute('cx', '11');
    c.setAttribute('cy', '11');
    c.setAttribute('r', '7');
    const l = document.createElementNS(ns, 'line');
    l.setAttribute('x1', '21');
    l.setAttribute('y1', '21');
    l.setAttribute('x2', '16.65');
    l.setAttribute('y2', '16.65');
    svg.append(c, l);
    return svg;
  }

  function buildRowActionCell(hostname, isOnline) {
    const td = document.createElement('td');
    td.className = 'ctrl-col';
    td.hidden = !controlMeta;
    const alias = matchSshAlias(hostname);
    const grp = document.createElement('div');
    grp.className = 'row-ctrl-group';
    if (alias) {
      const specs = [
        ['start', isOnline ? 'Already running' : `Start ${alias}`, 'row-ctrl-btn row-ctrl-icon', makePlayIcon(12), Boolean(isOnline)],
        ['restart', `Restart ${alias}`, 'row-ctrl-btn row-ctrl-icon', makeRestartIcon(13), false],
        ['rescan', `Rescan CVEs & EOL on ${alias}`, 'row-ctrl-btn row-ctrl-icon', makeScanIcon(13), false],
        ['stop', !isOnline ? 'Already stopped/stale' : `Stop ${alias}`, 'row-ctrl-btn row-ctrl-icon row-ctrl-danger', makeStopIcon(11), !isOnline],
      ];
      for (const [act, tip, cls, iconEl, stateDisabled] of specs) {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = cls;
        btn.title = tip;
        btn.setAttribute('aria-label', tip);
        btn.dataset.stateDisabled = stateDisabled ? '1' : '0';
        btn.disabled = controlBusy || stateDisabled;
        btn.appendChild(iconEl);
        btn.addEventListener('click', () => { void runFleetAction(act, alias); });
        grp.appendChild(btn);
      }
      const gearBtn = document.createElement('button');
      gearBtn.type = 'button';
      gearBtn.className = 'row-ctrl-btn row-ctrl-icon';
      gearBtn.title = `Settings & MCP config for ${alias}`;
      gearBtn.setAttribute('aria-label', `Settings for ${alias}`);
      gearBtn.appendChild(makeGearIcon(13));
      gearBtn.addEventListener('click', () => { void loadHostSettings(alias, 'agent', gearBtn); });
      grp.appendChild(gearBtn);
    }
    const rmBtn = document.createElement('button');
    rmBtn.type = 'button';
    rmBtn.className = 'row-ctrl-btn row-ctrl-icon row-ctrl-danger';
    rmBtn.title = `Remove ${hostname} from Fleet Hub`;
    rmBtn.setAttribute('aria-label', `Remove ${hostname} from Fleet Hub`);
    rmBtn.disabled = controlBusy;
    rmBtn.appendChild(makeTrashIcon(13));
    rmBtn.addEventListener('click', () => { void removeFleetNode(hostname, rmBtn); });
    grp.appendChild(rmBtn);

    td.appendChild(grp);
    return td;
  }

  const recentlyUpgraded = new Map();

  function buildVersionCell(host, ver) {
    const tdVer = document.createElement('td');
    tdVer.className = 'muted-cell ver-cell';
    const wrap = document.createElement('span');
    wrap.className = 'ver-wrap';
    const hostKey = String(host || '').toLowerCase();
    const pendingUp = recentlyUpgraded.get(hostKey);
    let displayVer = ver || '-';
    if (pendingUp) {
      if (!isOlderVersion(ver, pendingUp.version) || Date.now() > pendingUp.until) {
        recentlyUpgraded.delete(hostKey);
      } else {
        displayVer = pendingUp.version;
      }
    }
    const codeVer = document.createElement('code');
    codeVer.textContent = displayVer;
    wrap.appendChild(codeVer);
    const alias = controlMeta ? matchSshAlias(host) : null;
    if (alias && HUB_VERSION && isOlderVersion(displayVer, HUB_VERSION)) {
      const upBtn = document.createElement('button');
      upBtn.type = 'button';
      upBtn.className = 'ver-upgrade-btn';
      upBtn.title = `Update ${host} from ${displayVer} to ${HUB_VERSION}`;
      upBtn.setAttribute('aria-label', `Update ${host} to ${HUB_VERSION}`);
      upBtn.disabled = controlBusy;
      upBtn.appendChild(makeUpgradeIcon(12));
      upBtn.addEventListener('click', async () => {
        if (!window.confirm(`Upgrade ${host} from v${displayVer} to v${HUB_VERSION}?`)) return;
        upBtn.disabled = true;
        const sp = document.createElement('span');
        sp.className = 'spinner';
        sp.setAttribute('aria-hidden', 'true');
        upBtn.replaceChildren(sp);
        const ok = await runFleetAction('upgrade', alias);
        if (ok) {
          recentlyUpgraded.set(hostKey, { version: HUB_VERSION, until: Date.now() + 90000 });
          codeVer.textContent = HUB_VERSION;
          upBtn.remove();
        } else {
          upBtn.replaceChildren(makeUpgradeIcon(12));
          upBtn.disabled = false;
        }
      });
      wrap.appendChild(upBtn);
    }
    tdVer.appendChild(wrap);
    return tdVer;
  }

  function hydrateExistingRows() {
    if (!controlMeta) return;
    if (ctrlColHeader) ctrlColHeader.hidden = false;
    if (emptyRow && emptyRow.firstElementChild) {
      emptyRow.firstElementChild.setAttribute('colspan', '12');
    }
    for (const tr of dataRows()) {
      const host = tr.dataset.hostname || '';
      const isOnline = tr.dataset.status === '1';
      const ver = tr.dataset.version || '';
      const hostInner = tr.querySelector('.host-cell-inner');
      if (hostInner && isHubHost(host)) {
        tr.classList.add('is-hub-row');
        if (!hostInner.querySelector('.hub-star-btn')) {
          hostInner.appendChild(makeHubBadge(controlMeta.hub_ssh));
        }
      }
      const existingVer = tr.querySelector('td.ver-cell');
      if (existingVer) {
        existingVer.replaceWith(buildVersionCell(host, ver));
      }
      const existing = tr.querySelector('td.ctrl-col');
      const replacement = buildRowActionCell(host, isOnline);
      if (existing) {
        existing.replaceWith(replacement);
      } else {
        tr.appendChild(replacement);
      }
    }
  }

  async function initLocalControls() {
    try {
      const resp = await fetch('/local/control/meta', { cache: 'no-store' });
      if (!resp.ok) return;
      const meta = await resp.json();
      if (!meta || !meta.enabled || !meta.csrf_token) return;
      controlMeta = meta;
      populateHostSelect();
      if (ctrlPanel) ctrlPanel.hidden = false;
      if (rescanAllBtn) rescanAllBtn.hidden = false;
      if (hubRescanBtn) hubRescanBtn.hidden = false;
      hydrateExistingRows();
    } catch (_e) {}
  }

  if (rescanAllBtn) {
    rescanAllBtn.addEventListener('click', () => {
      void runFleetAction('rescan', '');
    });
  }
  if (hubRescanBtn) {
    hubRescanBtn.addEventListener('click', () => {
      void runFleetAction('hub-rescan', '');
    });
  }

  for (const btn of document.querySelectorAll('[data-ctrl-action]')) {
    btn.addEventListener('click', () => {
      const act = btn.dataset.ctrlAction || '';
      const scope = btn.dataset.ctrlScope || 'global';
      if (scope === 'selected') {
        const target = ctrlHostSelect ? ctrlHostSelect.value : '';
        if (target) void runFleetAction(act, target);
      } else if (scope === 'onboard') {
        const target = ctrlOnboardInput ? ctrlOnboardInput.value.trim() : '';
        void runFleetAction('onboard', target);
      } else {
        void runFleetAction(act, '');
      }
    });
  }

  if (ctrlOnboardInput) {
    ctrlOnboardInput.addEventListener('input', () => {
      if (ctrlOnboardInput.value.trim()) {
        ctrlOnboardInput.removeAttribute('aria-invalid');
        const errEl = document.getElementById('ctrl-onboard-error');
        if (errEl) { errEl.textContent = ''; errEl.hidden = true; }
      }
    });
  }

  function renderNodeRow(n) {
    const tr = document.createElement('tr');
    const isOnline = n.status === 'online';
    const host = n.hostname || '-';
    const tagsStr = Array.isArray(n.tags) && n.tags.length > 0 ? n.tags.join(', ') : '-';
    const cpuNum = Number(n.cpu_usage_percent || 0);
    const ramNum = Number(n.ram_usage_percent || 0);
    const diskNum = Number(n.disk_max_used_percent || 0);
    const crit = Number(n.critical_cves || 0);
    const high = Number(n.high_cves || 0);
    const kev = Number(n.kev_cves || 0);
    const eol = Number(n.eol_issues || 0);
    const dbf = Number(n.databases_unhealthy || 0);
    const epf = Number(n.endpoints_unhealthy || 0);

    tr.dataset.status = isOnline ? '1' : '0';
    tr.dataset.hostname = host;
    tr.dataset.tags = tagsStr;
    tr.dataset.cpu = String(cpuNum);
    tr.dataset.ram = String(ramNum);
    tr.dataset.disk = String(diskNum);
    tr.dataset.uptime = String(Number(n.uptime_secs || 0));
    tr.dataset.cve = String(kev * 1000000 + crit * 1000 + high);
    tr.dataset.eol = String(eol);
    tr.dataset.checks = String(dbf + epf);
    tr.dataset.version = n.sentinel_version || '';

    const tdStatus = document.createElement('td');
    tdStatus.className = 'status-col';
    const dot = document.createElement('span');
    dot.className = isOnline ? 'status-dot-only status-online' : 'status-dot-only status-stale';
    dot.title = isOnline ? 'Online' : 'Stale / Offline';
    dot.setAttribute('aria-label', isOnline ? 'Online' : 'Stale');
    dot.setAttribute('role', 'img');
    tdStatus.appendChild(dot);
    tr.appendChild(tdStatus);

    const tdHost = document.createElement('td');
    tdHost.className = 'host-cell';
    const hostInner = document.createElement('div');
    hostInner.className = 'host-cell-inner';
    const link = document.createElement('a');
    link.className = 'host-link';
    link.href = `/report/node/${encodeURIComponent(host)}`;
    const codeHost = document.createElement('code');
    codeHost.textContent = host;
    link.appendChild(codeHost);
    hostInner.appendChild(link);
    if (isHubHost(host) && controlMeta && controlMeta.hub_ssh) {
      tr.classList.add('is-hub-row');
      hostInner.appendChild(makeHubBadge(controlMeta.hub_ssh));
    }
    const lastScanTs = Number(n.last_security_scan_at || 0);
    const scanIntH = Math.max(1, Number(n.scan_interval_hours || 6));
    const nowSec = Math.floor(Date.now() / 1000);
    const scanAgeSec = lastScanTs > 0 ? Math.max(0, nowSec - lastScanTs) : 0;
    const isScanOverdue = lastScanTs > 0 && scanAgeSec > (scanIntH * 3600 + 3600);
    if (isScanOverdue && !String(n.scan_error || '').trim()) {
      const hrs = Math.floor(scanAgeSec / 3600);
      const mins = Math.floor((scanAgeSec % 3600) / 60);
      const ageLabel = hrs >= 24 ? `${Math.floor(hrs / 24)}d ${hrs % 24}h` : (mins > 0 ? `${hrs}h ${mins}m` : `${hrs}h`);
      const delayChip = makeChip('chip-warn', 'Scan delayed');
      delayChip.title = `Security scan is overdue: last completed ${ageLabel} ago (expected every ${scanIntH}h)`;
      hostInner.appendChild(delayChip);
    }
    tdHost.appendChild(hostInner);
    tr.appendChild(tdHost);

    const tdTags = document.createElement('td');
    tdTags.className = 'muted-cell';
    tdTags.textContent = tagsStr;
    tr.appendChild(tdTags);

    const tdCpu = document.createElement('td');
    tdCpu.className = 'num-col';
    tdCpu.textContent = `${cpuNum.toFixed(1)}%`;
    tr.appendChild(tdCpu);

    const tdRam = document.createElement('td');
    tdRam.className = 'num-col';
    tdRam.textContent = n.ram_pair || `${ramNum.toFixed(1)}%`;
    tr.appendChild(tdRam);

    const tdDisk = document.createElement('td');
    tdDisk.className = 'num-col';
    tdDisk.textContent = `${diskNum.toFixed(1)}%`;
    tr.appendChild(tdDisk);

    const tdUptime = document.createElement('td');
    tdUptime.className = 'muted-cell';
    tdUptime.textContent = n.uptime || '-';
    tr.appendChild(tdUptime);

    const scanDone = n.security_scan_completed !== false;
    const scanErr = String(n.scan_error || '').trim();
    const scanSrc = String(n.scan_source || '').trim();
    const isScanning = !scanDone && !scanErr && crit === 0 && high === 0 && kev === 0 && eol === 0;

    const tdCves = document.createElement('td');
    if (scanErr && crit === 0 && high === 0 && kev === 0) {
      const chip = makeChip('chip-warn', 'Feed Error');
      chip.title = scanErr;
      tdCves.appendChild(chip);
    } else if (isScanning) {
      tdCves.appendChild(makeChip('chip-scan', 'Scanning...'));
    } else {
      const grid = document.createElement('span');
      grid.className = 'cve-grid';
      if (scanErr) {
        grid.title = `Partial scan warning: ${scanErr}`;
      } else if (scanSrc === 'hub') {
        grid.title = 'Scanned by Fleet Hub on behalf of offline node';
      }
      grid.appendChild(
        crit > 0
          ? makeSlot(makeChip('chip-crit', `C:${crit}`))
          : makeSlot('C:0', 'cve-zero')
      );
      grid.appendChild(makeSlot(`H:${high}`, high === 0 ? 'cve-zero' : ''));
      if (kev > 0) {
        grid.appendChild(makeSlot(makeChip('chip-kev', `KEV ${kev}`)));
      } else if (scanErr) {
        const warnChip = makeChip('chip-warn', 'Err');
        warnChip.title = scanErr;
        grid.appendChild(makeSlot(warnChip));
      } else {
        grid.appendChild(makeSlot('', 'cve-zero'));
      }
      tdCves.appendChild(grid);
    }
    tr.appendChild(tdCves);

    const tdEol = document.createElement('td');
    if (scanErr && eol === 0) {
      tdEol.className = 'muted-cell';
      tdEol.title = scanErr;
      tdEol.textContent = '-';
    } else if (isScanning) {
      tdEol.className = 'muted-cell';
      tdEol.textContent = '…';
    } else if (eol > 0) {
      tdEol.appendChild(makeChip('chip-warn', String(eol)));
    } else {
      tdEol.className = 'muted-cell';
      tdEol.textContent = '0';
    }
    tr.appendChild(tdEol);

    const tdChecks = document.createElement('td');
    const dbt = Number(n.databases_total || 0);
    const ept = Number(n.endpoints_total || 0);
    const checksTip = `Databases failed: ${dbf} (of ${dbt} configured)\nEndpoints failed: ${epf} (of ${ept} configured)`;
    tdChecks.title = checksTip;
    if (dbf > 0 || epf > 0) {
      tdChecks.appendChild(makeChip('chip-crit', `${dbf}/${epf}`));
    } else {
      tdChecks.className = 'muted-cell';
      tdChecks.textContent = '0/0';
    }
    tr.appendChild(tdChecks);

    tr.appendChild(buildVersionCell(host, n.sentinel_version || ''));

    tr.appendChild(buildRowActionCell(host, isOnline));

    return tr;
  }

  const alertsBtn = document.getElementById('fleet-alerts-btn');
  const alertsBadge = document.getElementById('fleet-alerts-badge');
  const alertsPanel = document.getElementById('fleet-alerts-panel');
  const alertsMarkReadBtn = document.getElementById('fleet-alerts-mark-read');
  const alertsEventsList = document.getElementById('fleet-alerts-events');
  const alertsActiveList = document.getElementById('fleet-alerts-active');
  const toastRegion = document.getElementById('fleet-toast-region');
  const alertLive = document.getElementById('fleet-alert-live');
  const BASE_TITLE = document.title;
  const ACK_KEY = 'sentinel_fleet_ack_event_id';
  const ACK_ACTIVE_KEY = 'sentinel_fleet_ack_active_keys';

  let latestEventId = 0;
  let lastToastedEventId = null;
  let currentUrgentKeys = [];
  let ackEventId = 0;
  let ackActiveKeys = new Set();
  try {
    ackEventId = Number(window.localStorage.getItem(ACK_KEY) || '0') || 0;
    const rawAckActive = JSON.parse(window.localStorage.getItem(ACK_ACTIVE_KEY) || '[]');
    if (Array.isArray(rawAckActive)) {
      ackActiveKeys = new Set(rawAckActive.filter((k) => typeof k === 'string'));
    }
  } catch (_e) {
    ackEventId = 0;
  }

  function announceAlert(text) {
    if (typeof document.ariaNotify === 'function') {
      try {
        document.ariaNotify(text);
        return;
      } catch (_e) {}
    }
    if (alertLive) {
      alertLive.textContent = '';
      window.setTimeout(() => { alertLive.textContent = text; }, 30);
    }
  }

  function sevChipClass(sev, cat) {
    if (cat === 'kev') return 'chip-kev';
    if (sev === 'critical') return 'chip-crit';
    if (sev === 'high' || sev === 'warning') return 'chip-warn';
    return 'chip-ok';
  }

  function showActionToast(variant, title, summary, spinning) {
    if (!toastRegion) return null;
    const toast = document.createElement('div');
    toast.className = `toast-card toast-${variant || 'info'}`;
    toast.setAttribute('role', 'status');

    const head = document.createElement('div');
    head.className = 'toast-head';
    if (spinning) {
      const sp = document.createElement('span');
      sp.className = 'spinner';
      sp.setAttribute('aria-hidden', 'true');
      head.appendChild(sp);
    }
    const titleEl = document.createElement('strong');
    titleEl.textContent = title || 'Fleet Action';
    head.appendChild(titleEl);

    const closeBtn = document.createElement('button');
    closeBtn.type = 'button';
    closeBtn.className = 'toast-close';
    closeBtn.setAttribute('aria-label', 'Close notification');
    closeBtn.textContent = '×';
    head.appendChild(closeBtn);
    toast.appendChild(head);

    const body = document.createElement('div');
    body.className = 'toast-body';
    body.textContent = summary || '';
    toast.appendChild(body);

    toastRegion.appendChild(toast);
    while (toastRegion.children.length > 4) {
      toastRegion.firstElementChild.remove();
    }
    closeBtn.addEventListener('click', () => toast.remove());
    return toast;
  }

  function updateActionToast(toast, variant, title, summary, fullOutput) {
    if (!toast || !document.contains(toast)) {
      toast = showActionToast(variant, title, summary, false);
      if (!toast) return;
    }
    toast.className = `toast-card toast-${variant || 'info'}`;
    const head = toast.querySelector('.toast-head');
    if (head) {
      const sp = head.querySelector('.spinner');
      if (sp) sp.remove();
      const titleEl = head.querySelector('strong');
      if (titleEl) titleEl.textContent = title;
    }
    const body = toast.querySelector('.toast-body');
    if (body) body.textContent = summary || '';
    const existingDetails = toast.querySelector('details');
    if (existingDetails) existingDetails.remove();
    if (fullOutput && fullOutput.includes('\n')) {
      const det = document.createElement('details');
      det.className = 'toast-details';
      const sum = document.createElement('summary');
      sum.textContent = 'Details';
      const pre = document.createElement('pre');
      pre.textContent = fullOutput;
      det.append(sum, pre);
      toast.appendChild(det);
    }
    announceAlert(`${title}. ${summary}`);
  }

  function showToast(ev) {
    if (!toastRegion) return;
    const toast = document.createElement('div');
    toast.className = 'toast-card';
    toast.setAttribute('role', 'status');

    const head = document.createElement('div');
    head.className = 'toast-head';
    head.appendChild(makeChip(sevChipClass(ev.severity, ev.category), (ev.category || ev.severity || 'ALERT').toUpperCase()));
    const titleEl = document.createElement('strong');
    titleEl.textContent = ev.title || 'New Fleet Alert';
    head.appendChild(titleEl);

    const closeBtn = document.createElement('button');
    closeBtn.type = 'button';
    closeBtn.className = 'toast-close';
    closeBtn.setAttribute('aria-label', 'Close notification');
    closeBtn.textContent = '×';
    head.appendChild(closeBtn);
    toast.appendChild(head);

    const body = document.createElement('div');
    body.className = 'toast-body';
    body.textContent = ev.summary || '';
    toast.appendChild(body);

    if (ev.hostname) {
      const link = document.createElement('a');
      link.className = 'toast-link';
      link.href = `/report/node/${encodeURIComponent(ev.hostname)}`;
      link.textContent = `Inspect ${ev.hostname} ->`;
      toast.appendChild(link);
    }

    toastRegion.appendChild(toast);
    // Keep at most 4 stacked in-flow notifications; dismiss manually via Close button or Escape.
    while (toastRegion.children.length > 4) {
      toastRegion.firstElementChild.remove();
    }
    closeBtn.addEventListener('click', () => toast.remove());
    announceAlert(`${ev.title}: ${ev.summary}. Press Escape or use Close to dismiss.`);
  }

  function renderAlertRow(item, isUnread) {
    const li = document.createElement('li');
    li.className = isUnread ? 'alert-item alert-unread' : 'alert-item';

    const top = document.createElement('div');
    top.className = 'alert-item-top';
    top.appendChild(makeChip(sevChipClass(item.severity, item.category), (item.category || item.severity || 'alert').toUpperCase()));
    const link = document.createElement('a');
    link.className = 'host-link';
    link.href = `/report/node/${encodeURIComponent(item.hostname || '')}`;
    const title = document.createElement('strong');
    title.textContent = item.title || '';
    link.appendChild(title);
    top.appendChild(link);
    li.appendChild(top);

    if (item.summary) {
      const sum = document.createElement('div');
      sum.className = 'alert-item-sum';
      sum.textContent = item.summary;
      li.appendChild(sum);
    }
    if (item.created_at) {
      const ts = document.createElement('div');
      ts.className = 'alert-item-ts';
      const d = new Date(item.created_at);
      ts.textContent = Number.isNaN(d.getTime()) ? item.created_at : d.toLocaleString();
      ts.title = item.created_at;
      li.appendChild(ts);
    }
    return li;
  }

  function renderAlerts(alertData) {
    const events = Array.isArray(alertData.events) ? alertData.events : [];
    const activeIssues = Array.isArray(alertData.active_issues) ? alertData.active_issues : [];
    latestEventId = Number(alertData.latest_event_id || 0);

    const unreadEvents = events.filter((e) => Number(e.id || 0) > ackEventId);
    const urgentActive = activeIssues.filter((i) => Boolean(i.urgent));
    currentUrgentKeys = urgentActive.map((i) => String(i.key || i.title || ''));
    const unreadUrgent = urgentActive.filter((i) => !ackActiveKeys.has(String(i.key || i.title || '')));
    const badgeCount = unreadEvents.length + unreadUrgent.length;

    const alertsSr = document.getElementById('fleet-alerts-sr');
    if (alertsBadge && alertsBtn) {
      if (badgeCount > 0) {
        alertsBadge.textContent = badgeCount > 99 ? '99+' : String(badgeCount);
        alertsBadge.hidden = false;
        if (alertsSr) alertsSr.textContent = ` (${badgeCount} unread)`;
        document.title = `(${badgeCount}) ${BASE_TITLE}`;
      } else {
        alertsBadge.hidden = true;
        alertsBadge.textContent = '0';
        if (alertsSr) alertsSr.textContent = ' (no unread)';
        document.title = BASE_TITLE;
      }
    }

    if (alertsEventsList) {
      const frag = document.createDocumentFragment();
      if (events.length === 0) {
        const empty = document.createElement('li');
        empty.className = 'alert-empty';
        empty.textContent = 'No new CVE, KEV, EOL, or outage events recorded yet.';
        frag.appendChild(empty);
      } else {
        for (const ev of events.slice(0, 25)) {
          frag.appendChild(renderAlertRow(ev, Number(ev.id || 0) > ackEventId));
        }
      }
      alertsEventsList.replaceChildren(frag);
    }

    if (alertsActiveList) {
      const frag = document.createDocumentFragment();
      if (activeIssues.length === 0) {
        const empty = document.createElement('li');
        empty.className = 'alert-empty';
        empty.textContent = 'No stale servers, failed checks, or active CISA KEVs.';
        frag.appendChild(empty);
      } else {
        const sortedIssues = activeIssues.slice().sort((a, b) => Number(Boolean(b.urgent)) - Number(Boolean(a.urgent)));
        for (const issue of sortedIssues) {
          const isUnreadUrgent = Boolean(issue.urgent) && !ackActiveKeys.has(String(issue.key || issue.title || ''));
          frag.appendChild(renderAlertRow(issue, isUnreadUrgent));
        }
      }
      alertsActiveList.replaceChildren(frag);
    }

    if (lastToastedEventId === null) {
      lastToastedEventId = latestEventId;
    } else if (latestEventId > lastToastedEventId) {
      const fresh = events
        .filter((e) => Number(e.id || 0) > lastToastedEventId)
        .reverse();
      lastToastedEventId = latestEventId;
      for (const ev of fresh.slice(0, 3)) {
        showToast(ev);
      }
    }
  }

  async function fetchAlerts() {
    try {
      const resp = await fetch('/api/v1/alerts', { cache: 'no-store' });
      if (!resp.ok) return;
      const data = await resp.json();
      renderAlerts(data);
    } catch (_err) {}
  }

  if (alertsBtn && alertsPanel) {
    alertsBtn.hidden = false;
    alertsBtn.addEventListener('click', () => {
      const opening = alertsPanel.hidden;
      alertsPanel.hidden = !opening;
      alertsBtn.setAttribute('aria-expanded', String(opening));
    });
    document.addEventListener('click', (ev) => {
      if (!alertsPanel.hidden && !alertsPanel.contains(ev.target) && !alertsBtn.contains(ev.target)) {
        alertsPanel.hidden = true;
        alertsBtn.setAttribute('aria-expanded', 'false');
      }
    });
    document.addEventListener('keydown', (ev) => {
      if (ev.key === 'Escape') {
        if (!alertsPanel.hidden) {
          alertsPanel.hidden = true;
          alertsBtn.setAttribute('aria-expanded', 'false');
          alertsBtn.focus();
        }
        if (toastRegion) {
          for (const t of Array.from(toastRegion.querySelectorAll('.toast-card'))) {
            if (typeof t.hidePopover === 'function') {
              try { t.hidePopover(); } catch (_e) {}
            }
            t.remove();
          }
        }
      }
    });
    alertsPanel.addEventListener('focusout', (ev) => {
      const next = ev.relatedTarget;
      if (!alertsPanel.hidden && next && !alertsPanel.contains(next) && next !== alertsBtn) {
        alertsPanel.hidden = true;
        alertsBtn.setAttribute('aria-expanded', 'false');
      }
    });
  }

  if (alertsMarkReadBtn) {
    alertsMarkReadBtn.addEventListener('click', () => {
      ackEventId = Math.max(ackEventId, latestEventId);
      for (const k of currentUrgentKeys) {
        if (k) ackActiveKeys.add(k);
      }
      try {
        window.localStorage.setItem(ACK_KEY, String(ackEventId));
        window.localStorage.setItem(ACK_ACTIVE_KEY, JSON.stringify(Array.from(ackActiveKeys).slice(-64)));
      } catch (_e) {}
      void fetchAlerts();
    });
  }

  function scheduleNext() {
    if (pollTimer) clearTimeout(pollTimer);
    if (!autoEnabled || document.hidden || tableSkipped) return;
    pollTimer = setTimeout(() => { void refreshNodes(false); }, REFRESH_MS);
  }

  async function refreshNodes(_manual) {
    if (inFlight) return;
    inFlight = true;
    setLoading(true);
    try {
      const fetchOpts = { cache: 'no-store' };
      if (typeof AbortSignal !== 'undefined' && typeof AbortSignal.timeout === 'function') {
        fetchOpts.signal = AbortSignal.timeout(10000);
      }
      const [resp] = await Promise.all([
        fetch('/api/v1/nodes', fetchOpts),
        fetchAlerts(),
        fetchHistory(),
      ]);
      if (!resp.ok) {
        let detail = `HTTP ${resp.status}`;
        try {
          const errBody = await resp.json();
          if (errBody && errBody.error) detail = errBody.error;
        } catch (_e) {}
        throw new Error(detail);
      }
      const data = await resp.json();
      const nodes = Array.isArray(data.nodes) ? data.nodes : [];

      clearError();

      const online = nodes.filter((n) => n.status === 'online').length;
      const totalCrit = nodes.reduce((acc, n) => acc + Number(n.critical_cves || 0), 0);
      const totalKev = nodes.reduce((acc, n) => acc + Number(n.kev_cves || 0), 0);
      const totalEol = nodes.reduce((acc, n) => acc + Number(n.eol_issues || 0), 0);

      const genEl = document.getElementById('fleet-generated-at');
      if (genEl && data.generated_at) {
        genEl.setAttribute('data-iso', data.generated_at);
        const d = new Date(data.generated_at);
        genEl.textContent = Number.isNaN(d.getTime()) ? data.generated_at : d.toLocaleTimeString();
      }
      const hdrOnline = document.getElementById('header-online');
      if (hdrOnline) hdrOnline.textContent = `${online}/${nodes.length} online`;
      const kpiNodes = document.getElementById('kpi-nodes');
      if (kpiNodes) kpiNodes.textContent = `${online} / ${nodes.length}`;
      const kpiCrit = document.getElementById('kpi-critical');
      if (kpiCrit) kpiCrit.textContent = String(totalCrit);
      const kpiKev = document.getElementById('kpi-kev');
      if (kpiKev) kpiKev.textContent = String(totalKev);
      const kpiEol = document.getElementById('kpi-eol');
      if (kpiEol) kpiEol.textContent = String(totalEol);

      // Preserve keyboard focus inside table across 30s auto-refresh.
      let savedFocus = null;
      const activeEl = document.activeElement;
      if (activeEl && tbody.contains(activeEl)) {
        const row = activeEl.closest('tr[data-hostname]');
        if (row) {
          savedFocus = {
            host: row.dataset.hostname || '',
            ariaLabel: activeEl.getAttribute('aria-label') || '',
            isHostLink: activeEl.classList.contains('host-link'),
            isHubPill: activeEl.classList.contains('hub-pill'),
          };
        }
      }

      const frag = document.createDocumentFragment();
      for (const n of nodes) {
        frag.appendChild(renderNodeRow(n));
      }
      if (emptyRow) frag.appendChild(emptyRow);
      tbody.replaceChildren(frag);
      syncChartScopeOptions();
      applySort();
      applyFilter(Boolean(_manual), Boolean(_manual));

      if (savedFocus && savedFocus.host) {
        const targetRow = dataRows().find((r) => r.dataset.hostname === savedFocus.host);
        if (targetRow) {
          let toFocus = null;
          if (savedFocus.isHostLink) toFocus = targetRow.querySelector('a.host-link');
          else if (savedFocus.isHubPill) toFocus = targetRow.querySelector('button.hub-pill');
          else if (savedFocus.ariaLabel) {
            toFocus = Array.from(targetRow.querySelectorAll('button')).find(
              (b) => b.getAttribute('aria-label') === savedFocus.ariaLabel && !b.disabled
            );
          }
          if (toFocus) toFocus.focus({ preventScroll: true });
        }
      }
    } catch (err) {
      const ts = new Date().toLocaleTimeString();
      const reason = err && err.name === 'TimeoutError'
        ? 'Request timed out (10s)'
        : (err && err.message ? err.message : 'Network error (tunnel or Hub unreachable)');
      showError(`Refresh failed at ${ts}: ${reason}.`);
    } finally {
      inFlight = false;
      setLoading(false);
      scheduleNext();
    }
  }

  if (refreshBtn) {
    refreshBtn.addEventListener('click', () => { void refreshNodes(true); });
  }
  if (errorRetryBtn) {
    errorRetryBtn.addEventListener('click', () => { void refreshNodes(true); });
  }

  if (toggleBtn) {
    const toggleLbl = toggleBtn.querySelector('.auto-label');
    toggleBtn.addEventListener('click', () => {
      autoEnabled = !autoEnabled;
      toggleBtn.setAttribute('aria-pressed', String(autoEnabled));
      if (toggleLbl) toggleLbl.textContent = autoEnabled ? 'Auto 30s' : 'Paused';
      if (autoEnabled) {
        scheduleNext();
      } else if (pollTimer) {
        clearTimeout(pollTimer);
        pollTimer = null;
      }
    });
  }

  document.addEventListener('visibilitychange', () => {
    if (document.hidden) {
      if (pollTimer) { clearTimeout(pollTimer); pollTimer = null; }
    } else if (autoEnabled && !tableSkipped) {
      void refreshNodes(false);
    }
  });

  if (tableRegion) {
    tableRegion.addEventListener('contentvisibilityautostatechange', (event) => {
      tableSkipped = Boolean(event.skipped);
      if (tableSkipped) {
        if (pollTimer) { clearTimeout(pollTimer); pollTimer = null; }
      } else if (autoEnabled && !document.hidden) {
        scheduleNext();
      }
    });
  }

  void initLocalControls();
  void fetchAlerts();
  void fetchHistory();
  scheduleNext();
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
  for (const btn of document.querySelectorAll('.section-toggle-btn')) {
    btn.addEventListener('click', () => {
      const targetId = btn.getAttribute('aria-controls');
      const body = targetId ? document.getElementById(targetId) : null;
      if (!body) return;
      const expanded = btn.getAttribute('aria-expanded') === 'true';
      body.hidden = expanded;
      btn.setAttribute('aria-expanded', String(!expanded));
      btn.title = expanded ? 'Expand section' : 'Collapse section';
    });
  }
})();
"#;

/// Inline client-side script embedded in per-host Fleet detail reports (`/report/node/{hostname}`),
/// combining single-host historical chart, on-demand Rescan, CVE search/filtering, expandable
/// summaries, and section chevrons (working even on 0-CVE hosts).
pub(super) const NODE_REPORT_SCRIPT: &str = r#"
(() => {
  // 1. Section chevron toggles & expandable CVE summaries (always wired, even on 0-CVE hosts)
  for (const btn of document.querySelectorAll('.section-toggle-btn')) {
    btn.addEventListener('click', () => {
      const targetId = btn.getAttribute('aria-controls');
      const body = targetId ? document.getElementById(targetId) : null;
      if (!body) return;
      const expanded = btn.getAttribute('aria-expanded') === 'true';
      body.hidden = expanded;
      btn.setAttribute('aria-expanded', String(!expanded));
      btn.title = expanded ? 'Expand section' : 'Collapse section';
    });
  }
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

  // 2. CVE search & severity filter buttons
  const input = document.getElementById('cve-search');
  const buttons = Array.from(document.querySelectorAll('.filter-btn'));
  const rows = Array.from(document.querySelectorAll('#cve-table tbody tr[data-sev]'));
  const emptyRow = document.getElementById('cve-empty-row');
  const counter = document.getElementById('cve-visible-count');
  const statusEl = document.getElementById('cve-filter-status');
  if (input && rows.length) {
    let activeSev = 'ALL';
    let statusTimer = null;
    function announceStatus(shown) {
      if (!statusEl) return;
      statusEl.textContent = shown === 0
        ? 'No security findings match the active filter.'
        : `Showing ${shown} of ${rows.length} findings.`;
    }
    function applyFilter(immediateStatus) {
      const q = input.value.trim().toLowerCase();
      let shown = 0;
      for (const row of rows) {
        const sev = row.dataset.sev || '';
        const isKev = row.dataset.kev === '1';
        const isAi = row.dataset.ai === '1';
        const sevOk = activeSev === 'ALL'
          || (activeSev === 'KEV' ? isKev : activeSev === 'AI' ? isAi : sev === activeSev);
        const textOk = !q || row.textContent.toLowerCase().includes(q);
        const visible = sevOk && textOk;
        row.hidden = !visible;
        if (visible) shown++;
      }
      if (emptyRow) emptyRow.hidden = shown !== 0;
      if (counter) counter.textContent = String(shown);
      if (statusTimer) clearTimeout(statusTimer);
      if (immediateStatus) announceStatus(shown);
      else statusTimer = setTimeout(() => announceStatus(shown), 150);
    }
    input.addEventListener('input', () => applyFilter(false));
    for (const btn of buttons) {
      btn.addEventListener('click', () => {
        activeSev = btn.dataset.sev || 'ALL';
        for (const b of buttons) b.setAttribute('aria-pressed', String(b === btn));
        applyFilter(true);
      });
    }
  }

  // 3. Single-host historical SVG line chart
  const nodeHost = (document.body.dataset.hostname || '').trim();
  const chartSvg = document.getElementById('node-history-svg');
  const chartHeadline = document.getElementById('node-chart-headline');
  const chartSub = document.getElementById('node-chart-sub');
  const chartTooltip = document.getElementById('node-chart-tooltip');
  const chartMetricBtns = Array.from(document.querySelectorAll('.chart-metric-btn'));
  const chartRangeBtns = Array.from(document.querySelectorAll('.chart-range-btn'));
  const NODE_METRICS = {
    cpu: { label: 'CPU', unit: '%', color: '#38bdf8', decimals: 1, minMax: 10 },
    ram: { label: 'RAM', unit: '%', color: '#22c55e', decimals: 1, minMax: 10 },
    disk: { label: 'Disk', unit: '%', color: '#f59e0b', decimals: 1, minMax: 10 },
    critical_cves: { label: 'Critical CVEs', unit: '', color: '#ef4444', decimals: 0, minMax: 5 },
    kev_cves: { label: 'CISA KEV', unit: '', color: '#a855f7', decimals: 0, minMax: 5 },
  };
  let curMetric = 'cpu';
  let curHours = 24;
  let nodePoints = [];

  function fmtVal(v, m) {
    return `${Number(v || 0).toFixed(m.decimals)}${m.unit}`;
  }
  function fmtTs(ts, hrs) {
    const d = new Date(Number(ts) * 1000);
    return hrs > 24
      ? d.toLocaleDateString([], { month: 'short', day: 'numeric' }) + ' ' + d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
      : d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  }
  function renderNodeChart() {
    if (!chartSvg) return;
    const m = NODE_METRICS[curMetric] || NODE_METRICS.cpu;
    const ns = 'http://www.w3.org/2000/svg';
    const W = 1000, H = 112, padL = 36, padR = 12, padT = 10, padB = 20;
    const pw = W - padL - padR, ph = H - padT - padB;
    chartSvg.replaceChildren();
    chartSvg.onmousemove = null;
    chartSvg.onmouseleave = null;
    chartSvg.onkeydown = null;
    chartSvg.onfocus = null;
    chartSvg.onblur = null;
    if (!nodePoints.length) {
      if (chartHeadline) chartHeadline.textContent = `${m.label}: -`;
      if (chartSub) chartSub.textContent = 'Collecting history samples...';
      return;
    }
    const vals = nodePoints.map((p) => Number(p[curMetric] || 0));
    const latest = vals[vals.length - 1];
    const minV = Math.min(...vals);
    const maxV = Math.max(...vals);
    const yMax = Math.max(m.minMax, maxV * 1.15);
    const yMin = 0;
    if (chartHeadline) chartHeadline.textContent = `${m.label}: ${fmtVal(latest, m)}`;
    if (chartSub) chartSub.textContent = `min ${fmtVal(minV, m)} · max ${fmtVal(maxV, m)} · ${nodePoints.length} pts`;

    const defs = document.createElementNS(ns, 'defs');
    const grad = document.createElementNS(ns, 'linearGradient');
    grad.id = 'node-chart-grad';
    grad.setAttribute('x1', '0'); grad.setAttribute('y1', '0');
    grad.setAttribute('x2', '0'); grad.setAttribute('y2', '1');
    const s1 = document.createElementNS(ns, 'stop');
    s1.setAttribute('offset', '0%'); s1.setAttribute('stop-color', m.color); s1.setAttribute('stop-opacity', '0.24');
    const s2 = document.createElementNS(ns, 'stop');
    s2.setAttribute('offset', '100%'); s2.setAttribute('stop-color', m.color); s2.setAttribute('stop-opacity', '0.01');
    grad.append(s1, s2);
    defs.appendChild(grad);
    chartSvg.appendChild(defs);

    const xAt = (i) => padL + (nodePoints.length === 1 ? pw / 2 : (i / (nodePoints.length - 1)) * pw);
    const yAt = (v) => padT + ph - ((v - yMin) / (yMax - yMin || 1)) * ph;

    for (let g = 0; g <= 2; g++) {
      const y = padT + (ph * g) / 2;
      const line = document.createElementNS(ns, 'line');
      line.setAttribute('x1', String(padL)); line.setAttribute('x2', String(W - padR));
      line.setAttribute('y1', String(y)); line.setAttribute('y2', String(y));
      line.setAttribute('class', 'chart-grid');
      chartSvg.appendChild(line);
      const lbl = document.createElementNS(ns, 'text');
      lbl.setAttribute('x', String(padL - 5)); lbl.setAttribute('y', String(y + 3));
      lbl.setAttribute('text-anchor', 'end'); lbl.setAttribute('class', 'chart-axis');
      lbl.textContent = fmtVal(yMax * (1 - g / 2), m);
      chartSvg.appendChild(lbl);
    }

    const coords = nodePoints.map((p, i) => [xAt(i), yAt(Number(p[curMetric] || 0))]);
    const pathD = coords.map(([x, y], i) => `${i === 0 ? 'M' : 'L'}${x.toFixed(1)},${y.toFixed(1)}`).join(' ');
    const areaD = `${pathD} L${coords[coords.length - 1][0].toFixed(1)},${(padT + ph).toFixed(1)} L${coords[0][0].toFixed(1)},${(padT + ph).toFixed(1)} Z`;
    const area = document.createElementNS(ns, 'path');
    area.setAttribute('d', areaD); area.setAttribute('fill', 'url(#node-chart-grad)');
    chartSvg.appendChild(area);
    const stroke = document.createElementNS(ns, 'path');
    stroke.setAttribute('d', pathD); stroke.setAttribute('fill', 'none');
    stroke.setAttribute('stroke', m.color); stroke.setAttribute('stroke-width', '2');
    stroke.setAttribute('stroke-linejoin', 'round'); stroke.setAttribute('stroke-linecap', 'round');
    chartSvg.appendChild(stroke);

    const tFirst = document.createElementNS(ns, 'text');
    tFirst.setAttribute('x', String(padL)); tFirst.setAttribute('y', String(H - 4));
    tFirst.setAttribute('class', 'chart-axis');
    tFirst.textContent = fmtTs(nodePoints[0].ts, curHours);
    const tLast = document.createElementNS(ns, 'text');
    tLast.setAttribute('x', String(W - padR)); tLast.setAttribute('y', String(H - 4));
    tLast.setAttribute('text-anchor', 'end'); tLast.setAttribute('class', 'chart-axis');
    tLast.textContent = fmtTs(nodePoints[nodePoints.length - 1].ts, curHours);
    chartSvg.append(tFirst, tLast);

    const hoverLine = document.createElementNS(ns, 'line');
    hoverLine.setAttribute('y1', String(padT)); hoverLine.setAttribute('y2', String(padT + ph));
    hoverLine.setAttribute('class', 'chart-hover-line'); hoverLine.style.display = 'none';
    const dot = document.createElementNS(ns, 'circle');
    dot.setAttribute('r', '3.5'); dot.setAttribute('fill', m.color);
    dot.setAttribute('stroke', 'var(--surface)'); dot.setAttribute('stroke-width', '1.5');
    dot.setAttribute('cx', coords[coords.length - 1][0].toFixed(1));
    dot.setAttribute('cy', coords[coords.length - 1][1].toFixed(1));
    chartSvg.append(hoverLine, dot);

    let focusedIdx = nodePoints.length - 1;
    function inspectAt(idx) {
      const i = Math.max(0, Math.min(nodePoints.length - 1, idx));
      focusedIdx = i;
      const [cx, cy] = coords[i];
      hoverLine.setAttribute('x1', cx.toFixed(1)); hoverLine.setAttribute('x2', cx.toFixed(1));
      hoverLine.style.display = '';
      dot.setAttribute('cx', cx.toFixed(1)); dot.setAttribute('cy', cy.toFixed(1));
      if (chartTooltip) {
        const pt = nodePoints[i];
        chartTooltip.textContent = `${fmtTs(pt.ts, curHours)} · ${m.label}: ${fmtVal(pt[curMetric], m)}`;
        chartTooltip.style.opacity = '1';
      }
    }
    function clearInspect() {
      hoverLine.style.display = 'none';
      dot.setAttribute('cx', coords[coords.length - 1][0].toFixed(1));
      dot.setAttribute('cy', coords[coords.length - 1][1].toFixed(1));
      if (chartTooltip) {
        chartTooltip.textContent = '';
        chartTooltip.style.opacity = '0';
      }
    }
    chartSvg.onmousemove = (ev) => {
      const rect = chartSvg.getBoundingClientRect();
      if (!rect.width) return;
      const frac = Math.max(0, Math.min(1, ((ev.clientX - rect.left) / rect.width * W - padL) / pw));
      inspectAt(Math.round(frac * (nodePoints.length - 1)));
    };
    chartSvg.onmouseleave = clearInspect;
    chartSvg.onfocus = () => inspectAt(focusedIdx);
    chartSvg.onblur = clearInspect;
    chartSvg.onkeydown = (ev) => {
      if (ev.key === 'ArrowLeft') { ev.preventDefault(); inspectAt(focusedIdx - 1); }
      else if (ev.key === 'ArrowRight') { ev.preventDefault(); inspectAt(focusedIdx + 1); }
      else if (ev.key === 'Escape') { clearInspect(); }
    };
  }

  async function fetchNodeHistory() {
    if (!nodeHost || !chartSvg) return;
    try {
      const resp = await fetch(`/api/v1/history?hours=${curHours}&hosts=${encodeURIComponent(nodeHost)}`, { cache: 'no-store' });
      if (!resp.ok) {
        if (chartSub) chartSub.textContent = `History unavailable (HTTP ${resp.status})`;
        return;
      }
      const data = await resp.json();
      const series = (data && data.series && data.series[nodeHost]) ? data.series[nodeHost] : [];
      nodePoints = Array.isArray(series) ? series : [];
      renderNodeChart();
    } catch (_e) {
      if (chartSub) chartSub.textContent = 'History unavailable';
    }
  }

  for (const btn of chartMetricBtns) {
    btn.addEventListener('click', () => {
      curMetric = btn.dataset.metric || 'cpu';
      for (const b of chartMetricBtns) b.setAttribute('aria-pressed', String(b === btn));
      renderNodeChart();
    });
  }
  for (const btn of chartRangeBtns) {
    btn.addEventListener('click', () => {
      curHours = Number(btn.dataset.hours || 24);
      for (const b of chartRangeBtns) b.setAttribute('aria-pressed', String(b === btn));
      void fetchNodeHistory();
    });
  }
  void fetchNodeHistory();

  // 4. On-demand Rescan button & Toast notifications (available when served through local Fleet proxy)
  const rescanBtn = document.getElementById('node-rescan-btn');
  const nodeToastRegion = document.getElementById('node-toast-region');
  const isHubScanned = (document.body.dataset.scanSource || '') === 'hub';
  const RESCAN_STATUS_KEY = `sentinel_node_rescan_status:${nodeHost}`;
  let localMeta = null;
  let sshAlias = null;

  function showNodeToast(variant, title, bodyText, spinning) {
    if (!nodeToastRegion) return null;
    const toast = document.createElement('div');
    toast.className = `toast-card toast-${variant || 'info'}`;
    toast.setAttribute('role', 'status');
    const head = document.createElement('div');
    head.className = 'toast-head';
    if (spinning) {
      const sp = document.createElement('span');
      sp.className = 'spinner';
      sp.setAttribute('aria-hidden', 'true');
      head.appendChild(sp);
    }
    const titleEl = document.createElement('strong');
    titleEl.textContent = title;
    head.appendChild(titleEl);
    const closeBtn = document.createElement('button');
    closeBtn.type = 'button';
    closeBtn.className = 'toast-close';
    closeBtn.setAttribute('aria-label', 'Close notification');
    closeBtn.textContent = '×';
    closeBtn.addEventListener('click', () => toast.remove());
    head.appendChild(closeBtn);
    toast.appendChild(head);
    if (bodyText) {
      const body = document.createElement('div');
      body.className = 'toast-body';
      body.textContent = bodyText;
      toast.appendChild(body);
    }
    nodeToastRegion.appendChild(toast);
    while (nodeToastRegion.children.length > 3) {
      nodeToastRegion.firstElementChild.remove();
    }
    return toast;
  }

  document.addEventListener('keydown', (ev) => {
    if (ev.key === 'Escape' && nodeToastRegion) {
      for (const t of Array.from(nodeToastRegion.querySelectorAll('.toast-card'))) t.remove();
    }
  });

  // Restore post-reload rescan completion toast
  try {
    const rawSaved = window.sessionStorage.getItem(RESCAN_STATUS_KEY);
    if (rawSaved) {
      window.sessionStorage.removeItem(RESCAN_STATUS_KEY);
      const saved = JSON.parse(rawSaved);
      if (saved && (Date.now() - Number(saved.ts || 0)) < 120000) {
        showNodeToast(
          saved.ok ? 'ok' : 'err',
          saved.ok ? `Rescan completed: ${nodeHost}` : `Rescan failed: ${nodeHost}`,
          saved.message || (saved.ok ? 'Page refreshed with the latest CVE, KEV & EOL findings.' : 'See details.'),
          false
        );
      }
    }
  } catch (_e) {}

  function resolveAlias(host, meta) {
    if (!meta || !host) return null;
    const hl = host.toLowerCase();
    const shortName = hl.split('.')[0];
    if (meta.host_aliases && typeof meta.host_aliases === 'object') {
      if (meta.host_aliases[hl]) return meta.host_aliases[hl];
      if (meta.host_aliases[shortName]) return meta.host_aliases[shortName];
    }
    const all = Array.isArray(meta.hosts) ? meta.hosts.slice() : [];
    if (meta.hub_ssh && !all.includes(meta.hub_ssh)) all.push(meta.hub_ssh);
    for (const a of all) {
      const al = a.toLowerCase();
      if (hl === al || hl.startsWith(al + '.') || shortName.endsWith('-' + al)) return a;
    }
    return null;
  }

  async function initNodeRescan() {
    if (!rescanBtn || !nodeHost) return;
    try {
      const resp = await fetch('/local/control/meta', { cache: 'no-store' });
      if (!resp.ok) return;
      const meta = await resp.json();
      if (!meta || !meta.enabled || !meta.csrf_token) return;
      const alias = resolveAlias(nodeHost, meta);
      if (!alias && !isHubScanned) return;
      localMeta = meta;
      sshAlias = alias;
      rescanBtn.hidden = false;
    } catch (_e) {}
  }

  function latestScanTimestamp(node) {
    if (!node) return 0;
    let maxTs = Number(node.last_security_scan_at || 0);
    if (Array.isArray(node.top_cves)) {
      for (const c of node.top_cves) {
        const t = Number((c && c.last_seen_at) || 0);
        if (t > maxTs) maxTs = t;
      }
    }
    if (Array.isArray(node.eol_findings)) {
      for (const e of node.eol_findings) {
        const t = Number((e && e.checked_at) || 0);
        if (t > maxTs) maxTs = t;
      }
    }
    return maxTs;
  }

  async function fetchNodeSnapshot() {
    const resp = await fetch(`/api/v1/nodes/${encodeURIComponent(nodeHost)}`, { cache: 'no-store' });
    if (!resp.ok) return null;
    return resp.json().catch(() => null);
  }

  if (rescanBtn) {
    rescanBtn.addEventListener('click', async () => {
      if (!localMeta || (!sshAlias && !isHubScanned)) return;
      rescanBtn.disabled = true;
      const liveToast = showNodeToast(
        'info',
        isHubScanned ? `Hub rescanning ${nodeHost}...` : `Rescanning ${nodeHost}...`,
        'Triggering fresh CVE, KEV & EOL scan...',
        true
      );
      try {
        const beforeNode = await fetchNodeSnapshot().catch(() => null);
        const baselineScanTs = latestScanTimestamp(beforeNode);
        const baselineReportedAt = Number((beforeNode && beforeNode.reported_at) || 0);
        const hadAnySecurity = baselineScanTs > 0;

        const payload = isHubScanned
          ? { action: 'hub-rescan', host: nodeHost }
          : { action: 'rescan', host: sshAlias };
        const resp = await fetch('/local/control/action', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-Fleet-Control-Token': localMeta.csrf_token,
          },
          body: JSON.stringify(payload),
        });
        const data = await resp.json().catch(() => ({ ok: false, output: `HTTP ${resp.status}` }));
        if (!data.ok) {
          if (liveToast) liveToast.remove();
          showNodeToast('err', `Rescan failed: ${nodeHost}`, data.output || 'Unknown error', false);
          rescanBtn.disabled = false;
          return;
        }
        if (isHubScanned && /"queued"\s*:\s*0\b|queued=0\b/i.test(String(data.output || ''))) {
          if (liveToast) liveToast.remove();
          showNodeToast(
            'info',
            `Hub rescan skipped: ${nodeHost}`,
            'No offline inventory cached on Hub yet (or scan is already running/in cooldown). Try again after the next heartbeat.',
            false
          );
          rescanBtn.disabled = false;
          return;
        }

        const startedMs = Date.now();
        const maxWaitMs = 150000;
        const pollIntervalMs = 4000;
        const pollForCompletion = async () => {
          const elapsedSec = Math.max(1, Math.round((Date.now() - startedMs) / 1000));
          if (liveToast && document.contains(liveToast)) {
            const b = liveToast.querySelector('.toast-body');
            if (b) b.textContent = `Scanning in background (${elapsedSec}s)... waiting for fresh scan results...`;
          }
          const curNode = await fetchNodeSnapshot().catch(() => null);
          if (curNode) {
            const curScanTs = latestScanTimestamp(curNode);
            const curReportedAt = Number(curNode.reported_at || 0);
            const scanFinished = curScanTs > baselineScanTs
              || (!hadAnySecurity && curReportedAt > baselineReportedAt && elapsedSec >= 6)
              || (Boolean(curNode.scan_error) && curReportedAt > baselineReportedAt);
            if (scanFinished) {
              const hasErr = Boolean(curNode.scan_error);
              const summaryMsg = hasErr
                ? String(curNode.scan_error)
                : `Fresh scan received (C:${curNode.critical_cves || 0} H:${curNode.high_cves || 0} KEV:${curNode.kev_cves || 0} EOL:${curNode.eol_issues || 0}) in ${elapsedSec}s.`;
              try {
                window.sessionStorage.setItem(RESCAN_STATUS_KEY, JSON.stringify({
                  ok: !hasErr,
                  ts: Date.now(),
                  message: summaryMsg,
                }));
              } catch (_e) {}
              window.location.reload();
              return;
            }
          }
          if (Date.now() - startedMs >= maxWaitMs) {
            if (liveToast) liveToast.remove();
            showNodeToast(
              'info',
              `Rescan still running: ${nodeHost}`,
              'Scan is still running in the background after 150s. Refresh shortly to see updated findings.',
              false
            );
            rescanBtn.disabled = false;
            return;
          }
          window.setTimeout(() => { void pollForCompletion(); }, pollIntervalMs);
        };
        window.setTimeout(() => { void pollForCompletion(); }, pollIntervalMs);
      } catch (err) {
        if (liveToast) liveToast.remove();
        showNodeToast('err', `Rescan error: ${nodeHost}`, String(err && err.message ? err.message : err), false);
        rescanBtn.disabled = false;
      }
    });
  }
  void initNodeRescan();
})();
"#;

/// Render a self-contained, minimalist, balanced WCAG 2.2 AA HTML Fleet Overview dashboard.
pub fn render_fleet_html(nodes: &[FleetNodeReport], stale_after_secs: i64) -> String {
    let now = Utc::now().timestamp();
    let online_count = nodes
        .iter()
        .filter(|n| now.saturating_sub(n.reported_at) <= stale_after_secs)
        .count();
    let total_critical: usize = nodes.iter().map(|n| n.critical_cves).sum();
    let total_kev: usize = nodes.iter().map(|n| n.kev_cves).sum();
    let total_eol: usize = nodes.iter().map(|n| n.eol_issues).sum();
    let updated_iso = Utc::now().to_rfc3339();
    let updated_time = Utc::now().format("%H:%M:%SZ").to_string();

    let mut html = String::with_capacity(34 * 1024);
    let _ = write!(
        html,
        r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<link rel="icon" type="image/svg+xml" href="{favicon}">
<script>{theme_init}</script>
<title>Sentinel-Monitor Fleet</title>
<style>
[hidden] {{ display: none !important; }}
:root {{
  color-scheme: light dark;
  --bg: light-dark(#f8fafc, #090c12);
  --surface: light-dark(#ffffff, #11161f);
  --surface-alt: light-dark(#f1f5f9, #171e2b);
  --border: light-dark(#e2e8f0, #222b3a);
  --control-border: light-dark(#64748b, #6b7280);
  --text: light-dark(#0f172a, #e6edf3);
  --muted: light-dark(#475569, #8b98ab);
  --accent: light-dark(#0369a1, #38bdf8);
  --accent-solid-bg: light-dark(#e2e8f0, #334155);
  --accent-solid-fg: light-dark(#0f172a, #f8fafc);
  --crit-bg: light-dark(#fef2f2, rgba(239, 68, 68, 0.16));
  --crit-fg: light-dark(#b91c1c, #fca5a5);
  --crit-bd: light-dark(#fecaca, rgba(239, 68, 68, 0.35));
  --kev-bg: light-dark(#f5f3ff, rgba(139, 92, 246, 0.18));
  --kev-fg: light-dark(#6d28d9, #c4b5fd);
  --kev-bd: light-dark(#ddd6fe, rgba(139, 92, 246, 0.38));
  --warn-bg: light-dark(#fffbeb, rgba(245, 158, 11, 0.16));
  --warn-fg: light-dark(#92400e, #fcd34d);
  --warn-bd: light-dark(#fde68a, rgba(245, 158, 11, 0.34));
  --ok-bg: light-dark(#f0fdf4, rgba(34, 197, 94, 0.15));
  --ok-fg: light-dark(#15803d, #86efac);
  --ok-bd: light-dark(#bbf7d0, rgba(34, 197, 94, 0.32));
  font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
}}
:root:has(> head > meta[name="color-scheme"][content="dark"]) {{ color-scheme: dark; }}
:root:has(> head > meta[name="color-scheme"][content="light"]) {{ color-scheme: light; }}
* {{ box-sizing: border-box; }}
body {{ margin: 0; background: var(--bg); color: var(--text); line-height: 1.42; }}
.container {{ max-inline-size: 1440px; margin-inline: auto; padding: 0.75rem 1.2rem 1.5rem; }}
header {{ border-bottom: 1px solid var(--border); padding-bottom: 0.6rem; margin-bottom: 0.7rem; display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 0.65rem; }}
.brand-row {{ display: flex; align-items: center; gap: 0.65rem; }}
.brand-link {{ display: inline-flex; align-items: center; gap: 0.65rem; color: inherit; text-decoration: none; border-radius: 8px; }}
.brand-link:hover h1 {{ color: var(--accent); }}
.brand-shield {{ flex-shrink: 0; display: block; }}
h1 {{ margin: 0; font-size: 1.18rem; font-weight: 700; letter-spacing: -0.015em; line-height: 1.2; }}
.meta {{ color: var(--muted); font-size: 0.8rem; }}
.header-meta {{ display: flex; align-items: center; gap: 0.45rem; flex-wrap: wrap; }}
.loading-pill {{ display: inline-flex; align-items: center; gap: 0.35rem; font-size: 0.76rem; color: var(--muted); }}
.spinner {{ inline-size: 0.82rem; block-size: 0.82rem; border: 2px solid var(--border); border-top-color: var(--accent); border-radius: 50%; animation: sm-spin 0.65s linear infinite; }}
@keyframes sm-spin {{ to {{ transform: rotate(360deg); }} }}
.kpi-grid {{ display: grid; grid-template-columns: repeat(4, minmax(145px, 1fr)); gap: 0.65rem; margin-bottom: 0.65rem; }}
@media (max-width: 720px) {{ .kpi-grid {{ grid-template-columns: repeat(2, 1fr); }} }}
.card {{ background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 0.55rem 0.9rem; display: flex; justify-content: space-between; align-items: center; gap: 0.5rem; }}
.kpi-label {{ display: inline-flex; align-items: center; gap: 0.45rem; font-size: 0.73rem; text-transform: uppercase; letter-spacing: 0.04em; font-weight: 600; color: var(--muted); }}
.kpi-ico {{ inline-size: 24px; block-size: 24px; border-radius: 6px; display: inline-flex; align-items: center; justify-content: center; flex-shrink: 0; border: 1px solid var(--border); }}
.kpi-ico-nodes {{ color: var(--text); background: var(--surface-alt); border-color: var(--border); }}
.kpi-ico-crit {{ color: var(--crit-fg); background: var(--crit-bg); border-color: var(--crit-bd); }}
.kpi-ico-kev {{ color: var(--kev-fg); background: var(--kev-bg); border-color: var(--kev-bd); }}
.kpi-ico-warn {{ color: var(--warn-fg); background: var(--warn-bg); border-color: var(--warn-bd); }}
.kpi-value {{ font-size: 1.25rem; font-weight: 700; font-variant-numeric: tabular-nums; }}
.kpi-crit {{ color: var(--crit-fg); }}
.kpi-kev {{ color: var(--kev-fg); }}
.kpi-warn {{ color: var(--warn-fg); }}
.header-right {{ display: flex; flex-wrap: wrap; align-items: center; gap: 0.55rem; position: relative; }}
.theme-icon-btn {{ inline-size: 30px; block-size: 30px; padding: 0; border: 1px solid var(--control-border); border-radius: 7px; background: var(--surface); color: var(--muted); display: inline-flex; align-items: center; justify-content: center; cursor: pointer; }}
.theme-icon-btn:hover {{ background: var(--surface-alt); color: var(--text); }}
.scan-banner {{ padding: 0.55rem 0.85rem; margin-bottom: 0.75rem; border: 1px solid var(--warn-bd); border-radius: 8px; background: var(--warn-bg); color: var(--warn-fg); font-size: 0.84rem; font-weight: 600; }}
.alerts-btn {{ position: relative; display: inline-flex; align-items: center; gap: 0.35rem; padding: 0.32rem 0.72rem; border: 1px solid var(--control-border); border-radius: 7px; background: var(--surface); color: var(--text); font-size: 0.8rem; font-weight: 600; cursor: pointer; }}
.alerts-btn:hover {{ background: var(--surface-alt); }}
.alerts-badge {{ position: absolute; inset-block-start: -0.4rem; inset-inline-end: -0.4rem; min-inline-size: 1.22rem; block-size: 1.22rem; padding: 0 0.28rem; border-radius: 999px; background: #dc2626; color: #ffffff; font-size: 0.69rem; font-weight: 800; display: inline-flex; align-items: center; justify-content: center; border: 2px solid var(--bg); line-height: 1; }}
.alerts-panel {{ position: absolute; inset-block-start: calc(100% + 0.45rem); inset-inline-end: 0; inline-size: min(420px, 92vw); max-block-size: 70vh; overflow: auto; z-index: 60; background: var(--surface); border: 1px solid var(--control-border); border-radius: 10px; box-shadow: 0 12px 32px rgba(0, 0, 0, 0.28); padding: 0.8rem 0.9rem; }}
.alerts-panel-head {{ display: flex; justify-content: space-between; align-items: center; gap: 0.5rem; padding-bottom: 0.5rem; border-bottom: 1px solid var(--border); margin-bottom: 0.55rem; font-size: 0.88rem; }}
.alerts-panel-section {{ font-size: 0.7rem; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); margin: 0.65rem 0 0.35rem; font-weight: 700; }}
.alerts-list {{ list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 0.4rem; }}
.alert-item {{ padding: 0.5rem 0.6rem; border: 1px solid var(--border); border-radius: 7px; background: var(--bg); }}
.alert-unread {{ border-inline-start: 3px solid #dc2626; }}
.alert-item-top {{ display: flex; align-items: center; gap: 0.4rem; flex-wrap: wrap; font-size: 0.82rem; }}
.alert-item-sum {{ font-size: 0.78rem; color: var(--text); margin-top: 0.2rem; white-space: normal; word-break: break-word; }}
.alert-item-ts {{ font-size: 0.71rem; color: var(--muted); margin-top: 0.15rem; }}
.alert-empty {{ font-size: 0.79rem; color: var(--muted); font-style: italic; padding: 0.3rem 0; }}
.controls-panel {{ background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 0.46rem 0.75rem; margin-bottom: 0.65rem; }}
.controls-bar {{ display: flex; flex-wrap: wrap; align-items: center; gap: 0.45rem; }}
.ctrl-sep {{ inline-size: 1px; block-size: 1.35rem; background: var(--border); margin: 0 0.2rem; }}
.ctrl-select, .ctrl-input {{ padding: 0.32rem 0.6rem; border: 1px solid var(--control-border); border-radius: 6px; background: var(--bg); color: var(--text); font-size: 0.8rem; }}
.ctrl-input {{ inline-size: 150px; }}
.ctrl-error {{ color: var(--crit-fg); font-size: 0.78rem; font-weight: 600; margin-top: 0.35rem; }}
.ctrl-btn {{ padding: 0.32rem 0.68rem; border: 1px solid var(--control-border); border-radius: 6px; background: transparent; color: var(--text); font-size: 0.8rem; font-weight: 600; cursor: pointer; display: inline-flex; align-items: center; gap: 0.35rem; }}
.ctrl-btn:hover:not(:disabled) {{ background: var(--surface-alt); border-color: var(--text); }}
.ctrl-btn-danger:hover:not(:disabled) {{ color: var(--crit-fg); border-color: var(--crit-bd); background: var(--crit-bg); }}
.ctrl-btn:disabled {{ opacity: 0.5; cursor: wait; }}
.auto-btn {{ padding: 0.32rem 0.7rem; border: 1px solid var(--control-border); border-radius: 999px; background: var(--surface); color: var(--muted); font-size: 0.79rem; font-weight: 600; cursor: pointer; display: inline-flex; align-items: center; gap: 0.38rem; }}
.auto-btn:hover {{ border-color: var(--control-border); color: var(--text); }}
.auto-dot {{ inline-size: 7px; block-size: 7px; border-radius: 50%; background: var(--control-border); }}
.auto-btn[aria-pressed="true"] {{ background: var(--ok-bg); color: var(--ok-fg); border-color: var(--ok-bd); }}
.auto-btn[aria-pressed="true"] .auto-dot {{ background: #22c55e; }}
.error-banner {{ display: flex; align-items: center; justify-content: space-between; gap: 0.75rem; padding: 0.5rem 0.8rem; margin-bottom: 0.65rem; border-radius: 8px; border: 1px solid var(--crit-bd); background: var(--crit-bg); color: var(--crit-fg); font-size: 0.82rem; font-weight: 600; }}
.toolbar {{ display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 0.6rem; margin-bottom: 0.5rem; }}
.search-wrap {{ display: flex; align-items: center; gap: 0.65rem; flex: 1 1 280px; }}
.search-wrap input {{ inline-size: min(340px, 100%); padding: 0.38rem 0.7rem; border: 1px solid var(--control-border); border-radius: 7px; background: var(--surface); color: var(--text); font-size: 0.84rem; }}
.refresh-controls {{ display: flex; flex-wrap: wrap; align-items: center; gap: 0.45rem; }}
.filter-status {{ margin: 0; font-size: 0.8rem; color: var(--muted); white-space: nowrap; }}
.table-wrapper {{ overflow-x: auto; border: 1px solid var(--border); border-radius: 10px; background: var(--surface); content-visibility: auto; contain-intrinsic-size: auto 460px; scroll-padding-top: 2.5rem; }}
.chart-card {{ background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 0.6rem 0.85rem 0.45rem; margin-bottom: 0.65rem; }}
.chart-head {{ display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 0.5rem; margin-bottom: 0.35rem; }}
.chart-title-group {{ display: flex; align-items: baseline; gap: 0.55rem; flex-wrap: wrap; }}
.chart-headline {{ font-size: 0.86rem; font-weight: 700; font-variant-numeric: tabular-nums; }}
.chart-sub {{ font-size: 0.76rem; color: var(--muted); }}
.chart-controls {{ display: flex; flex-wrap: wrap; align-items: center; gap: 0.45rem; }}
.seg-group {{ display: inline-flex; border: 1px solid var(--control-border); border-radius: 7px; background: var(--bg); }}
.seg-btn {{ border: none; border-inline-end: 1px solid var(--control-border); background: transparent; color: var(--muted); padding: 0.24rem 0.54rem; min-block-size: 24px; font-size: 0.74rem; font-weight: 600; cursor: pointer; white-space: nowrap; }}
.seg-btn:first-child {{ border-start-start-radius: 6px; border-end-start-radius: 6px; }}
.seg-btn:last-child {{ border-inline-end: none; border-start-end-radius: 6px; border-end-end-radius: 6px; }}
.seg-btn[aria-pressed="true"] {{ background: var(--accent-solid-bg); color: var(--accent-solid-fg); box-shadow: inset 0 -2px 0 var(--accent); }}
@media (max-width: 640px) {{
  .alerts-panel {{ position: fixed; inset-block-start: 4.1rem; inset-inline: 0.75rem; inline-size: auto; max-inline-size: calc(100vw - 1.5rem); max-block-size: 72vh; }}
  .chart-card {{ min-inline-size: 0; max-inline-size: 100%; overflow: hidden; }}
  .chart-head {{ flex-direction: column; align-items: stretch; gap: 0.45rem; min-inline-size: 0; }}
  .chart-controls {{ flex-direction: column; align-items: stretch; gap: 0.4rem; min-inline-size: 0; max-inline-size: 100%; }}
  .chart-select {{ inline-size: 100%; max-inline-size: 100%; min-block-size: 32px; }}
  .seg-group {{ display: flex; inline-size: 100%; max-inline-size: 100%; min-inline-size: 0; overflow-x: auto; scrollbar-width: none; }}
  .seg-group::-webkit-scrollbar {{ display: none; }}
  .seg-btn {{ flex: 1 0 auto; text-align: center; min-block-size: 28px; padding: 0.24rem 0.38rem; }}
}}
.chart-svg-wrap {{ position: relative; inline-size: 100%; }}
#fleet-history-svg {{ display: block; inline-size: 100%; block-size: 112px; color: var(--text); border-radius: 6px; }}
.chart-select {{ padding: 0.22rem 0.5rem; border: 1px solid var(--control-border); border-radius: 7px; background: var(--bg); color: var(--text); font-size: 0.75rem; font-weight: 600; cursor: pointer; }}
.chart-tooltip {{ font-size: 0.74rem; color: var(--muted); text-align: right; block-size: 1.25rem; line-height: 1.25rem; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-variant-numeric: tabular-nums; opacity: 0; transition: opacity 0.12s ease; pointer-events: none; }}
.chart-tooltip.active {{ opacity: 1; }}
.chart-legend {{ display: flex; flex-wrap: wrap; gap: 0.3rem; margin-top: 0.25rem; padding-top: 0.35rem; border-top: 1px solid var(--border); }}
.legend-chip {{ display: inline-flex; align-items: center; gap: 0.3rem; padding: 0.14rem 0.48rem; border: 1px solid var(--control-border); border-radius: 999px; background: var(--bg); color: var(--text); font-size: 0.72rem; font-weight: 600; cursor: pointer; }}
.legend-chip:hover {{ border-color: var(--control-border); }}
.legend-off {{ opacity: 0.38; text-decoration: line-through; }}
.legend-dot {{ inline-size: 7px; block-size: 7px; border-radius: 50%; flex-shrink: 0; }}
table {{ width: 100%; border-collapse: separate; border-spacing: 0; font-size: 0.855rem; font-variant-numeric: tabular-nums; }}
th, td {{ text-align: left; padding: 0.44rem 0.52rem; border-bottom: 1px solid var(--border); white-space: nowrap; vertical-align: middle; }}
th {{ background: var(--surface-alt); font-weight: 600; font-size: 0.72rem; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); }}
th.status-col, td.status-col {{ text-align: center; padding-inline: 0.42rem; width: 2.2rem; }}
.sort-btn {{ all: unset; display: inline-flex; align-items: center; gap: 0.24rem; cursor: pointer; color: inherit; font: inherit; letter-spacing: inherit; text-transform: inherit; }}
.sort-btn:hover {{ color: var(--text); }}
.sort-ind {{ font-size: 0.72rem; opacity: 0.55; }}
th[aria-sort="ascending"] .sort-ind, th[aria-sort="descending"] .sort-ind {{ opacity: 1; color: var(--accent); }}
tbody tr:last-child td {{ border-bottom: none; }}
tbody tr:hover {{ background: var(--surface-alt); }}
.muted-cell {{ color: var(--muted); }}
.status-dot-only {{ display: inline-block; inline-size: 10px; block-size: 10px; vertical-align: middle; }}
.status-dot-only.status-online {{ border-radius: 50%; background: #22c55e; box-shadow: 0 0 0 3px light-dark(rgba(34, 197, 94, 0.18), rgba(34, 197, 94, 0.22)); }}
.status-dot-only.status-stale {{ border-radius: 2px; transform: rotate(45deg); background: #ef4444; box-shadow: 0 0 0 2px light-dark(rgba(239, 68, 68, 0.2), rgba(239, 68, 68, 0.26)); }}
.host-cell-inner {{ display: inline-flex; align-items: center; gap: 0.4rem; }}
.host-link {{ color: var(--text); text-decoration: none; font-weight: 600; }}
.host-link:hover {{ color: var(--accent); text-decoration: underline; text-underline-offset: 2px; }}
tbody tr.is-hub-row {{ background: light-dark(rgba(3, 105, 161, 0.04), rgba(56, 189, 248, 0.06)); }}
tbody tr.is-hub-row td:first-child {{ box-shadow: inset 3px 0 0 var(--accent); }}
.hub-star-btn {{ all: unset; display: inline-flex; align-items: center; justify-content: center; inline-size: 24px; block-size: 24px; min-inline-size: 24px; min-block-size: 24px; border-radius: 5px; color: var(--accent); cursor: pointer; flex-shrink: 0; opacity: 0.9; }}
.hub-star-btn:hover {{ opacity: 1; background: light-dark(rgba(3, 105, 161, 0.12), rgba(56, 189, 248, 0.18)); }}
.chip {{ display: inline-flex; align-items: center; padding: 0.08rem 0.42rem; border-radius: 6px; font-size: 0.74rem; font-weight: 700; line-height: 1.3; border: 1px solid transparent; white-space: nowrap; }}
.chip-crit {{ background: var(--crit-bg); color: var(--crit-fg); border-color: var(--crit-bd); }}
.chip-kev {{ background: var(--kev-bg); color: var(--kev-fg); border-color: var(--kev-bd); }}
.chip-warn {{ background: var(--warn-bg); color: var(--warn-fg); border-color: var(--warn-bd); }}
.chip-ok {{ background: var(--ok-bg); color: var(--ok-fg); border-color: var(--ok-bd); }}
.chip-scan {{ background: var(--surface-alt); color: var(--muted); border-color: var(--control-border); font-weight: 600; }}
.cve-grid {{ display: inline-grid; grid-template-columns: 3.15rem 3.45rem 3.95rem; align-items: center; gap: 0.25rem; font-variant-numeric: tabular-nums; }}
.cve-slot {{ display: inline-flex; align-items: center; }}
.cve-zero {{ color: var(--muted); }}
input[type="checkbox"] {{ appearance: none; -webkit-appearance: none; inline-size: 16px; block-size: 16px; flex-shrink: 0; border: 1.5px solid var(--control-border); border-radius: 4.5px; background: var(--surface); display: inline-grid; place-content: center; cursor: pointer; margin: 0; transition: background-color 0.12s ease, border-color 0.12s ease; }}
input[type="checkbox"]::after {{ content: ""; inline-size: 4px; block-size: 8px; border: solid light-dark(#ffffff, #090c12); border-width: 0 2px 2px 0; transform: rotate(45deg) scale(0); margin-block-end: 1.5px; transition: transform 0.12s ease; }}
input[type="checkbox"]:hover {{ border-color: var(--text); }}
input[type="checkbox"]:checked {{ background: var(--accent); border-color: var(--accent); }}
input[type="checkbox"]:checked::after {{ transform: rotate(45deg) scale(1); }}
th.num-col, td.num-col {{ text-align: right; font-variant-numeric: tabular-nums; }}
th.num-col .sort-btn {{ justify-content: flex-end; }}
.ver-wrap {{ display: inline-flex; align-items: center; gap: 0.28rem; }}
.ver-upgrade-btn {{ inline-size: 24px; block-size: 24px; padding: 0; border: 1px solid var(--ok-bd); border-radius: 5px; background: var(--ok-bg); color: var(--ok-fg); display: inline-flex; align-items: center; justify-content: center; cursor: pointer; }}
.ver-upgrade-btn:hover:not(:disabled) {{ filter: brightness(1.08); }}
.ver-upgrade-btn:disabled {{ opacity: 0.35; cursor: not-allowed; }}
.export-hosts-list {{ display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 0.45rem; max-block-size: 290px; overflow-y: auto; padding: 0.65rem; border: 1px solid var(--border); border-radius: 9px; background: var(--bg); }}
@media (max-width: 620px) {{ .export-hosts-list {{ grid-template-columns: minmax(0, 1fr); }} }}
.export-host-item {{ display: flex; align-items: center; gap: 0.55rem; min-inline-size: 0; padding: 0.44rem 0.62rem; border: 1px solid var(--border); border-radius: 7px; background: var(--surface); font-size: 0.8rem; cursor: pointer; transition: border-color 0.12s ease, background-color 0.12s ease; }}
.export-host-item:hover {{ border-color: var(--control-border); background: var(--surface-alt); }}
.export-host-item:has(input:checked) {{ border-color: light-dark(#94a3b8, #3b4b63); }}
.export-host-item code {{ overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-size: 0.79rem; }}
.row-ctrl-group {{ display: inline-flex; align-items: center; gap: 0.22rem; }}
.row-ctrl-btn {{ padding: 0.2rem 0.42rem; border: 1px solid var(--control-border); border-radius: 6px; background: transparent; color: light-dark(#475569, #94a3b8); font-size: 0.74rem; font-weight: 600; cursor: pointer; display: inline-flex; align-items: center; justify-content: center; }}
.row-ctrl-icon {{ inline-size: 26px; block-size: 26px; padding: 0; }}
tbody tr:hover .row-ctrl-btn:not(:disabled) {{ color: light-dark(#334155, #e6edf3); border-color: var(--control-border); }}
.row-ctrl-btn:hover:not(:disabled) {{ background: var(--bg); color: var(--text); }}
.row-ctrl-danger:hover:not(:disabled) {{ color: var(--crit-fg); border-color: var(--crit-bd); background: var(--crit-bg); }}
.row-ctrl-btn:disabled {{ opacity: 0.28; cursor: not-allowed; }}
.empty-cell {{ text-align: center; color: var(--muted); font-style: italic; padding: 1rem; }}
dialog.settings-modal {{ inline-size: min(1140px, 95vw); max-block-size: 92vh; border: 1px solid var(--control-border); border-radius: 12px; background: var(--surface); color: var(--text); padding: 0; box-shadow: 0 20px 50px rgba(0, 0, 0, 0.45); }}
dialog.settings-modal::backdrop {{ background: rgba(0, 0, 0, 0.55); }}
.modal-head {{ display: flex; justify-content: space-between; align-items: flex-start; gap: 0.75rem; padding: 0.85rem 1.05rem; border-bottom: 1px solid var(--border); }}
.modal-head h2 {{ margin: 0; font-size: 1.04rem; }}
.modal-tabs-bar {{ display: flex; justify-content: space-between; align-items: center; gap: 0.5rem; padding: 0.45rem 1.05rem 0; border-bottom: 1px solid var(--border); }}
.modal-tabs {{ display: flex; gap: 0.35rem; }}
.modal-tab {{ padding: 0.45rem 0.8rem; border: none; border-bottom: 2px solid transparent; background: transparent; color: var(--muted); font-size: 0.83rem; font-weight: 600; cursor: pointer; }}
.modal-tab[aria-selected="true"] {{ color: var(--text); border-bottom-color: var(--accent); }}
.modal-mode-btn {{ margin-bottom: 0.35rem; padding: 0.24rem 0.62rem; font-size: 0.76rem; }}
.modal-body {{ padding: 0.9rem 1.05rem; display: flex; flex-direction: column; gap: 0.7rem; max-block-size: 72vh; overflow-y: auto; }}
.modal-loading {{ display: flex; align-items: center; justify-content: center; gap: 0.6rem; min-block-size: 220px; color: var(--muted); font-size: 0.86rem; font-weight: 500; }}
.gui-group {{ border: 1px solid var(--border); border-radius: 9px; padding: 0.65rem 0.85rem 0.75rem; margin: 0; background: var(--bg); }}
.gui-group legend {{ font-size: 0.74rem; font-weight: 700; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); padding: 0 0.35rem; }}
.gui-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 0.6rem 0.85rem; }}
.gui-field {{ display: flex; flex-direction: column; gap: 0.22rem; font-size: 0.8rem; }}
.gui-field-check {{ flex-direction: row; align-items: center; gap: 0.45rem; padding-top: 0.35rem; font-weight: 600; }}
.gui-label {{ font-size: 0.76rem; color: var(--muted); font-weight: 600; }}
.gui-input {{ inline-size: 100%; padding: 0.36rem 0.6rem; border: 1px solid var(--control-border); border-radius: 6px; background: var(--surface); color: var(--text); font-size: 0.82rem; }}
.gui-secret-row {{ display: flex; gap: 0.35rem; align-items: center; }}
.gui-webhooks-list {{ display: flex; flex-direction: column; gap: 0.65rem; margin-bottom: 0.6rem; }}
.gui-webhook-card {{ border: 1px solid var(--border); border-radius: 8px; padding: 0.6rem 0.75rem; background: var(--surface); display: flex; flex-direction: column; gap: 0.5rem; }}
.gui-webhook-top {{ display: flex; justify-content: space-between; align-items: center; gap: 0.5rem; }}
.settings-textarea {{ inline-size: 100%; min-block-size: 460px; padding: 0.65rem; border: 1px solid var(--control-border); border-radius: 8px; background: var(--bg); color: var(--text); font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.79rem; line-height: 1.45; resize: vertical; }}
.modal-footer {{ display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 0.6rem; padding: 0.75rem 1.05rem; border-top: 1px solid var(--border); background: var(--surface); }}
.discard-bar {{ display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 0.6rem; padding: 0.6rem 1.05rem; border-top: 1px solid var(--warn-bd); background: var(--warn-bg); color: var(--warn-fg); font-size: 0.83rem; font-weight: 600; }}
.discard-bar[hidden] {{ display: none; }}
.ctrl-btn-danger {{ border-color: var(--crit-bd); background: var(--crit-bg); color: var(--crit-fg); }}
.ctrl-btn-danger:hover:not(:disabled) {{ filter: brightness(1.06); }}
.modal-actions {{ display: flex; align-items: center; gap: 0.45rem; }}
.modal-status {{ font-size: 0.79rem; color: var(--muted); }}
.mcp-pre {{ margin: 0; padding: 0.68rem 0.78rem; border: 1px solid var(--border); border-radius: 8px; background: var(--bg); font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.78rem; overflow: auto; white-space: pre-wrap; }}
.toast-stack {{ position: fixed; inset-block-end: 0.9rem; inset-inline-end: 0.9rem; z-index: 80; display: flex; flex-direction: column; gap: 0.5rem; max-inline-size: min(380px, 92vw); pointer-events: none; }}
.toast-card {{ position: relative; inset: auto; margin: 0; pointer-events: auto; background: var(--surface); color: var(--text); border: 1px solid var(--crit-bd); border-inline-start: 4px solid #dc2626; border-radius: 9px; padding: 0.65rem 0.8rem; box-shadow: 0 10px 28px rgba(0, 0, 0, 0.32); display: flex; flex-direction: column; gap: 0.3rem; }}
.toast-card.toast-ok {{ border-color: var(--ok-bd); border-inline-start-color: #16a34a; }}
.toast-card.toast-info {{ border-color: var(--border); border-inline-start-color: var(--accent); }}
.toast-card.toast-err {{ border-color: var(--crit-bd); border-inline-start-color: #dc2626; }}
.toast-head {{ display: flex; align-items: center; gap: 0.45rem; font-size: 0.82rem; }}
.toast-close {{ margin-inline-start: auto; background: transparent; border: 1px solid var(--control-border); color: var(--text); border-radius: 5px; inline-size: 1.5rem; block-size: 1.5rem; cursor: pointer; font-weight: 700; line-height: 1; flex-shrink: 0; }}
.toast-body {{ font-size: 0.78rem; color: var(--muted); word-break: break-word; }}
.toast-details {{ margin-top: 0.2rem; font-size: 0.74rem; color: var(--muted); }}
.toast-details summary {{ cursor: pointer; color: var(--accent); font-weight: 600; }}
.toast-details pre {{ margin: 0.35rem 0 0; padding: 0.45rem 0.55rem; max-block-size: 150px; overflow: auto; border: 1px solid var(--border); border-radius: 6px; background: var(--bg); color: var(--text); font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.72rem; white-space: pre-wrap; }}
.toast-link {{ font-size: 0.78rem; font-weight: 600; color: var(--accent); text-decoration: none; }}
.toast-link:hover {{ text-decoration: underline; }}
.ui-tooltip {{ position: fixed; z-index: 120; max-inline-size: min(340px, 88vw); padding: 0.42rem 0.68rem; border-radius: 7px; background: light-dark(#334155, #1e293b); color: #f8fafc; border: 1px solid light-dark(rgba(51,65,85,0.22), rgba(148,163,184,0.28)); box-shadow: 0 8px 22px rgba(0, 0, 0, 0.22); font-size: 0.75rem; font-weight: 500; line-height: 1.4; white-space: pre-line; pointer-events: none; opacity: 0; transform: translateY(3px); transition: opacity 0.12s ease, transform 0.12s ease; }}
.ui-tooltip.ui-tooltip-visible {{ opacity: 1; transform: translateY(0); }}
.tip-head {{ display: flex; justify-content: space-between; align-items: baseline; gap: 1rem; padding-bottom: 0.3rem; margin-bottom: 0.3rem; border-bottom: 1px solid rgba(148,163,184,0.22); font-size: 0.76rem; }}
.tip-muted {{ color: #94a3b8; font-size: 0.71rem; font-variant-numeric: tabular-nums; }}
.tip-grid {{ display: flex; flex-direction: column; gap: 0.2rem; }}
.tip-row {{ display: flex; justify-content: space-between; align-items: baseline; gap: 1rem; }}
.tip-key {{ color: #cbd5e1; }}
.tip-val {{ color: #93c5fd; font-weight: 600; font-variant-numeric: tabular-nums; white-space: nowrap; }}
.tip-foot {{ margin-top: 0.32rem; padding-top: 0.28rem; border-top: 1px solid rgba(148,163,184,0.22); color: #fcd34d; font-size: 0.71rem; font-weight: 600; }}
@media (prefers-reduced-motion: reduce) {{ .ui-tooltip {{ transition: none; transform: none; }} }}
.sr-only {{ position: absolute; inline-size: 1px; block-size: 1px; overflow: hidden; clip-path: inset(50%); white-space: nowrap; }}
.skip-link {{ position: absolute; inset-block-start: -100px; inset-inline-start: 1rem; z-index: 100; padding: 0.45rem 0.8rem; border-radius: 7px; background: #0f172a; color: #ffffff; font-weight: 700; text-decoration: none; }}
.skip-link:focus-visible {{ inset-block-start: 0.6rem; }}
*:focus, *:focus-visible {{ outline: none; }}
@media (prefers-reduced-motion: reduce) {{ .spinner {{ animation: none; }} * {{ transition: none !important; }} }}
</style>
</head>
<body data-hub-version="{version}">
<a class="skip-link" href="#main-content">Skip to main content</a>
<div class="container">
<header>
  <div class="brand-row">
    <a class="brand-link" href="/report" title="Return to Sentinel-Monitor Fleet overview">
      {shield_svg}
      <div>
        <h1>Sentinel-Monitor Fleet</h1>
        <div class="header-meta">
          <span id="header-online" class="meta">{online}/{total} online</span>
          <span class="meta">·</span>
          <span class="meta">Updated <time id="fleet-generated-at" data-iso="{updated_iso}" data-format="time">{updated_time}</time></span>
          <span class="meta">·</span>
          <span class="meta">Hub v{version}</span>
          <span id="fleet-loading" class="loading-pill" hidden><span class="spinner" aria-hidden="true"></span><span>Refreshing...</span></span>
        </div>
      </div>
    </a>
  </div>
  <div class="header-right">
    <button id="theme-toggle-btn" class="theme-icon-btn" type="button" aria-label="Toggle color theme" title="Toggle color theme"></button>
    <button id="fleet-alerts-btn" class="alerts-btn" type="button" aria-expanded="false" aria-controls="fleet-alerts-panel" hidden>
      <span>Alerts</span>
      <span id="fleet-alerts-sr" class="sr-only"></span>
      <span id="fleet-alerts-badge" class="alerts-badge" aria-hidden="true" hidden>0</span>
    </button>
    <div id="fleet-alerts-panel" class="alerts-panel" role="region" aria-label="Fleet alert notifications" hidden>
      <div class="alerts-panel-head">
        <strong>Fleet Notifications</strong>
        <button id="fleet-alerts-mark-read" class="ctrl-btn" type="button">Mark all read</button>
      </div>
      <div class="alerts-panel-section">New CVE / KEV / Outage Events</div>
      <ul id="fleet-alerts-events" class="alerts-list"></ul>
      <div class="alerts-panel-section">Active CISA KEV &amp; Urgent Issues</div>
      <ul id="fleet-alerts-active" class="alerts-list"></ul>
    </div>
  </div>
</header>
<main id="main-content" tabindex="-1">
<div class="kpi-grid">
  <div class="card" title="Online servers currently reporting telemetry to the Fleet Hub"><span class="kpi-label"><span class="kpi-ico kpi-ico-nodes" aria-hidden="true"><svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="18" height="6" rx="1.5"/><rect x="3" y="14" width="18" height="6" rx="1.5"/><circle cx="7" cy="7" r="0.8" fill="currentColor"/><circle cx="7" cy="17" r="0.8" fill="currentColor"/></svg></span>Nodes</span><span id="kpi-nodes" class="kpi-value">{online} / {total}</span></div>
  <div class="card" title="Critical vulnerabilities (CVSS 9.0-10.0) detected across all fleet servers"><span class="kpi-label"><span class="kpi-ico kpi-ico-crit" aria-hidden="true"><svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3l7 3v5c0 4.8-3 8.8-7 10-4-1.2-7-5.2-7-10V6l7-3z"/><line x1="12" y1="8.5" x2="12" y2="13"/><circle cx="12" cy="16.2" r="0.7" fill="currentColor"/></svg></span>Critical CVEs</span><span id="kpi-critical" class="kpi-value kpi-crit">{total_critical}</span></div>
  <div class="card" title="CISA Known Exploited Vulnerabilities confirmed as actively exploited in the wild"><span class="kpi-label"><span class="kpi-ico kpi-ico-kev" aria-hidden="true"><svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points="13 2 4 14 12 14 11 22 20 10 12 10 13 2"/></svg></span>CISA KEV</span><span id="kpi-kev" class="kpi-value kpi-kev">{total_kev}</span></div>
  <div class="card" title="Operating systems and runtimes that reached End-of-Life or are behind their latest patch"><span class="kpi-label"><span class="kpi-ico kpi-ico-warn" aria-hidden="true"><svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><polyline points="12 7 12 12 15.5 14"/></svg></span>EOL / Outdated</span><span id="kpi-eol" class="kpi-value kpi-warn">{total_eol}</span></div>
</div>
<div id="fleet-error-banner" class="error-banner" role="alert" hidden>
  <span id="fleet-error-text"></span>
  <button id="fleet-error-retry" type="button" class="ctrl-btn">Retry now</button>
</div>
<section id="fleet-controls-panel" class="controls-panel" aria-label="Local Fleet Controls" hidden>
  <div class="controls-bar">
    <button type="button" class="ctrl-btn" data-ctrl-action="hub-status" data-ctrl-scope="global">Hub Status</button>
    <button id="ctrl-hub-settings" type="button" class="ctrl-btn" title="Edit Hub config (hub.toml) &amp; Fleet MCP">Hub Config &amp; MCP</button>
    <button type="button" class="ctrl-btn" data-ctrl-action="all-start" data-ctrl-scope="global">Start All</button>
    <button type="button" class="ctrl-btn" data-ctrl-action="restart" data-ctrl-scope="global">Restart All</button>
    <button type="button" class="ctrl-btn" data-ctrl-action="upgrade" data-ctrl-scope="global" title="Force upgrade Hub and all agents to latest release">Upgrade All</button>
    <button type="button" class="ctrl-btn ctrl-btn-danger" data-ctrl-action="all-stop" data-ctrl-scope="global">Stop All</button>
    <span class="ctrl-sep" aria-hidden="true"></span>
    <label class="sr-only" for="ctrl-host-select">Select server</label>
    <select id="ctrl-host-select" class="ctrl-select"></select>
    <button type="button" class="ctrl-btn" data-ctrl-action="start" data-ctrl-scope="selected">Start</button>
    <button type="button" class="ctrl-btn" data-ctrl-action="restart" data-ctrl-scope="selected">Restart</button>
    <button type="button" class="ctrl-btn" data-ctrl-action="upgrade" data-ctrl-scope="selected" title="Force upgrade selected server">Upgrade</button>
    <button type="button" class="ctrl-btn ctrl-btn-danger" data-ctrl-action="stop" data-ctrl-scope="selected">Stop</button>
    <span class="ctrl-sep" aria-hidden="true"></span>
    <label class="sr-only" for="ctrl-onboard-host">New server SSH alias</label>
    <input id="ctrl-onboard-host" class="ctrl-input" type="text" placeholder="+ SSH host alias" aria-describedby="ctrl-onboard-error">
    <button type="button" class="ctrl-btn" data-ctrl-action="onboard" data-ctrl-scope="onboard">Onboard</button>
  </div>
  <div id="ctrl-onboard-error" class="ctrl-error" role="alert" hidden></div>
</section>
<section class="chart-card" aria-labelledby="chart-section-heading">
  <h2 id="chart-section-heading" class="sr-only">Historical fleet metrics</h2>
  <div class="chart-head">
    <div class="chart-title-group">
      <span id="chart-headline" class="chart-headline">Avg CPU: -</span>
      <span id="chart-sub" class="chart-sub">Loading history...</span>
    </div>
    <div class="chart-controls">
      <label class="sr-only" for="chart-scope-select">Chart server scope</label>
      <select id="chart-scope-select" class="chart-select" title="Choose Fleet Avg, All Servers, or a single server">
        <option value="avg">Fleet Avg</option>
        <option value="all">All Servers</option>
      </select>
      <div class="seg-group" role="group" aria-label="Chart metric">
        <button type="button" class="seg-btn chart-metric-btn" data-metric="avg_cpu" aria-pressed="true">CPU %</button>
        <button type="button" class="seg-btn chart-metric-btn" data-metric="avg_ram" aria-pressed="false">RAM %</button>
        <button type="button" class="seg-btn chart-metric-btn" data-metric="max_disk" aria-pressed="false">Disk %</button>
        <button type="button" class="seg-btn chart-metric-btn" data-metric="total_critical" aria-pressed="false">Crit CVEs</button>
        <button type="button" class="seg-btn chart-metric-btn" data-metric="total_kev" aria-pressed="false">KEV</button>
      </div>
      <div class="seg-group" role="group" aria-label="Chart timeframe">
        <button type="button" class="seg-btn chart-range-btn" data-hours="1" aria-pressed="false">1h</button>
        <button type="button" class="seg-btn chart-range-btn" data-hours="6" aria-pressed="false">6h</button>
        <button type="button" class="seg-btn chart-range-btn" data-hours="24" aria-pressed="true">24h</button>
        <button type="button" class="seg-btn chart-range-btn" data-hours="168" aria-pressed="false">7d</button>
      </div>
    </div>
  </div>
  <div id="fleet-chart-wrap" class="chart-svg-wrap">
    <svg id="fleet-history-svg" tabindex="0" viewBox="0 0 1000 112" preserveAspectRatio="none" role="img" aria-label="Historical fleet telemetry chart (use Left and Right arrow keys to inspect samples)"></svg>
    <div id="chart-tooltip" class="chart-tooltip" aria-live="polite"></div>
    <div id="chart-legend" class="chart-legend" hidden></div>
  </div>
</section>
<section aria-labelledby="fleet-nodes-heading">
<h2 id="fleet-nodes-heading" class="sr-only">Fleet servers</h2>
<div class="toolbar">
  <div class="search-wrap">
    <label class="sr-only" for="fleet-search">Filter servers</label>
    <input id="fleet-search" type="search" placeholder="Filter servers by hostname, tag, or status...">
    <p id="fleet-filter-status" class="filter-status" role="status" aria-live="polite" aria-atomic="true">{total}/{total} servers</p>
  </div>
  <div id="fleet-live-controls" class="refresh-controls" hidden>
    <button id="fleet-export-btn" class="ctrl-btn" type="button" title="Export full HTML or JSON fleet report">Export</button>
    <button id="fleet-rescan-all" class="ctrl-btn" type="button" hidden title="Trigger a fresh CVE &amp; EOL security scan on all fleet servers">Rescan All</button>
    <button id="fleet-hub-rescan-all" class="ctrl-btn" type="button" hidden title="Trigger an immediate Hub-side CVE &amp; EOL rescan for offline/air-gapped nodes">Rescan by Hub</button>
    <button id="fleet-refresh-now" class="ctrl-btn" type="button">Refresh</button>
    <button id="fleet-autorefresh-toggle" class="auto-btn" type="button" aria-pressed="true"><span class="auto-dot" aria-hidden="true"></span><span class="auto-label">Auto 30s</span></button>
  </div>
</div>
<div id="fleet-table-region" tabindex="0" aria-label="Fleet servers table" class="table-wrapper">
<table id="fleet-table">
<caption class="sr-only">Monitored fleet servers with status, metrics, CVEs, EOL issues, and controls</caption>
<thead><tr><th scope="col" class="status-col" aria-sort="none"><button type="button" class="sort-btn" data-sort-key="status" title="Sort by status">St<span class="sort-ind" aria-hidden="true">⇅</span></button></th><th scope="col" aria-sort="ascending"><button type="button" class="sort-btn" data-sort-key="hostname">Hostname<span class="sort-ind" aria-hidden="true">↑</span></button></th><th scope="col" aria-sort="none"><button type="button" class="sort-btn" data-sort-key="tags">Tags<span class="sort-ind" aria-hidden="true">⇅</span></button></th><th scope="col" class="num-col" aria-sort="none"><button type="button" class="sort-btn" data-sort-key="cpu">CPU<span class="sort-ind" aria-hidden="true">⇅</span></button></th><th scope="col" class="num-col" aria-sort="none"><button type="button" class="sort-btn" data-sort-key="ram">RAM<span class="sort-ind" aria-hidden="true">⇅</span></button></th><th scope="col" class="num-col" aria-sort="none"><button type="button" class="sort-btn" data-sort-key="disk">Disk<span class="sort-ind" aria-hidden="true">⇅</span></button></th><th scope="col" aria-sort="none"><button type="button" class="sort-btn" data-sort-key="uptime">Uptime<span class="sort-ind" aria-hidden="true">⇅</span></button></th><th scope="col" aria-sort="none"><button type="button" class="sort-btn" data-sort-key="cve">CRIT / HIGH / KEV<span class="sort-ind" aria-hidden="true">⇅</span></button></th><th scope="col" aria-sort="none"><button type="button" class="sort-btn" data-sort-key="eol">EOL<span class="sort-ind" aria-hidden="true">⇅</span></button></th><th scope="col" aria-sort="none"><button type="button" class="sort-btn" data-sort-key="checks" title="Failed Databases / Failed Endpoints (configured in [[databases]] &amp; [[endpoints]])">DB/EP<span class="sort-ind" aria-hidden="true">⇅</span></button></th><th scope="col" aria-sort="none"><button type="button" class="sort-btn" data-sort-key="version">Ver<span class="sort-ind" aria-hidden="true">⇅</span></button></th><th id="ctrl-col-header" scope="col" class="ctrl-col" hidden>Actions</th></tr></thead>
<tbody>
"##,
        favicon = SHIELD_FAVICON_DATA_URI,
        theme_init = THEME_INIT_SCRIPT,
        shield_svg = SHIELD_LOGO_SVG,
        updated_iso = escape_html(&updated_iso),
        updated_time = escape_html(&updated_time),
        version = escape_html(env!("CARGO_PKG_VERSION")),
        online = online_count,
        total = nodes.len(),
        total_critical = total_critical,
        total_kev = total_kev,
        total_eol = total_eol,
    );

    for n in nodes {
        let stale = now.saturating_sub(n.reported_at) > stale_after_secs;
        let (st_cls, st_lbl) = if stale {
            ("status-stale", "Stale")
        } else {
            ("status-online", "Online")
        };
        let tags = if n.tags.is_empty() {
            "-".to_string()
        } else {
            n.tags.join(", ")
        };
        let crit_slot = if n.critical_cves > 0 {
            format!(
                "<span class=\"cve-slot\"><span class=\"chip chip-crit\">C:{}</span></span>",
                n.critical_cves
            )
        } else {
            "<span class=\"cve-slot cve-zero\">C:0</span>".to_string()
        };
        let high_slot = if n.high_cves > 0 {
            format!("<span class=\"cve-slot\">H:{}</span>", n.high_cves)
        } else {
            "<span class=\"cve-slot cve-zero\">H:0</span>".to_string()
        };
        let kev_slot = if n.kev_cves > 0 {
            format!(
                "<span class=\"cve-slot\"><span class=\"chip chip-kev\">KEV {}</span></span>",
                n.kev_cves
            )
        } else {
            "<span class=\"cve-slot cve-zero\"></span>".to_string()
        };
        let has_scan_error = n.scan_error.as_deref().is_some_and(|e| !e.is_empty());
        let is_scanning = !n.security_scan_completed
            && !has_scan_error
            && n.critical_cves == 0
            && n.high_cves == 0
            && n.kev_cves == 0
            && n.eol_issues == 0;
        let cve_cell = if has_scan_error
            && n.critical_cves == 0
            && n.high_cves == 0
            && n.kev_cves == 0
        {
            format!(
                "<td><span class=\"chip chip-warn\" title=\"{}\">Feed Error</span></td>",
                escape_html(
                    n.scan_error
                        .as_deref()
                        .unwrap_or("Security feeds unreachable")
                )
            )
        } else if is_scanning {
            "<td><span class=\"chip chip-scan\">Scanning...</span></td>".to_string()
        } else {
            let hub_title = if has_scan_error {
                format!(
                    " title=\"Partial scan warning: {}\"",
                    escape_html(
                        n.scan_error
                            .as_deref()
                            .unwrap_or("Security feeds unreachable")
                    )
                )
            } else if n.scan_source.as_deref() == Some("hub") {
                " title=\"Scanned by Fleet Hub on behalf of offline node\"".to_string()
            } else {
                String::new()
            };
            let third_slot = if n.kev_cves > 0 {
                kev_slot
            } else if has_scan_error {
                format!(
                    "<span class=\"cve-slot\"><span class=\"chip chip-warn\" title=\"{}\">Err</span></span>",
                    escape_html(
                        n.scan_error
                            .as_deref()
                            .unwrap_or("Security feeds unreachable")
                    )
                )
            } else {
                kev_slot
            };
            format!("<td><span class=\"cve-grid\"{hub_title}>{crit_slot}{high_slot}{third_slot}</span></td>")
        };
        let eol_cell = if has_scan_error && n.eol_issues == 0 {
            format!(
                "<td class=\"muted-cell\" title=\"{}\">-</td>",
                escape_html(
                    n.scan_error
                        .as_deref()
                        .unwrap_or("Security feeds unreachable")
                )
            )
        } else if is_scanning {
            "<td class=\"muted-cell\">&hellip;</td>".to_string()
        } else if n.eol_issues > 0 {
            format!(
                "<td><span class=\"chip chip-warn\">{}</span></td>",
                n.eol_issues
            )
        } else {
            "<td class=\"muted-cell\">0</td>".to_string()
        };
        let checks_tip = format!(
            "Databases failed: {} (of {} configured)\nEndpoints failed: {} (of {} configured)",
            n.databases_unhealthy, n.databases_total, n.endpoints_unhealthy, n.endpoints_total
        );
        let checks_cell = if n.databases_unhealthy > 0 || n.endpoints_unhealthy > 0 {
            format!(
                "<td title=\"{}\"><span class=\"chip chip-crit\">{}/{}</span></td>",
                escape_html(&checks_tip),
                n.databases_unhealthy,
                n.endpoints_unhealthy
            )
        } else {
            format!(
                "<td class=\"muted-cell\" title=\"{}\">0/0</td>",
                escape_html(&checks_tip)
            )
        };
        let escaped_host = escape_html(&n.hostname);
        let delayed_chip = if !has_scan_error {
            let interval_h = n.scan_interval_hours.unwrap_or(6).max(1);
            let grace_secs = (interval_h as i64) * 3600 + 3600;
            if let Some(last_ts) = n.last_security_scan_at.filter(|&t| t > 0) {
                let age = now.saturating_sub(last_ts);
                if age > grace_secs {
                    let hrs = age / 3600;
                    let mins = (age % 3600) / 60;
                    let age_lbl = if hrs >= 24 {
                        format!("{}d {}h", hrs / 24, hrs % 24)
                    } else if mins > 0 {
                        format!("{hrs}h {mins}m")
                    } else {
                        format!("{hrs}h")
                    };
                    format!(
                        "<span class=\"chip chip-warn\" title=\"Security scan is overdue: last completed {} ago (expected every {}h)\">Scan delayed</span>",
                        escape_html(&age_lbl),
                        interval_h
                    )
                } else {
                    String::new()
                }
            } else {
                String::new()
            }
        } else {
            String::new()
        };
        let cve_score = (n.kev_cves as u64) * 1_000_000
            + (n.critical_cves as u64) * 1_000
            + (n.high_cves as u64);
        let checks_score = n.databases_unhealthy + n.endpoints_unhealthy;
        let status_num = if stale { 0 } else { 1 };
        let _ = writeln!(
            html,
            "<tr data-status=\"{status_num}\" data-hostname=\"{host_attr}\" data-tags=\"{tags_attr}\" data-cpu=\"{cpu:.2}\" data-ram=\"{ram_pct:.2}\" data-disk=\"{disk:.2}\" data-uptime=\"{uptime_secs}\" data-cve=\"{cve_score}\" data-eol=\"{eol}\" data-checks=\"{checks_score}\" data-version=\"{ver_attr}\"><td class=\"status-col\"><span class=\"status-dot-only {st_cls}\" title=\"{st_lbl}\" aria-label=\"{st_lbl}\" role=\"img\"></span></td><td class=\"host-cell\"><div class=\"host-cell-inner\"><a class=\"host-link\" href=\"/report/node/{host_href}\"><code>{host}</code></a>{delayed_chip}</div></td><td class=\"muted-cell\">{tags}</td><td class=\"num-col\">{cpu:.1}%</td><td class=\"num-col\">{ram}</td><td class=\"num-col\">{disk:.1}%</td><td class=\"muted-cell\">{uptime}</td>{cve_cell}{eol_cell}{checks_cell}<td class=\"muted-cell ver-cell\"><code>{ver}</code></td><td class=\"ctrl-col\" hidden></td></tr>",
            status_num = status_num,
            host_attr = escaped_host,
            tags_attr = escape_html(&tags),
            ram_pct = n.ram_usage_percent(),
            uptime_secs = n.uptime_secs,
            cve_score = cve_score,
            eol = n.eol_issues,
            checks_score = checks_score,
            ver_attr = escape_html(&n.sentinel_version),
            st_cls = st_cls,
            st_lbl = st_lbl,
            host_href = escape_html(&encode_url_segment(&n.hostname)),
            host = escaped_host,
            delayed_chip = delayed_chip,
            tags = escape_html(&tags),
            cpu = n.cpu_usage_percent,
            ram = escape_html(&format_memory_pair(n.ram_used_bytes, n.ram_total_bytes)),
            disk = n.disk_max_used_percent,
            uptime = escape_html(&format_uptime(n.uptime_secs)),
            cve_cell = cve_cell,
            eol_cell = eol_cell,
            checks_cell = checks_cell,
            ver = escape_html(&n.sentinel_version),
        );
    }

    html.push_str(
        r##"<tr id="fleet-empty-row" hidden><td colspan="11" class="empty-cell">No servers match the active filter.</td></tr>
</tbody></table></div></section></main></div>
<dialog id="export-dialog" class="settings-modal" aria-labelledby="export-title">
  <div class="modal-head">
    <div>
      <h2 id="export-title">Export Full Fleet Report</h2>
      <div class="meta">Choose report format and servers to include (uses your current theme).</div>
    </div>
    <button id="export-close" type="button" class="ctrl-btn" aria-label="Close export dialog">Close</button>
  </div>
  <div class="modal-body">
    <label class="gui-field">
      <span class="gui-label">Report format</span>
      <select id="export-format-select" class="gui-input">
        <option value="html">Full HTML Report (offline-ready, current theme)</option>
        <option value="json">Full JSON Report (structured telemetry &amp; CVEs)</option>
      </select>
    </label>
    <div style="display:flex;justify-content:space-between;align-items:center;gap:0.5rem;">
      <span id="export-selected-count" class="gui-label" role="status" aria-live="polite">All servers selected</span>
      <div class="modal-actions">
        <button id="export-select-all" type="button" class="ctrl-btn">Select all</button>
        <button id="export-clear-all" type="button" class="ctrl-btn">Clear</button>
      </div>
    </div>
    <div id="export-hosts-list" class="export-hosts-list" role="group" aria-label="Select servers to export"></div>
  </div>
  <div class="modal-footer">
    <span id="export-status" class="modal-status" role="status" aria-live="polite" style="display:inline-flex;align-items:center;gap:0.4rem;"></span>
    <div class="modal-actions">
      <button id="export-download-btn" type="button" class="ctrl-btn">Download Report</button>
    </div>
  </div>
</dialog>
<dialog id="settings-dialog" class="settings-modal" aria-labelledby="settings-title">
  <div class="modal-head">
    <div>
      <h2 id="settings-title">Server Settings</h2>
      <div id="settings-sub" class="meta"></div>
    </div>
    <button id="settings-close" type="button" class="ctrl-btn" aria-label="Close settings">Close</button>
  </div>
  <div class="modal-tabs-bar">
    <div class="modal-tabs" role="tablist" aria-label="Settings sections">
      <button id="settings-tab-config" type="button" class="modal-tab" role="tab" aria-selected="true" aria-controls="settings-pane-config" tabindex="0">Configuration</button>
      <button id="settings-tab-mcp" type="button" class="modal-tab" role="tab" aria-selected="false" aria-controls="settings-pane-mcp" tabindex="-1">MCP Client Setup</button>
    </div>
    <button id="settings-mode-toggle" type="button" class="ctrl-btn modal-mode-btn" aria-pressed="false" title="Switch to GUI form editor">GUI</button>
  </div>
  <div id="settings-pane-config" class="modal-body" role="tabpanel" aria-labelledby="settings-tab-config">
    <div id="settings-loading" class="modal-loading" role="status" aria-live="polite" hidden>
      <span class="spinner" aria-hidden="true"></span>
      <span>Loading configuration over SSH...</span>
    </div>
    <div id="settings-pane-raw">
      <label class="sr-only" for="settings-editor">TOML configuration</label>
      <textarea id="settings-editor" class="settings-textarea" spellcheck="false"></textarea>
    </div>
    <div id="settings-pane-gui" hidden>
      <div id="settings-gui-form"></div>
    </div>
  </div>
  <div id="settings-pane-mcp" class="modal-body" role="tabpanel" aria-labelledby="settings-tab-mcp" hidden>
    <div class="meta">1. Open local SSH tunnel (from your Mac/workstation):</div>
    <pre id="mcp-tunnel-pre" class="mcp-pre" tabindex="0"></pre>
    <div class="meta">2. Add this Streamable HTTP MCP server to Gemini / Antigravity / Cursor / Claude:</div>
    <pre id="mcp-snippet-pre" class="mcp-pre" tabindex="0"></pre>
    <div class="modal-actions">
      <button id="mcp-reveal-btn" type="button" class="ctrl-btn">Reveal token</button>
      <button id="mcp-copy-btn" type="button" class="ctrl-btn">Copy JSON</button>
    </div>
  </div>
  <div id="settings-discard-bar" class="discard-bar" role="alert" hidden>
    <span>You have unsaved configuration changes. Discard changes and close?</span>
    <div class="modal-actions">
      <button id="settings-discard-cancel" type="button" class="ctrl-btn">Keep Editing</button>
      <button id="settings-discard-confirm" type="button" class="ctrl-btn ctrl-btn-danger">Discard &amp; Close</button>
    </div>
  </div>
  <div id="settings-modal-footer" class="modal-footer">
    <span id="settings-status" class="modal-status" role="status" aria-live="polite"></span>
    <div class="modal-actions">
      <label class="meta"><input id="settings-restart-chk" type="checkbox" checked> Restart after save</label>
      <button id="settings-reload" type="button" class="ctrl-btn">Reload</button>
      <button id="settings-save" type="button" class="ctrl-btn">Validate &amp; Save</button>
    </div>
  </div>
</dialog>
<div id="fleet-toast-region" role="region" aria-label="Notifications" class="toast-stack"></div>
<div id="fleet-alert-live" class="sr-only" aria-live="polite" aria-atomic="true"></div>
<script>"##,
    );
    html.push_str(SHARED_UI_JS);
    html.push_str("</script>\n<script>");
    html.push_str(FLEET_OVERVIEW_SCRIPT);
    html.push_str("</script>\n</body></html>");

    html
}

/// Render a full, interactive, WCAG 2.2 AA per-host report for a single server in the Fleet Hub,
/// placing Security Findings & CVEs right at the top for immediate triage.
pub fn render_fleet_node_html(node: &FleetNodeReport, stale_after_secs: i64) -> String {
    let now = Utc::now().timestamp();
    let stale = now.saturating_sub(node.reported_at) > stale_after_secs;
    let (st_cls, st_lbl) = if stale {
        ("status-stale", "Stale")
    } else {
        ("status-online", "Online")
    };
    let reported_iso = chrono::DateTime::from_timestamp(node.reported_at, 0)
        .map(|dt| dt.to_rfc3339())
        .unwrap_or_else(|| node.reported_at.to_string());
    let nvd_ts = node
        .top_cves
        .iter()
        .filter(|c| c.ecosystem.eq_ignore_ascii_case("NVD/Runtime") && c.last_seen_at > 0)
        .map(|c| c.last_seen_at)
        .max();
    let osv_ts = node
        .top_cves
        .iter()
        .filter(|c| {
            let eco = c.ecosystem.to_ascii_uppercase();
            !eco.starts_with("NVD")
                && !eco.starts_with("DNF")
                && !eco.starts_with("APT")
                && c.last_seen_at > 0
        })
        .map(|c| c.last_seen_at)
        .max();
    let distro_ts = node
        .top_cves
        .iter()
        .filter(|c| {
            let eco = c.ecosystem.to_ascii_uppercase();
            (eco.starts_with("DNF") || eco.starts_with("APT")) && c.last_seen_at > 0
        })
        .map(|c| c.last_seen_at)
        .max();
    let kev_ts = node
        .top_cves
        .iter()
        .filter(|c| c.in_kev && c.last_seen_at > 0)
        .map(|c| c.last_seen_at)
        .max();
    let eol_ts = node
        .eol_findings
        .iter()
        .filter(|e| e.checked_at > 0)
        .map(|e| e.checked_at)
        .max();
    let last_scan_ts = [
        node.last_security_scan_at.filter(|&t| t > 0),
        nvd_ts,
        osv_ts,
        distro_ts,
        kev_ts,
        eol_ts,
    ]
    .into_iter()
    .flatten()
    .max();
    let scan_interval_h = node.scan_interval_hours.unwrap_or(6).max(1);
    let scan_overdue_age: Option<i64> = last_scan_ts.and_then(|ts| {
        let age = now.saturating_sub(ts);
        if age > (scan_interval_h as i64) * 3600 + 3600 {
            Some(age)
        } else {
            None
        }
    });
    let fmt_rel = |ts: i64| -> String {
        let age = now.saturating_sub(ts);
        if age < 60 {
            "just now".to_string()
        } else if age < 3600 {
            format!("{}m ago", age / 60)
        } else if age < 86_400 {
            let h = age / 3600;
            let m = (age % 3600) / 60;
            if m > 0 {
                format!("{h}h {m}m ago")
            } else {
                format!("{h}h ago")
            }
        } else {
            let d = age / 86_400;
            let h = (age % 86_400) / 3600;
            if h > 0 {
                format!("{d}d {h}h ago")
            } else {
                format!("{d}d ago")
            }
        }
    };
    let last_scan_html = match last_scan_ts {
        Some(ts) => {
            let iso = chrono::DateTime::from_timestamp(ts, 0)
                .map(|dt| dt.to_rfc3339())
                .unwrap_or_else(|| ts.to_string());
            let rel = fmt_rel(ts);
            let mut feed_entries: Vec<(&str, i64)> = Vec::new();
            if let Some(t) = nvd_ts {
                feed_entries.push(("NVD 2.0", t));
            }
            if let Some(t) = osv_ts {
                feed_entries.push(("OSV.dev", t));
            }
            if let Some(t) = distro_ts {
                feed_entries.push(("Distro (DNF/APT)", t));
            }
            if let Some(t) = kev_ts {
                feed_entries.push(("CISA KEV", t));
            }
            if let Some(t) = eol_ts {
                feed_entries.push(("endoflife.date", t));
            }
            let feeds_json = serde_json::to_string(&feed_entries).unwrap_or_else(|_| "[]".into());
            let mut tip_lines = vec![format!("Last scan: {rel}")];
            for (name, fts) in &feed_entries {
                tip_lines.push(format!("- {name}: {}", fmt_rel(*fts)));
            }
            if node.scan_source.as_deref() == Some("hub") {
                tip_lines.push("Scanned by: Fleet Hub".to_string());
            }
            let fallback_tip = tip_lines.join("\n");
            let scan_via_attr = if node.scan_source.as_deref() == Some("hub") {
                " data-scan-via=\"Fleet Hub\""
            } else {
                ""
            };
            let overdue_pill = if scan_overdue_age.is_some() {
                format!(
                    " <span class=\"badge st-outdated\" title=\"Expected every {}h\">overdue</span>",
                    scan_interval_h
                )
            } else {
                String::new()
            };
            format!(
                " · Last scan: <time data-iso=\"{iso}\" data-format=\"relative\" data-feeds=\"{feeds}\"{scan_via} title=\"{tip}\">{rel}</time>{overdue_pill}",
                iso = escape_html(&iso),
                feeds = escape_html(&feeds_json),
                scan_via = scan_via_attr,
                tip = escape_html(&fallback_tip),
                rel = escape_html(&rel),
                overdue_pill = overdue_pill,
            )
        }
        None => String::new(),
    };
    let tags = if node.tags.is_empty() {
        "none".to_string()
    } else {
        node.tags.join(", ")
    };

    let mut html = String::with_capacity(30 * 1024);
    let _ = write!(
        html,
        r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<link rel="icon" type="image/svg+xml" href="{favicon}">
<script>{theme_init}</script>
<title>{host} | Sentinel-Monitor Fleet</title>
<style>
[hidden] {{ display: none !important; }}
:root {{
  color-scheme: light dark;
  --bg: light-dark(#f8fafc, #090c12);
  --surface: light-dark(#ffffff, #11161f);
  --surface-alt: light-dark(#f1f5f9, #171e2b);
  --border: light-dark(#e2e8f0, #222b3a);
  --control-border: light-dark(#64748b, #6b7280);
  --text: light-dark(#0f172a, #e6edf3);
  --muted: light-dark(#475569, #8b98ab);
  --accent: light-dark(#0369a1, #38bdf8);
  --accent-solid-bg: light-dark(#e2e8f0, #334155);
  --accent-solid-fg: light-dark(#0f172a, #f8fafc);
  --crit-bg: light-dark(#fef2f2, rgba(239, 68, 68, 0.16));
  --crit-fg: light-dark(#b91c1c, #fca5a5);
  --crit-bd: light-dark(#fecaca, rgba(239, 68, 68, 0.35));
  --high-bg: light-dark(#fff7ed, rgba(249, 115, 22, 0.16));
  --high-fg: light-dark(#9a3412, #fdba74);
  --high-bd: light-dark(#fed7aa, rgba(249, 115, 22, 0.35));
  --warn-bg: light-dark(#fffbeb, rgba(245, 158, 11, 0.16));
  --warn-fg: light-dark(#92400e, #fcd34d);
  --warn-bd: light-dark(#fde68a, rgba(245, 158, 11, 0.34));
  --kev-bg: light-dark(#f5f3ff, rgba(139, 92, 246, 0.18));
  --kev-fg: light-dark(#6d28d9, #c4b5fd);
  --kev-bd: light-dark(#ddd6fe, rgba(139, 92, 246, 0.38));
  --ok-bg: light-dark(#f0fdf4, rgba(34, 197, 94, 0.15));
  --ok-fg: light-dark(#15803d, #86efac);
  --ok-bd: light-dark(#bbf7d0, rgba(34, 197, 94, 0.32));
  font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
}}
:root:has(> head > meta[name="color-scheme"][content="dark"]) {{ color-scheme: dark; }}
:root:has(> head > meta[name="color-scheme"][content="light"]) {{ color-scheme: light; }}
* {{ box-sizing: border-box; }}
body {{ margin: 0; background: var(--bg); color: var(--text); line-height: 1.45; }}
.container {{ max-inline-size: 1440px; margin-inline: auto; padding: 0.75rem 1.2rem 2rem; }}
header {{ border-bottom: 1px solid var(--border); padding-bottom: 0.65rem; margin-bottom: 0.85rem; display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 0.75rem; }}
.brand-row {{ display: flex; align-items: center; gap: 0.65rem; }}
.brand-link {{ display: inline-flex; align-items: center; gap: 0.65rem; color: inherit; text-decoration: none; border-radius: 8px; }}
.brand-link:hover h1 {{ color: var(--accent); }}
h1 {{ margin: 0; font-size: 1.22rem; display: flex; flex-wrap: wrap; align-items: center; gap: 0.55rem; }}
h2 {{ margin: 1.2rem 0 0.55rem; font-size: 1.05rem; }}
.meta {{ color: var(--muted); font-size: 0.8rem; margin-top: 0.12rem; }}
.back-link {{ display: inline-block; padding: 0.3rem 0.68rem; border: 1px solid var(--control-border); border-radius: 7px; background: var(--surface); color: var(--text); text-decoration: none; font-size: 0.8rem; font-weight: 600; }}
.back-link:hover {{ background: var(--surface-alt); border-color: var(--text); }}
.theme-icon-btn {{ inline-size: 30px; block-size: 30px; padding: 0; border: 1px solid var(--control-border); border-radius: 7px; background: var(--surface); color: var(--muted); display: inline-flex; align-items: center; justify-content: center; cursor: pointer; }}
.theme-icon-btn:hover {{ background: var(--surface-alt); color: var(--text); }}
.scan-banner {{ padding: 0.55rem 0.85rem; margin-bottom: 0.75rem; border: 1px solid var(--warn-bd); border-radius: 8px; background: var(--warn-bg); color: var(--warn-fg); font-size: 0.84rem; font-weight: 600; }}
.jump-nav {{ display: flex; flex-wrap: wrap; gap: 0.4rem; margin-bottom: 0.75rem; }}
.jump-nav a {{ padding: 0.24rem 0.65rem; border: 1px solid var(--control-border); border-radius: 999px; background: var(--surface); color: var(--text); font-size: 0.78rem; font-weight: 600; text-decoration: none; }}
.jump-nav a:hover {{ background: var(--surface-alt); }}
.kpi-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(175px, 1fr)); gap: 0.6rem; margin-bottom: 0.9rem; }}
.card {{ background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 0.6rem 0.85rem; }}
.kpi-label {{ font-size: 0.71rem; text-transform: uppercase; letter-spacing: 0.04em; font-weight: 600; color: var(--muted); }}
.kpi-value {{ font-size: 1.2rem; font-weight: 700; margin-top: 0.12rem; font-variant-numeric: tabular-nums; }}
.kpi-sub {{ font-size: 0.76rem; color: var(--muted); margin-top: 0.1rem; }}
.status-dot-wrap {{ display: inline-flex; align-items: center; gap: 0.35rem; font-size: 0.8rem; font-weight: 600; }}
.status-dot {{ inline-size: 7px; block-size: 7px; border-radius: 50%; }}
.status-online {{ color: var(--ok-fg); }}
.status-online .status-dot {{ background: #22c55e; }}
.status-stale {{ color: var(--crit-fg); }}
.status-stale .status-dot {{ background: #ef4444; }}
.badge {{ display: inline-block; padding: 0.1rem 0.48rem; border: 1px solid transparent; border-radius: 6px; font-size: 0.74rem; font-weight: 700; white-space: nowrap; }}
.st-ok, .st-current {{ background: var(--ok-bg); color: var(--ok-fg); border-color: var(--ok-bd); }}
.st-fail, .sev-critical, .st-eol {{ background: var(--crit-bg); color: var(--crit-fg); border-color: var(--crit-bd); }}
.sev-high, .st-eol_soon {{ background: var(--high-bg); color: var(--high-fg); border-color: var(--high-bd); }}
.sev-medium, .st-outdated, .st-warn {{ background: var(--warn-bg); color: var(--warn-fg); border-color: var(--warn-bd); }}
.sev-low {{ background: var(--surface-alt); color: var(--text); border-color: var(--border); }}
.st-kev {{ background: var(--kev-bg); color: var(--kev-fg); border-color: var(--kev-bd); }}
.st-ai {{ background: var(--surface-alt); color: var(--accent); border-color: var(--border); }}
.scan-warn {{ padding: 0.5rem 0.75rem; margin: 0.5rem 0; border: 1px solid var(--warn-bd); border-radius: 7px; background: var(--warn-bg); color: var(--warn-fg); font-size: 0.82rem; font-weight: 600; }}
.fix-ver {{ font-size: 0.74rem; color: var(--muted); margin-top: 0.12rem; }}
.st-ai {{ background: var(--surface-alt); color: var(--accent); border-color: var(--border); }}
.st-unknown {{ background: var(--surface-alt); color: var(--muted); border-color: var(--border); }}
.table-wrapper {{ overflow-x: auto; border: 1px solid var(--border); border-radius: 10px; background: var(--surface); scroll-padding-top: 2.5rem; }}
table {{ width: 100%; border-collapse: separate; border-spacing: 0; font-size: 0.86rem; }}
th, td {{ text-align: left; padding: 0.48rem 0.72rem; border-bottom: 1px solid var(--border); vertical-align: top; }}
th {{ background: var(--surface-alt); font-weight: 600; font-size: 0.73rem; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); white-space: nowrap; }}
tbody tr:last-child td {{ border-bottom: none; }}
tbody tr:hover {{ background: var(--surface-alt); }}
.nowrap {{ white-space: nowrap; }}
.cve-ref-link {{ color: var(--accent); text-decoration: none; font-weight: 600; }}
.cve-ref-link:hover {{ text-decoration: underline; }}
.section-head {{ margin: 1.2rem 0 0.55rem; }}
.section-toggle-btn {{ padding: 0.15rem 0.25rem; margin-inline-start: -0.25rem; border: none; border-radius: 6px; background: transparent; color: var(--text); font: inherit; font-weight: 700; display: inline-flex; align-items: center; gap: 0.4rem; cursor: pointer; text-align: left; }}
.section-toggle-btn:hover {{ color: var(--accent); }}
.section-toggle-btn svg {{ color: var(--muted); transition: transform 0.15s ease; flex-shrink: 0; }}
.section-toggle-btn:hover svg {{ color: var(--accent); }}
.section-toggle-btn[aria-expanded="false"] svg {{ transform: rotate(-90deg); }}
.summary-toggle {{ margin-inline-start: 0.35rem; padding: 0; border: none; background: transparent; color: var(--accent); font-size: 0.78rem; font-weight: 500; text-decoration: underline; text-underline-offset: 2px; cursor: pointer; }}
.summary-toggle:hover {{ opacity: 0.8; }}
.toolbar {{ display: flex; flex-wrap: wrap; gap: 0.55rem; align-items: center; margin-bottom: 0.45rem; }}
.search-group {{ flex: 1 1 240px; max-inline-size: 380px; }}
.search-group input {{ inline-size: 100%; padding: 0.38rem 0.7rem; border: 1px solid var(--control-border); border-radius: 7px; background: var(--surface); color: var(--text); font-size: 0.84rem; }}
.filter-group {{ display: flex; flex-wrap: wrap; gap: 0.35rem; }}
.filter-btn {{ padding: 0.32rem 0.65rem; border: 1px solid var(--control-border); border-radius: 6px; background: var(--surface); color: var(--text); font-size: 0.79rem; font-weight: 600; cursor: pointer; }}
.filter-btn:hover {{ color: var(--text); border-color: var(--control-border); }}
.filter-btn[aria-pressed="true"] {{ background: var(--accent-solid-bg); color: var(--accent-solid-fg); border-color: var(--accent); box-shadow: inset 0 -2px 0 var(--accent); }}
.filter-status {{ margin: 0 0 0.45rem; font-size: 0.8rem; color: var(--muted); }}
.empty-cell {{ text-align: center; color: var(--muted); font-style: italic; padding: 1rem; }}
.brand-logo-link {{ display: inline-flex; border-radius: 8px; flex-shrink: 0; }}
.chart-card {{ background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 0.65rem 0.85rem 0.5rem; margin-bottom: 0.85rem; }}
.chart-head {{ display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 0.5rem; margin-bottom: 0.4rem; }}
.chart-title-group {{ display: flex; flex-wrap: wrap; align-items: baseline; gap: 0.55rem; }}
.chart-headline {{ font-size: 0.88rem; font-weight: 700; font-variant-numeric: tabular-nums; }}
.chart-sub {{ font-size: 0.76rem; color: var(--muted); font-variant-numeric: tabular-nums; }}
.chart-controls {{ display: flex; flex-wrap: wrap; align-items: center; gap: 0.4rem; }}
.seg-group {{ display: inline-flex; border-radius: 7px; }}
.seg-btn {{ padding: 0.24rem 0.54rem; min-block-size: 24px; border: 1px solid var(--control-border); margin-inline-start: -1px; background: var(--surface); color: var(--muted); font-size: 0.74rem; font-weight: 600; cursor: pointer; white-space: nowrap; }}
.seg-btn:first-child {{ margin-inline-start: 0; border-start-start-radius: 7px; border-end-start-radius: 7px; }}
.seg-btn:last-child {{ border-start-end-radius: 7px; border-end-end-radius: 7px; }}
.seg-btn[aria-pressed="true"] {{ background: var(--accent-solid-bg); color: var(--accent-solid-fg); border-color: var(--accent); box-shadow: inset 0 -2px 0 var(--accent); z-index: 1; position: relative; }}
@media (max-width: 640px) {{
  .chart-card {{ min-inline-size: 0; max-inline-size: 100%; overflow: hidden; }}
  .chart-head {{ flex-direction: column; align-items: stretch; gap: 0.45rem; min-inline-size: 0; }}
  .chart-controls {{ flex-direction: column; align-items: stretch; gap: 0.4rem; min-inline-size: 0; max-inline-size: 100%; }}
  .seg-group {{ display: flex; inline-size: 100%; max-inline-size: 100%; min-inline-size: 0; overflow-x: auto; scrollbar-width: none; }}
  .seg-group::-webkit-scrollbar {{ display: none; }}
  .seg-btn {{ flex: 1 0 auto; text-align: center; min-block-size: 28px; padding: 0.24rem 0.38rem; }}
}}
.chart-svg-wrap {{ position: relative; inline-size: 100%; }}
#node-history-svg {{ display: block; inline-size: 100%; block-size: 112px; }}
.chart-grid {{ stroke: var(--control-border); stroke-opacity: 0.45; stroke-width: 1; stroke-dasharray: 2 3; }}
.chart-axis {{ fill: var(--muted); font-size: 10px; font-variant-numeric: tabular-nums; }}
.chart-hover-line {{ stroke: var(--muted); stroke-width: 1; stroke-dasharray: 3 3; }}
.chart-tooltip {{ position: absolute; inset-block-start: 4px; inset-inline-end: 8px; padding: 0.18rem 0.5rem; border-radius: 6px; background: var(--surface-alt); border: 1px solid var(--border); font-size: 0.75rem; font-variant-numeric: tabular-nums; pointer-events: none; opacity: 0; transition: opacity 0.12s ease; }}
.spinner {{ inline-size: 14px; block-size: 14px; border: 2px solid var(--border); border-top-color: var(--accent); border-radius: 50%; animation: spin 0.75s linear infinite; flex-shrink: 0; }}
@keyframes spin {{ to {{ transform: rotate(360deg); }} }}
.toast-stack {{ position: fixed; inset-block-end: 0.9rem; inset-inline-end: 0.9rem; z-index: 80; display: flex; flex-direction: column; gap: 0.5rem; max-inline-size: min(380px, 92vw); pointer-events: none; }}
.toast-card {{ position: relative; inset: auto; margin: 0; pointer-events: auto; background: var(--surface); color: var(--text); border: 1px solid var(--border); border-inline-start: 4px solid var(--accent); border-radius: 9px; padding: 0.65rem 0.8rem; box-shadow: 0 10px 28px rgba(0, 0, 0, 0.32); display: flex; flex-direction: column; gap: 0.3rem; }}
.toast-card.toast-ok {{ border-color: var(--ok-bd); border-inline-start-color: #16a34a; }}
.toast-card.toast-info {{ border-color: var(--border); border-inline-start-color: var(--accent); }}
.toast-card.toast-err {{ border-color: var(--crit-bd); border-inline-start-color: #dc2626; }}
.toast-head {{ display: flex; align-items: center; gap: 0.45rem; font-size: 0.82rem; }}
.toast-close {{ margin-inline-start: auto; background: transparent; border: 1px solid var(--control-border); color: var(--text); border-radius: 5px; inline-size: 1.5rem; block-size: 1.5rem; cursor: pointer; font-weight: 700; line-height: 1; flex-shrink: 0; }}
.toast-body {{ font-size: 0.78rem; color: var(--muted); word-break: break-word; }}
.ui-tooltip {{ position: fixed; z-index: 120; max-inline-size: min(340px, 88vw); padding: 0.42rem 0.68rem; border-radius: 7px; background: light-dark(#334155, #1e293b); color: #f8fafc; border: 1px solid light-dark(rgba(51,65,85,0.22), rgba(148,163,184,0.28)); box-shadow: 0 8px 22px rgba(0, 0, 0, 0.22); font-size: 0.75rem; font-weight: 500; line-height: 1.4; white-space: pre-line; pointer-events: none; opacity: 0; transform: translateY(3px); transition: opacity 0.12s ease, transform 0.12s ease; }}
.ui-tooltip.ui-tooltip-visible {{ opacity: 1; transform: translateY(0); }}
.tip-head {{ display: flex; justify-content: space-between; align-items: baseline; gap: 1rem; padding-bottom: 0.3rem; margin-bottom: 0.3rem; border-bottom: 1px solid rgba(148,163,184,0.22); font-size: 0.76rem; }}
.tip-muted {{ color: #94a3b8; font-size: 0.71rem; font-variant-numeric: tabular-nums; }}
.tip-grid {{ display: flex; flex-direction: column; gap: 0.2rem; }}
.tip-row {{ display: flex; justify-content: space-between; align-items: baseline; gap: 1rem; }}
.tip-key {{ color: #cbd5e1; }}
.tip-val {{ color: #93c5fd; font-weight: 600; font-variant-numeric: tabular-nums; white-space: nowrap; }}
.tip-foot {{ margin-top: 0.32rem; padding-top: 0.28rem; border-top: 1px solid rgba(148,163,184,0.22); color: #fcd34d; font-size: 0.71rem; font-weight: 600; }}
@media (prefers-reduced-motion: reduce) {{ .ui-tooltip {{ transition: none; transform: none; }} }}
.sr-only {{ position: absolute; inline-size: 1px; block-size: 1px; overflow: hidden; clip-path: inset(50%); white-space: nowrap; }}
.skip-link {{ position: absolute; inset-block-start: -100px; inset-inline-start: 1rem; z-index: 100; padding: 0.45rem 0.8rem; border-radius: 7px; background: #0f172a; color: #ffffff; font-weight: 700; text-decoration: none; }}
.skip-link:focus-visible {{ inset-block-start: 0.6rem; }}
*:focus, *:focus-visible {{ outline: none; }}
</style>
</head>
<body data-hostname="{host}" data-scan-source="{scan_source}">
<a class="skip-link" href="#main-content">Skip to main content</a>
<div class="container">
<header>
  <div class="brand-row">
    <a class="brand-logo-link" href="/report" title="Return to Sentinel-Monitor Fleet overview" aria-label="Return to Fleet overview">
      {shield_svg}
    </a>
    <div>
      <h1><code>{host}</code> <span class="status-dot-wrap {st_cls}"><span class="status-dot" aria-hidden="true"></span>{st_lbl}</span></h1>
      <div class="meta">Reported <time data-iso="{reported_iso}">{reported_iso}</time>{last_scan_html} · Tags: {tags} · v{ver}</div>
    </div>
  </div>
  <div style="display:flex;align-items:center;gap:0.55rem;flex-wrap:wrap;">
    <button id="node-rescan-btn" class="back-link" type="button" hidden title="Run immediate CVE, KEV &amp; EOL security scan on this server">Rescan</button>
    <a class="back-link" href="/report">&larr; Fleet</a>
    <button id="theme-toggle-btn" class="theme-icon-btn" type="button" aria-label="Toggle color theme" title="Toggle color theme"></button>
  </div>
</header>
{scan_banner}
<nav class="jump-nav" aria-label="Report sections">
  <a href="#cve-heading">Security Findings &amp; CVEs ({total_cves})</a>
  <a href="#eol-heading">OS &amp; Runtime EOL ({eol})</a>
  {ports_nav}
  {io_nav}
  {db_nav}
  {ep_nav}
</nav>
<main id="main-content" tabindex="-1">
<section class="chart-card" aria-labelledby="node-chart-heading">
  <h2 id="node-chart-heading" class="sr-only">Historical metrics for {host}</h2>
  <div class="chart-head">
    <div class="chart-title-group">
      <span id="node-chart-headline" class="chart-headline">CPU: -</span>
      <span id="node-chart-sub" class="chart-sub">Loading history...</span>
    </div>
    <div class="chart-controls">
      <div class="seg-group" role="group" aria-label="Chart metric">
        <button type="button" class="seg-btn chart-metric-btn" data-metric="cpu" aria-pressed="true">CPU %</button>
        <button type="button" class="seg-btn chart-metric-btn" data-metric="ram" aria-pressed="false">RAM %</button>
        <button type="button" class="seg-btn chart-metric-btn" data-metric="disk" aria-pressed="false">Disk %</button>
        <button type="button" class="seg-btn chart-metric-btn" data-metric="critical_cves" aria-pressed="false">Crit CVEs</button>
        <button type="button" class="seg-btn chart-metric-btn" data-metric="kev_cves" aria-pressed="false">KEV</button>
      </div>
      <div class="seg-group" role="group" aria-label="Chart timeframe">
        <button type="button" class="seg-btn chart-range-btn" data-hours="1" aria-pressed="false">1h</button>
        <button type="button" class="seg-btn chart-range-btn" data-hours="6" aria-pressed="false">6h</button>
        <button type="button" class="seg-btn chart-range-btn" data-hours="24" aria-pressed="true">24h</button>
        <button type="button" class="seg-btn chart-range-btn" data-hours="168" aria-pressed="false">7d</button>
      </div>
    </div>
  </div>
  <div class="chart-svg-wrap">
    <svg id="node-history-svg" tabindex="0" viewBox="0 0 1000 112" preserveAspectRatio="none" role="img" aria-label="Historical telemetry chart for {host}"></svg>
    <div id="node-chart-tooltip" class="chart-tooltip" aria-live="polite"></div>
  </div>
</section>
<div class="kpi-grid">
  <div class="card"><div class="kpi-label">Critical / High CVEs</div><div class="kpi-value">{crit} / {high}</div><div class="kpi-sub">Medium: {med} · Low: {low}</div></div>
  <div class="card"><div class="kpi-label">CISA KEV / EOL Issues</div><div class="kpi-value">{kev} / {eol}</div><div class="kpi-sub">Tracked findings: {total_cves}</div></div>
  <div class="card"><div class="kpi-label">CPU Usage</div><div class="kpi-value">{cpu:.1}%</div><div class="kpi-sub">Load avg 1m: {load:.2}</div></div>
  <div class="card"><div class="kpi-label">Memory</div><div class="kpi-value">{ram_pct:.1}%</div><div class="kpi-sub">{ram_pair}</div></div>
  <div class="card"><div class="kpi-label">Max Disk</div><div class="kpi-value">{disk:.1}%</div><div class="kpi-sub">I/O: R {disk_r} · W {disk_w}</div></div>
  <div class="card"><div class="kpi-label">Uptime &amp; Net</div><div class="kpi-value">{uptime}</div><div class="kpi-sub">RX {net_rx} · TX {net_tx} · Ports: {ports}</div></div>
</div>
<section aria-labelledby="cve-heading">
<h2 id="cve-heading" class="section-head">
  <button type="button" class="section-toggle-btn" aria-expanded="true" aria-controls="cve-section-body" title="Collapse section">
    <span>Security Findings &amp; CVEs (<span id="cve-visible-count">{total_cves}</span> shown)</span>
    <svg viewBox="0 0 16 16" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="4 6 8 10 12 6"/></svg>
  </button>
</h2>
<div id="cve-section-body">
<div class="toolbar">
  <div class="search-group">
    <label class="sr-only" for="cve-search">Filter security findings</label>
    <input id="cve-search" type="search" placeholder="Search CVE ID, package, ecosystem, or summary...">
  </div>
  <div class="filter-group" role="group" aria-label="Filter by severity">
    <button type="button" class="filter-btn" data-sev="ALL" aria-pressed="true">All ({total_cves})</button>
    <button type="button" class="filter-btn" data-sev="CRITICAL" aria-pressed="false">Critical ({crit_shown})</button>
    <button type="button" class="filter-btn" data-sev="HIGH" aria-pressed="false">High ({high_shown})</button>
    <button type="button" class="filter-btn" data-sev="MEDIUM" aria-pressed="false">Medium ({med_shown})</button>
    <button type="button" class="filter-btn" data-sev="LOW" aria-pressed="false">Low ({low_shown})</button>
    <button type="button" class="filter-btn" data-sev="KEV" aria-pressed="false">KEV ({kev_shown})</button>
    {ai_filter_btn}
  </div>
</div>
<p id="cve-filter-status" class="filter-status" role="status" aria-live="polite" aria-atomic="true">Showing {total_cves} of {total_cves} findings.</p>
<div tabindex="0" aria-label="Security findings table" class="table-wrapper">
<table id="cve-table">
<caption class="sr-only">Security findings and CVEs for {host}</caption>
<thead><tr><th scope="col">Severity</th><th scope="col">Advisory / CVE</th><th scope="col">Package</th><th scope="col">Version</th><th scope="col">Ecosystem</th><th scope="col">Summary</th></tr></thead>
<tbody>
"##,
        favicon = SHIELD_FAVICON_DATA_URI,
        theme_init = THEME_INIT_SCRIPT,
        shield_svg = SHIELD_LOGO_SVG,
        host = escape_html(&node.hostname),
        scan_source = escape_html(node.scan_source.as_deref().unwrap_or("")),
        st_cls = st_cls,
        st_lbl = st_lbl,
        reported_iso = escape_html(&reported_iso),
        last_scan_html = last_scan_html,
        scan_banner = {
            let mut banners = String::new();
            if let Some(ref err) = node.scan_error {
                let _ = write!(
                    banners,
                    "<div class=\"scan-banner\" role=\"alert\">Security feed unreachable on this node ({}). Waiting for Hub-assisted scan or internet access - CVE and EOL counts below are not verified.</div>",
                    escape_html(err)
                );
            } else if node.scan_source.as_deref() == Some("hub") {
                banners.push_str("<div class=\"scan-banner\" role=\"status\">Security advisories scanned by the Fleet Hub (offline/air-gapped or scan_via_hub enabled).</div>");
            } else if !node.security_scan_completed && node.top_cves.is_empty() {
                banners.push_str("<div class=\"scan-banner\" role=\"status\">Initial CVE &amp; EOL security scan is still running on this server. Results will appear automatically once the scan finishes.</div>");
            }
            if let Some(age) = scan_overdue_age {
                if node.scan_error.is_none() {
                    let hrs = age / 3600;
                    let mins = (age % 3600) / 60;
                    let age_lbl = if hrs >= 24 {
                        format!("{}d {}h", hrs / 24, hrs % 24)
                    } else if mins > 0 {
                        format!("{hrs}h {mins}m")
                    } else {
                        format!("{hrs}h")
                    };
                    let _ = write!(
                        banners,
                        "<div class=\"scan-banner\" role=\"status\">Security scan is overdue: last completed {} ago (expected every {}h). Click Rescan or check agent logs.</div>",
                        escape_html(&age_lbl),
                        scan_interval_h
                    );
                }
            }
            banners
        },
        ai_filter_btn = {
            let ai_cnt = node
                .top_cves
                .iter()
                .filter(|f| f.ai_watchlist_match)
                .count();
            if ai_cnt > 0 {
                format!(
                    "<button type=\"button\" class=\"filter-btn\" data-sev=\"AI\" aria-pressed=\"false\">AI ({ai_cnt})</button>"
                )
            } else {
                String::new()
            }
        },
        tags = escape_html(&tags),
        ver = escape_html(&node.sentinel_version),
        total_cves = node.top_cves.len(),
        eol = node.eol_issues,
        ports_nav = if node.listening_ports.is_empty() {
            String::new()
        } else {
            format!(
                "<a href=\"#ports-heading\">Listening Ports ({})</a>",
                node.listening_ports.len()
            )
        },
        io_nav = if node.top_io_processes.is_empty() {
            String::new()
        } else {
            format!(
                "<a href=\"#io-heading\">Disk I/O ({})</a>",
                node.top_io_processes.len()
            )
        },
        db_nav = if node.databases.is_empty() {
            ""
        } else {
            "<a href=\"#db-heading\">Databases</a>"
        },
        ep_nav = if node.endpoints.is_empty() {
            ""
        } else {
            "<a href=\"#ep-heading\">Endpoints</a>"
        },
        cpu = node.cpu_usage_percent,
        load = node.load_avg_1m,
        ram_pct = node.ram_usage_percent(),
        ram_pair = escape_html(&format_memory_pair(
            node.ram_used_bytes,
            node.ram_total_bytes
        )),
        disk = node.disk_max_used_percent,
        disk_r = escape_html(&format_rate_bytes_per_sec(node.disk_read_bytes_per_sec)),
        disk_w = escape_html(&format_rate_bytes_per_sec(node.disk_write_bytes_per_sec)),
        net_rx = escape_html(&format_rate_bytes_per_sec(node.net_rx_bytes_per_sec)),
        net_tx = escape_html(&format_rate_bytes_per_sec(node.net_tx_bytes_per_sec)),
        ports = node.listening_ports_count,
        uptime = escape_html(&format_uptime(node.uptime_secs)),
        crit = node.critical_cves,
        high = node.high_cves,
        med = node.medium_cves,
        low = node.low_cves,
        kev = node.kev_cves,
        crit_shown = node
            .top_cves
            .iter()
            .filter(|f| f.severity.eq_ignore_ascii_case("CRITICAL"))
            .count(),
        high_shown = node
            .top_cves
            .iter()
            .filter(|f| f.severity.eq_ignore_ascii_case("HIGH"))
            .count(),
        med_shown = node
            .top_cves
            .iter()
            .filter(|f| f.severity.eq_ignore_ascii_case("MEDIUM"))
            .count(),
        low_shown = node
            .top_cves
            .iter()
            .filter(|f| f.severity.eq_ignore_ascii_case("LOW"))
            .count(),
        kev_shown = node.top_cves.iter().filter(|f| f.in_kev).count(),
    );

    for f in &node.top_cves {
        let sev_upper = f.severity.to_ascii_uppercase();
        let sev_cls = match sev_upper.as_str() {
            "CRITICAL" => "sev-critical",
            "HIGH" => "sev-high",
            "MEDIUM" => "sev-medium",
            "LOW" => "sev-low",
            _ => "st-unknown",
        };
        let kev_badge = if f.in_kev {
            " <span class=\"badge st-kev\" title=\"CISA Known Exploited Vulnerability\">KEV</span>"
        } else {
            ""
        };
        let ai_badge = if f.ai_watchlist_match {
            " <span class=\"badge st-ai\" title=\"Matches AI/MCP/supply-chain watchlist\">AI</span>"
        } else {
            ""
        };
        let escaped_id = escape_html(&f.cve_id);
        let pub_attr = f
            .published_at
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(|p| format!(" data-published=\"{}\"", escape_html(p)))
            .unwrap_or_default();
        let seen_attrs = format!(
            " data-first-seen=\"{}\" data-last-seen=\"{}\"{}",
            f.first_seen_at, f.last_seen_at, pub_attr
        );
        let id_cell = match advisory_reference_url(&f.cve_id) {
            Some(url) => format!(
                "<a class=\"cve-ref-link\" href=\"{}\" target=\"_blank\" rel=\"noopener noreferrer\"{}><code>{}</code></a>",
                escape_html(&url),
                seen_attrs,
                escaped_id
            ),
            None => format!("<code{seen_attrs}>{escaped_id}</code>"),
        };
        let summary_cell = if f.summary.chars().count() > 160 {
            let short: String = f.summary.chars().take(155).collect();
            format!(
                "<td class=\"summary-cell\"><span class=\"summary-short\">{}...</span><span class=\"summary-full\" hidden>{}</span><button type=\"button\" class=\"summary-toggle\" aria-expanded=\"false\">Show all</button></td>",
                escape_html(short.trim_end()),
                escape_html(&f.summary),
            )
        } else {
            format!("<td>{}</td>", escape_html(&f.summary))
        };
        let ver_cell = if let Some(ref fix) = f.fixed_version {
            format!(
                "<code>{}</code><div class=\"muted-cell\">fix: {}</div>",
                escape_html(&f.package_version),
                escape_html(fix)
            )
        } else {
            format!("<code>{}</code>", escape_html(&f.package_version))
        };
        let _ = writeln!(
            html,
            "<tr data-sev=\"{sev}\" data-kev=\"{kev_flag}\" data-ai=\"{ai_flag}\"><td class=\"nowrap\"><span class=\"badge {sev_cls}\">{sev}</span>{kev_badge}{ai_badge}</td><td class=\"nowrap\">{id_cell}</td><td><strong>{pkg}</strong></td><td class=\"nowrap\">{ver_cell}</td><td class=\"nowrap\">{eco}</td>{summary_cell}</tr>",
            sev = escape_html(&sev_upper),
            kev_flag = if f.in_kev { "1" } else { "0" },
            ai_flag = if f.ai_watchlist_match { "1" } else { "0" },
            sev_cls = sev_cls,
            kev_badge = kev_badge,
            ai_badge = ai_badge,
            id_cell = id_cell,
            pkg = escape_html(&f.package_name),
            ver_cell = ver_cell,
            eco = escape_html(&f.ecosystem),
            summary_cell = summary_cell,
        );
    }

    if node.top_cves.is_empty() {
        html.push_str(
            "<tr><td colspan=\"6\" class=\"empty-cell\">No security findings reported for this server.</td></tr>\n",
        );
    }
    html.push_str(
        "<tr id=\"cve-empty-row\" hidden><td colspan=\"6\" class=\"empty-cell\">No security findings match the active filter.</td></tr>\n\
         </tbody></table></div></div></section>",
    );

    html.push_str(
        "<section aria-labelledby=\"eol-heading\">\
         <h2 id=\"eol-heading\" class=\"section-head\">\
           <button type=\"button\" class=\"section-toggle-btn\" aria-expanded=\"true\" aria-controls=\"eol-section-body\" title=\"Collapse section\">\
             <span>OS &amp; Runtime Lifecycle (EOL / Outdated)</span>\
             <svg viewBox=\"0 0 16 16\" width=\"14\" height=\"14\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\" stroke-linecap=\"round\" stroke-linejoin=\"round\" aria-hidden=\"true\"><polyline points=\"4 6 8 10 12 6\"/></svg>\
           </button>\
         </h2>\
         <div id=\"eol-section-body\">",
    );
    if node.eol_findings.is_empty() {
        html.push_str("<p class=\"meta\">No EOL or runtime lifecycle records reported.</p>");
    } else {
        html.push_str(
            "<div tabindex=\"0\" aria-label=\"OS and runtime EOL table\" class=\"table-wrapper\">\
             <table><caption class=\"sr-only\">OS and runtime lifecycle findings</caption><thead><tr><th scope=\"col\">Status</th><th scope=\"col\">Product</th><th scope=\"col\">Installed</th><th scope=\"col\">Latest in Cycle</th><th scope=\"col\">Latest Overall</th><th scope=\"col\">EOL Date</th><th scope=\"col\">Summary</th></tr></thead><tbody>",
        );
        for eol in &node.eol_findings {
            let st_cls = match eol.status {
                EolStatus::Eol => "st-eol",
                EolStatus::EolSoon => "st-eol_soon",
                EolStatus::Outdated => "st-outdated",
                EolStatus::Current => "st-current",
                EolStatus::Unknown => "st-unknown",
            };
            let _ = writeln!(
                html,
                "<tr><td><span class=\"badge {st_cls}\">{st_lbl}</span></td><td><strong>{prod}</strong></td><td><code>{inst}</code></td><td><code>{latest}</code></td><td><code>{overall}</code></td><td class=\"nowrap\">{eol_date}</td><td>{summary}</td></tr>",
                st_lbl = escape_html(eol.status.as_str()),
                prod = escape_html(&eol.product),
                inst = escape_html(&eol.installed_version),
                latest = escape_html(eol.latest_in_cycle.as_deref().unwrap_or("-")),
                overall = escape_html(eol.latest_overall.as_deref().unwrap_or("-")),
                eol_date = escape_html(eol.eol_date.as_deref().unwrap_or("-")),
                summary = escape_html(&eol.summary),
            );
        }
        html.push_str("</tbody></table></div>");
    }
    html.push_str("</div></section>");

    if !node.databases.is_empty() {
        html.push_str(
            "<section aria-labelledby=\"db-heading\"><h2 id=\"db-heading\">Databases</h2>\
             <div tabindex=\"0\" aria-label=\"Databases table\" class=\"table-wrapper\">\
             <table><caption class=\"sr-only\">Monitored database instances</caption><thead><tr><th scope=\"col\">Status</th><th scope=\"col\">Name</th><th scope=\"col\">Engine / Version</th><th scope=\"col\">Latency</th><th scope=\"col\">Connections</th><th scope=\"col\">Slow</th><th scope=\"col\">Size</th><th scope=\"col\">Details</th></tr></thead><tbody>",
        );
        for db in &node.databases {
            let (cls, lbl) = if db.healthy {
                ("st-ok", "OK")
            } else {
                ("st-fail", "FAIL")
            };
            let conns = match (db.threads_connected, db.max_connections) {
                (Some(a), Some(m)) => format!("{a}/{m}"),
                (Some(a), None) => a.to_string(),
                _ => "-".to_string(),
            };
            let size = db
                .database_size_bytes
                .map(|b| format!("{:.1} MiB", b as f64 / (1024.0 * 1024.0)))
                .unwrap_or_else(|| "-".to_string());
            let _ = writeln!(
                html,
                "<tr><td><span class=\"badge {cls}\">{lbl}</span></td><td><strong>{name}</strong></td><td>{eng} / {ver}</td><td>{lat}ms</td><td>{conns}</td><td>{slow}</td><td>{size}</td><td>{err}</td></tr>",
                name = escape_html(&db.name),
                eng = escape_html(&db.engine),
                ver = escape_html(db.server_version.as_deref().unwrap_or("-")),
                lat = db.latency_ms,
                conns = escape_html(&conns),
                slow = db
                    .slow_queries
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| "-".to_string()),
                size = escape_html(&size),
                err = escape_html(db.error_message.as_deref().unwrap_or("healthy")),
            );
        }
        html.push_str("</tbody></table></div></section>");
    }

    if !node.endpoints.is_empty() {
        html.push_str(
            "<section aria-labelledby=\"ep-heading\"><h2 id=\"ep-heading\">Endpoints</h2>\
             <div tabindex=\"0\" aria-label=\"Endpoints table\" class=\"table-wrapper\">\
             <table><caption class=\"sr-only\">Monitored HTTP and TCP endpoints</caption><thead><tr><th scope=\"col\">Status</th><th scope=\"col\">Name</th><th scope=\"col\">URL</th><th scope=\"col\">HTTP</th><th scope=\"col\">Latency</th><th scope=\"col\">TLS Cert</th><th scope=\"col\">Details</th></tr></thead><tbody>",
        );
        for ep in &node.endpoints {
            let (cls, lbl) = if ep.healthy {
                ("st-ok", "OK")
            } else {
                ("st-fail", "FAIL")
            };
            let tls = match ep.tls_cert_days_remaining {
                Some(d) if d <= 0 => format!("EXPIRED ({d}d)"),
                Some(d) => format!("{d}d left"),
                None => "-".to_string(),
            };
            let _ = writeln!(
                html,
                "<tr><td><span class=\"badge {cls}\">{lbl}</span></td><td><strong>{name}</strong></td><td><code>{url}</code></td><td>{code}</td><td>{lat}ms</td><td>{tls}</td><td>{err}</td></tr>",
                name = escape_html(&ep.name),
                url = escape_html(&ep.url),
                code = ep
                    .status_code
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| "-".to_string()),
                lat = ep.latency_ms,
                tls = escape_html(&tls),
                err = escape_html(ep.error_message.as_deref().unwrap_or("healthy")),
            );
        }
        html.push_str("</tbody></table></div></section>");
    }

    if !node.listening_ports.is_empty() {
        let _ = write!(
            html,
            "<section aria-labelledby=\"ports-heading\">\
             <h2 id=\"ports-heading\" class=\"section-head\">\
               <button type=\"button\" class=\"section-toggle-btn\" aria-expanded=\"true\" aria-controls=\"ports-section-body\" title=\"Collapse section\">\
                 <span>Listening Ports ({count})</span>\
                 <svg viewBox=\"0 0 16 16\" width=\"14\" height=\"14\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\" stroke-linecap=\"round\" stroke-linejoin=\"round\" aria-hidden=\"true\"><polyline points=\"4 6 8 10 12 6\"/></svg>\
               </button>\
             </h2>\
             <div id=\"ports-section-body\">\
             <div tabindex=\"0\" aria-label=\"Listening ports table\" class=\"table-wrapper\">\
             <table><caption class=\"sr-only\">Listening TCP and UDP sockets on this server</caption><thead><tr><th scope=\"col\">Proto</th><th scope=\"col\">Local Address</th><th scope=\"col\">Port</th><th scope=\"col\">PID</th><th scope=\"col\">Process</th></tr></thead><tbody>",
            count = node.listening_ports.len(),
        );
        for p in &node.listening_ports {
            let pid_str = p
                .pid
                .map(|id| id.to_string())
                .unwrap_or_else(|| "-".to_string());
            let proc_str = p.process_name.as_deref().unwrap_or("-");
            let _ = writeln!(
                html,
                "<tr><td><code>{proto}</code></td><td><code>{addr}</code></td><td class=\"nowrap\"><strong>{port}</strong></td><td class=\"nowrap\">{pid}</td><td>{proc_name}</td></tr>",
                proto = escape_html(p.protocol.as_str()),
                addr = escape_html(&p.local_addr.to_string()),
                port = p.local_port,
                pid = escape_html(&pid_str),
                proc_name = escape_html(proc_str),
            );
        }
        html.push_str("</tbody></table></div></div></section>");
    }

    if !node.top_io_processes.is_empty() {
        let _ = write!(
            html,
            "<section aria-labelledby=\"io-heading\">\
             <h2 id=\"io-heading\" class=\"section-head\">\
               <button type=\"button\" class=\"section-toggle-btn\" aria-expanded=\"true\" aria-controls=\"io-section-body\" title=\"Collapse section\">\
                 <span>Top Disk I/O Processes ({count})</span>\
                 <svg viewBox=\"0 0 16 16\" width=\"14\" height=\"14\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\" stroke-linecap=\"round\" stroke-linejoin=\"round\" aria-hidden=\"true\"><polyline points=\"4 6 8 10 12 6\"/></svg>\
               </button>\
             </h2>\
             <div id=\"io-section-body\">\
             <div tabindex=\"0\" aria-label=\"Top disk I/O processes table\" class=\"table-wrapper\">\
             <table><caption class=\"sr-only\">Processes with highest disk read and write activity</caption><thead><tr><th scope=\"col\">PID</th><th scope=\"col\">Process</th><th scope=\"col\">Read / s</th><th scope=\"col\">Write / s</th><th scope=\"col\">Total Read</th><th scope=\"col\">Total Write</th></tr></thead><tbody>",
            count = node.top_io_processes.len(),
        );
        for p in &node.top_io_processes {
            let _ = writeln!(
                html,
                "<tr><td class=\"nowrap\"><code>{pid}</code></td><td><strong>{name}</strong></td><td class=\"nowrap\">{r_rate}</td><td class=\"nowrap\">{w_rate}</td><td class=\"nowrap\">{r_tot}</td><td class=\"nowrap\">{w_tot}</td></tr>",
                pid = p.pid,
                name = escape_html(&p.name),
                r_rate = escape_html(&format_rate_bytes_per_sec(p.read_bytes_per_sec)),
                w_rate = escape_html(&format_rate_bytes_per_sec(p.write_bytes_per_sec)),
                r_tot = escape_html(&crate::models::format_bytes_compact(p.total_read_bytes)),
                w_tot = escape_html(&crate::models::format_bytes_compact(p.total_write_bytes)),
            );
        }
        html.push_str("</tbody></table></div></div></section>");
    }

    html.push_str("</main></div>\n<div id=\"node-toast-region\" role=\"region\" aria-label=\"Notifications\" class=\"toast-stack\"></div>\n<script>");
    html.push_str(SHARED_UI_JS);
    html.push_str("</script>\n<script>");
    html.push_str(NODE_REPORT_SCRIPT);
    html.push_str("</script>\n</body></html>");

    html
}

/// Render a self-contained, offline-ready Full Fleet HTML export covering all or selected nodes,
/// including fleet KPIs, overview table, and detailed per-host CVE, EOL, database, and endpoint sections.
pub fn render_fleet_export_html(
    nodes: &[FleetNodeReport],
    stale_after_secs: i64,
    theme: Option<&str>,
) -> String {
    let color_scheme = match theme {
        Some("dark") => "dark",
        Some("light") => "light",
        _ => "light dark",
    };
    let now = Utc::now().timestamp();
    let online_count = nodes
        .iter()
        .filter(|n| now.saturating_sub(n.reported_at) <= stale_after_secs)
        .count();
    let total_critical: usize = nodes.iter().map(|n| n.critical_cves).sum();
    let total_high: usize = nodes.iter().map(|n| n.high_cves).sum();
    let total_kev: usize = nodes.iter().map(|n| n.kev_cves).sum();
    let total_eol: usize = nodes.iter().map(|n| n.eol_issues).sum();
    let generated_iso = Utc::now().to_rfc3339();

    let mut html = String::with_capacity(48 * 1024);
    let _ = write!(
        html,
        r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="{color_scheme}">
<link rel="icon" type="image/svg+xml" href="{favicon}">
<title>Sentinel-Monitor Full Fleet Report ({total} nodes)</title>
<style>
:root {{
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  color-scheme: {color_scheme};
  --bg: light-dark(#f8fafc, #0b0f17);
  --surface: light-dark(#ffffff, #11161f);
  --surface-alt: light-dark(#f1f5f9, #161d29);
  --border: light-dark(#e2e8f0, #222b3a);
  --control-border: light-dark(#64748b, #6b7280);
  --text: light-dark(#0f172a, #e6edf3);
  --muted: light-dark(#475569, #8b98ab);
  --accent: light-dark(#0369a1, #38bdf8);
  --ok-bg: light-dark(#ecfdf5, #052e1c); --ok-fg: light-dark(#047857, #34d399); --ok-bd: light-dark(#a7f3d0, #065f46);
  --crit-bg: light-dark(#fef2f2, #311014); --crit-fg: light-dark(#b91c1c, #fca5a5); --crit-bd: light-dark(#fecaca, #7f1d1d);
  --high-bg: light-dark(#fff7ed, #311a0b); --high-fg: light-dark(#c2410c, #fdba74); --high-bd: light-dark(#fed7aa, #7c2d12);
  --warn-bg: light-dark(#fffbeb, #2e2108); --warn-fg: light-dark(#b45309, #fcd34d); --warn-bd: light-dark(#fde68a, #78350f);
  --kev-bg: light-dark(#f5f3ff, #241338); --kev-fg: light-dark(#6d28d9, #d8b4fe); --kev-bd: light-dark(#ddd6fe, #581c87);
}}
:root:has(> head > meta[name="color-scheme"][content="dark"]) {{ color-scheme: dark; }}
:root:has(> head > meta[name="color-scheme"][content="light"]) {{ color-scheme: light; }}
.theme-icon-btn {{ inline-size: 30px; block-size: 30px; padding: 0; border: 1px solid var(--control-border); border-radius: 7px; background: var(--surface); color: var(--muted); display: inline-flex; align-items: center; justify-content: center; cursor: pointer; }}
.theme-icon-btn:hover {{ background: var(--surface-alt); color: var(--text); }}
* {{ box-sizing: border-box; }}
body {{ margin: 0; background: var(--bg); color: var(--text); line-height: 1.45; }}
.container {{ max-inline-size: 1380px; margin-inline: auto; padding: 1rem 1.25rem 2.5rem; }}
header {{ border-bottom: 1px solid var(--border); padding-bottom: 0.75rem; margin-bottom: 1rem; display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 0.75rem; }}
.brand-row {{ display: flex; align-items: center; gap: 0.65rem; }}
h1 {{ margin: 0; font-size: 1.25rem; }}
h2 {{ margin: 1.4rem 0 0.5rem; font-size: 1.06rem; }}
h3 {{ margin: 0.9rem 0 0.4rem; font-size: 0.92rem; color: var(--muted); }}
.meta {{ color: var(--muted); font-size: 0.82rem; }}
.kpi-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(175px, 1fr)); gap: 0.65rem; margin-bottom: 1rem; }}
.card {{ background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 0.65rem 0.9rem; }}
.kpi-label {{ font-size: 0.72rem; text-transform: uppercase; letter-spacing: 0.04em; font-weight: 600; color: var(--muted); }}
.kpi-value {{ font-size: 1.25rem; font-weight: 700; margin-top: 0.15rem; font-variant-numeric: tabular-nums; }}
.table-wrapper {{ overflow-x: auto; border: 1px solid var(--border); border-radius: 10px; background: var(--surface); margin-bottom: 0.85rem; }}
table {{ width: 100%; border-collapse: separate; border-spacing: 0; font-size: 0.84rem; }}
th, td {{ text-align: left; padding: 0.45rem 0.68rem; border-bottom: 1px solid var(--border); vertical-align: top; }}
th {{ background: var(--surface-alt); font-weight: 600; font-size: 0.72rem; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); white-space: nowrap; }}
tbody tr:last-child td {{ border-bottom: none; }}
.badge {{ display: inline-block; padding: 0.1rem 0.46rem; border: 1px solid transparent; border-radius: 6px; font-size: 0.73rem; font-weight: 700; white-space: nowrap; }}
.st-ok, .st-current {{ background: var(--ok-bg); color: var(--ok-fg); border-color: var(--ok-bd); }}
.st-fail, .sev-critical, .st-eol {{ background: var(--crit-bg); color: var(--crit-fg); border-color: var(--crit-bd); }}
.sev-high, .st-eol_soon {{ background: var(--high-bg); color: var(--high-fg); border-color: var(--high-bd); }}
.sev-medium, .st-outdated {{ background: var(--warn-bg); color: var(--warn-fg); border-color: var(--warn-bd); }}
.sev-low, .st-unknown {{ background: var(--surface-alt); color: var(--muted); border-color: var(--border); }}
.st-kev {{ background: var(--kev-bg); color: var(--kev-fg); border-color: var(--kev-bd); }}
.st-ai {{ background: var(--surface-alt); color: var(--accent); border-color: var(--border); }}
.scan-warn {{ padding: 0.5rem 0.75rem; margin: 0.5rem 0; border: 1px solid var(--warn-bd); border-radius: 7px; background: var(--warn-bg); color: var(--warn-fg); font-size: 0.82rem; font-weight: 600; }}
.fix-ver {{ font-size: 0.74rem; color: var(--muted); margin-top: 0.12rem; }}
.node-section {{ margin-top: 1.6rem; padding-top: 1rem; border-top: 2px solid var(--border); }}
.node-link {{ color: var(--accent); text-decoration: none; font-weight: 600; }}
.node-link:hover {{ text-decoration: underline; }}
.nowrap {{ white-space: nowrap; }}
.sr-only {{ position: absolute; inline-size: 1px; block-size: 1px; overflow: hidden; clip-path: inset(50%); white-space: nowrap; }}
.skip-link {{ position: absolute; inset-block-start: -100px; inset-inline-start: 1rem; z-index: 100; padding: 0.45rem 0.8rem; border-radius: 7px; background: #0f172a; color: #ffffff; font-weight: 700; text-decoration: none; }}
.skip-link:focus-visible {{ inset-block-start: 0.6rem; }}
*:focus, *:focus-visible {{ outline: none; }}
@media print {{ .node-section {{ break-inside: avoid; }} .theme-icon-btn, .skip-link {{ display: none; }} }}
</style>
</head>
<body>
<a class="skip-link" href="#main-content">Skip to main content</a>
<div class="container">
<header>
  <div class="brand-row">
    {shield_svg}
    <div>
      <h1>Sentinel-Monitor Full Fleet Report</h1>
      <div class="meta">Generated <time data-iso="{generated_iso}">{generated_iso}</time> &middot; Hub v{version} &middot; {online}/{total} online</div>
    </div>
  </div>
  <button id="theme-toggle-btn" class="theme-icon-btn" type="button" aria-label="Toggle color theme" title="Toggle color theme"></button>
</header>
<main id="main-content" tabindex="-1">
<div class="kpi-grid">
  <div class="card"><div class="kpi-label">Exported Nodes</div><div class="kpi-value">{online} / {total}</div></div>
  <div class="card"><div class="kpi-label">Critical CVEs</div><div class="kpi-value">{total_critical}</div></div>
  <div class="card"><div class="kpi-label">High CVEs</div><div class="kpi-value">{total_high}</div></div>
  <div class="card"><div class="kpi-label">CISA KEV</div><div class="kpi-value">{total_kev}</div></div>
  <div class="card"><div class="kpi-label">EOL / Outdated</div><div class="kpi-value">{total_eol}</div></div>
</div>
<h2>Fleet Summary</h2>
<div class="table-wrapper" tabindex="0" role="region" aria-label="Fleet summary table">
<table>
<caption class="sr-only">Fleet summary of exported servers</caption>
<thead><tr><th scope="col">Status</th><th scope="col">Hostname</th><th scope="col">Tags</th><th scope="col">CPU</th><th scope="col">RAM</th><th scope="col">Disk</th><th scope="col">Uptime</th><th scope="col">CRIT / HIGH / KEV</th><th scope="col">EOL</th><th scope="col">DB / EP Failed</th><th scope="col">Version</th></tr></thead>
<tbody>
"##,
        color_scheme = color_scheme,
        favicon = SHIELD_FAVICON_DATA_URI,
        shield_svg = SHIELD_LOGO_SVG,
        generated_iso = escape_html(&generated_iso),
        version = escape_html(env!("CARGO_PKG_VERSION")),
        online = online_count,
        total = nodes.len(),
        total_critical = total_critical,
        total_high = total_high,
        total_kev = total_kev,
        total_eol = total_eol,
    );

    for (idx, n) in nodes.iter().enumerate() {
        let stale = now.saturating_sub(n.reported_at) > stale_after_secs;
        let (st_cls, st_lbl) = if stale {
            ("st-fail", "STALE")
        } else {
            ("st-ok", "ONLINE")
        };
        let tags = if n.tags.is_empty() {
            "-".to_string()
        } else {
            n.tags.join(", ")
        };
        let has_scan_err = n.scan_error.as_deref().is_some_and(|e| !e.is_empty());
        let cve_summary =
            if has_scan_err && n.critical_cves == 0 && n.high_cves == 0 && n.kev_cves == 0 {
                "<span class=\"badge st-outdated\">Feed Error</span>".to_string()
            } else if !n.security_scan_completed
                && !has_scan_err
                && n.critical_cves == 0
                && n.high_cves == 0
                && n.kev_cves == 0
            {
                "<span class=\"badge st-unknown\">Scanning</span>".to_string()
            } else {
                format!(
                    "C:{} / H:{} / KEV:{}",
                    n.critical_cves, n.high_cves, n.kev_cves
                )
            };
        let _ = writeln!(
            html,
            "<tr><td><span class=\"badge {st_cls}\">{st_lbl}</span></td><td><a class=\"node-link\" href=\"#node-{idx}\"><code>{host}</code></a></td><td>{tags}</td><td class=\"nowrap\">{cpu:.1}%</td><td class=\"nowrap\">{ram}</td><td class=\"nowrap\">{disk:.1}%</td><td class=\"nowrap\">{uptime}</td><td class=\"nowrap\">{cve_summary}</td><td>{eol}</td><td>{dbf}/{epf}</td><td><code>{ver}</code></td></tr>",
            host = escape_html(&n.hostname),
            tags = escape_html(&tags),
            cpu = n.cpu_usage_percent,
            ram = escape_html(&format_memory_pair(n.ram_used_bytes, n.ram_total_bytes)),
            disk = n.disk_max_used_percent,
            uptime = escape_html(&format_uptime(n.uptime_secs)),
            cve_summary = cve_summary,
            eol = n.eol_issues,
            dbf = n.databases_unhealthy,
            epf = n.endpoints_unhealthy,
            ver = escape_html(&n.sentinel_version),
        );
    }
    html.push_str("</tbody></table></div>");

    for (idx, n) in nodes.iter().enumerate() {
        let stale = now.saturating_sub(n.reported_at) > stale_after_secs;
        let (st_cls, st_lbl) = if stale {
            ("st-fail", "STALE")
        } else {
            ("st-ok", "ONLINE")
        };
        let reported_iso = chrono::DateTime::from_timestamp(n.reported_at, 0)
            .map(|dt| dt.to_rfc3339())
            .unwrap_or_else(|| n.reported_at.to_string());
        let _ = write!(
            html,
            "<section id=\"node-{idx}\" class=\"node-section\"><h2><code>{host}</code> <span class=\"badge {st_cls}\">{st_lbl}</span></h2>\
             <p class=\"meta\">Version {ver} &middot; Uptime {uptime} &middot; CPU {cpu:.1}% &middot; RAM {ram} &middot; Disk {disk:.1}% &middot; Reported <time data-iso=\"{rep}\">{rep}</time></p>",
            host = escape_html(&n.hostname),
            ver = escape_html(&n.sentinel_version),
            uptime = escape_html(&format_uptime(n.uptime_secs)),
            cpu = n.cpu_usage_percent,
            ram = escape_html(&format_memory_pair(n.ram_used_bytes, n.ram_total_bytes)),
            disk = n.disk_max_used_percent,
            rep = escape_html(&reported_iso),
        );

        if let Some(ref err) = n.scan_error {
            if !err.is_empty() {
                let _ = write!(
                    html,
                    "<div class=\"scan-warn\">Security scan incomplete or feed unreachable: {}</div>",
                    escape_html(err)
                );
            }
        }
        let _ = write!(
            html,
            "<h3>Security Findings &amp; CVEs ({})</h3>",
            n.top_cves.len()
        );
        if n.top_cves.is_empty() {
            if n.scan_error.as_deref().is_some_and(|e| !e.is_empty()) {
                html.push_str(
                    "<p class=\"meta\">CVE counts are not verified due to feed error.</p>",
                );
            } else {
                html.push_str("<p class=\"meta\">No CVE findings reported.</p>");
            }
        } else {
            let _ = write!(
                html,
                "<div class=\"table-wrapper\" tabindex=\"0\" role=\"region\" aria-label=\"Security findings for {host}\"><table><caption class=\"sr-only\">Security findings and CVEs for {host}</caption><thead><tr><th scope=\"col\">Severity</th><th scope=\"col\">Advisory / CVE</th><th scope=\"col\">Package</th><th scope=\"col\">Version</th><th scope=\"col\">Ecosystem</th><th scope=\"col\">Summary</th></tr></thead><tbody>",
                host = escape_html(&n.hostname),
            );
            for f in &n.top_cves {
                let sev_upper = f.severity.to_ascii_uppercase();
                let sev_cls = match sev_upper.as_str() {
                    "CRITICAL" => "sev-critical",
                    "HIGH" => "sev-high",
                    "MEDIUM" => "sev-medium",
                    "LOW" => "sev-low",
                    _ => "st-unknown",
                };
                let kev_badge = if f.in_kev {
                    " <span class=\"badge st-kev\">KEV</span>"
                } else {
                    ""
                };
                let ai_badge = if f.ai_watchlist_match {
                    " <span class=\"badge st-ai\">AI</span>"
                } else {
                    ""
                };
                let ver_cell = if let Some(ref fix) = f.fixed_version {
                    format!(
                        "<code>{}</code><div class=\"fix-ver\">fix: {}</div>",
                        escape_html(&f.package_version),
                        escape_html(fix)
                    )
                } else {
                    format!("<code>{}</code>", escape_html(&f.package_version))
                };
                let _ = writeln!(
                    html,
                    "<tr><td class=\"nowrap\"><span class=\"badge {sev_cls}\">{sev}</span>{kev_badge}{ai_badge}</td><td class=\"nowrap\"><code>{id}</code></td><td><strong>{pkg}</strong></td><td class=\"nowrap\">{ver_cell}</td><td class=\"nowrap\">{eco}</td><td>{sum}</td></tr>",
                    sev = escape_html(&sev_upper),
                    id = escape_html(&f.cve_id),
                    pkg = escape_html(&f.package_name),
                    ver_cell = ver_cell,
                    eco = escape_html(&f.ecosystem),
                    sum = escape_html(&f.summary),
                );
            }
            html.push_str("</tbody></table></div>");
        }

        if !n.eol_findings.is_empty() {
            let _ = write!(
                html,
                "<h3>OS &amp; Runtime Lifecycle ({count})</h3>\
                 <div class=\"table-wrapper\" tabindex=\"0\" role=\"region\" aria-label=\"OS and runtime lifecycle for {host}\"><table><caption class=\"sr-only\">OS and runtime lifecycle for {host}</caption><thead><tr><th scope=\"col\">Status</th><th scope=\"col\">Product</th><th scope=\"col\">Installed</th><th scope=\"col\">Latest in Cycle</th><th scope=\"col\">Latest Overall</th><th scope=\"col\">EOL Date</th><th scope=\"col\">Summary</th></tr></thead><tbody>",
                count = n.eol_findings.len(),
                host = escape_html(&n.hostname),
            );
            for eol in &n.eol_findings {
                let st_cls = match eol.status {
                    EolStatus::Eol => "st-eol",
                    EolStatus::EolSoon => "st-eol_soon",
                    EolStatus::Outdated => "st-outdated",
                    EolStatus::Current => "st-current",
                    EolStatus::Unknown => "st-unknown",
                };
                let _ = writeln!(
                    html,
                    "<tr><td><span class=\"badge {st_cls}\">{st_lbl}</span></td><td><strong>{prod}</strong></td><td><code>{inst}</code></td><td><code>{latest}</code></td><td><code>{overall}</code></td><td class=\"nowrap\">{eol_date}</td><td>{summary}</td></tr>",
                    st_lbl = escape_html(eol.status.as_str()),
                    prod = escape_html(&eol.product),
                    inst = escape_html(&eol.installed_version),
                    latest = escape_html(eol.latest_in_cycle.as_deref().unwrap_or("-")),
                    overall = escape_html(eol.latest_overall.as_deref().unwrap_or("-")),
                    eol_date = escape_html(eol.eol_date.as_deref().unwrap_or("-")),
                    summary = escape_html(&eol.summary),
                );
            }
            html.push_str("</tbody></table></div>");
        }

        if !n.databases.is_empty() {
            let _ = write!(
                html,
                "<h3>Databases</h3><div class=\"table-wrapper\" tabindex=\"0\" role=\"region\" aria-label=\"Databases for {host}\"><table><caption class=\"sr-only\">Database checks for {host}</caption><thead><tr><th scope=\"col\">Status</th><th scope=\"col\">Name</th><th scope=\"col\">Engine / Version</th><th scope=\"col\">Latency</th><th scope=\"col\">Details</th></tr></thead><tbody>",
                host = escape_html(&n.hostname),
            );
            for db in &n.databases {
                let (cls, lbl) = if db.healthy {
                    ("st-ok", "OK")
                } else {
                    ("st-fail", "FAIL")
                };
                let _ = writeln!(
                    html,
                    "<tr><td><span class=\"badge {cls}\">{lbl}</span></td><td><strong>{name}</strong></td><td>{eng} / {ver}</td><td>{lat}ms</td><td>{err}</td></tr>",
                    name = escape_html(&db.name),
                    eng = escape_html(&db.engine),
                    ver = escape_html(db.server_version.as_deref().unwrap_or("-")),
                    lat = db.latency_ms,
                    err = escape_html(db.error_message.as_deref().unwrap_or("healthy")),
                );
            }
            html.push_str("</tbody></table></div>");
        }

        if !n.endpoints.is_empty() {
            let _ = write!(
                html,
                "<h3>Endpoints</h3><div class=\"table-wrapper\" tabindex=\"0\" role=\"region\" aria-label=\"Endpoints for {host}\"><table><caption class=\"sr-only\">Endpoint checks for {host}</caption><thead><tr><th scope=\"col\">Status</th><th scope=\"col\">Name</th><th scope=\"col\">URL</th><th scope=\"col\">HTTP</th><th scope=\"col\">Latency</th><th scope=\"col\">Details</th></tr></thead><tbody>",
                host = escape_html(&n.hostname),
            );
            for ep in &n.endpoints {
                let (cls, lbl) = if ep.healthy {
                    ("st-ok", "OK")
                } else {
                    ("st-fail", "FAIL")
                };
                let _ = writeln!(
                    html,
                    "<tr><td><span class=\"badge {cls}\">{lbl}</span></td><td><strong>{name}</strong></td><td><code>{url}</code></td><td>{code}</td><td>{lat}ms</td><td>{err}</td></tr>",
                    name = escape_html(&ep.name),
                    url = escape_html(&ep.url),
                    code = ep
                        .status_code
                        .map(|c| c.to_string())
                        .unwrap_or_else(|| "-".to_string()),
                    lat = ep.latency_ms,
                    err = escape_html(ep.error_message.as_deref().unwrap_or("healthy")),
                );
            }
            html.push_str("</tbody></table></div>");
        }
        html.push_str("</section>");
    }

    html.push_str("</main></div>\n<script>");
    html.push_str(SHARED_UI_JS);
    html.push_str("</script>\n</body></html>");
    html
}
