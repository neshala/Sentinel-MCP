use std::fmt::Write as _;

use chrono::Utc;

use crate::models::{format_memory_pair, format_uptime, EolStatus, FleetNodeReport};
use crate::report::{advisory_reference_url, escape_html};

/// Minimal inline script placed immediately after `<meta name="color-scheme">` to apply any
/// stored user theme override before first paint (zero FOUC, pinned by SHA-256 CSP).
pub(super) const THEME_INIT_SCRIPT: &str = r#"try{const s=localStorage.getItem('color-scheme');if(s==='light'||s==='dark'){document.querySelector('meta[name="color-scheme"]').content=s;}}catch(_e){}"#;

/// Inline client-side script embedded in the Fleet Overview dashboard (`/report`).
pub(super) const FLEET_OVERVIEW_SCRIPT: &str = r#"
(() => {
  const REFRESH_MS = 30000;
  const THEME_KEY = 'color-scheme';
  const metaScheme = document.querySelector('meta[name="color-scheme"]');
  const themeButtons = Array.from(document.querySelectorAll('.theme-btn'));

  function getStoredTheme() {
    try {
      const v = window.localStorage.getItem(THEME_KEY);
      return v === 'light' || v === 'dark' ? v : 'system';
    } catch (_e) {
      return 'system';
    }
  }

  function applyTheme(mode, persist) {
    const normalized = mode === 'light' || mode === 'dark' ? mode : 'system';
    if (metaScheme) {
      metaScheme.content = normalized === 'system' ? 'light dark' : normalized;
    }
    if (persist) {
      try {
        if (normalized === 'system') {
          window.localStorage.removeItem(THEME_KEY);
        } else {
          window.localStorage.setItem(THEME_KEY, normalized);
        }
      } catch (_e) {}
    }
    for (const btn of themeButtons) {
      btn.setAttribute('aria-pressed', String(btn.dataset.theme === normalized));
    }
  }

  applyTheme(getStoredTheme(), false);
  for (const btn of themeButtons) {
    btn.addEventListener('click', () => applyTheme(btn.dataset.theme || 'system', true));
  }
  window.addEventListener('storage', (ev) => {
    if (ev.key === THEME_KEY) applyTheme(getStoredTheme(), false);
  });

  const input = document.getElementById('fleet-search');
  const tbody = document.querySelector('#fleet-table tbody');
  const emptyRow = document.getElementById('fleet-empty-row');
  const statusEl = document.getElementById('fleet-filter-status');
  const liveControls = document.getElementById('fleet-live-controls');
  const refreshBtn = document.getElementById('fleet-refresh-now');
  const toggleBtn = document.getElementById('fleet-autorefresh-toggle');
  const tableRegion = document.getElementById('fleet-table-region');

  let filterTimer = null;
  let pollTimer = null;
  let autoEnabled = true;
  let inFlight = false;
  let tableSkipped = false;

  // Local workstation Fleet Controls state (enabled only when served via `my-fleet web` on 127.0.0.1).
  let controlMeta = null;
  let controlBusy = false;
  const ctrlPanel = document.getElementById('fleet-controls-panel');
  const ctrlHostSelect = document.getElementById('ctrl-host-select');
  const ctrlOnboardInput = document.getElementById('ctrl-onboard-host');
  const ctrlOutputWrap = document.getElementById('ctrl-output-wrap');
  const ctrlOutputCmd = document.getElementById('ctrl-output-cmd');
  const ctrlOutputPre = document.getElementById('ctrl-output-pre');
  const ctrlClearBtn = document.getElementById('ctrl-output-clear');
  const ctrlColHeader = document.getElementById('ctrl-col-header');

  function dataRows() {
    return Array.from(document.querySelectorAll('#fleet-table tbody tr:not(#fleet-empty-row)'));
  }

  function announce(shown, total) {
    if (!statusEl) return;
    statusEl.textContent = shown === 0
      ? 'No servers match the active filter.'
      : `Showing ${shown} of ${total} servers. Click any hostname for its full report.`;
  }

  function applyFilter(immediate) {
    if (!input) return;
    const q = input.value.trim().toLowerCase();
    const rows = dataRows();
    let shown = 0;
    for (const r of rows) {
      const visible = !q || r.textContent.toLowerCase().includes(q);
      r.hidden = !visible;
      if (visible) shown++;
    }
    if (emptyRow) emptyRow.hidden = shown !== 0;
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

  if (!window.location.protocol.startsWith('http') || !tbody) {
    return;
  }

  if (liveControls) liveControls.hidden = false;

  function makeBadge(cls, text) {
    const span = document.createElement('span');
    span.className = `badge ${cls}`;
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
    if (!controlMeta || !Array.isArray(controlMeta.hosts)) return null;
    const lower = String(hostname || '').toLowerCase();
    const shortName = lower.split('.')[0];
    for (const alias of controlMeta.hosts) {
      const a = String(alias).toLowerCase();
      if (a === lower || a === shortName || lower.startsWith(`${a}.`) || shortName.endsWith(`-${a}`)) {
        return alias;
      }
    }
    return null;
  }

  function setControlsDisabled(disabled) {
    controlBusy = disabled;
    const btns = document.querySelectorAll('[data-ctrl-action], .row-ctrl-btn');
    for (const b of btns) b.disabled = disabled;
  }

  async function runFleetAction(action, host) {
    if (!controlMeta || controlBusy) return;
    if (action === 'all-stop') {
      if (!window.confirm('Stop ALL fleet agents and the central Hub?')) return;
    } else if (action === 'stop' && host) {
      if (!window.confirm(`Stop sentinel-monitor agent on "${host}"?`)) return;
    } else if (action === 'onboard') {
      const target = (host || '').trim();
      if (!target) {
        if (ctrlOnboardInput) ctrlOnboardInput.focus();
        return;
      }
      host = target;
    }

    setControlsDisabled(true);
    if (ctrlOutputWrap && ctrlOutputCmd && ctrlOutputPre) {
      ctrlOutputWrap.hidden = false;
      ctrlOutputCmd.textContent = host ? `Running: my-fleet ${action} ${host} ...` : `Running: my-fleet ${action} ...`;
      ctrlOutputPre.textContent = 'Executing over SSH...';
    }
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
      if (ctrlOutputCmd && ctrlOutputPre) {
        const prefix = data.ok ? 'OK' : `FAILED (exit ${data.exit_code ?? resp.status})`;
        ctrlOutputCmd.textContent = `${prefix}: ${data.command || `my-fleet ${action} ${host || ''}`.trim()}`;
        ctrlOutputPre.textContent = (data.output || '(no output)').trim();
      }
      if (action === 'onboard' && data.ok && ctrlOnboardInput) {
        if (host && !controlMeta.hosts.includes(host)) {
          controlMeta.hosts.push(host);
          populateHostSelect();
        }
        ctrlOnboardInput.value = '';
      }
      if (action !== 'all-stop' && action !== 'hub-status') {
        window.setTimeout(() => { void refreshNodes(false); }, 1800);
      }
    } catch (err) {
      if (ctrlOutputCmd && ctrlOutputPre) {
        ctrlOutputCmd.textContent = `ERROR: my-fleet ${action}`;
        ctrlOutputPre.textContent = String(err);
      }
    } finally {
      setControlsDisabled(false);
    }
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

  function buildRowActionCell(hostname) {
    const td = document.createElement('td');
    td.className = 'ctrl-col';
    td.hidden = !controlMeta;
    const alias = matchSshAlias(hostname);
    if (!alias) {
      td.textContent = '-';
      return td;
    }
    const grp = document.createElement('div');
    grp.className = 'row-ctrl-group';
    const specs = [
      ['start', 'Start', 'row-ctrl-btn'],
      ['restart', 'Restart', 'row-ctrl-btn'],
      ['stop', 'Stop', 'row-ctrl-btn row-ctrl-danger'],
    ];
    for (const [act, label, cls] of specs) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = cls;
      btn.textContent = label;
      btn.disabled = controlBusy;
      btn.setAttribute('aria-label', `${label} ${alias}`);
      btn.addEventListener('click', () => { void runFleetAction(act, alias); });
      grp.appendChild(btn);
    }
    td.appendChild(grp);
    return td;
  }

  function hydrateExistingRowControls() {
    if (!controlMeta) return;
    if (ctrlColHeader) ctrlColHeader.hidden = false;
    if (emptyRow && emptyRow.firstElementChild) {
      emptyRow.firstElementChild.setAttribute('colspan', '10');
    }
    for (const tr of dataRows()) {
      const host = tr.dataset.hostname || '';
      const existing = tr.querySelector('td.ctrl-col');
      const replacement = buildRowActionCell(host);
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
      hydrateExistingRowControls();
    } catch (_e) {}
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

  if (ctrlClearBtn && ctrlOutputWrap && ctrlOutputPre) {
    ctrlClearBtn.addEventListener('click', () => {
      ctrlOutputWrap.hidden = true;
      ctrlOutputPre.textContent = '';
    });
  }

  function renderNodeRow(n) {
    const tr = document.createElement('tr');
    const isOnline = n.status === 'online';
    const host = n.hostname || '-';
    tr.dataset.hostname = host;

    const tdStatus = document.createElement('td');
    tdStatus.appendChild(makeBadge(isOnline ? 'st-ok' : 'st-fail', isOnline ? 'ONLINE' : 'STALE'));
    tr.appendChild(tdStatus);

    const tdHost = document.createElement('td');
    const link = document.createElement('a');
    link.className = 'host-link';
    link.href = `/report/node/${encodeURIComponent(host)}`;
    const strong = document.createElement('strong');
    const codeHost = document.createElement('code');
    codeHost.textContent = host;
    strong.appendChild(codeHost);
    link.appendChild(strong);
    tdHost.appendChild(link);
    tr.appendChild(tdHost);

    const tdTags = document.createElement('td');
    tdTags.textContent = Array.isArray(n.tags) && n.tags.length > 0 ? n.tags.join(', ') : '-';
    tr.appendChild(tdTags);

    const tdMetrics = document.createElement('td');
    const cpu = Number(n.cpu_usage_percent || 0).toFixed(1);
    const ram = n.ram_pair || `${Number(n.ram_usage_percent || 0).toFixed(1)}%`;
    const disk = Number(n.disk_max_used_percent || 0).toFixed(1);
    tdMetrics.textContent = `${cpu}% / ${ram} / ${disk}%`;
    tr.appendChild(tdMetrics);

    const tdUptime = document.createElement('td');
    tdUptime.textContent = n.uptime || '-';
    tr.appendChild(tdUptime);

    const tdCves = document.createElement('td');
    const grid = document.createElement('span');
    grid.className = 'cve-grid';
    const crit = Number(n.critical_cves || 0);
    const high = Number(n.high_cves || 0);
    const kev = Number(n.kev_cves || 0);
    grid.appendChild(
      crit > 0
        ? makeSlot(makeBadge('st-fail', `C:${crit}`))
        : makeSlot('C:0', 'cve-zero')
    );
    grid.appendChild(makeSlot(`H:${high}`, high === 0 ? 'cve-zero' : ''));
    grid.appendChild(
      kev > 0
        ? makeSlot(makeBadge('st-kev', `KEV ${kev}`))
        : makeSlot('', 'cve-zero')
    );
    tdCves.appendChild(grid);
    tr.appendChild(tdCves);

    const tdEol = document.createElement('td');
    const eol = Number(n.eol_issues || 0);
    if (eol > 0) {
      tdEol.appendChild(makeBadge('st-warn', String(eol)));
    } else {
      tdEol.textContent = '0';
    }
    tr.appendChild(tdEol);

    const tdChecks = document.createElement('td');
    tdChecks.textContent = `${Number(n.databases_unhealthy || 0)} / ${Number(n.endpoints_unhealthy || 0)}`;
    tr.appendChild(tdChecks);

    const tdVer = document.createElement('td');
    const codeVer = document.createElement('code');
    codeVer.textContent = n.sentinel_version || '-';
    tdVer.appendChild(codeVer);
    tr.appendChild(tdVer);

    tr.appendChild(buildRowActionCell(host));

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

  let latestEventId = 0;
  let lastToastedEventId = null;
  let ackEventId = 0;
  try {
    ackEventId = Number(window.localStorage.getItem(ACK_KEY) || '0') || 0;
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

  function sevBadgeClass(sev, cat) {
    if (cat === 'kev') return 'st-kev';
    if (sev === 'critical') return 'st-fail';
    if (sev === 'high') return 'st-high';
    if (sev === 'warning') return 'st-warn';
    return 'st-ok';
  }

  function showToast(ev) {
    if (!toastRegion) return;
    const toast = document.createElement('div');
    toast.className = 'toast-card';
    toast.setAttribute('popover', 'manual');

    const head = document.createElement('div');
    head.className = 'toast-head';
    head.appendChild(makeBadge(sevBadgeClass(ev.severity, ev.category), (ev.category || ev.severity || 'ALERT').toUpperCase()));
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
    if (typeof toast.showPopover === 'function') {
      try { toast.showPopover(); } catch (_e) {}
    }

    let dismissTimer = null;
    const removeToast = () => {
      if (dismissTimer) clearTimeout(dismissTimer);
      if (typeof toast.hidePopover === 'function') {
        try { toast.hidePopover(); } catch (_e) {}
      }
      toast.remove();
    };
    const armTimer = () => {
      if (dismissTimer) clearTimeout(dismissTimer);
      dismissTimer = setTimeout(() => {
        if (!toast.matches(':focus-within') && !toast.matches(':hover')) {
          removeToast();
        }
      }, 12000);
    };

    closeBtn.addEventListener('click', removeToast);
    toast.addEventListener('mouseenter', () => { if (dismissTimer) clearTimeout(dismissTimer); });
    toast.addEventListener('mouseleave', armTimer);
    toast.addEventListener('focusin', () => { if (dismissTimer) clearTimeout(dismissTimer); });
    toast.addEventListener('focusout', armTimer);
    armTimer();
    announceAlert(`${ev.title}: ${ev.summary}. Actions available.`);
  }

  function renderAlertRow(item, isUnread) {
    const li = document.createElement('li');
    li.className = isUnread ? 'alert-item alert-unread' : 'alert-item';

    const top = document.createElement('div');
    top.className = 'alert-item-top';
    top.appendChild(makeBadge(sevBadgeClass(item.severity, item.category), (item.category || item.severity || 'alert').toUpperCase()));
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
      ts.textContent = item.created_at;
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
    const badgeCount = unreadEvents.length + urgentActive.length;

    if (alertsBadge && alertsBtn) {
      if (badgeCount > 0) {
        alertsBadge.textContent = badgeCount > 99 ? '99+' : String(badgeCount);
        alertsBadge.hidden = false;
        alertsBtn.setAttribute('aria-label', `Fleet alerts (${badgeCount} unread)`);
        document.title = `(${badgeCount}) ${BASE_TITLE}`;
      } else {
        alertsBadge.hidden = true;
        alertsBadge.textContent = '0';
        alertsBtn.setAttribute('aria-label', 'Fleet alerts (no unread alerts)');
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
        for (const issue of activeIssues) {
          frag.appendChild(renderAlertRow(issue, Boolean(issue.urgent)));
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
      if (ev.key === 'Escape' && !alertsPanel.hidden) {
        alertsPanel.hidden = true;
        alertsBtn.setAttribute('aria-expanded', 'false');
        alertsBtn.focus();
      }
    });
  }

  if (alertsMarkReadBtn) {
    alertsMarkReadBtn.addEventListener('click', () => {
      ackEventId = Math.max(ackEventId, latestEventId);
      try { window.localStorage.setItem(ACK_KEY, String(ackEventId)); } catch (_e) {}
      void fetchAlerts();
    });
  }

  function scheduleNext() {
    if (pollTimer) clearTimeout(pollTimer);
    if (!autoEnabled || document.hidden || tableSkipped) return;
    pollTimer = setTimeout(() => { void refreshNodes(false); }, REFRESH_MS);
  }

  async function refreshNodes(manual) {
    if (inFlight) return;
    inFlight = true;
    if (refreshBtn && manual) refreshBtn.disabled = true;
    try {
      const [resp] = await Promise.all([
        fetch('/api/v1/nodes', { cache: 'no-store' }),
        fetchAlerts(),
      ]);
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const data = await resp.json();
      const nodes = Array.isArray(data.nodes) ? data.nodes : [];

      const online = nodes.filter((n) => n.status === 'online').length;
      const totalCrit = nodes.reduce((acc, n) => acc + Number(n.critical_cves || 0), 0);
      const totalKev = nodes.reduce((acc, n) => acc + Number(n.kev_cves || 0), 0);
      const totalEol = nodes.reduce((acc, n) => acc + Number(n.eol_issues || 0), 0);

      const genEl = document.getElementById('fleet-generated-at');
      if (genEl && data.generated_at) genEl.textContent = data.generated_at;
      const hdrOnline = document.getElementById('header-online');
      if (hdrOnline) hdrOnline.textContent = `${online}/${nodes.length} nodes online`;
      const kpiNodes = document.getElementById('kpi-nodes');
      if (kpiNodes) kpiNodes.textContent = `${online} / ${nodes.length}`;
      const kpiCrit = document.getElementById('kpi-critical');
      if (kpiCrit) kpiCrit.textContent = String(totalCrit);
      const kpiKev = document.getElementById('kpi-kev');
      if (kpiKev) kpiKev.textContent = String(totalKev);
      const kpiEol = document.getElementById('kpi-eol');
      if (kpiEol) kpiEol.textContent = String(totalEol);

      const frag = document.createDocumentFragment();
      for (const n of nodes) {
        frag.appendChild(renderNodeRow(n));
      }
      if (emptyRow) frag.appendChild(emptyRow);
      tbody.replaceChildren(frag);
      applyFilter(true);
    } catch (_err) {
      // Keep the last rendered table intact on transient network hiccups.
    } finally {
      inFlight = false;
      if (refreshBtn && manual) refreshBtn.disabled = false;
      scheduleNext();
    }
  }

  if (refreshBtn) {
    refreshBtn.addEventListener('click', () => { void refreshNodes(true); });
  }

  if (toggleBtn) {
    toggleBtn.addEventListener('click', () => {
      autoEnabled = !autoEnabled;
      toggleBtn.setAttribute('aria-pressed', String(autoEnabled));
      toggleBtn.textContent = autoEnabled ? 'Auto-refresh: ON (30s)' : 'Auto-refresh: PAUSED';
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
  scheduleNext();
})();
"#;

/// Inline client-side script embedded in per-host Fleet detail reports (`/report/node/{hostname}`),
/// combining Light/Dark/System theme switching with instant CVE search and severity filtering.
pub(super) const NODE_REPORT_SCRIPT: &str = r#"
(() => {
  const THEME_KEY = 'color-scheme';
  const metaScheme = document.querySelector('meta[name="color-scheme"]');
  const themeButtons = Array.from(document.querySelectorAll('.theme-btn'));

  function getStoredTheme() {
    try {
      const v = window.localStorage.getItem(THEME_KEY);
      return v === 'light' || v === 'dark' ? v : 'system';
    } catch (_e) {
      return 'system';
    }
  }

  function applyTheme(mode, persist) {
    const normalized = mode === 'light' || mode === 'dark' ? mode : 'system';
    if (metaScheme) {
      metaScheme.content = normalized === 'system' ? 'light dark' : normalized;
    }
    if (persist) {
      try {
        if (normalized === 'system') {
          window.localStorage.removeItem(THEME_KEY);
        } else {
          window.localStorage.setItem(THEME_KEY, normalized);
        }
      } catch (_e) {}
    }
    for (const btn of themeButtons) {
      btn.setAttribute('aria-pressed', String(btn.dataset.theme === normalized));
    }
  }

  applyTheme(getStoredTheme(), false);
  for (const btn of themeButtons) {
    btn.addEventListener('click', () => applyTheme(btn.dataset.theme || 'system', true));
  }
  window.addEventListener('storage', (ev) => {
    if (ev.key === THEME_KEY) applyTheme(getStoredTheme(), false);
  });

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

/// Render a self-contained WCAG 2.2 AA HTML Fleet Overview dashboard for all reporting nodes.
pub fn render_fleet_html(nodes: &[FleetNodeReport], stale_after_secs: i64) -> String {
    let now = Utc::now().timestamp();
    let online_count = nodes
        .iter()
        .filter(|n| now.saturating_sub(n.reported_at) <= stale_after_secs)
        .count();
    let total_critical: usize = nodes.iter().map(|n| n.critical_cves).sum();
    let total_kev: usize = nodes.iter().map(|n| n.kev_cves).sum();
    let total_eol: usize = nodes.iter().map(|n| n.eol_issues).sum();

    let mut html = String::with_capacity(28 * 1024);
    let _ = write!(
        html,
        r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<script>{theme_init}</script>
<title>Sentinel-Monitor Fleet Dashboard</title>
<style>
:root {{
  color-scheme: light dark;
  --bg: light-dark(#f4f7fb, #0b0f17);
  --surface: light-dark(#ffffff, #131a26);
  --surface-alt: light-dark(#eef2f7, #1a2333);
  --border: light-dark(#d8e0ea, #263244);
  --control-border: light-dark(#6b7785, #7f8ea3);
  --text: light-dark(#0f172a, #e6edf3);
  --muted: light-dark(#526072, #8fa0b5);
  --accent: light-dark(#0969da, #58a6ff);
  --accent-solid-bg: light-dark(#0969da, #1f6feb);
  --accent-solid-fg: #ffffff;
  --shadow: light-dark(0 1px 3px rgba(15, 23, 42, 0.06), 0 4px 16px rgba(0, 0, 0, 0.35));
  font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
}}
:root:has(> head > meta[name="color-scheme"][content="dark"]) {{ color-scheme: dark; }}
:root:has(> head > meta[name="color-scheme"][content="light"]) {{ color-scheme: light; }}
* {{ box-sizing: border-box; }}
body {{ margin: 0; background: var(--bg); color: var(--text); line-height: 1.5; }}
.container {{ max-inline-size: 1380px; margin-inline: auto; padding: 1.35rem 1.25rem 3rem; }}
header {{ border-bottom: 1px solid var(--border); padding-bottom: 1rem; margin-bottom: 1.35rem; display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 1rem; }}
.brand-row {{ display: flex; align-items: center; gap: 0.7rem; }}
.brand-mark {{ inline-size: 2.1rem; block-size: 2.1rem; border-radius: 10px; background: var(--accent-solid-bg); color: #ffffff; display: inline-flex; align-items: center; justify-content: center; font-weight: 800; font-size: 1rem; letter-spacing: -0.02em; box-shadow: var(--shadow); }}
h1 {{ margin: 0; font-size: 1.45rem; letter-spacing: -0.015em; }}
.meta {{ color: var(--muted); font-size: 0.86rem; }}
.kpi-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 0.9rem; margin-bottom: 1.25rem; }}
.card {{ background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 1rem 1.15rem; box-shadow: var(--shadow); }}
.card-crit {{ border-top: 3px solid #cf222e; }}
.card-kev {{ border-top: 3px solid #8250df; }}
.card-eol {{ border-top: 3px solid #8a6800; }}
.card-ok {{ border-top: 3px solid #1a7f37; }}
.kpi-label {{ font-size: 0.75rem; text-transform: uppercase; letter-spacing: 0.05em; font-weight: 700; color: var(--muted); }}
.kpi-value {{ font-size: 1.65rem; font-weight: 800; margin-top: 0.25rem; font-variant-numeric: tabular-nums; }}
.badge {{ display: inline-flex; align-items: center; gap: 0.3rem; padding: 0.14rem 0.58rem; border: 1px solid transparent; border-radius: 999px; font-size: 0.74rem; font-weight: 700; white-space: nowrap; }}
.st-ok {{ background: #1a7f37; color: #ffffff; }}
.st-fail {{ background: #cf222e; color: #ffffff; }}
.st-high {{ background: #b84a00; color: #ffffff; }}
.st-warn {{ background: #8a6800; color: #ffffff; }}
.st-kev {{ background: #8250df; color: #ffffff; }}
.header-right {{ display: flex; flex-wrap: wrap; align-items: center; gap: 0.75rem; position: relative; }}
.theme-switch {{ display: inline-flex; border: 1px solid var(--control-border); border-radius: 8px; overflow: hidden; background: var(--surface); }}
.theme-btn {{ border: none; border-inline-end: 1px solid var(--border); background: transparent; color: var(--text); padding: 0.38rem 0.68rem; font-size: 0.8rem; font-weight: 600; cursor: pointer; }}
.theme-btn:last-child {{ border-inline-end: none; }}
.theme-btn[aria-pressed="true"] {{ background: var(--accent-solid-bg); color: var(--accent-solid-fg); }}
.alerts-btn {{ position: relative; display: inline-flex; align-items: center; gap: 0.4rem; padding: 0.42rem 0.85rem; border: 1px solid var(--control-border); border-radius: 8px; background: var(--surface); color: var(--text); font-size: 0.84rem; font-weight: 600; cursor: pointer; }}
.alerts-btn:hover {{ border-color: var(--accent); }}
.alerts-badge {{ position: absolute; inset-block-start: -0.45rem; inset-inline-end: -0.45rem; min-inline-size: 1.35rem; block-size: 1.35rem; padding: 0 0.32rem; border-radius: 999px; background: #cf222e; color: #ffffff; font-size: 0.72rem; font-weight: 800; display: inline-flex; align-items: center; justify-content: center; border: 2px solid var(--bg); line-height: 1; }}
.alerts-badge[hidden] {{ display: none; }}
.alerts-panel {{ position: absolute; inset-block-start: calc(100% + 0.5rem); inset-inline-end: 0; inline-size: min(440px, 92vw); max-block-size: 72vh; overflow: auto; z-index: 60; background: var(--surface); border: 1px solid var(--control-border); border-radius: 12px; box-shadow: 0 12px 32px rgba(0, 0, 0, 0.28); padding: 0.9rem 1rem; }}
.alerts-panel-head {{ display: flex; justify-content: space-between; align-items: center; gap: 0.5rem; padding-bottom: 0.55rem; border-bottom: 1px solid var(--border); margin-bottom: 0.6rem; }}
.alerts-panel-section {{ font-size: 0.74rem; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); margin: 0.75rem 0 0.4rem; font-weight: 700; }}
.alerts-list {{ list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 0.45rem; }}
.alert-item {{ padding: 0.55rem 0.65rem; border: 1px solid var(--border); border-radius: 8px; background: var(--bg); }}
.alert-unread {{ border-inline-start: 4px solid #cf222e; }}
.alert-item-top {{ display: flex; align-items: center; gap: 0.45rem; flex-wrap: wrap; font-size: 0.85rem; }}
.alert-item-sum {{ font-size: 0.81rem; color: var(--text); margin-top: 0.25rem; white-space: normal; word-break: break-word; }}
.alert-item-ts {{ font-size: 0.74rem; color: var(--muted); margin-top: 0.2rem; }}
.alert-empty {{ font-size: 0.82rem; color: var(--muted); font-style: italic; padding: 0.35rem 0; }}
.controls-panel {{ background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 0.95rem 1.1rem; margin-bottom: 1.2rem; box-shadow: var(--shadow); }}
.controls-grid {{ display: flex; flex-wrap: wrap; align-items: flex-end; gap: 0.85rem 1.25rem; }}
.ctrl-group {{ display: flex; flex-direction: column; gap: 0.35rem; }}
.ctrl-label {{ font-size: 0.74rem; text-transform: uppercase; letter-spacing: 0.04em; font-weight: 700; color: var(--muted); }}
.ctrl-row {{ display: flex; flex-wrap: wrap; align-items: center; gap: 0.45rem; }}
.ctrl-select, .ctrl-input {{ padding: 0.44rem 0.7rem; border: 1px solid var(--control-border); border-radius: 8px; background: var(--bg); color: var(--text); font-size: 0.85rem; }}
.ctrl-btn {{ padding: 0.44rem 0.82rem; border: 1px solid var(--control-border); border-radius: 8px; background: var(--surface); color: var(--text); font-size: 0.83rem; font-weight: 600; cursor: pointer; }}
.ctrl-btn:hover:not(:disabled) {{ border-color: var(--accent); }}
.ctrl-btn[aria-pressed="true"] {{ background: var(--accent-solid-bg); color: var(--accent-solid-fg); border-color: var(--accent-solid-bg); }}
.ctrl-btn-primary {{ background: var(--accent-solid-bg); color: var(--accent-solid-fg); border-color: var(--accent-solid-bg); }}
.ctrl-btn-danger {{ border-color: #cf222e; color: light-dark(#b01722, #ff7b72); }}
.ctrl-btn:disabled {{ opacity: 0.55; cursor: wait; }}
.ctrl-output-wrap {{ margin-top: 0.85rem; border: 1px solid var(--border); border-radius: 8px; background: var(--bg); padding: 0.65rem 0.8rem; }}
.ctrl-output-head {{ display: flex; justify-content: space-between; align-items: center; gap: 0.5rem; margin-bottom: 0.4rem; font-size: 0.82rem; }}
.ctrl-output-pre {{ margin: 0; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.78rem; white-space: pre-wrap; max-block-size: 180px; overflow: auto; color: var(--text); }}
.row-ctrl-group {{ display: inline-flex; gap: 0.3rem; }}
.row-ctrl-btn {{ padding: 0.22rem 0.5rem; border: 1px solid var(--control-border); border-radius: 6px; background: var(--surface); color: var(--text); font-size: 0.75rem; font-weight: 600; cursor: pointer; }}
.row-ctrl-btn:hover:not(:disabled) {{ border-color: var(--accent); }}
.row-ctrl-danger {{ border-color: #cf222e; color: light-dark(#b01722, #ff7b72); }}
.row-ctrl-btn:disabled {{ opacity: 0.5; cursor: wait; }}
.table-wrapper {{ overflow: auto; border: 1px solid var(--border); border-radius: 12px; background: var(--surface); box-shadow: var(--shadow); content-visibility: auto; contain-intrinsic-size: auto 320px; }}
table {{ width: 100%; border-collapse: separate; border-spacing: 0; font-size: 0.87rem; font-variant-numeric: tabular-nums; }}
th, td {{ text-align: left; padding: 0.62rem 0.85rem; border-bottom: 1px solid var(--border); white-space: nowrap; }}
th {{ background: var(--surface-alt); font-weight: 700; font-size: 0.79rem; text-transform: uppercase; letter-spacing: 0.03em; color: var(--muted); position: sticky; top: 0; z-index: 2; }}
tbody tr:last-child td {{ border-bottom: none; }}
tbody tr:hover {{ background: var(--surface-alt); }}
.host-link {{ color: var(--text); text-decoration: none; }}
.host-link:hover {{ color: var(--accent); text-decoration: underline; text-underline-offset: 3px; }}
.cve-grid {{ display: inline-grid; grid-template-columns: 3.7rem 4.1rem 4.6rem; align-items: center; gap: 0.35rem; font-variant-numeric: tabular-nums; }}
.cve-slot {{ display: inline-flex; align-items: center; }}
.cve-zero {{ color: var(--muted); }}
.toolbar {{ display: flex; flex-wrap: wrap; justify-content: space-between; align-items: flex-end; gap: 0.9rem; margin-bottom: 0.5rem; }}
.search-bar {{ display: flex; flex-direction: column; gap: 0.25rem; flex: 1 1 280px; max-inline-size: 420px; }}
.search-bar input {{ padding: 0.5rem 0.8rem; border: 1px solid var(--control-border); border-radius: 8px; background: var(--surface); color: var(--text); font-size: 0.9rem; }}
.refresh-controls {{ display: flex; flex-wrap: wrap; align-items: center; gap: 0.5rem; }}
.filter-status {{ margin: 0 0 0.65rem; font-size: 0.84rem; color: var(--muted); }}
.empty-cell {{ text-align: center; color: var(--muted); font-style: italic; padding: 1rem; }}
.toast-stack {{ position: fixed; inset-block-end: 1rem; inset-inline-end: 1rem; z-index: 80; display: flex; flex-direction: column; gap: 0.6rem; max-inline-size: min(380px, 92vw); pointer-events: none; }}
.toast-card {{ position: relative; inset: auto; margin: 0; pointer-events: auto; background: var(--surface); color: var(--text); border: 1px solid #cf222e; border-inline-start: 5px solid #cf222e; border-radius: 10px; padding: 0.75rem 0.9rem; box-shadow: 0 10px 28px rgba(0, 0, 0, 0.32); display: flex; flex-direction: column; gap: 0.35rem; }}
.toast-head {{ display: flex; align-items: center; gap: 0.45rem; font-size: 0.86rem; }}
.toast-close {{ margin-inline-start: auto; background: transparent; border: 1px solid var(--control-border); color: var(--text); border-radius: 6px; inline-size: 1.65rem; block-size: 1.65rem; cursor: pointer; font-weight: 700; line-height: 1; }}
.toast-body {{ font-size: 0.82rem; color: var(--muted); word-break: break-word; }}
.toast-link {{ font-size: 0.82rem; font-weight: 600; color: var(--accent); text-decoration: none; }}
.toast-link:hover {{ text-decoration: underline; }}
.sr-only {{ position: absolute; inline-size: 1px; block-size: 1px; overflow: hidden; clip-path: inset(50%); white-space: nowrap; }}
.skip-link {{ position: absolute; inset-block-start: -100px; inset-inline-start: 1rem; z-index: 100; padding: 0.55rem 0.9rem; border-radius: 8px; background: #0969da; color: #ffffff; font-weight: 700; text-decoration: none; }}
.skip-link:focus-visible {{ inset-block-start: 0.75rem; }}
a:focus-visible, button:focus-visible, input:focus-visible, select:focus-visible, .table-wrapper:focus-visible, #main-content:focus-visible {{ outline: 2px solid var(--accent); outline-offset: 2px; box-shadow: 0 0 0 4px var(--surface); }}
@media (prefers-reduced-motion: reduce) {{ * {{ transition: none !important; animation: none !important; }} }}
</style>
</head>
<body>
<a class="skip-link" href="#main-content">Skip to main content</a>
<div class="container">
<header>
  <div class="brand-row">
    <span class="brand-mark" aria-hidden="true">SM</span>
    <div>
      <h1>Sentinel-Monitor Fleet Dashboard</h1>
      <div class="meta">Updated <span id="fleet-generated-at">{generated_at}</span> | Hub v{version}</div>
    </div>
  </div>
  <div class="header-right">
    <div id="header-online" class="meta">{online}/{total} nodes online</div>
    <div class="theme-switch" role="group" aria-label="Color theme">
      <button type="button" class="theme-btn" data-theme="system" aria-pressed="true">System</button>
      <button type="button" class="theme-btn" data-theme="light" aria-pressed="false">Light</button>
      <button type="button" class="theme-btn" data-theme="dark" aria-pressed="false">Dark</button>
    </div>
    <button id="fleet-alerts-btn" class="alerts-btn" type="button" aria-expanded="false" aria-controls="fleet-alerts-panel" aria-label="Fleet alerts" hidden>
      <span>Alerts</span>
      <span id="fleet-alerts-badge" class="alerts-badge" hidden>0</span>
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
  <div class="card card-ok"><div class="kpi-label">Fleet Nodes</div><div id="kpi-nodes" class="kpi-value">{online} / {total}</div></div>
  <div class="card card-crit"><div class="kpi-label">Total Critical CVEs</div><div id="kpi-critical" class="kpi-value">{total_critical}</div></div>
  <div class="card card-kev"><div class="kpi-label">Total CISA KEV</div><div id="kpi-kev" class="kpi-value">{total_kev}</div></div>
  <div class="card card-eol"><div class="kpi-label">Total EOL / Outdated</div><div id="kpi-eol" class="kpi-value">{total_eol}</div></div>
</div>
<section id="fleet-controls-panel" class="controls-panel" aria-label="Local Fleet Controls" hidden>
  <div class="controls-grid">
    <div class="ctrl-group">
      <span class="ctrl-label">Fleet &amp; Hub Control</span>
      <div class="ctrl-row">
        <button type="button" class="ctrl-btn" data-ctrl-action="hub-status" data-ctrl-scope="global">Hub Status</button>
        <button type="button" class="ctrl-btn ctrl-btn-primary" data-ctrl-action="all-start" data-ctrl-scope="global">Start All</button>
        <button type="button" class="ctrl-btn" data-ctrl-action="restart" data-ctrl-scope="global">Restart All</button>
        <button type="button" class="ctrl-btn ctrl-btn-danger" data-ctrl-action="all-stop" data-ctrl-scope="global">Stop All</button>
      </div>
    </div>
    <div class="ctrl-group">
      <label class="ctrl-label" for="ctrl-host-select">Single Server</label>
      <div class="ctrl-row">
        <select id="ctrl-host-select" class="ctrl-select"></select>
        <button type="button" class="ctrl-btn" data-ctrl-action="start" data-ctrl-scope="selected">Start</button>
        <button type="button" class="ctrl-btn" data-ctrl-action="restart" data-ctrl-scope="selected">Restart</button>
        <button type="button" class="ctrl-btn ctrl-btn-danger" data-ctrl-action="stop" data-ctrl-scope="selected">Stop</button>
      </div>
    </div>
    <div class="ctrl-group">
      <label class="ctrl-label" for="ctrl-onboard-host">Add Server to Fleet</label>
      <div class="ctrl-row">
        <input id="ctrl-onboard-host" class="ctrl-input" type="text" placeholder="SSH host alias (e.g. web03)">
        <button type="button" class="ctrl-btn ctrl-btn-primary" data-ctrl-action="onboard" data-ctrl-scope="onboard">Onboard</button>
      </div>
    </div>
  </div>
  <div id="ctrl-output-wrap" class="ctrl-output-wrap" hidden>
    <div class="ctrl-output-head">
      <strong id="ctrl-output-cmd">Command output</strong>
      <button id="ctrl-output-clear" type="button" class="row-ctrl-btn">Clear</button>
    </div>
    <pre id="ctrl-output-pre" class="ctrl-output-pre"></pre>
  </div>
</section>
<div class="toolbar">
  <div class="search-bar">
    <label for="fleet-search"><strong>Filter servers</strong></label>
    <input id="fleet-search" type="search" placeholder="Filter by hostname, tag, or status...">
  </div>
  <div id="fleet-live-controls" class="refresh-controls" hidden>
    <button id="fleet-refresh-now" class="ctrl-btn" type="button">Refresh now</button>
    <button id="fleet-autorefresh-toggle" class="ctrl-btn" type="button" aria-pressed="true">Auto-refresh: ON (30s)</button>
  </div>
</div>
<p id="fleet-filter-status" class="filter-status" role="status" aria-live="polite" aria-atomic="true">Showing {total} of {total} servers. Click any hostname for its full report.</p>
<div id="fleet-table-region" tabindex="0" role="region" aria-label="Fleet servers table" class="table-wrapper">
<table id="fleet-table">
<thead><tr><th scope="col">Status</th><th scope="col">Hostname</th><th scope="col">Tags</th><th scope="col">CPU / RAM / Disk</th><th scope="col">Uptime</th><th scope="col">CRIT / HIGH / KEV</th><th scope="col">EOL Issues</th><th scope="col">DB / EP Failed</th><th scope="col">Version</th><th id="ctrl-col-header" scope="col" class="ctrl-col" hidden>Actions</th></tr></thead>
<tbody>
"##,
        theme_init = THEME_INIT_SCRIPT,
        generated_at = escape_html(&Utc::now().to_rfc3339()),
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
            ("st-fail", "STALE")
        } else {
            ("st-ok", "ONLINE")
        };
        let tags = if n.tags.is_empty() {
            "-".to_string()
        } else {
            n.tags.join(", ")
        };
        let crit_slot = if n.critical_cves > 0 {
            format!(
                "<span class=\"cve-slot\"><span class=\"badge st-fail\">C:{}</span></span>",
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
                "<span class=\"cve-slot\"><span class=\"badge st-kev\">KEV {}</span></span>",
                n.kev_cves
            )
        } else {
            "<span class=\"cve-slot cve-zero\"></span>".to_string()
        };
        let eol_badge = if n.eol_issues > 0 {
            format!("<span class=\"badge st-warn\">{}</span>", n.eol_issues)
        } else {
            "0".to_string()
        };
        let escaped_host = escape_html(&n.hostname);
        let _ = writeln!(
            html,
            "<tr data-hostname=\"{host_attr}\"><td><span class=\"badge {st_cls}\">{st_lbl}</span></td><td><a class=\"host-link\" href=\"/report/node/{host_href}\"><strong><code>{host}</code></strong></a></td><td>{tags}</td><td>{cpu:.1}% / {ram} / {disk:.1}%</td><td>{uptime}</td><td><span class=\"cve-grid\">{crit_slot}{high_slot}{kev_slot}</span></td><td>{eol_badge}</td><td>{dbf} / {epf}</td><td><code>{ver}</code></td><td class=\"ctrl-col\" hidden></td></tr>",
            host_attr = escaped_host,
            st_cls = st_cls,
            st_lbl = st_lbl,
            host_href = escaped_host,
            host = escaped_host,
            tags = escape_html(&tags),
            cpu = n.cpu_usage_percent,
            ram = escape_html(&format_memory_pair(n.ram_used_bytes, n.ram_total_bytes)),
            disk = n.disk_max_used_percent,
            uptime = escape_html(&format_uptime(n.uptime_secs)),
            crit_slot = crit_slot,
            high_slot = high_slot,
            kev_slot = kev_slot,
            eol_badge = eol_badge,
            dbf = n.databases_unhealthy,
            epf = n.endpoints_unhealthy,
            ver = escape_html(&n.sentinel_version),
        );
    }

    html.push_str(
        "<tr id=\"fleet-empty-row\" hidden><td colspan=\"9\" class=\"empty-cell\">No servers match the active filter.</td></tr>\n\
         </tbody></table></div></main></div>\n\
         <div id=\"fleet-toast-region\" role=\"region\" aria-label=\"Notifications\" class=\"toast-stack\"></div>\n\
         <div id=\"fleet-alert-live\" class=\"sr-only\" aria-live=\"polite\" aria-atomic=\"true\"></div>\n<script>",
    );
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
        ("st-fail", "STALE")
    } else {
        ("st-ok", "ONLINE")
    };
    let reported_iso = chrono::DateTime::from_timestamp(node.reported_at, 0)
        .map(|dt| dt.to_rfc3339())
        .unwrap_or_else(|| node.reported_at.to_string());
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
<script>{theme_init}</script>
<title>{host} | Sentinel-Monitor Fleet Report</title>
<style>
:root {{
  color-scheme: light dark;
  --bg: light-dark(#f4f7fb, #0b0f17);
  --surface: light-dark(#ffffff, #131a26);
  --surface-alt: light-dark(#eef2f7, #1a2333);
  --border: light-dark(#d8e0ea, #263244);
  --control-border: light-dark(#6b7785, #7f8ea3);
  --text: light-dark(#0f172a, #e6edf3);
  --muted: light-dark(#526072, #8fa0b5);
  --accent: light-dark(#0969da, #58a6ff);
  --accent-solid-bg: light-dark(#0969da, #1d64c8);
  --accent-solid-fg: #ffffff;
  --shadow: light-dark(0 1px 3px rgba(15, 23, 42, 0.06), 0 4px 16px rgba(0, 0, 0, 0.35));
  font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
}}
:root:has(> head > meta[name="color-scheme"][content="dark"]) {{ color-scheme: dark; }}
:root:has(> head > meta[name="color-scheme"][content="light"]) {{ color-scheme: light; }}
* {{ box-sizing: border-box; }}
body {{ margin: 0; background: var(--bg); color: var(--text); line-height: 1.5; }}
.container {{ max-inline-size: 1380px; margin-inline: auto; padding: 1.35rem 1.25rem 3rem; }}
header {{ border-bottom: 1px solid var(--border); padding-bottom: 1rem; margin-bottom: 1.25rem; display: flex; flex-wrap: wrap; justify-content: space-between; align-items: flex-start; gap: 1rem; }}
h1 {{ margin: 0.35rem 0 0; font-size: 1.5rem; display: flex; flex-wrap: wrap; align-items: center; gap: 0.6rem; letter-spacing: -0.015em; }}
h2 {{ margin: 1.6rem 0 0.75rem; font-size: 1.15rem; }}
.meta {{ color: var(--muted); font-size: 0.86rem; margin-top: 0.2rem; }}
.back-link {{ display: inline-block; padding: 0.4rem 0.8rem; border: 1px solid var(--control-border); border-radius: 8px; background: var(--surface); color: var(--text); text-decoration: none; font-size: 0.85rem; font-weight: 600; }}
.back-link:hover {{ border-color: var(--accent); color: var(--accent); }}
.theme-switch {{ display: inline-flex; border: 1px solid var(--control-border); border-radius: 8px; overflow: hidden; background: var(--surface); }}
.theme-btn {{ border: none; border-inline-end: 1px solid var(--border); background: transparent; color: var(--text); padding: 0.38rem 0.68rem; font-size: 0.8rem; font-weight: 600; cursor: pointer; }}
.theme-btn:last-child {{ border-inline-end: none; }}
.theme-btn[aria-pressed="true"] {{ background: var(--accent-solid-bg); color: var(--accent-solid-fg); }}
.jump-nav {{ display: flex; flex-wrap: wrap; gap: 0.5rem; margin-bottom: 1.1rem; }}
.jump-nav a {{ padding: 0.3rem 0.7rem; border: 1px solid var(--border); border-radius: 999px; background: var(--surface); color: var(--text); font-size: 0.8rem; font-weight: 600; text-decoration: none; }}
.jump-nav a:hover {{ border-color: var(--accent); color: var(--accent); }}
.kpi-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(185px, 1fr)); gap: 0.85rem; margin-bottom: 1.25rem; }}
.card {{ background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 0.9rem 1.05rem; box-shadow: var(--shadow); }}
.card-crit {{ border-top: 3px solid #cf222e; }}
.card-kev {{ border-top: 3px solid #8250df; }}
.kpi-label {{ font-size: 0.74rem; text-transform: uppercase; letter-spacing: 0.05em; font-weight: 700; color: var(--muted); }}
.kpi-value {{ font-size: 1.38rem; font-weight: 800; margin-top: 0.2rem; font-variant-numeric: tabular-nums; }}
.kpi-sub {{ font-size: 0.81rem; color: var(--muted); margin-top: 0.15rem; }}
.badge {{ display: inline-block; padding: 0.14rem 0.55rem; border: 1px solid transparent; border-radius: 999px; font-size: 0.74rem; font-weight: 700; white-space: nowrap; }}
.st-ok, .st-current {{ background: #1a7f37; color: #ffffff; }}
.st-fail, .sev-critical, .st-eol {{ background: #cf222e; color: #ffffff; }}
.sev-high, .st-eol_soon {{ background: #b84a00; color: #ffffff; }}
.sev-medium, .st-outdated, .st-warn {{ background: #8a6800; color: #ffffff; }}
.sev-low {{ background: #1d64c8; color: #ffffff; }}
.st-kev {{ background: #8250df; color: #ffffff; }}
.st-ai {{ background: #0969da; color: #ffffff; }}
.st-unknown {{ background: #59636e; color: #ffffff; }}
.table-wrapper {{ overflow: auto; border: 1px solid var(--border); border-radius: 12px; background: var(--surface); box-shadow: var(--shadow); }}
table {{ width: 100%; border-collapse: separate; border-spacing: 0; font-size: 0.86rem; }}
th, td {{ text-align: left; padding: 0.58rem 0.82rem; border-bottom: 1px solid var(--border); vertical-align: top; }}
th {{ background: var(--surface-alt); font-weight: 700; font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.03em; color: var(--muted); white-space: nowrap; }}
tbody tr:last-child td {{ border-bottom: none; }}
tbody tr:hover {{ background: var(--surface-alt); }}
.nowrap {{ white-space: nowrap; }}
.adv-link {{ color: var(--accent); text-decoration: none; font-weight: 600; }}
.adv-link:hover {{ text-decoration: underline; }}
.toolbar {{ display: flex; flex-wrap: wrap; gap: 0.65rem; align-items: flex-end; margin-bottom: 0.55rem; }}
.search-group {{ display: flex; flex-direction: column; gap: 0.25rem; flex: 1 1 260px; max-inline-size: 420px; }}
.search-group input {{ padding: 0.48rem 0.78rem; border: 1px solid var(--control-border); border-radius: 8px; background: var(--surface); color: var(--text); font-size: 0.9rem; }}
.filter-group {{ display: flex; flex-wrap: wrap; gap: 0.4rem; }}
.filter-btn {{ padding: 0.42rem 0.75rem; border: 1px solid var(--control-border); border-radius: 8px; background: var(--surface); color: var(--text); font-size: 0.82rem; font-weight: 600; cursor: pointer; }}
.filter-btn[aria-pressed="true"] {{ background: var(--accent-solid-bg); color: var(--accent-solid-fg); border-color: var(--accent-solid-bg); }}
.filter-status {{ margin: 0 0 0.6rem; font-size: 0.84rem; color: var(--muted); }}
.empty-cell {{ text-align: center; color: var(--muted); font-style: italic; padding: 1rem; }}
.skip-link {{ position: absolute; inset-block-start: -100px; inset-inline-start: 1rem; z-index: 100; padding: 0.55rem 0.9rem; border-radius: 8px; background: #0969da; color: #ffffff; font-weight: 700; text-decoration: none; }}
.skip-link:focus-visible {{ inset-block-start: 0.75rem; }}
a:focus-visible, button:focus-visible, input:focus-visible, .table-wrapper:focus-visible, #main-content:focus-visible {{ outline: 2px solid var(--accent); outline-offset: 2px; box-shadow: 0 0 0 4px var(--surface); }}
</style>
</head>
<body>
<a class="skip-link" href="#main-content">Skip to main content</a>
<div class="container">
<header>
  <div>
    <a class="back-link" href="/report">&larr; Back to Fleet Dashboard</a>
    <h1><code>{host}</code> <span class="badge {st_cls}">{st_lbl}</span></h1>
    <div class="meta">Last reported {reported_iso} | Tags: {tags} | Sentinel-Monitor v{ver}</div>
  </div>
  <div class="theme-switch" role="group" aria-label="Color theme">
    <button type="button" class="theme-btn" data-theme="system" aria-pressed="true">System</button>
    <button type="button" class="theme-btn" data-theme="light" aria-pressed="false">Light</button>
    <button type="button" class="theme-btn" data-theme="dark" aria-pressed="false">Dark</button>
  </div>
</header>
<nav class="jump-nav" aria-label="Report sections">
  <a href="#cve-heading">Security Findings &amp; CVEs ({total_cves})</a>
  <a href="#eol-heading">OS &amp; Runtime EOL ({eol})</a>
  {db_nav}
  {ep_nav}
</nav>
<main id="main-content" tabindex="-1">
<div class="kpi-grid">
  <div class="card card-crit"><div class="kpi-label">Critical / High CVEs</div><div class="kpi-value">{crit} / {high}</div><div class="kpi-sub">Medium: {med} | Low: {low}</div></div>
  <div class="card card-kev"><div class="kpi-label">CISA KEV / EOL Issues</div><div class="kpi-value">{kev} / {eol}</div><div class="kpi-sub">Tracked findings: {total_cves}</div></div>
  <div class="card"><div class="kpi-label">CPU Usage</div><div class="kpi-value">{cpu:.1}%</div><div class="kpi-sub">Load avg 1m: {load:.2}</div></div>
  <div class="card"><div class="kpi-label">Memory</div><div class="kpi-value">{ram_pct:.1}%</div><div class="kpi-sub">{ram_pair}</div></div>
  <div class="card"><div class="kpi-label">Max Disk Usage</div><div class="kpi-value">{disk:.1}%</div><div class="kpi-sub">Listening ports: {ports}</div></div>
  <div class="card"><div class="kpi-label">Uptime</div><div class="kpi-value">{uptime}</div><div class="kpi-sub">Endpoints: {ep_ok}/{ep_tot} | DBs: {db_ok}/{db_tot}</div></div>
</div>
<section aria-labelledby="cve-heading">
<h2 id="cve-heading">Security Findings &amp; CVEs (<span id="cve-visible-count">{total_cves}</span> shown)</h2>
<div class="toolbar">
  <div class="search-group">
    <label for="cve-search"><strong>Filter security findings</strong></label>
    <input id="cve-search" type="search" placeholder="Search CVE ID, package, ecosystem, or summary...">
  </div>
  <div class="filter-group" role="group" aria-label="Filter by severity">
    <button type="button" class="filter-btn" data-sev="ALL" aria-pressed="true">All ({total_cves})</button>
    <button type="button" class="filter-btn" data-sev="CRITICAL" aria-pressed="false">Critical ({crit})</button>
    <button type="button" class="filter-btn" data-sev="HIGH" aria-pressed="false">High ({high})</button>
    <button type="button" class="filter-btn" data-sev="MEDIUM" aria-pressed="false">Medium ({med})</button>
    <button type="button" class="filter-btn" data-sev="LOW" aria-pressed="false">Low ({low})</button>
    <button type="button" class="filter-btn" data-sev="KEV" aria-pressed="false">KEV ({kev})</button>
  </div>
</div>
<p id="cve-filter-status" class="filter-status" role="status" aria-live="polite" aria-atomic="true">Showing {total_cves} of {total_cves} findings.</p>
<div tabindex="0" role="region" aria-labelledby="cve-heading" class="table-wrapper">
<table id="cve-table">
<thead><tr><th scope="col">Severity</th><th scope="col">Advisory / CVE</th><th scope="col">Package</th><th scope="col">Version</th><th scope="col">Ecosystem</th><th scope="col">Summary</th></tr></thead>
<tbody>
"##,
        theme_init = THEME_INIT_SCRIPT,
        host = escape_html(&node.hostname),
        st_cls = st_cls,
        st_lbl = st_lbl,
        reported_iso = escape_html(&reported_iso),
        tags = escape_html(&tags),
        ver = escape_html(&node.sentinel_version),
        total_cves = node.top_cves.len(),
        eol = node.eol_issues,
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
        ports = node.listening_ports_count,
        uptime = escape_html(&format_uptime(node.uptime_secs)),
        ep_ok = node
            .endpoints_total
            .saturating_sub(node.endpoints_unhealthy),
        ep_tot = node.endpoints_total,
        db_ok = node
            .databases_total
            .saturating_sub(node.databases_unhealthy),
        db_tot = node.databases_total,
        crit = node.critical_cves,
        high = node.high_cves,
        med = node.medium_cves,
        low = node.low_cves,
        kev = node.kev_cves,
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
        let id_cell = match advisory_reference_url(&f.cve_id) {
            Some(url) => format!(
                "<a class=\"adv-link\" href=\"{}\" target=\"_blank\" rel=\"noopener noreferrer\"><code>{}</code></a>",
                escape_html(&url),
                escaped_id
            ),
            None => format!("<code>{escaped_id}</code>"),
        };
        let _ = writeln!(
            html,
            "<tr data-sev=\"{sev}\" data-kev=\"{kev_flag}\"><td class=\"nowrap\"><span class=\"badge {sev_cls}\">{sev}</span>{kev_badge}{ai_badge}</td><td class=\"nowrap\">{id_cell}</td><td><strong>{pkg}</strong></td><td class=\"nowrap\"><code>{ver}</code></td><td class=\"nowrap\">{eco}</td><td>{summary}</td></tr>",
            sev = escape_html(&sev_upper),
            kev_flag = if f.in_kev { "1" } else { "0" },
            sev_cls = sev_cls,
            kev_badge = kev_badge,
            ai_badge = ai_badge,
            id_cell = id_cell,
            pkg = escape_html(&f.package_name),
            ver = escape_html(&f.package_version),
            eco = escape_html(&f.ecosystem),
            summary = escape_html(&f.summary),
        );
    }

    html.push_str(
        "<tr id=\"cve-empty-row\" hidden><td colspan=\"6\" class=\"empty-cell\">No security findings match the active filter.</td></tr>\n\
         </tbody></table></div></section>",
    );

    html.push_str("<section aria-labelledby=\"eol-heading\"><h2 id=\"eol-heading\">OS &amp; Runtime Lifecycle (EOL / Outdated)</h2>");
    if node.eol_findings.is_empty() {
        html.push_str("<p class=\"meta\">No EOL or runtime lifecycle records reported.</p>");
    } else {
        html.push_str(
            "<div tabindex=\"0\" role=\"region\" aria-labelledby=\"eol-heading\" class=\"table-wrapper\">\
             <table><thead><tr><th scope=\"col\">Status</th><th scope=\"col\">Product</th><th scope=\"col\">Installed</th><th scope=\"col\">Latest in Cycle</th><th scope=\"col\">EOL Date</th><th scope=\"col\">Summary</th></tr></thead><tbody>",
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
                "<tr><td><span class=\"badge {st_cls}\">{st_lbl}</span></td><td><strong>{prod}</strong></td><td><code>{inst}</code></td><td><code>{latest}</code></td><td class=\"nowrap\">{eol_date}</td><td>{summary}</td></tr>",
                st_lbl = escape_html(eol.status.as_str()),
                prod = escape_html(&eol.product),
                inst = escape_html(&eol.installed_version),
                latest = escape_html(eol.latest_in_cycle.as_deref().unwrap_or("-")),
                eol_date = escape_html(eol.eol_date.as_deref().unwrap_or("-")),
                summary = escape_html(&eol.summary),
            );
        }
        html.push_str("</tbody></table></div>");
    }
    html.push_str("</section>");

    if !node.databases.is_empty() {
        html.push_str(
            "<section aria-labelledby=\"db-heading\"><h2 id=\"db-heading\">Databases</h2>\
             <div tabindex=\"0\" role=\"region\" aria-labelledby=\"db-heading\" class=\"table-wrapper\">\
             <table><thead><tr><th scope=\"col\">Status</th><th scope=\"col\">Name</th><th scope=\"col\">Engine / Version</th><th scope=\"col\">Latency</th><th scope=\"col\">Connections</th><th scope=\"col\">Slow</th><th scope=\"col\">Size</th><th scope=\"col\">Details</th></tr></thead><tbody>",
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
             <div tabindex=\"0\" role=\"region\" aria-labelledby=\"ep-heading\" class=\"table-wrapper\">\
             <table><thead><tr><th scope=\"col\">Status</th><th scope=\"col\">Name</th><th scope=\"col\">URL</th><th scope=\"col\">HTTP</th><th scope=\"col\">Latency</th><th scope=\"col\">TLS Cert</th><th scope=\"col\">Details</th></tr></thead><tbody>",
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

    html.push_str("</main></div>\n<script>");
    html.push_str(NODE_REPORT_SCRIPT);
    html.push_str("</script>\n</body></html>");

    html
}
