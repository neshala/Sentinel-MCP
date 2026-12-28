use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, Borders, Cell, Gauge, Paragraph, Row, Table, TableState, Tabs, Wrap,
};
use ratatui::Frame;

use crate::models::{format_memory_pair, format_uptime, EolStatus, ProcessInfo};
use crate::tui::{CveFilter, Tab, TuiApp};

/// Render the complete Sentinel-Monitor terminal UI frame.
pub fn draw(frame: &mut Frame, app: &TuiApp) {
    let outer = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3), // Header
            Constraint::Length(3), // Tabs
            Constraint::Min(10),   // Active tab body
            Constraint::Length(2), // Status + keybindings footer
        ])
        .split(frame.area());

    render_header(frame, outer[0], app);
    render_tabs(frame, outer[1], app);

    match app.active_tab {
        Tab::Overview => render_overview(frame, outer[2], app),
        Tab::Security => render_security(frame, outer[2], app),
        Tab::Eol => render_eol(frame, outer[2], app),
        Tab::Databases => render_databases_and_endpoints(frame, outer[2], app),
        Tab::Ports => render_ports_and_processes(frame, outer[2], app),
        Tab::Logs => render_logs(frame, outer[2], app),
        Tab::Alerts => render_alerts(frame, outer[2], app),
    }

    render_footer(frame, outer[3], app);
}

fn render_header(frame: &mut Frame, area: Rect, app: &TuiApp) {
    let snap = &app.snapshot;
    let scan_tag = if app.scan_in_progress {
        Span::styled(
            " [SCANNING...] ",
            Style::default()
                .fg(Color::Black)
                .bg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        )
    } else if app.refresh_in_progress {
        Span::styled(
            " [REFRESHING] ",
            Style::default()
                .fg(Color::Black)
                .bg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        )
    } else {
        Span::styled(
            " [LIVE] ",
            Style::default()
                .fg(Color::Black)
                .bg(Color::Green)
                .add_modifier(Modifier::BOLD),
        )
    };

    let mut header_spans = vec![
        Span::styled(
            " Sentinel-Monitor ",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(format!("v{} | ", env!("CARGO_PKG_VERSION"))),
    ];
    if let Some(ref latest) = app.available_update {
        header_spans.push(Span::styled(
            format!(" [Update: {latest}] "),
            Style::default()
                .fg(Color::Black)
                .bg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        ));
        header_spans.push(Span::raw(" | "));
    }
    header_spans.extend([
        Span::styled(
            &snap.hostname,
            Style::default()
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(format!(
            " | Uptime: {} | Load: {:.2} {:.2} {:.2} | Updated: {} ",
            format_uptime(snap.uptime_secs),
            snap.load_avg_1m,
            snap.load_avg_5m,
            snap.load_avg_15m,
            app.last_updated_label,
        )),
        scan_tag,
    ]);
    let header_line = Line::from(header_spans);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::DarkGray));
    frame.render_widget(Paragraph::new(header_line).block(block), area);
}

fn render_tabs(frame: &mut Frame, area: Rect, app: &TuiApp) {
    let titles: Vec<Line> = Tab::ALL
        .iter()
        .enumerate()
        .map(|(idx, tab)| {
            let label = match tab {
                Tab::Overview => format!("[{}] Overview", idx + 1),
                Tab::Security => format!("[{}] Security ({})", idx + 1, app.cve_findings.len()),
                Tab::Eol => {
                    let issues = app
                        .eol_findings
                        .iter()
                        .filter(|e| e.status.is_issue())
                        .count();
                    format!("[{}] EOL/Outdated ({})", idx + 1, issues)
                }
                Tab::Databases => format!(
                    "[{}] DB/Endpoints ({}/{})",
                    idx + 1,
                    app.databases.len(),
                    app.endpoints.len()
                ),
                Tab::Ports => format!(
                    "[{}] Ports ({})",
                    idx + 1,
                    app.snapshot.listening_ports.len()
                ),
                Tab::Logs => format!("[{}] Logs ({})", idx + 1, app.log_result.lines.len()),
                Tab::Alerts => format!("[{}] Alerts ({})", idx + 1, app.recent_alerts.len()),
            };
            Line::from(label)
        })
        .collect();

    let tabs = Tabs::new(titles)
        .select(app.active_tab.index())
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::DarkGray)),
        )
        .style(Style::default().fg(Color::Gray))
        .highlight_style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD | Modifier::UNDERLINED),
        )
        .divider(" | ");

    frame.render_widget(tabs, area);
}

fn render_overview(frame: &mut Frame, area: Rect, app: &TuiApp) {
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3), // CPU & RAM gauges
            Constraint::Length(5), // KPI summary cards
            Constraint::Min(8),    // Disks + Top processes
        ])
        .split(area);

    // 1. Gauges
    let gauge_cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(rows[0]);

    let cpu_pct = app.snapshot.cpu_usage_percent.clamp(0.0, 100.0) as f64;
    let ram_pct = app.snapshot.ram_usage_percent().clamp(0.0, 100.0);

    let cpu_gauge = Gauge::default()
        .block(Block::default().title(" CPU ").borders(Borders::ALL))
        .gauge_style(Style::default().fg(usage_color(cpu_pct)))
        .ratio(cpu_pct / 100.0)
        .label(format!("{cpu_pct:.1}%"));
    frame.render_widget(cpu_gauge, gauge_cols[0]);

    let ram_gauge = Gauge::default()
        .block(Block::default().title(" RAM ").borders(Borders::ALL))
        .gauge_style(Style::default().fg(usage_color(ram_pct)))
        .ratio(ram_pct / 100.0)
        .label(format!(
            "{ram_pct:.1}% ({})",
            format_memory_pair(app.snapshot.ram_used_bytes, app.snapshot.ram_total_bytes)
        ));
    frame.render_widget(ram_gauge, gauge_cols[1]);

    // 2. Summary cards
    let card_cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(25),
            Constraint::Percentage(25),
            Constraint::Percentage(25),
            Constraint::Percentage(25),
        ])
        .split(rows[1]);

    let (crit, high, med, low, kev) = app.cve_counts();
    let pending_initial_scan = (app.scan_in_progress || !app.security_scan_completed)
        && app.cve_findings.is_empty()
        && app.last_scan_error.is_none();
    let sec_card_lines = if let Some(ref err) = app.last_scan_error {
        if app.cve_findings.is_empty() {
            vec![
                Line::from(Span::styled(
                    "Offline / Feed Error",
                    Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
                )),
                Line::from(Span::styled(
                    err.as_str(),
                    Style::default().fg(Color::Yellow),
                )),
            ]
        } else {
            vec![
                Line::from(Span::styled(
                    format!("{} findings (stale/offline)", app.cve_findings.len()),
                    Style::default()
                        .fg(Color::Yellow)
                        .add_modifier(Modifier::BOLD),
                )),
                Line::from(vec![
                    Span::styled(format!("C:{crit} "), Style::default().fg(Color::Red)),
                    Span::styled(format!("H:{high} "), Style::default().fg(Color::LightRed)),
                    Span::styled(format!("M:{med} "), Style::default().fg(Color::Yellow)),
                    Span::styled(format!("L:{low} "), Style::default().fg(Color::Cyan)),
                    Span::styled(format!("KEV:{kev}"), Style::default().fg(Color::Magenta)),
                ]),
            ]
        }
    } else if pending_initial_scan {
        vec![
            Line::from(Span::styled(
                "Scanning CVEs & KEV...",
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
            )),
            Line::from("Please wait - initial scan running"),
        ]
    } else {
        vec![
            Line::from(Span::styled(
                format!("{} total findings", app.cve_findings.len()),
                Style::default().add_modifier(Modifier::BOLD),
            )),
            Line::from(vec![
                Span::styled(format!("C:{crit} "), Style::default().fg(Color::Red)),
                Span::styled(format!("H:{high} "), Style::default().fg(Color::LightRed)),
                Span::styled(format!("M:{med} "), Style::default().fg(Color::Yellow)),
                Span::styled(format!("L:{low} "), Style::default().fg(Color::Cyan)),
                Span::styled(format!("KEV:{kev}"), Style::default().fg(Color::Magenta)),
            ]),
        ]
    };
    let sec_card = Paragraph::new(sec_card_lines).block(
        Block::default()
            .title(" Security / CVEs ")
            .borders(Borders::ALL),
    );
    frame.render_widget(sec_card, card_cols[0]);

    let eol_issues = app
        .eol_findings
        .iter()
        .filter(|e| e.status.is_issue())
        .count();
    let eol_color = if eol_issues > 0 {
        Color::Yellow
    } else {
        Color::Green
    };
    let eol_card_lines =
        if (app.scan_in_progress || !app.security_scan_completed) && app.eol_findings.is_empty() {
            vec![
                Line::from(Span::styled(
                    "Checking lifecycle...",
                    Style::default()
                        .fg(Color::Yellow)
                        .add_modifier(Modifier::BOLD),
                )),
                Line::from("Probing OS & runtimes"),
            ]
        } else {
            vec![
                Line::from(Span::styled(
                    format!("{eol_issues} / {} need attention", app.eol_findings.len()),
                    Style::default().fg(eol_color).add_modifier(Modifier::BOLD),
                )),
                Line::from("Checked via endoflife.date"),
            ]
        };
    let eol_card = Paragraph::new(eol_card_lines).block(
        Block::default()
            .title(" EOL / Outdated ")
            .borders(Borders::ALL),
    );
    frame.render_widget(eol_card, card_cols[1]);

    let db_ok = app.databases.iter().filter(|d| d.healthy).count();
    let ep_ok = app.endpoints.iter().filter(|e| e.healthy).count();
    let db_color = if db_ok == app.databases.len() && ep_ok == app.endpoints.len() {
        Color::Green
    } else {
        Color::Red
    };
    let db_card = Paragraph::new(vec![
        Line::from(Span::styled(
            format!(
                "DB: {db_ok}/{} | EP: {ep_ok}/{}",
                app.databases.len(),
                app.endpoints.len()
            ),
            Style::default().fg(db_color).add_modifier(Modifier::BOLD),
        )),
        Line::from(format!(
            "{} listening sockets",
            app.snapshot.listening_ports.len()
        )),
    ])
    .block(
        Block::default()
            .title(" Databases & Probes ")
            .borders(Borders::ALL),
    );
    frame.render_widget(db_card, card_cols[2]);

    let log_card = Paragraph::new(vec![
        Line::from(Span::styled(
            format!("{} log error lines", app.log_result.total_matched),
            Style::default().add_modifier(Modifier::BOLD),
        )),
        Line::from(format!("{} alerts in history", app.recent_alerts.len())),
    ])
    .block(
        Block::default()
            .title(" Logs & Alerts ")
            .borders(Borders::ALL),
    );
    frame.render_widget(log_card, card_cols[3]);

    // 3. Disks + Top Processes side-by-side
    let bottom_cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(52), Constraint::Percentage(48)])
        .split(rows[2]);

    let disk_rows: Vec<Row> = app
        .snapshot
        .disks
        .iter()
        .map(|d| {
            Row::new(vec![
                Cell::from(d.mount_point.clone()),
                Cell::from(d.file_system.clone()),
                Cell::from(format!("{:.1}%", d.used_percent))
                    .style(Style::default().fg(usage_color(d.used_percent))),
                Cell::from(format!(
                    "{:.1}/{:.1} GiB",
                    d.used_bytes as f64 / (1024.0 * 1024.0 * 1024.0),
                    d.total_bytes as f64 / (1024.0 * 1024.0 * 1024.0)
                )),
            ])
        })
        .collect();
    let disk_table = Table::new(
        disk_rows,
        [
            Constraint::Percentage(34),
            Constraint::Percentage(16),
            Constraint::Percentage(18),
            Constraint::Percentage(32),
        ],
    )
    .header(header_row(&["Mount", "FS", "Used %", "Used / Total"]))
    .block(
        Block::default()
            .title(" Mounted Disks ")
            .borders(Borders::ALL),
    );
    frame.render_widget(disk_table, bottom_cols[0]);

    let proc_rows: Vec<Row> = app
        .snapshot
        .top_cpu_processes
        .iter()
        .take(10)
        .map(process_to_row)
        .collect();
    let proc_table = Table::new(
        proc_rows,
        [
            Constraint::Length(8),
            Constraint::Min(14),
            Constraint::Length(9),
            Constraint::Length(11),
        ],
    )
    .header(header_row(&["PID", "Process", "CPU %", "Memory"]))
    .block(
        Block::default()
            .title(" Top Processes (CPU) ")
            .borders(Borders::ALL),
    );
    frame.render_widget(proc_table, bottom_cols[1]);
}

fn render_security(frame: &mut Frame, area: Rect, app: &TuiApp) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(8), Constraint::Length(6)])
        .split(area);

    let filtered = app.filtered_cves();
    let rows: Vec<Row> = filtered
        .iter()
        .map(|f| {
            let sev = f.severity.to_ascii_uppercase();
            let sev_label = if f.in_kev {
                format!("{sev} [KEV]")
            } else {
                sev.clone()
            };
            Row::new(vec![
                Cell::from(sev_label).style(severity_style(&sev)),
                Cell::from(f.cve_id.clone()),
                Cell::from(f.package_name.clone()),
                Cell::from(match f.fixed_version {
                    Some(ref fix) => format!("{} -> {}", f.package_version, fix),
                    None => f.package_version.clone(),
                }),
                Cell::from(f.ecosystem.clone()),
                Cell::from(f.summary.clone()),
            ])
        })
        .collect();

    let title = format!(
        " Security & CVE Advisories [Filter: {} | Showing {}/{}] (f: filter, s: scan) ",
        app.cve_filter.label(),
        filtered.len(),
        app.cve_findings.len()
    );

    let table = Table::new(
        rows,
        [
            Constraint::Length(15),
            Constraint::Length(24),
            Constraint::Length(22),
            Constraint::Length(18),
            Constraint::Length(10),
            Constraint::Min(20),
        ],
    )
    .header(header_row(&[
        "Severity",
        "Advisory / CVE",
        "Package",
        "Version",
        "Ecosystem",
        "Summary",
    ]))
    .block(Block::default().title(title).borders(Borders::ALL))
    .row_highlight_style(
        Style::default()
            .bg(Color::DarkGray)
            .fg(Color::White)
            .add_modifier(Modifier::BOLD),
    );

    let mut state = TableState::default();
    if !filtered.is_empty() {
        state.select(Some(app.selected_row.min(filtered.len() - 1)));
    }
    frame.render_stateful_widget(table, chunks[0], &mut state);

    let detail_text = if let Some(selected) =
        filtered.get(app.selected_row.min(filtered.len().saturating_sub(1)))
    {
        vec![
            Line::from(vec![
                Span::styled(
                    &selected.cve_id,
                    Style::default()
                        .fg(Color::Cyan)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::raw(format!(
                    " | {} {} ({}) | Severity: {} | CISA KEV: {} | AI Watchlist: {}",
                    selected.package_name,
                    selected.package_version,
                    selected.ecosystem,
                    selected.severity,
                    selected.in_kev,
                    selected.ai_watchlist_match
                )),
            ]),
            Line::from(selected.summary.as_str()),
        ]
    } else if let Some(ref err) = app.last_scan_error {
        vec![
            Line::from(Span::styled(
                format!("Security feeds unreachable (offline/no DNS): {err}"),
                Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
            )),
            Line::from(
                "CVE counts are NOT verified. Connect to the internet or use a Fleet Hub to scan on behalf of this node.",
            ),
        ]
    } else if app.scan_in_progress {
        vec![Line::from(Span::styled(
            "Scanning installed packages, auto-detected runtimes, OSV.dev, CISA KEV, and distro security advisories... please wait.",
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        ))]
    } else {
        vec![Line::from(
            "No findings match the active filter. Press 'f' to cycle severity filter or 's' to run a fresh scan.",
        )]
    };

    let detail = Paragraph::new(detail_text).wrap(Wrap { trim: true }).block(
        Block::default()
            .title(" Selected Finding Details ")
            .borders(Borders::ALL),
    );
    frame.render_widget(detail, chunks[1]);
}

fn render_eol(frame: &mut Frame, area: Rect, app: &TuiApp) {
    if app.eol_findings.is_empty() {
        if let Some(ref err) = app.last_scan_error {
            let offline_box = Paragraph::new(vec![
                Line::from(""),
                Line::from(Span::styled(
                    format!("  Security/EOL feed error: {err}"),
                    Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
                )),
                Line::from(
                    "  Lifecycle status could not be verified. Check internet/DNS or press 's' to retry.",
                ),
            ])
            .wrap(Wrap { trim: true })
            .block(
                Block::default()
                    .title(" OS & Runtime Lifecycle (endoflife.date) [OFFLINE / ERROR] ")
                    .borders(Borders::ALL),
            );
            frame.render_widget(offline_box, area);
            return;
        }
    }
    if app.eol_findings.is_empty() && app.scan_in_progress {
        let loading = Paragraph::new(vec![
            Line::from(""),
            Line::from(Span::styled(
                "  Checking OS distro and auto-detected runtimes against endoflife.date...",
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
            )),
            Line::from("  Results will appear automatically when the background scan finishes."),
        ])
        .block(
            Block::default()
                .title(" OS & Runtime Lifecycle (endoflife.date) [SCANNING...] ")
                .borders(Borders::ALL),
        );
        frame.render_widget(loading, area);
        return;
    }

    let rows: Vec<Row> = app
        .eol_findings
        .iter()
        .map(|item| {
            let st_style = match item.status {
                EolStatus::Eol => Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
                EolStatus::EolSoon => Style::default()
                    .fg(Color::LightRed)
                    .add_modifier(Modifier::BOLD),
                EolStatus::Outdated => Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
                EolStatus::Current => Style::default().fg(Color::Green),
                EolStatus::Unknown => Style::default().fg(Color::DarkGray),
            };
            Row::new(vec![
                Cell::from(item.status.as_str()).style(st_style),
                Cell::from(item.product.clone()),
                Cell::from(item.installed_version.clone()),
                Cell::from(
                    item.latest_in_cycle
                        .clone()
                        .unwrap_or_else(|| "-".to_string()),
                ),
                Cell::from(item.eol_date.clone().unwrap_or_else(|| "-".to_string())),
                Cell::from(item.summary.clone()),
            ])
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Length(10),
            Constraint::Length(14),
            Constraint::Length(18),
            Constraint::Length(14),
            Constraint::Length(12),
            Constraint::Min(25),
        ],
    )
    .header(header_row(&[
        "Status",
        "Product",
        "Installed",
        "Latest Patch",
        "EOL Date",
        "Summary",
    ]))
    .block(
        Block::default()
            .title(" OS & Runtime Lifecycle (endoflife.date) (s: re-scan) ")
            .borders(Borders::ALL),
    )
    .row_highlight_style(Style::default().bg(Color::DarkGray).fg(Color::White));

    let mut state = TableState::default();
    if !app.eol_findings.is_empty() {
        state.select(Some(app.selected_row.min(app.eol_findings.len() - 1)));
    }
    frame.render_stateful_widget(table, area, &mut state);
}

fn render_databases_and_endpoints(frame: &mut Frame, area: Rect, app: &TuiApp) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
        .split(area);

    let db_rows: Vec<Row> = app
        .databases
        .iter()
        .map(|db| {
            let (st, style) = if db.healthy {
                (
                    "OK",
                    Style::default()
                        .fg(Color::Green)
                        .add_modifier(Modifier::BOLD),
                )
            } else {
                (
                    "FAIL",
                    Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
                )
            };
            let conns = match (db.threads_connected, db.max_connections) {
                (Some(c), Some(m)) => format!("{c}/{m}"),
                _ => "-".to_string(),
            };
            let size = db
                .database_size_bytes
                .map(|b| format!("{:.1} MiB", b as f64 / (1024.0 * 1024.0)))
                .unwrap_or_else(|| "-".to_string());
            let notes = db
                .error_message
                .clone()
                .unwrap_or_else(|| format!("{} custom checks", db.custom_checks.len()));
            Row::new(vec![
                Cell::from(st).style(style),
                Cell::from(db.name.clone()),
                Cell::from(format!(
                    "{} / {}",
                    db.engine,
                    db.server_version.as_deref().unwrap_or("-")
                )),
                Cell::from(format!("{}ms", db.latency_ms)),
                Cell::from(conns),
                Cell::from(
                    db.slow_queries
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "-".to_string()),
                ),
                Cell::from(size),
                Cell::from(notes),
            ])
        })
        .collect();

    let db_table = Table::new(
        db_rows,
        [
            Constraint::Length(6),
            Constraint::Length(18),
            Constraint::Length(26),
            Constraint::Length(9),
            Constraint::Length(10),
            Constraint::Length(8),
            Constraint::Length(11),
            Constraint::Min(15),
        ],
    )
    .header(header_row(&[
        "State",
        "Name",
        "Engine / Version",
        "Latency",
        "Conns",
        "Slow",
        "Size",
        "Notes",
    ]))
    .block(
        Block::default()
            .title(" Databases (Read-Only) ")
            .borders(Borders::ALL),
    );
    frame.render_widget(db_table, chunks[0]);

    let ep_rows: Vec<Row> = app
        .endpoints
        .iter()
        .map(|ep| {
            let (st, style) = if ep.healthy {
                (
                    "OK",
                    Style::default()
                        .fg(Color::Green)
                        .add_modifier(Modifier::BOLD),
                )
            } else {
                (
                    "FAIL",
                    Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
                )
            };
            Row::new(vec![
                Cell::from(st).style(style),
                Cell::from(ep.name.clone()),
                Cell::from(ep.url.clone()),
                Cell::from(
                    ep.status_code
                        .map(|c| c.to_string())
                        .unwrap_or_else(|| "-".to_string()),
                ),
                Cell::from(format!("{}ms", ep.latency_ms)),
                Cell::from(
                    ep.error_message
                        .clone()
                        .unwrap_or_else(|| "healthy".to_string()),
                ),
            ])
        })
        .collect();

    let ep_table = Table::new(
        ep_rows,
        [
            Constraint::Length(6),
            Constraint::Length(18),
            Constraint::Length(30),
            Constraint::Length(8),
            Constraint::Length(9),
            Constraint::Min(16),
        ],
    )
    .header(header_row(&[
        "State", "Name", "URL", "HTTP", "Latency", "Detail",
    ]))
    .block(
        Block::default()
            .title(" Configured Endpoints ")
            .borders(Borders::ALL),
    );
    frame.render_widget(ep_table, chunks[1]);
}

fn render_ports_and_processes(frame: &mut Frame, area: Rect, app: &TuiApp) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
        .split(area);

    let port_rows: Vec<Row> = app
        .snapshot
        .listening_ports
        .iter()
        .map(|p| {
            let owner = match (&p.pid, &p.process_name) {
                (Some(pid), Some(name)) => format!("{name} (pid {pid})"),
                (Some(pid), None) => format!("pid {pid}"),
                _ => "unreadable/non-owned".to_string(),
            };
            let owner_style = if p.pid.is_some() {
                Style::default().fg(Color::Green)
            } else {
                Style::default().fg(Color::DarkGray)
            };
            Row::new(vec![
                Cell::from(p.protocol.as_str()),
                Cell::from(p.local_addr.to_string()),
                Cell::from(p.local_port.to_string()).style(Style::default().fg(Color::Cyan)),
                Cell::from(p.state.clone()),
                Cell::from(p.uid.to_string()),
                Cell::from(owner).style(owner_style),
            ])
        })
        .collect();

    let ports_table = Table::new(
        port_rows,
        [
            Constraint::Length(7),
            Constraint::Length(22),
            Constraint::Length(8),
            Constraint::Length(10),
            Constraint::Length(8),
            Constraint::Min(20),
        ],
    )
    .header(header_row(&[
        "Proto", "Address", "Port", "State", "UID", "Process",
    ]))
    .block(
        Block::default()
            .title(format!(
                " Listening Ports ({}) (non-root /proc/net) ",
                app.snapshot.listening_ports.len()
            ))
            .borders(Borders::ALL),
    )
    .row_highlight_style(Style::default().bg(Color::DarkGray).fg(Color::White));

    let mut state = TableState::default();
    if !app.snapshot.listening_ports.is_empty() {
        state.select(Some(
            app.selected_row.min(app.snapshot.listening_ports.len() - 1),
        ));
    }
    frame.render_stateful_widget(ports_table, chunks[0], &mut state);

    let procs = if app.sort_procs_by_memory {
        &app.snapshot.top_memory_processes
    } else {
        &app.snapshot.top_cpu_processes
    };
    let sort_label = if app.sort_procs_by_memory {
        "Memory"
    } else {
        "CPU"
    };
    let proc_rows: Vec<Row> = procs.iter().map(process_to_row).collect();
    let proc_table = Table::new(
        proc_rows,
        [
            Constraint::Length(9),
            Constraint::Min(20),
            Constraint::Length(10),
            Constraint::Length(14),
        ],
    )
    .header(header_row(&["PID", "Process", "CPU %", "Memory"]))
    .block(
        Block::default()
            .title(format!(" Top Processes (Sort: {sort_label} | m: toggle) "))
            .borders(Borders::ALL),
    );
    frame.render_widget(proc_table, chunks[1]);
}

fn render_logs(frame: &mut Frame, area: Rect, app: &TuiApp) {
    let mode_label = if app.logs_errors_only {
        "Errors Only"
    } else {
        "All Recent"
    };
    let source_label = app.selected_log_source_name().unwrap_or("ALL");

    let rows: Vec<Row> = app
        .log_result
        .lines
        .iter()
        .map(|entry| {
            Row::new(vec![
                Cell::from(entry.source.clone()).style(Style::default().fg(Color::Cyan)),
                Cell::from(entry.line.clone()),
            ])
        })
        .collect();

    let title = format!(
        " Redacted Logs [Source: {source_label} | Mode: {mode_label} | {} lines] (e: mode, l: source) ",
        app.log_result.lines.len()
    );

    let table = Table::new(rows, [Constraint::Length(16), Constraint::Min(30)])
        .header(header_row(&["Source", "Redacted Log Line"]))
        .block(Block::default().title(title).borders(Borders::ALL))
        .row_highlight_style(Style::default().bg(Color::DarkGray).fg(Color::White));

    let mut state = TableState::default();
    if !app.log_result.lines.is_empty() {
        state.select(Some(app.selected_row.min(app.log_result.lines.len() - 1)));
    }
    frame.render_stateful_widget(table, area, &mut state);
}

fn render_alerts(frame: &mut Frame, area: Rect, app: &TuiApp) {
    let rows: Vec<Row> = app
        .recent_alerts
        .iter()
        .map(|a| {
            let sev = a.severity.to_ascii_uppercase();
            Row::new(vec![
                Cell::from(sev.clone()).style(severity_style(&sev)),
                Cell::from(a.channel.clone()),
                Cell::from(a.category.clone()),
                Cell::from(a.title.clone()),
                Cell::from(a.summary.clone()),
                Cell::from(if a.delivered { "yes" } else { "no" }),
            ])
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Length(10),
            Constraint::Length(16),
            Constraint::Length(10),
            Constraint::Length(28),
            Constraint::Min(25),
            Constraint::Length(9),
        ],
    )
    .header(header_row(&[
        "Severity", "Channel", "Category", "Title", "Summary", "Sent",
    ]))
    .block(
        Block::default()
            .title(format!(" Alert History ({}) ", app.recent_alerts.len()))
            .borders(Borders::ALL),
    )
    .row_highlight_style(Style::default().bg(Color::DarkGray).fg(Color::White));

    let mut state = TableState::default();
    if !app.recent_alerts.is_empty() {
        state.select(Some(app.selected_row.min(app.recent_alerts.len() - 1)));
    }
    frame.render_stateful_widget(table, area, &mut state);
}

fn render_footer(frame: &mut Frame, area: Rect, app: &TuiApp) {
    let tab_hint = match app.active_tab {
        Tab::Security => "f: filter severity | s: scan | ",
        Tab::Logs => "e: errors/all | l: cycle source | ",
        Tab::Ports => "m: sort CPU/RAM | ",
        _ => "s: scan | ",
    };

    let lines = vec![
        Line::from(vec![
            Span::styled(" Keys: ", Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
            Span::raw(format!(
                "1-7/Tab: tabs | j/k/Arrows: scroll | r: refresh | {tab_hint}h: save HTML report | q: quit"
            )),
        ]),
        Line::from(Span::styled(
            format!(" Status: {}", app.status_message),
            Style::default().fg(Color::Yellow),
        )),
    ];
    frame.render_widget(Paragraph::new(lines), area);
}

fn header_row<'a>(labels: &[&'a str]) -> Row<'a> {
    Row::new(labels.iter().copied()).style(
        Style::default()
            .fg(Color::Cyan)
            .add_modifier(Modifier::BOLD),
    )
}

fn process_to_row(p: &ProcessInfo) -> Row<'static> {
    Row::new(vec![
        Cell::from(p.pid.to_string()),
        Cell::from(p.name.clone()),
        Cell::from(format!("{:.1}%", p.cpu_usage_percent)),
        Cell::from(format!("{} MiB", p.memory_bytes / (1024 * 1024))),
    ])
}

fn usage_color(pct: f64) -> Color {
    if pct >= 85.0 {
        Color::Red
    } else if pct >= 70.0 {
        Color::Yellow
    } else {
        Color::Green
    }
}

fn severity_style(sev: &str) -> Style {
    match sev {
        "CRITICAL" => Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
        "HIGH" => Style::default()
            .fg(Color::LightRed)
            .add_modifier(Modifier::BOLD),
        "MEDIUM" | "WARNING" => Style::default()
            .fg(Color::Yellow)
            .add_modifier(Modifier::BOLD),
        "LOW" => Style::default().fg(Color::Cyan),
        _ => Style::default().fg(Color::Gray),
    }
}

impl CveFilter {
    pub fn label(&self) -> &'static str {
        match self {
            Self::All => "ALL",
            Self::Critical => "CRITICAL",
            Self::High => "HIGH",
            Self::Medium => "MEDIUM",
            Self::Low => "LOW",
            Self::KevOnly => "KEV ONLY",
        }
    }
}
