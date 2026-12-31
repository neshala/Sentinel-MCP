use std::collections::HashMap;
use std::ffi::CString;
use std::fs;
use std::path::Path;
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::Utc;
use sysinfo::{
    CpuRefreshKind, Disks, MemoryRefreshKind, ProcessRefreshKind, ProcessesToUpdate, RefreshKind,
    System,
};

use crate::collector::proc_net;
use crate::models::{DiskMetric, ProcessInfo, ProcessIoMetric, SystemSnapshot};

const STATVFS_TIMEOUT: Duration = Duration::from_millis(500);

struct IoCounters {
    at: Instant,
    net_rx: u64,
    net_tx: u64,
    disk_read: u64,
    disk_write: u64,
}

struct CollectorState {
    sys: System,
    disks: Disks,
    hostname_override: Option<String>,
    top_processes_count: usize,
    prev_io: Option<IoCounters>,
    prev_proc_io: HashMap<u32, (u64, u64)>,
}

/// Collects host metrics strictly via unprivileged OS interfaces (`/proc`, `/sys`, `statvfs`).
///
/// All synchronous OS/filesystem polling is offloaded to `tokio::task::spawn_blocking`
/// so Tokio async workers are never stalled.
pub struct SystemCollector {
    state: Arc<Mutex<CollectorState>>,
    primed: bool,
}

impl SystemCollector {
    pub fn new(hostname_override: Option<String>, top_processes_count: usize) -> Self {
        // Do not keep `/proc/<pid>/stat` file descriptors open between polls (prevents
        // holding 1,000+ FDs open on large multi-core servers).
        sysinfo::set_open_files_limit(0);
        let proc_refresh = ProcessRefreshKind::nothing().with_cpu().with_memory();
        let refresh_kind = RefreshKind::nothing()
            .with_cpu(CpuRefreshKind::nothing().with_cpu_usage())
            .with_memory(MemoryRefreshKind::everything())
            .with_processes(proc_refresh);
        let mut sys = System::new_with_specifics(refresh_kind);
        sys.refresh_cpu_usage();
        let disks = Disks::new_with_refreshed_list();
        let initial_io = read_proc_io_counters().map(|(rx, tx, dr, dw)| IoCounters {
            at: Instant::now(),
            net_rx: rx,
            net_tx: tx,
            disk_read: dr,
            disk_write: dw,
        });
        Self {
            state: Arc::new(Mutex::new(CollectorState {
                sys,
                disks,
                hostname_override,
                top_processes_count: top_processes_count.max(1),
                prev_io: initial_io,
                prev_proc_io: HashMap::new(),
            })),
            primed: false,
        }
    }

    /// Collect a complete point-in-time `SystemSnapshot` off the Tokio async worker pool.
    ///
    /// On the first call, sleeps briefly (`MINIMUM_CPU_UPDATE_INTERVAL`) so CPU usage
    /// reflects actual utilization rather than an uninitialized zero delta.
    pub async fn collect(&mut self) -> SystemSnapshot {
        if !self.primed {
            tokio::time::sleep(sysinfo::MINIMUM_CPU_UPDATE_INTERVAL).await;
            self.primed = true;
        }

        let state = self.state.clone();
        tokio::task::spawn_blocking(move || collect_blocking(&state))
            .await
            .expect("system collector blocking task panicked")
    }
}

fn collect_blocking(state: &Arc<Mutex<CollectorState>>) -> SystemSnapshot {
    let mut guard = state.lock().expect("system collector mutex poisoned");

    guard.sys.refresh_cpu_usage();
    guard.sys.refresh_memory();
    // Only request CPU and memory per process, skipping expensive cmdline/env/exe/disk reads.
    let proc_refresh = ProcessRefreshKind::nothing().with_cpu().with_memory();
    guard
        .sys
        .refresh_processes_specifics(ProcessesToUpdate::All, true, proc_refresh);
    guard.disks.refresh(true);

    let hostname = guard
        .hostname_override
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .or_else(System::host_name)
        .unwrap_or_else(|| "unknown".to_string());

    let load = System::load_average();
    let cpu_usage_percent = guard.sys.global_cpu_usage();
    let ram_used_bytes = guard.sys.used_memory();
    let ram_total_bytes = guard.sys.total_memory();
    let swap_used_bytes = guard.sys.used_swap();
    let swap_total_bytes = guard.sys.total_swap();

    let disks = collect_disk_metrics(&guard.disks);
    let (top_cpu_processes, top_memory_processes) =
        collect_top_processes(&guard.sys, guard.top_processes_count);

    let now_inst = Instant::now();
    let prev_dt = guard
        .prev_io
        .as_ref()
        .map(|p| now_inst.duration_since(p.at).as_secs_f64())
        .unwrap_or(0.0);

    let (
        net_rx_bytes_per_sec,
        net_tx_bytes_per_sec,
        disk_read_bytes_per_sec,
        disk_write_bytes_per_sec,
    ) = if let Some((rx, tx, dr, dw)) = read_proc_io_counters() {
        let rates = if let Some(ref prev) = guard.prev_io {
            if prev_dt >= 0.05 {
                (
                    rx.saturating_sub(prev.net_rx) as f64 / prev_dt,
                    tx.saturating_sub(prev.net_tx) as f64 / prev_dt,
                    dr.saturating_sub(prev.disk_read) as f64 / prev_dt,
                    dw.saturating_sub(prev.disk_write) as f64 / prev_dt,
                )
            } else {
                (0.0, 0.0, 0.0, 0.0)
            }
        } else {
            (0.0, 0.0, 0.0, 0.0)
        };
        guard.prev_io = Some(IoCounters {
            at: now_inst,
            net_rx: rx,
            net_tx: tx,
            disk_read: dr,
            disk_write: dw,
        });
        rates
    } else {
        (0.0, 0.0, 0.0, 0.0)
    };

    let proc_names: Vec<(u32, String)> = guard
        .sys
        .processes()
        .iter()
        .map(|(pid, proc_)| (pid.as_u32(), proc_.name().to_string_lossy().into_owned()))
        .collect();
    let top_io_processes =
        collect_top_io_processes(&proc_names, &mut guard.prev_proc_io, prev_dt, 10);

    // Release mutex before scanning /proc/net/* so other callers aren't blocked.
    drop(guard);

    let listening_ports = proc_net::collect_listening_ports();

    SystemSnapshot {
        recorded_at: Utc::now().timestamp(),
        hostname,
        cpu_usage_percent,
        load_avg_1m: load.one,
        load_avg_5m: load.five,
        load_avg_15m: load.fifteen,
        ram_used_bytes,
        ram_total_bytes,
        swap_used_bytes,
        swap_total_bytes,
        uptime_secs: System::uptime(),
        disks,
        top_cpu_processes,
        top_memory_processes,
        listening_ports,
        net_rx_bytes_per_sec,
        net_tx_bytes_per_sec,
        disk_read_bytes_per_sec,
        disk_write_bytes_per_sec,
        top_io_processes,
    }
}

/// Read `/proc/<pid>/io` for readable processes and return the top `limit` disk readers/writers.
fn collect_top_io_processes(
    proc_names: &[(u32, String)],
    prev_map: &mut HashMap<u32, (u64, u64)>,
    dt_secs: f64,
    limit: usize,
) -> Vec<ProcessIoMetric> {
    let mut next_map = HashMap::with_capacity(proc_names.len().min(512));
    let mut out = Vec::new();
    for (pid, name) in proc_names.iter().take(1024) {
        let Ok(raw) = fs::read_to_string(format!("/proc/{pid}/io")) else {
            continue;
        };
        let (r_bytes, w_bytes) = parse_proc_pid_io(&raw);
        next_map.insert(*pid, (r_bytes, w_bytes));
        let (r_rate, w_rate) = if dt_secs >= 0.05 {
            if let Some(&(prev_r, prev_w)) = prev_map.get(pid) {
                (
                    r_bytes.saturating_sub(prev_r) as f64 / dt_secs,
                    w_bytes.saturating_sub(prev_w) as f64 / dt_secs,
                )
            } else {
                (0.0, 0.0)
            }
        } else {
            (0.0, 0.0)
        };
        if r_bytes > 0 || w_bytes > 0 {
            out.push(ProcessIoMetric {
                pid: *pid,
                name: name.clone(),
                read_bytes_per_sec: r_rate,
                write_bytes_per_sec: w_rate,
                total_read_bytes: r_bytes,
                total_write_bytes: w_bytes,
            });
        }
    }
    *prev_map = next_map;
    out.sort_by(|a, b| {
        let a_rate = a.read_bytes_per_sec + a.write_bytes_per_sec;
        let b_rate = b.read_bytes_per_sec + b.write_bytes_per_sec;
        b_rate
            .total_cmp(&a_rate)
            .then_with(|| {
                (b.total_read_bytes + b.total_write_bytes)
                    .cmp(&(a.total_read_bytes + a.total_write_bytes))
            })
            .then_with(|| a.pid.cmp(&b.pid))
    });
    out.truncate(limit);
    out
}

fn parse_proc_pid_io(raw: &str) -> (u64, u64) {
    let mut read_bytes = 0u64;
    let mut write_bytes = 0u64;
    for line in raw.lines() {
        if let Some(v) = line.strip_prefix("read_bytes:") {
            read_bytes = v.trim().parse::<u64>().unwrap_or(0);
        } else if let Some(v) = line.strip_prefix("write_bytes:") {
            write_bytes = v.trim().parse::<u64>().unwrap_or(0);
        }
    }
    (read_bytes, write_bytes)
}

/// Read cumulative non-loopback network RX/TX bytes and whole-disk read/write bytes from
/// Linux `/proc/net/dev` and `/proc/diskstats` without external dependencies.
fn read_proc_io_counters() -> Option<(u64, u64, u64, u64)> {
    let net_raw = fs::read_to_string("/proc/net/dev").ok();
    let disk_raw = fs::read_to_string("/proc/diskstats").ok();
    if net_raw.is_none() && disk_raw.is_none() {
        return None;
    }
    let (rx, tx) = net_raw.as_deref().map(parse_proc_net_dev).unwrap_or((0, 0));
    let (dr, dw) = disk_raw
        .as_deref()
        .map(parse_proc_diskstats)
        .unwrap_or((0, 0));
    Some((rx, tx, dr, dw))
}

/// Parse Linux `/proc/net/dev` and sum `(rx_bytes, tx_bytes)` across all non-loopback interfaces.
pub(crate) fn parse_proc_net_dev(content: &str) -> (u64, u64) {
    let mut rx_total = 0u64;
    let mut tx_total = 0u64;
    for line in content.lines().skip(2) {
        let Some((iface, rest)) = line.split_once(':') else {
            continue;
        };
        let iface = iface.trim();
        if iface.is_empty() || iface == "lo" {
            continue;
        }
        let mut cols = rest.split_whitespace();
        let rx = cols.next().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
        // Column 9 (index 8 after RX bytes) is TX bytes.
        let tx = cols.nth(7).and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
        rx_total = rx_total.saturating_add(rx);
        tx_total = tx_total.saturating_add(tx);
    }
    (rx_total, tx_total)
}

/// Return true if a `/proc/diskstats` device name represents a whole block device (not a
/// partition or virtual loop/ram device) so sectors are never double-counted.
fn is_whole_disk_device(name: &str) -> bool {
    if name.starts_with("loop")
        || name.starts_with("ram")
        || name.starts_with("dm-")
        || name.starts_with("sr")
        || name.starts_with("zram")
    {
        return false;
    }
    if let Some(rest) = name.strip_prefix("nvme") {
        // Whole NVMe namespace: `nvme0n1` (no `p1` partition suffix).
        return rest.contains('n') && !rest.contains('p');
    }
    if let Some(rest) = name.strip_prefix("md") {
        return !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit());
    }
    if let Some(rest) = name
        .strip_prefix("sd")
        .or_else(|| name.strip_prefix("vd"))
        .or_else(|| name.strip_prefix("xvd"))
        .or_else(|| name.strip_prefix("hd"))
    {
        return !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_lowercase());
    }
    false
}

/// Parse Linux `/proc/diskstats` and sum `(read_bytes, write_bytes)` across whole block devices
/// (512 bytes per sector).
pub(crate) fn parse_proc_diskstats(content: &str) -> (u64, u64) {
    let mut read_sectors = 0u64;
    let mut write_sectors = 0u64;
    for line in content.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        if !is_whole_disk_device(cols[2]) {
            continue;
        }
        let r_sec = cols[5].parse::<u64>().unwrap_or(0);
        let w_sec = cols[9].parse::<u64>().unwrap_or(0);
        read_sectors = read_sectors.saturating_add(r_sec);
        write_sectors = write_sectors.saturating_add(w_sec);
    }
    (
        read_sectors.saturating_mul(512),
        write_sectors.saturating_mul(512),
    )
}

fn collect_disk_metrics(disks: &Disks) -> Vec<DiskMetric> {
    disks
        .list()
        .iter()
        .map(|disk| {
            let total = disk.total_space();
            let available = disk.available_space();
            let used = total.saturating_sub(available);
            let used_percent = if total == 0 {
                0.0
            } else {
                (used as f64 / total as f64) * 100.0
            };

            let mount_path = disk.mount_point();
            let (inodes_total, inodes_free) = read_inode_stats_bounded(mount_path, STATVFS_TIMEOUT);

            DiskMetric {
                name: disk.name().to_string_lossy().into_owned(),
                mount_point: mount_path.to_string_lossy().into_owned(),
                file_system: disk.file_system().to_string_lossy().into_owned(),
                total_bytes: total,
                available_bytes: available,
                used_bytes: used,
                used_percent,
                inodes_total,
                inodes_free,
            }
        })
        .collect()
}

fn collect_top_processes(sys: &System, limit: usize) -> (Vec<ProcessInfo>, Vec<ProcessInfo>) {
    let mut all: Vec<ProcessInfo> = sys
        .processes()
        .iter()
        .map(|(pid, proc_info)| ProcessInfo {
            pid: pid.as_u32(),
            name: proc_info.name().to_string_lossy().into_owned(),
            cpu_usage_percent: proc_info.cpu_usage(),
            memory_bytes: proc_info.memory(),
        })
        .collect();

    all.sort_by(|a, b| {
        b.cpu_usage_percent
            .total_cmp(&a.cpu_usage_percent)
            .then_with(|| a.pid.cmp(&b.pid))
    });
    let top_cpu = all.iter().take(limit).cloned().collect();

    all.sort_by(|a, b| {
        b.memory_bytes
            .cmp(&a.memory_bytes)
            .then_with(|| a.pid.cmp(&b.pid))
    });
    let top_mem = all.into_iter().take(limit).collect();

    (top_cpu, top_mem)
}

#[cfg(unix)]
struct StatvfsJob {
    mount: std::path::PathBuf,
    c_path: CString,
    reply: mpsc::SyncSender<(Option<u64>, Option<u64>)>,
}

#[cfg(unix)]
struct StatvfsPool {
    tx: mpsc::SyncSender<StatvfsJob>,
    in_flight: std::sync::Arc<std::sync::Mutex<std::collections::HashSet<std::path::PathBuf>>>,
}

#[cfg(unix)]
static STATVFS_POOL: std::sync::OnceLock<StatvfsPool> = std::sync::OnceLock::new();

#[cfg(unix)]
fn statvfs_pool() -> &'static StatvfsPool {
    STATVFS_POOL.get_or_init(|| {
        let (tx, rx) = mpsc::sync_channel::<StatvfsJob>(32);
        let rx = std::sync::Arc::new(std::sync::Mutex::new(rx));
        let in_flight = std::sync::Arc::new(std::sync::Mutex::new(std::collections::HashSet::<
            std::path::PathBuf,
        >::new()));
        for idx in 0..2 {
            let rx = std::sync::Arc::clone(&rx);
            let in_flight = std::sync::Arc::clone(&in_flight);
            let _ = std::thread::Builder::new()
                .name(format!("sentinel-statvfs-{idx}"))
                .spawn(move || loop {
                    let job = {
                        let Ok(guard) = rx.lock() else {
                            break;
                        };
                        guard.recv()
                    };
                    let Ok(job) = job else {
                        break;
                    };
                    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
                    let rc = unsafe { libc::statvfs(job.c_path.as_ptr(), &mut stat) };
                    let res = if rc != 0 || stat.f_files == 0 {
                        (None, None)
                    } else {
                        (Some(stat.f_files as u64), Some(stat.f_ffree as u64))
                    };
                    if let Ok(mut set) = in_flight.lock() {
                        set.remove(&job.mount);
                    }
                    let _ = job.reply.send(res);
                });
        }
        StatvfsPool { tx, in_flight }
    })
}

#[cfg(unix)]
fn read_inode_stats_bounded(mount_point: &Path, max_wait: Duration) -> (Option<u64>, Option<u64>) {
    use std::os::unix::ffi::OsStrExt;

    let Ok(c_path) = CString::new(mount_point.as_os_str().as_bytes()) else {
        return (None, None);
    };
    let mount_buf = mount_point.to_path_buf();
    let pool = statvfs_pool();

    // Skip mounts that already have an in-flight (potentially hung) statvfs call.
    {
        let Ok(mut set) = pool.in_flight.lock() else {
            return (None, None);
        };
        if !set.insert(mount_buf.clone()) {
            return (None, None);
        }
    }

    let (reply_tx, reply_rx) = mpsc::sync_channel(1);
    let job = StatvfsJob {
        mount: mount_buf.clone(),
        c_path,
        reply: reply_tx,
    };

    if pool.tx.try_send(job).is_err() {
        if let Ok(mut set) = pool.in_flight.lock() {
            set.remove(&mount_buf);
        }
        return (None, None);
    }

    reply_rx.recv_timeout(max_wait).unwrap_or((None, None))
}

#[cfg(not(unix))]
fn read_inode_stats_bounded(
    _mount_point: &Path,
    _max_wait: Duration,
) -> (Option<u64>, Option<u64>) {
    (None, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_net_dev_skipping_loopback() {
        let sample = "\
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 9999999    100    0    0    0     0          0         0  8888888    100    0    0    0     0       0          0
  eth0: 1048576   1200    0    0    0     0          0         0  2097152   1500    0    0    0     0       0          0
  ens3:  524288    600    0    0    0     0          0         0   262144    400    0    0    0     0       0          0
";
        let (rx, tx) = parse_proc_net_dev(sample);
        assert_eq!(rx, 1_048_576 + 524_288);
        assert_eq!(tx, 2_097_152 + 262_144);
    }

    #[test]
    fn parses_proc_diskstats_whole_disks_only() {
        let sample = "\
   8       0 sda 100 0 2000 50 300 0 4000 80 0 100 130
   8       1 sda1 90 0 1800 40 250 0 3500 70 0 90 110
 259       0 nvme0n1 50 0 1000 20 60 0 500 30 0 50 50
 259       1 nvme0n1p1 40 0 800 15 50 0 400 25 0 40 40
   7       0 loop0 10 0 500 1 0 0 0 0 0 1 1
";
        let (read_bytes, write_bytes) = parse_proc_diskstats(sample);
        assert_eq!(read_bytes, (2000 + 1000) * 512);
        assert_eq!(write_bytes, (4000 + 500) * 512);
    }
}
