use std::ffi::CString;
use std::path::Path;
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

use chrono::Utc;
use sysinfo::{
    CpuRefreshKind, Disks, MemoryRefreshKind, ProcessRefreshKind, ProcessesToUpdate, RefreshKind,
    System,
};

use crate::collector::proc_net;
use crate::models::{DiskMetric, ProcessInfo, SystemSnapshot};

const STATVFS_TIMEOUT: Duration = Duration::from_millis(500);

struct CollectorState {
    sys: System,
    disks: Disks,
    hostname_override: Option<String>,
    top_processes_count: usize,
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
        Self {
            state: Arc::new(Mutex::new(CollectorState {
                sys,
                disks,
                hostname_override,
                top_processes_count: top_processes_count.max(1),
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
    }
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
