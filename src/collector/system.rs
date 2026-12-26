use std::ffi::CString;
use std::path::Path;

use chrono::Utc;
use sysinfo::{Disks, ProcessesToUpdate, System};

use crate::collector::proc_net;
use crate::models::{DiskMetric, ProcessInfo, SystemSnapshot};

/// Collects host metrics strictly via unprivileged OS interfaces (`/proc`, `/sys`, `statvfs`).
pub struct SystemCollector {
    sys: System,
    disks: Disks,
    hostname_override: Option<String>,
    top_processes_count: usize,
    primed: bool,
}

impl SystemCollector {
    pub fn new(hostname_override: Option<String>, top_processes_count: usize) -> Self {
        let mut sys = System::new_all();
        sys.refresh_cpu_usage();
        let disks = Disks::new_with_refreshed_list();
        Self {
            sys,
            disks,
            hostname_override,
            top_processes_count: top_processes_count.max(1),
            primed: false,
        }
    }

    /// Collect a complete point-in-time `SystemSnapshot`.
    ///
    /// On the first call, sleeps briefly (`MINIMUM_CPU_UPDATE_INTERVAL`) so CPU usage
    /// reflects actual utilization rather than an uninitialized zero delta.
    pub async fn collect(&mut self) -> SystemSnapshot {
        if !self.primed {
            tokio::time::sleep(sysinfo::MINIMUM_CPU_UPDATE_INTERVAL).await;
            self.primed = true;
        }

        self.sys.refresh_cpu_usage();
        self.sys.refresh_memory();
        self.sys.refresh_processes(ProcessesToUpdate::All, true);
        self.disks.refresh(true);

        let hostname = self
            .hostname_override
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .or_else(System::host_name)
            .unwrap_or_else(|| "unknown".to_string());

        let load = System::load_average();
        let cpu_usage_percent = self.sys.global_cpu_usage();

        let disks = collect_disk_metrics(&self.disks);
        let (top_cpu_processes, top_memory_processes) =
            collect_top_processes(&self.sys, self.top_processes_count);
        let listening_ports = proc_net::collect_listening_ports();

        SystemSnapshot {
            recorded_at: Utc::now().timestamp(),
            hostname,
            cpu_usage_percent,
            load_avg_1m: load.one,
            load_avg_5m: load.five,
            load_avg_15m: load.fifteen,
            ram_used_bytes: self.sys.used_memory(),
            ram_total_bytes: self.sys.total_memory(),
            swap_used_bytes: self.sys.used_swap(),
            swap_total_bytes: self.sys.total_swap(),
            uptime_secs: System::uptime(),
            disks,
            top_cpu_processes,
            top_memory_processes,
            listening_ports,
        }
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
            let (inodes_total, inodes_free) = read_inode_stats(mount_path);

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
fn read_inode_stats(mount_point: &Path) -> (Option<u64>, Option<u64>) {
    use std::os::unix::ffi::OsStrExt;

    let Ok(c_path) = CString::new(mount_point.as_os_str().as_bytes()) else {
        return (None, None);
    };

    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
    if rc != 0 || stat.f_files == 0 {
        return (None, None);
    }

    (Some(stat.f_files as u64), Some(stat.f_ffree as u64))
}

#[cfg(not(unix))]
fn read_inode_stats(_mount_point: &Path) -> (Option<u64>, Option<u64>) {
    (None, None)
}
