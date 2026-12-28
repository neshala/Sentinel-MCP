use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use crate::models::{ListeningPort, SocketProtocol};

/// Raw socket record parsed from a single data line of `/proc/net/{tcp,tcp6,udp,udp6}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcNetEntry {
    pub protocol: SocketProtocol,
    pub local_addr: IpAddr,
    pub local_port: u16,
    pub remote_addr: IpAddr,
    pub remote_port: u16,
    pub state_code: u8,
    pub state_name: &'static str,
    pub uid: u32,
    pub inode: u64,
}

impl ProcNetEntry {
    /// Returns true if this socket represents a listening / bound server socket.
    pub fn is_listening(&self) -> bool {
        match self.protocol {
            // TCP_LISTEN == 0x0A
            SocketProtocol::Tcp | SocketProtocol::Tcp6 => self.state_code == 0x0A,
            // Unconnected bound UDP sockets appear with state TCP_CLOSE (0x07) and a bound local port.
            SocketProtocol::Udp | SocketProtocol::Udp6 => {
                self.state_code == 0x07 && self.local_port > 0
            }
        }
    }
}

/// Process ownership metadata resolved from `/proc/<pid>/fd` without root privileges.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessOwner {
    pub pid: u32,
    pub process_name: Option<String>,
}

/// Collect listening TCP/UDP sockets from the host `/proc` filesystem without root.
///
/// On non-Linux hosts (or when `/proc/net/*` is unavailable), returns an empty list
/// without failing. Processes whose `/proc/<pid>/fd` cannot be read due to permissions
/// simply leave `pid` and `process_name` as `None`.
pub fn collect_listening_ports() -> Vec<ListeningPort> {
    collect_listening_ports_from_proc(Path::new("/proc"))
}

/// Collect listening TCP/UDP sockets from a given procfs root directory (injectable for tests).
pub fn collect_listening_ports_from_proc(proc_root: &Path) -> Vec<ListeningPort> {
    let sources = [
        (SocketProtocol::Tcp, "net/tcp"),
        (SocketProtocol::Tcp6, "net/tcp6"),
        (SocketProtocol::Udp, "net/udp"),
        (SocketProtocol::Udp6, "net/udp6"),
    ];

    // Step 1: Parse /proc/net/* FIRST, skipping non-listening sockets before hex decoding.
    let mut raw_listening = Vec::new();
    let mut target_inodes = HashSet::new();

    for (protocol, rel_path) in sources {
        let full_path = proc_root.join(rel_path);
        let Ok(content) = fs::read_to_string(&full_path) else {
            continue;
        };

        for entry in parse_proc_net_listening(&content, protocol) {
            if entry.inode > 0 {
                target_inodes.insert(entry.inode);
            }
            raw_listening.push(entry);
        }
    }

    if raw_listening.is_empty() {
        return Vec::new();
    }

    // Step 2: Scan /proc/<pid>/fd ONLY for the target listening socket inodes,
    // with lazy /proc/<pid>/comm reads and early exit once all inodes are resolved.
    let inode_map = if target_inodes.is_empty() {
        HashMap::new()
    } else {
        scan_inode_processes_filtered(proc_root, Some(&target_inodes))
    };

    let mut ports: Vec<ListeningPort> = raw_listening
        .into_iter()
        .map(|entry| {
            let owner = if entry.inode > 0 {
                inode_map.get(&entry.inode)
            } else {
                None
            };
            ListeningPort {
                protocol: entry.protocol,
                local_addr: entry.local_addr,
                local_port: entry.local_port,
                state: entry.state_name.to_string(),
                uid: entry.uid,
                inode: entry.inode,
                pid: owner.map(|o| o.pid),
                process_name: owner.and_then(|o| o.process_name.clone()),
            }
        })
        .collect();

    ports.sort_by(|a, b| {
        a.local_port
            .cmp(&b.local_port)
            .then_with(|| a.protocol.as_str().cmp(b.protocol.as_str()))
            .then_with(|| a.local_addr.to_string().cmp(&b.local_addr.to_string()))
    });

    ports
}

/// Parse only listening/bound entries from `/proc/net/{tcp,tcp6,udp,udp6}`, skipping
/// non-listening rows before hex-decoding IP addresses to minimize CPU/allocations on
/// busy hosts with thousands of ESTABLISHED/TIME_WAIT sockets.
pub fn parse_proc_net_listening(content: &str, protocol: SocketProtocol) -> Vec<ProcNetEntry> {
    let mut entries = Vec::new();

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("sl") {
            continue;
        }
        if let Some(entry) = parse_proc_net_line_filtered(trimmed, protocol, true) {
            entries.push(entry);
        }
    }

    entries
}

/// Parse the text contents of `/proc/net/{tcp,tcp6,udp,udp6}` into structured entries.
///
/// Malformed or header lines are safely skipped so partial or unusual kernel output
/// never crashes the collector.
pub fn parse_proc_net(content: &str, protocol: SocketProtocol) -> Vec<ProcNetEntry> {
    let mut entries = Vec::new();

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("sl") {
            continue;
        }
        if let Some(entry) = parse_proc_net_line(trimmed, protocol) {
            entries.push(entry);
        }
    }

    entries
}

/// Parse a single non-header line from `/proc/net/{tcp,tcp6,udp,udp6}`.
pub fn parse_proc_net_line(line: &str, protocol: SocketProtocol) -> Option<ProcNetEntry> {
    parse_proc_net_line_filtered(line, protocol, false)
}

fn parse_proc_net_line_filtered(
    line: &str,
    protocol: SocketProtocol,
    listening_only: bool,
) -> Option<ProcNetEntry> {
    // Columns:
    // 0: sl
    // 1: local_address (HEXIP:HEXPORT)
    // 2: rem_address   (HEXIP:HEXPORT)
    // 3: st            (HEX state)
    // 4: tx_queue:rx_queue
    // 5: tr:tm->when
    // 6: retrnsmt
    // 7: uid
    // 8: timeout
    // 9: inode
    let mut cols = line.split_whitespace();
    let _sl = cols.next()?;
    let local_col = cols.next()?;
    let remote_col = cols.next()?;
    let state_col = cols.next()?;

    let state_code = u8::from_str_radix(state_col, 16).ok()?;

    // Fast-path skip before hex-decoding IP addresses when only listening sockets are needed.
    if listening_only {
        let state_ok = match protocol {
            SocketProtocol::Tcp | SocketProtocol::Tcp6 => state_code == 0x0A,
            SocketProtocol::Udp | SocketProtocol::Udp6 => state_code == 0x07,
        };
        if !state_ok {
            return None;
        }
    }

    let _queues = cols.next()?;
    let _timer = cols.next()?;
    let _retrnsmt = cols.next()?;
    let uid_col = cols.next()?;
    let _timeout = cols.next()?;
    let inode_col = cols.next()?;

    let is_ipv6 = matches!(protocol, SocketProtocol::Tcp6 | SocketProtocol::Udp6);
    let (local_addr, local_port) = parse_hex_endpoint(local_col, is_ipv6)?;
    if listening_only
        && matches!(protocol, SocketProtocol::Udp | SocketProtocol::Udp6)
        && local_port == 0
    {
        return None;
    }

    let (remote_addr, remote_port) = if listening_only {
        let zero_ip = if is_ipv6 {
            IpAddr::V6(Ipv6Addr::UNSPECIFIED)
        } else {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        };
        (zero_ip, 0)
    } else {
        parse_hex_endpoint(remote_col, is_ipv6)?
    };

    let uid = uid_col.parse::<u32>().ok()?;
    let inode = inode_col.parse::<u64>().ok()?;

    Some(ProcNetEntry {
        protocol,
        local_addr,
        local_port,
        remote_addr,
        remote_port,
        state_code,
        state_name: socket_state_name(state_code, protocol),
        uid,
        inode,
    })
}

/// Parse a `<HEX_IP>:<HEX_PORT>` endpoint field from `/proc/net/*`.
pub fn parse_hex_endpoint(field: &str, is_ipv6: bool) -> Option<(IpAddr, u16)> {
    let (ip_hex, port_hex) = field.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;

    let ip = if is_ipv6 {
        parse_ipv6_hex(ip_hex)?
    } else {
        parse_ipv4_hex(ip_hex)?
    };

    Some((ip, port))
}

/// Decode an 8-hex-character IPv4 address from Linux `/proc/net/tcp` (little-endian 32-bit word).
fn parse_ipv4_hex(hex: &str) -> Option<IpAddr> {
    if hex.len() != 8 {
        return None;
    }
    let raw = u32::from_str_radix(hex, 16).ok()?;
    let [a, b, c, d] = raw.to_le_bytes();
    Some(IpAddr::V4(Ipv4Addr::new(a, b, c, d)))
}

/// Decode a 32-hex-character IPv6 address from Linux `/proc/net/tcp6`
/// (four little-endian 32-bit words).
fn parse_ipv6_hex(hex: &str) -> Option<IpAddr> {
    if hex.len() != 32 {
        return None;
    }
    let mut bytes = [0u8; 16];
    let (chunks, _) = hex.as_bytes().as_chunks::<8>();
    for (idx, chunk) in chunks.iter().enumerate() {
        let word_str = std::str::from_utf8(chunk).ok()?;
        let word = u32::from_str_radix(word_str, 16).ok()?;
        let le = word.to_le_bytes();
        let offset = idx * 4;
        bytes[offset..offset + 4].copy_from_slice(&le);
    }
    Some(IpAddr::V6(Ipv6Addr::from(bytes)))
}

/// Map Linux kernel socket state codes to readable names.
pub fn socket_state_name(state_code: u8, protocol: SocketProtocol) -> &'static str {
    match (protocol, state_code) {
        (SocketProtocol::Udp | SocketProtocol::Udp6, 0x07) => "UNCONN",
        (_, 0x01) => "ESTABLISHED",
        (_, 0x02) => "SYN_SENT",
        (_, 0x03) => "SYN_RECV",
        (_, 0x04) => "FIN_WAIT1",
        (_, 0x05) => "FIN_WAIT2",
        (_, 0x06) => "TIME_WAIT",
        (_, 0x07) => "CLOSE",
        (_, 0x08) => "CLOSE_WAIT",
        (_, 0x09) => "LAST_ACK",
        (_, 0x0A) => "LISTEN",
        (_, 0x0B) => "CLOSING",
        _ => "UNKNOWN",
    }
}

/// Extract a socket inode number from a `/proc/<pid>/fd/*` symlink target like `socket:[12345]`.
pub fn parse_socket_inode_link(target: &str) -> Option<u64> {
    let inner = target.strip_prefix("socket:[")?.strip_suffix(']')?;
    inner.parse::<u64>().ok()
}

/// Best-effort non-root scan of `<proc_root>/<pid>/fd/*` mapping socket inodes to owning PIDs.
///
/// Any `PermissionDenied`, `NotFound` (short-lived processes), or unreadable symlink is
/// silently skipped without returning an error.
/// Read the untruncated executable name for a PID by inspecting `/proc/<pid>/cmdline`
/// (which is not limited to Linux's 15-byte `TASK_COMM_LEN` cap) and falling back to
/// `/proc/<pid>/comm` when `cmdline` is empty or unreadable.
fn read_full_process_name(pid_dir: &Path) -> Option<String> {
    if let Ok(raw) = fs::read(pid_dir.join("cmdline")) {
        if let Some(argv0_bytes) = raw.split(|&b| b == 0).next().filter(|s| !s.is_empty()) {
            let argv0 = String::from_utf8_lossy(argv0_bytes);
            // Strip any trailing colon/title suffix (e.g. `nginx: master process`) and take basename
            let first_token = argv0.split_whitespace().next().unwrap_or("");
            let cleaned = first_token.trim_end_matches(':');
            if let Some(base) = Path::new(cleaned).file_name().and_then(|s| s.to_str()) {
                let trimmed = base.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed.to_string());
                }
            }
        }
    }
    fs::read_to_string(pid_dir.join("comm"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

pub fn scan_inode_processes(proc_root: &Path) -> HashMap<u64, ProcessOwner> {
    scan_inode_processes_filtered(proc_root, None)
}

fn scan_inode_processes_filtered(
    proc_root: &Path,
    target_inodes: Option<&HashSet<u64>>,
) -> HashMap<u64, ProcessOwner> {
    let mut map = HashMap::new();
    let Ok(entries) = fs::read_dir(proc_root) else {
        return map;
    };

    for entry in entries.flatten() {
        if let Some(targets) = target_inodes {
            if map.len() >= targets.len() {
                break;
            }
        }

        let file_name = entry.file_name();
        let Some(name_str) = file_name.to_str() else {
            continue;
        };
        let Ok(pid) = name_str.parse::<u32>() else {
            continue;
        };

        let pid_dir = entry.path();
        let fd_dir = pid_dir.join("fd");
        let Ok(fds) = fs::read_dir(&fd_dir) else {
            // Expected for root-owned or other users' processes under non-root execution.
            continue;
        };

        // Lazily read /proc/<pid>/comm only when this PID actually owns a matched socket inode.
        let mut cached_comm: Option<Option<String>> = None;

        for fd_entry in fds.flatten() {
            let Ok(link_target) = fs::read_link(fd_entry.path()) else {
                continue;
            };
            let Some(target_str) = link_target.to_str() else {
                continue;
            };
            let Some(inode) = parse_socket_inode_link(target_str) else {
                continue;
            };

            if let Some(targets) = target_inodes {
                if !targets.contains(&inode) {
                    continue;
                }
            }

            if let std::collections::hash_map::Entry::Vacant(e) = map.entry(inode) {
                let process_name = cached_comm
                    .get_or_insert_with(|| read_full_process_name(&pid_dir))
                    .clone();
                e.insert(ProcessOwner { pid, process_name });

                if let Some(targets) = target_inodes {
                    if map.len() >= targets.len() {
                        break;
                    }
                }
            }
        }
    }

    map
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use tempfile::TempDir;

    const SAMPLE_PROC_NET_TCP: &str = r#"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 18421 1 0000000000000000 100 0 0 10 0
   1: 0100007F:2253 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 55102 1 0000000000000000 100 0 0 10 0
   2: 0A01A8C0:01BB 6401A8C0:C350 01 00000000:00000000 02:000A1B2C 00000000    33        0 77219 2 0000000000000000 20 4 30 10 -1
   3: MALFORMED_LINE_SHOULD_BE_SKIPPED
"#;

    const SAMPLE_PROC_NET_TCP6: &str = r#"  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000001000000:2253 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 66001 1 0000000000000000 100 0 0 10 0
   1: 0000000000000000FFFF00000100007F:01BB 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 66002 1 0000000000000000 100 0 0 10 0
   2: 00000000000000000000000000000000:0050 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000    33        0 66003 1 0000000000000000 100 0 0 10 0
"#;

    const SAMPLE_PROC_NET_UDP: &str = r#"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
   0: 0100007F:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000   101        0 33100 2 0000000000000000 0
   1: 00000000:0000 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 33101 2 0000000000000000 0
"#;

    #[test]
    fn parses_proc_net_tcp_ipv4_entries_and_filters_listening() {
        let entries = parse_proc_net(SAMPLE_PROC_NET_TCP, SocketProtocol::Tcp);
        assert_eq!(entries.len(), 3);

        // 0.0.0.0:22 LISTEN (uid 0, root-owned sshd)
        assert_eq!(entries[0].local_addr, IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        assert_eq!(entries[0].local_port, 22);
        assert_eq!(entries[0].state_code, 0x0A);
        assert_eq!(entries[0].state_name, "LISTEN");
        assert_eq!(entries[0].uid, 0);
        assert_eq!(entries[0].inode, 18421);
        assert!(entries[0].is_listening());

        // 127.0.0.1:8787 LISTEN (uid 1000, user-owned sentinel-monitor)
        assert_eq!(entries[1].local_addr, IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_eq!(entries[1].local_port, 8787);
        assert_eq!(entries[1].uid, 1000);
        assert_eq!(entries[1].inode, 55102);
        assert!(entries[1].is_listening());

        // 192.168.1.10:443 -> 192.168.1.100:50000 ESTABLISHED (not listening)
        assert_eq!(
            entries[2].local_addr,
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))
        );
        assert_eq!(entries[2].local_port, 443);
        assert_eq!(
            entries[2].remote_addr,
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100))
        );
        assert_eq!(entries[2].remote_port, 50000);
        assert_eq!(entries[2].state_name, "ESTABLISHED");
        assert!(!entries[2].is_listening());
    }

    #[test]
    fn parses_proc_net_tcp6_loopback_mapped_v4_and_wildcard() {
        let entries = parse_proc_net(SAMPLE_PROC_NET_TCP6, SocketProtocol::Tcp6);
        assert_eq!(entries.len(), 3);

        // [::1]:8787
        assert_eq!(entries[0].local_addr, IpAddr::V6(Ipv6Addr::LOCALHOST));
        assert_eq!(entries[0].local_port, 8787);
        assert!(entries[0].is_listening());

        // [::ffff:127.0.0.1]:443
        let expected_mapped = Ipv4Addr::LOCALHOST.to_ipv6_mapped();
        assert_eq!(entries[1].local_addr, IpAddr::V6(expected_mapped));
        assert_eq!(entries[1].local_port, 443);
        assert!(entries[1].is_listening());

        // [::]:80
        assert_eq!(entries[2].local_addr, IpAddr::V6(Ipv6Addr::UNSPECIFIED));
        assert_eq!(entries[2].local_port, 80);
        assert!(entries[2].is_listening());
    }

    #[test]
    fn parses_proc_net_udp_bound_sockets() {
        let entries = parse_proc_net(SAMPLE_PROC_NET_UDP, SocketProtocol::Udp);
        assert_eq!(entries.len(), 2);

        // 127.0.0.1:53 UNCONN -> listening
        assert_eq!(entries[0].local_addr, IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_eq!(entries[0].local_port, 53);
        assert_eq!(entries[0].state_name, "UNCONN");
        assert!(entries[0].is_listening());

        // 0.0.0.0:0 -> unbound, should not be treated as listening
        assert!(!entries[1].is_listening());
    }

    #[test]
    fn parses_socket_inode_symlink_targets() {
        assert_eq!(parse_socket_inode_link("socket:[55102]"), Some(55102));
        assert_eq!(parse_socket_inode_link("pipe:[12345]"), None);
        assert_eq!(parse_socket_inode_link("/dev/null"), None);
        assert_eq!(parse_socket_inode_link("socket:[notanumber]"), None);
    }

    #[cfg(unix)]
    #[test]
    fn collects_ports_non_root_gracefully_with_unreadable_pids() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let tmp = TempDir::new().expect("tempdir");
        let proc_root = tmp.path();

        fs::create_dir_all(proc_root.join("net")).unwrap();
        fs::write(proc_root.join("net/tcp"), SAMPLE_PROC_NET_TCP).unwrap();
        fs::write(proc_root.join("net/tcp6"), SAMPLE_PROC_NET_TCP6).unwrap();
        fs::write(proc_root.join("net/udp"), SAMPLE_PROC_NET_UDP).unwrap();

        // Readable user-owned process (PID 2048 -> sentinel-monitor holding inodes 55102 and 66001)
        let user_pid_fd = proc_root.join("2048/fd");
        fs::create_dir_all(&user_pid_fd).unwrap();
        fs::write(proc_root.join("2048/comm"), "sentinel-monitor\n").unwrap();
        symlink("socket:[55102]", user_pid_fd.join("3")).unwrap();
        symlink("socket:[66001]", user_pid_fd.join("4")).unwrap();
        symlink("/dev/null", user_pid_fd.join("0")).unwrap();

        // Unreadable root-owned process (PID 100 -> sshd holding inode 18421, chmod 000 on fd/)
        let root_pid_fd = proc_root.join("100/fd");
        fs::create_dir_all(&root_pid_fd).unwrap();
        fs::write(proc_root.join("100/comm"), "sshd\n").unwrap();
        symlink("socket:[18421]", root_pid_fd.join("3")).unwrap();
        fs::set_permissions(&root_pid_fd, fs::Permissions::from_mode(0o000)).unwrap();

        // Non-numeric /proc directory should be ignored
        fs::create_dir_all(proc_root.join("sys/kernel")).unwrap();

        let ports = collect_listening_ports_from_proc(proc_root);

        // Restore permissions so TempDir cleanup always succeeds.
        let _ = fs::set_permissions(&root_pid_fd, fs::Permissions::from_mode(0o755));

        // Expected listening sockets:
        // port 22 (tcp, root-owned, pid None)
        // port 53 (udp, dns, pid None)
        // port 80 (tcp6, pid None)
        // port 443 (tcp6, pid None)
        // port 8787 (tcp, pid Some(2048))
        // port 8787 (tcp6, pid Some(2048))
        assert_eq!(ports.len(), 6);

        let ssh = ports.iter().find(|p| p.local_port == 22).unwrap();
        assert_eq!(ssh.protocol, SocketProtocol::Tcp);
        assert_eq!(ssh.uid, 0);
        // When running as an unprivileged user (standard case), root_pid_fd is unreadable -> None.
        if unsafe { libc::geteuid() } != 0 {
            assert_eq!(ssh.pid, None);
            assert_eq!(ssh.process_name, None);
        }

        let sentinel_v4 = ports
            .iter()
            .find(|p| p.local_port == 8787 && p.protocol == SocketProtocol::Tcp)
            .unwrap();
        assert_eq!(sentinel_v4.pid, Some(2048));
        assert_eq!(
            sentinel_v4.process_name.as_deref(),
            Some("sentinel-monitor")
        );

        let sentinel_v6 = ports
            .iter()
            .find(|p| p.local_port == 8787 && p.protocol == SocketProtocol::Tcp6)
            .unwrap();
        assert_eq!(sentinel_v6.pid, Some(2048));
        assert_eq!(
            sentinel_v6.process_name.as_deref(),
            Some("sentinel-monitor")
        );

        let dns = ports.iter().find(|p| p.local_port == 53).unwrap();
        assert_eq!(dns.protocol, SocketProtocol::Udp);
        assert_eq!(dns.state, "UNCONN");
    }

    #[test]
    fn missing_proc_root_returns_empty_without_error() {
        let tmp = TempDir::new().expect("tempdir");
        let missing = tmp.path().join("nonexistent-proc");
        let ports = collect_listening_ports_from_proc(&missing);
        assert!(ports.is_empty());
    }

    #[test]
    fn handles_empty_invalid_hex_and_zero_inode_gracefully() {
        assert!(parse_proc_net("", SocketProtocol::Tcp).is_empty());
        assert!(
            parse_proc_net("  sl local_address rem_address st\n", SocketProtocol::Tcp).is_empty()
        );

        // Short IPv4 hex, invalid IPv6 hex, invalid port
        assert!(parse_hex_endpoint("1234:0050", false).is_none());
        assert!(parse_hex_endpoint("0100007F:ZZZZ", false).is_none());
        assert!(parse_hex_endpoint("0100007F:0050", true).is_none());

        // Kernel socket with inode 0 in LISTEN state should parse cleanly with pid = None
        let zero_inode = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
                          0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0     0 1 0\n";
        let entries = parse_proc_net(zero_inode, SocketProtocol::Tcp);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].local_port, 8080);
        assert_eq!(entries[0].inode, 0);
        assert!(entries[0].is_listening());
    }
}
