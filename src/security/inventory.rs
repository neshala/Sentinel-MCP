use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use regex::Regex;
use serde::Deserialize;
use tokio::process::Command;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::timeout;

use crate::config::SecurityConfig;
use crate::models::InventoryPackage;

const RUNTIME_CMD_TIMEOUT_SECS: u64 = 3;
const MAX_CONCURRENT_RUNTIME_PROBES: usize = 8;
const MAX_DISCOVERED_LOCKFILES: usize = 64;

/// Common server runtimes and core tools probed automatically without root when `security.auto_detect_runtimes` is enabled.
const DEFAULT_RUNTIME_PROBES: &[&str] = &[
    "php -v",
    "openssl version",
    "ssh -V",
    "curl --version",
    "mariadb --version",
    "mysql --version",
    "nginx -v",
    "/usr/sbin/nginx -v",
    "node -v",
    "npm -v",
    "python3 --version",
    "psql --version",
    "docker --version",
    "redis-server --version",
    "memcached -V",
    "httpd -v",
    "apache2 -v",
    "lighttpd -v",
    "haproxy -v",
    "caddy version",
    "go version",
    "ruby -v",
    "java -version",
    "perl -v",
    "git --version",
    "svn --version --quiet",
    "composer --version --no-ansi",
    "sqlite3 --version",
    "postconf -h mail_version",
    "varnishd -V",
    "clickhouse-server --version",
];

static VERSION_TOKEN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:^|[^0-9.])v?(\d+\.\d+(?:\.\d+)?(?:-[A-Za-z0-9.]+)?)")
        .expect("valid version regex")
});

/// Collect local OS packages, lockfile dependencies, and configured/auto-detected runtime versions
/// strictly without root privileges.
pub async fn collect_inventory(cfg: &SecurityConfig) -> Vec<InventoryPackage> {
    let mut items = Vec::new();
    let mut seen = HashSet::new();

    // 1. World-readable OS package metadata (Debian/Ubuntu dpkg, Alpine apk, or RPM fallback)
    let dpkg_path = Path::new("/var/lib/dpkg/status");
    let apk_path = Path::new("/lib/apk/db/installed");
    if let Ok(content) = fs::read_to_string(dpkg_path) {
        let ecosystem = detect_dpkg_ecosystem(Path::new("/etc/os-release"));
        for pkg in parse_dpkg_status(&content, ecosystem) {
            if seen.insert((pkg.ecosystem.clone(), pkg.name.clone(), pkg.version.clone())) {
                items.push(pkg);
            }
        }
    } else if let Ok(content) = fs::read_to_string(apk_path) {
        for pkg in parse_apk_installed(&content) {
            if seen.insert((pkg.ecosystem.clone(), pkg.name.clone(), pkg.version.clone())) {
                items.push(pkg);
            }
        }
    } else if let Some(rpm_pkgs) = collect_rpm_packages().await {
        for pkg in rpm_pkgs {
            if seen.insert((pkg.ecosystem.clone(), pkg.name.clone(), pkg.version.clone())) {
                items.push(pkg);
            }
        }
    }

    // 2. Configured + auto-discovered project lockfiles (Cargo.lock, package-lock.json, composer.lock)
    let mut all_lockfiles: Vec<PathBuf> = cfg.lockfile_paths.clone();
    if !cfg.lockfile_scan_roots.is_empty() {
        let discovered = discover_lockfiles(&cfg.lockfile_scan_roots, cfg.lockfile_scan_depth);
        for p in discovered {
            if !all_lockfiles.contains(&p) {
                all_lockfiles.push(p);
            }
        }
    }
    for lock_path in &all_lockfiles {
        for pkg in parse_lockfile_path(lock_path) {
            if seen.insert((pkg.ecosystem.clone(), pkg.name.clone(), pkg.version.clone())) {
                items.push(pkg);
            }
        }
    }

    // 3. Configured + auto-detected user-space runtime commands (executed concurrently without a shell)
    let mut runtime_cmds: Vec<String> = Vec::new();
    let mut seen_cmds: HashSet<String> = HashSet::new();
    for cmd in &cfg.extra_runtime_commands {
        let trimmed = cmd.trim();
        if !trimmed.is_empty() && seen_cmds.insert(trimmed.to_string()) {
            runtime_cmds.push(trimmed.to_string());
        }
    }
    if cfg.auto_detect_runtimes {
        for cmd in DEFAULT_RUNTIME_PROBES {
            if seen_cmds.insert((*cmd).to_string()) {
                runtime_cmds.push((*cmd).to_string());
            }
        }
    }

    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_RUNTIME_PROBES));
    let mut join_set = JoinSet::new();
    for cmd_line in runtime_cmds {
        let sem = sem.clone();
        join_set.spawn(async move {
            let _permit = sem.acquire_owned().await.ok();
            inspect_runtime_command(&cmd_line).await
        });
    }

    let mut seen_runtimes: HashSet<String> = HashSet::new();
    while let Some(res) = join_set.join_next().await {
        if let Ok(Some(pkg)) = res {
            if pkg.ecosystem == "Runtime" && !seen_runtimes.insert(pkg.name.clone()) {
                continue;
            }
            if seen.insert((pkg.ecosystem.clone(), pkg.name.clone(), pkg.version.clone())) {
                items.push(pkg);
            }
        }
    }

    tag_distro_managed_runtimes(&mut items).await;

    items
}

pub fn detect_dpkg_ecosystem(os_release_path: &Path) -> &'static str {
    let Ok(content) = fs::read_to_string(os_release_path) else {
        return "Debian";
    };
    let lower = content.to_ascii_lowercase();
    if lower.contains("id=ubuntu") || lower.contains("id=\"ubuntu\"") {
        "Ubuntu"
    } else {
        "Debian"
    }
}

/// Parse Alpine Linux `/lib/apk/db/installed` stanzas for installed packages (`P:` + `V:`).
pub fn parse_apk_installed(content: &str) -> Vec<InventoryPackage> {
    let mut packages = Vec::new();
    for stanza in content.split("\n\n") {
        let mut name = None;
        let mut version = None;
        for line in stanza.lines() {
            if let Some(val) = line.strip_prefix("P:") {
                name = Some(val.trim().to_string());
            } else if let Some(val) = line.strip_prefix("V:") {
                version = Some(val.trim().to_string());
            }
        }
        if let (Some(name), Some(version)) = (name, version) {
            if !name.is_empty() && !version.is_empty() {
                packages.push(InventoryPackage {
                    name,
                    version,
                    ecosystem: "Alpine".to_string(),
                    source: "/lib/apk/db/installed".to_string(),
                });
            }
        }
    }
    packages
}

/// Bounded, non-root directory walk discovering `Cargo.lock`, `package-lock.json`, and
/// `composer.lock` files under configured scan roots while skipping symlinks and heavy trees.
pub fn discover_lockfiles(roots: &[PathBuf], max_depth: usize) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let max_depth = max_depth.clamp(1, 6);

    for root in roots {
        if found.len() >= MAX_DISCOVERED_LOCKFILES {
            break;
        }
        walk_lockfiles(root, 0, max_depth, &mut found);
    }

    found
}

fn walk_lockfiles(dir: &Path, depth: usize, max_depth: usize, out: &mut Vec<PathBuf>) {
    if depth > max_depth || out.len() >= MAX_DISCOVERED_LOCKFILES {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };

    for entry in entries.flatten() {
        if out.len() >= MAX_DISCOVERED_LOCKFILES {
            break;
        }
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if ft.is_file() {
            if matches!(
                name_str,
                "Cargo.lock"
                    | "package-lock.json"
                    | "composer.lock"
                    | "requirements.txt"
                    | "poetry.lock"
                    | "go.mod"
            ) {
                out.push(entry.path());
            }
        } else if ft.is_dir()
            && depth < max_depth
            && !matches!(
                name_str,
                ".git" | "node_modules" | "vendor" | "target" | ".venv" | "venv" | ".cache"
            )
        {
            walk_lockfiles(&entry.path(), depth + 1, max_depth, out);
        }
    }
}

/// Detect the RPM distribution ecosystem label from `/etc/os-release`.
pub fn detect_rpm_ecosystem(os_release_path: &Path) -> &'static str {
    let Ok(content) = fs::read_to_string(os_release_path) else {
        return "Linux";
    };
    let lower = content.to_ascii_lowercase();
    if lower.contains("id=fedora") || lower.contains("id=\"fedora\"") {
        "Fedora"
    } else if lower.contains("id=almalinux") || lower.contains("id=\"almalinux\"") {
        "AlmaLinux"
    } else if lower.contains("id=rocky") || lower.contains("id=\"rocky\"") {
        "Rocky Linux"
    } else if lower.contains("id=rhel") || lower.contains("id=\"rhel\"") {
        "Red Hat"
    } else if lower.contains("id=centos") || lower.contains("id=\"centos\"") {
        "CentOS"
    } else if lower.contains("id=opensuse") || lower.contains("id=\"opensuse") {
        "openSUSE"
    } else {
        "Linux"
    }
}

/// Parse `/var/lib/dpkg/status` stanzas for currently installed packages.
pub fn parse_dpkg_status(content: &str, ecosystem: &str) -> Vec<InventoryPackage> {
    let mut packages = Vec::new();

    for stanza in content.split("\n\n") {
        let mut name = None;
        let mut version = None;
        let mut installed = false;

        for line in stanza.lines() {
            if let Some(val) = line.strip_prefix("Package:") {
                name = Some(val.trim().to_string());
            } else if let Some(val) = line.strip_prefix("Version:") {
                version = Some(val.trim().to_string());
            } else if let Some(val) = line.strip_prefix("Status:") {
                installed = val.contains("install ok installed");
            }
        }

        if installed {
            if let (Some(name), Some(version)) = (name, version) {
                if !name.is_empty() && !version.is_empty() {
                    packages.push(InventoryPackage {
                        name,
                        version,
                        ecosystem: ecosystem.to_string(),
                        source: "/var/lib/dpkg/status".to_string(),
                    });
                }
            }
        }
    }

    packages
}

async fn collect_rpm_packages() -> Option<Vec<InventoryPackage>> {
    let out = timeout(
        Duration::from_secs(5),
        Command::new("rpm")
            .args(["-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\n"])
            .output(),
    )
    .await
    .ok()?
    .ok()?;

    if !out.status.success() {
        return None;
    }

    let ecosystem = detect_rpm_ecosystem(Path::new("/etc/os-release"));
    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut pkgs = Vec::new();
    for line in stdout.lines() {
        if let Some((name, version)) = line.split_once('\t') {
            if !name.is_empty() && !version.is_empty() {
                pkgs.push(InventoryPackage {
                    name: name.trim().to_string(),
                    version: version.trim().to_string(),
                    ecosystem: ecosystem.to_string(),
                    source: "rpm -qa".to_string(),
                });
            }
        }
    }
    Some(pkgs)
}

/// Dispatch lockfile parsing based on filename (`Cargo.lock`, `package-lock.json`,
/// `composer.lock`, `requirements.txt`, `poetry.lock`, `go.mod`).
pub fn parse_lockfile_path(path: &Path) -> Vec<InventoryPackage> {
    let Ok(content) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let source = path.display().to_string();
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();

    match file_name {
        "Cargo.lock" => parse_cargo_lock(&content, &source),
        "package-lock.json" => parse_package_lock_json(&content, &source),
        "composer.lock" => parse_composer_lock(&content, &source),
        "requirements.txt" => parse_requirements_txt(&content, &source),
        "poetry.lock" => parse_poetry_lock(&content, &source),
        "go.mod" => parse_go_mod(&content, &source),
        _ => Vec::new(),
    }
}

/// Parse pinned `package==version` entries from a Python `requirements.txt` for OSV `PyPI`.
pub fn parse_requirements_txt(content: &str, source: &str) -> Vec<InventoryPackage> {
    let mut pkgs = Vec::new();
    for raw in content.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() || line.starts_with('-') {
            continue;
        }
        // Strip PEP 508 environment markers (e.g. `; python_version < "3.12"`).
        let spec = line.split(';').next().unwrap_or("").trim();
        let Some((lhs, rhs)) = spec.split_once("==") else {
            continue;
        };
        // Strip extras such as `uvicorn[standard]`.
        let name = lhs.split('[').next().unwrap_or("").trim();
        let version = rhs.split_whitespace().next().unwrap_or("").trim();
        if !name.is_empty() && !version.is_empty() {
            pkgs.push(InventoryPackage {
                name: name.to_string(),
                version: version.to_string(),
                ecosystem: "PyPI".to_string(),
                source: source.to_string(),
            });
        }
    }
    pkgs
}

/// Parse `[[package]]` entries from a Python `poetry.lock` TOML file for OSV `PyPI`.
pub fn parse_poetry_lock(content: &str, source: &str) -> Vec<InventoryPackage> {
    let Ok(parsed) = toml::from_str::<CargoLockFile>(content) else {
        return Vec::new();
    };
    parsed
        .package
        .into_iter()
        .filter(|p| !p.name.is_empty() && !p.version.is_empty())
        .map(|p| InventoryPackage {
            name: p.name,
            version: p.version,
            ecosystem: "PyPI".to_string(),
            source: source.to_string(),
        })
        .collect()
}

/// Parse `require` directives from a Go `go.mod` file for OSV `Go`.
pub fn parse_go_mod(content: &str, source: &str) -> Vec<InventoryPackage> {
    let mut pkgs = Vec::new();
    let mut in_require_block = false;
    for raw in content.lines() {
        let line = raw.split("//").next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if in_require_block {
            if line == ")" {
                in_require_block = false;
                continue;
            }
            let mut parts = line.split_whitespace();
            if let (Some(module), Some(ver)) = (parts.next(), parts.next()) {
                if ver.starts_with('v') {
                    pkgs.push(InventoryPackage {
                        name: module.to_string(),
                        version: ver.trim_start_matches('v').to_string(),
                        ecosystem: "Go".to_string(),
                        source: source.to_string(),
                    });
                }
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("require") {
            let rest = rest.trim();
            if rest.starts_with('(') {
                in_require_block = true;
            } else {
                let mut parts = rest.split_whitespace();
                if let (Some(module), Some(ver)) = (parts.next(), parts.next()) {
                    if ver.starts_with('v') {
                        pkgs.push(InventoryPackage {
                            name: module.to_string(),
                            version: ver.trim_start_matches('v').to_string(),
                            ecosystem: "Go".to_string(),
                            source: source.to_string(),
                        });
                    }
                }
            }
        }
    }
    pkgs
}

#[derive(Deserialize)]
struct CargoLockFile {
    #[serde(default)]
    package: Vec<CargoLockPackage>,
}

#[derive(Deserialize)]
struct CargoLockPackage {
    name: String,
    version: String,
}

pub fn parse_cargo_lock(content: &str, source: &str) -> Vec<InventoryPackage> {
    let Ok(parsed) = toml::from_str::<CargoLockFile>(content) else {
        return Vec::new();
    };
    parsed
        .package
        .into_iter()
        .filter(|p| !p.name.is_empty() && !p.version.is_empty())
        .map(|p| InventoryPackage {
            name: p.name,
            version: p.version,
            ecosystem: "crates.io".to_string(),
            source: source.to_string(),
        })
        .collect()
}

#[derive(Deserialize)]
struct PackageLockFile {
    #[serde(default)]
    packages: Option<HashMap<String, PackageLockEntry>>,
    #[serde(default)]
    dependencies: Option<HashMap<String, PackageLockEntry>>,
}

#[derive(Deserialize)]
struct PackageLockEntry {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    version: Option<String>,
}

pub fn parse_package_lock_json(content: &str, source: &str) -> Vec<InventoryPackage> {
    let Ok(root) = serde_json::from_str::<PackageLockFile>(content) else {
        return Vec::new();
    };

    let mut out = Vec::new();
    // Lockfile v2 / v3: top-level "packages" map keyed by "node_modules/<pkg>"
    if let Some(packages) = root.packages {
        for (key, entry) in packages {
            if key.is_empty() {
                continue;
            }
            let Some(version) = entry.version.filter(|v| !v.is_empty()) else {
                continue;
            };
            let name = entry.name.filter(|n| !n.is_empty()).or_else(|| {
                key.rsplit_once("node_modules/")
                    .map(|(_, pkg)| pkg.to_string())
            });
            if let Some(name) = name {
                if !name.is_empty() {
                    out.push(InventoryPackage {
                        name,
                        version,
                        ecosystem: "npm".to_string(),
                        source: source.to_string(),
                    });
                }
            }
        }
        return out;
    }

    // Lockfile v1 fallback: top-level "dependencies"
    if let Some(deps) = root.dependencies {
        for (name, entry) in deps {
            if let Some(version) = entry.version.filter(|v| !v.is_empty()) {
                out.push(InventoryPackage {
                    name,
                    version,
                    ecosystem: "npm".to_string(),
                    source: source.to_string(),
                });
            }
        }
    }

    out
}

#[derive(Deserialize)]
struct ComposerLockFile {
    #[serde(default)]
    packages: Vec<ComposerPackage>,
    #[serde(default, rename = "packages-dev")]
    packages_dev: Vec<ComposerPackage>,
}

#[derive(Deserialize)]
struct ComposerPackage {
    name: String,
    version: String,
}

pub fn parse_composer_lock(content: &str, source: &str) -> Vec<InventoryPackage> {
    let Ok(parsed) = serde_json::from_str::<ComposerLockFile>(content) else {
        return Vec::new();
    };
    parsed
        .packages
        .into_iter()
        .chain(parsed.packages_dev)
        .filter(|p| !p.name.is_empty() && !p.version.is_empty())
        .map(|p| InventoryPackage {
            name: p.name,
            version: p.version.trim_start_matches('v').to_string(),
            ecosystem: "Packagist".to_string(),
            source: source.to_string(),
        })
        .collect()
}

/// Execute a configured user-space version check command (no shell, strict timeout)
/// and extract the first semantic version token.
async fn inspect_runtime_command(cmd_line: &str) -> Option<InventoryPackage> {
    let mut parts = cmd_line.split_whitespace();
    let binary = parts.next()?;
    let args: Vec<&str> = parts.collect();

    // Never invoke sudo or privilege-escalation binaries.
    let bin_base = Path::new(binary)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(binary);
    if matches!(bin_base, "sudo" | "su" | "doas" | "pkexec") {
        return None;
    }

    let output = timeout(
        Duration::from_secs(RUNTIME_CMD_TIMEOUT_SECS),
        Command::new(binary).args(&args).output(),
    )
    .await
    .ok()?
    .ok()?;

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let (name, version) = parse_runtime_output(bin_base, &stdout, &stderr)?;

    Some(InventoryPackage {
        name,
        version,
        ecosystem: "Runtime".to_string(),
        source: format!("runtime:{cmd_line}"),
    })
}

fn resolve_binary_path(binary: &str) -> Option<PathBuf> {
    let p = Path::new(binary);
    if p.is_absolute() {
        return p.exists().then(|| p.to_path_buf());
    }
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(binary);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

/// Batch-check without root privileges which detected `Runtime` binaries are owned by the
/// host OS package manager (`dpkg -S` or `apk info --who-owns`) in a single subprocess call.
async fn tag_distro_managed_runtimes(items: &mut [InventoryPackage]) {
    let is_dpkg = Path::new("/var/lib/dpkg/status").exists();
    let is_apk = !is_dpkg && Path::new("/lib/apk/db/installed").exists();
    if !is_dpkg && !is_apk {
        return;
    }

    // Collect (item_idx, [resolved, canonical]) for all Runtime items.
    let mut item_paths: Vec<(usize, Vec<String>)> = Vec::new();
    let mut all_paths: Vec<String> = Vec::new();
    let mut seen_paths: HashSet<String> = HashSet::new();

    for (idx, item) in items.iter().enumerate() {
        if item.ecosystem != "Runtime" {
            continue;
        }
        let Some(cmd_line) = item.source.strip_prefix("runtime:") else {
            continue;
        };
        let Some(binary) = cmd_line.split_whitespace().next() else {
            continue;
        };
        let Some(resolved) = resolve_binary_path(binary) else {
            continue;
        };
        let canonical = fs::canonicalize(&resolved).unwrap_or_else(|_| resolved.clone());
        let mut candidates = Vec::new();
        for p in [resolved, canonical] {
            let s = p.to_string_lossy().into_owned();
            if !candidates.contains(&s) {
                candidates.push(s.clone());
            }
            if seen_paths.insert(s.clone()) {
                all_paths.push(s);
            }
        }
        if !candidates.is_empty() {
            item_paths.push((idx, candidates));
        }
    }

    if all_paths.is_empty() {
        return;
    }

    let mut owned_paths: HashSet<String> = HashSet::new();
    if is_dpkg {
        if let Ok(Ok(out)) = timeout(
            Duration::from_secs(3),
            Command::new("dpkg").arg("-S").args(&all_paths).output(),
        )
        .await
        {
            let stdout = String::from_utf8_lossy(&out.stdout);
            for line in stdout.lines() {
                // Format: "pkg-name: /usr/bin/curl" or "diversion by ...: /path"
                if let Some((_, path_part)) = line.rsplit_once(": ") {
                    owned_paths.insert(path_part.trim().to_string());
                }
            }
        }
    } else if is_apk {
        if let Ok(Ok(out)) = timeout(
            Duration::from_secs(3),
            Command::new("apk")
                .args(["info", "--who-owns"])
                .args(&all_paths)
                .output(),
        )
        .await
        {
            let stdout = String::from_utf8_lossy(&out.stdout);
            for line in stdout.lines() {
                // Format: "/usr/bin/curl is owned by curl-8.12.1-r0"
                if let Some((path_part, _)) = line.split_once(" is owned by ") {
                    owned_paths.insert(path_part.trim().to_string());
                }
            }
        }
    }

    for (idx, candidates) in item_paths {
        if candidates.iter().any(|c| owned_paths.contains(c)) {
            if let Some(cmd_line) = items[idx].source.strip_prefix("runtime:") {
                items[idx].source = format!("distro-runtime:{cmd_line}");
            }
        }
    }
}

/// Extract normalized `(runtime_name, version)` from a runtime command's stdout/stderr.
///
/// Prefers stdout over stderr so PHP extension warnings on stderr do not interfere,
/// while still supporting tools like `nginx -v` / `httpd -v` that print to stderr.
/// Also handles MariaDB's `Ver 15.1 Distrib 10.6.12-MariaDB` output properly.
pub fn parse_runtime_output(
    bin_base: &str,
    stdout: &str,
    stderr: &str,
) -> Option<(String, String)> {
    let primary = if !stdout.trim().is_empty() {
        stdout
    } else {
        stderr
    };
    let combined_fallback = if primary.is_empty() {
        ""
    } else if std::ptr::eq(primary, stdout) {
        stderr
    } else {
        stdout
    };

    for text in [primary, combined_fallback] {
        if text.trim().is_empty() {
            continue;
        }
        // Handle MariaDB client output: `Ver 15.1 Distrib 10.6.12-MariaDB, ...`
        if let Some(idx) = text.find("Distrib ") {
            let after = &text[idx + "Distrib ".len()..];
            if let Some(ver) = extract_version_token(after) {
                let clean_ver = ver
                    .split_once('-')
                    .map(|(v, _)| v.to_string())
                    .unwrap_or(ver);
                let name = if text.to_ascii_lowercase().contains("mariadb") {
                    "mariadb".to_string()
                } else {
                    bin_base.to_string()
                };
                return Some((name, clean_ver));
            }
        }
        // Handle OpenSSH output: `OpenSSH_9.9p1, OpenSSL 3.2.2 ...`
        if let Some(idx) = text.find("OpenSSH_") {
            let after = &text[idx + "OpenSSH_".len()..];
            if let Some(ver) = extract_version_token(after) {
                return Some(("openssh".to_string(), ver));
            }
        }
        // Handle Go output: `go version go1.24.1 linux/amd64`
        if bin_base == "go" {
            if let Some(idx) = text.find("go1.") {
                let after = &text[idx + 2..];
                if let Some(ver) = extract_version_token(after) {
                    return Some(("go".to_string(), ver));
                }
            }
        }
        // Handle Perl output: `This is perl 5, version 36, subversion 0 (v5.36.0) ...`
        if bin_base == "perl" {
            if let Some(idx) = text.find("(v") {
                let after = &text[idx + 2..];
                if let Some(ver) = extract_version_token(after) {
                    return Some(("perl".to_string(), ver));
                }
            }
        }
        // Handle Varnish output: `varnishd (varnish-7.5.0 revision ...)`
        if bin_base == "varnishd" {
            if let Some(idx) = text.find("varnish-") {
                let after = &text[idx + "varnish-".len()..];
                if let Some(ver) = extract_version_token(after) {
                    return Some(("varnish".to_string(), ver));
                }
            }
        }
        if let Some(ver) = extract_version_token(text) {
            // MariaDB ships a `mysql` compatibility symlink whose `--version` output contains
            // `MariaDB` (e.g. `mysql from 12.3.4-MariaDB, ...`). Normalize it to `mariadb`
            // rather than misidentifying it as Oracle MySQL.
            if bin_base == "mysql" && text.to_ascii_lowercase().contains("mariadb") {
                let clean_ver = ver
                    .split_once('-')
                    .map(|(v, _)| v.to_string())
                    .unwrap_or(ver);
                return Some(("mariadb".to_string(), clean_ver));
            }
            let normalized_name = match bin_base {
                "postconf" => "postfix",
                "sqlite3" => "sqlite",
                "varnishd" => "varnish",
                other => other,
            };
            return Some((normalized_name.to_string(), ver));
        }
    }

    None
}

pub fn extract_version_token(output: &str) -> Option<String> {
    VERSION_TOKEN_RE
        .captures(output)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_dpkg_status_installed_packages_only() {
        let sample = r#"Package: openssl
Status: install ok installed
Version: 3.0.13-0ubuntu3.1

Package: removed-pkg
Status: deinstall ok config-files
Version: 1.0.0-1

Package: php8.3-cli
Status: install ok installed
Version: 8.3.6-0ubuntu0.24.04.1
"#;
        let pkgs = parse_dpkg_status(sample, "Ubuntu");
        assert_eq!(pkgs.len(), 2);
        assert_eq!(pkgs[0].name, "openssl");
        assert_eq!(pkgs[0].version, "3.0.13-0ubuntu3.1");
        assert_eq!(pkgs[0].ecosystem, "Ubuntu");
        assert_eq!(pkgs[1].name, "php8.3-cli");
    }

    #[test]
    fn parses_cargo_package_and_composer_lockfiles() {
        let cargo_lock = r#"
[[package]]
name = "tokio"
version = "1.43.0"

[[package]]
name = "rmcp"
version = "3.17.0"
"#;
        let rust_pkgs = parse_cargo_lock(cargo_lock, "Cargo.lock");
        assert_eq!(rust_pkgs.len(), 2);
        assert_eq!(rust_pkgs[0].ecosystem, "crates.io");
        assert_eq!(rust_pkgs[1].name, "rmcp");

        let npm_lock = r#"{
          "lockfileVersion": 3,
          "packages": {
            "": { "name": "app", "version": "1.0.0" },
            "node_modules/@modelcontextprotocol/sdk": { "version": "1.12.0" },
            "node_modules/express": { "version": "4.21.2" }
          }
        }"#;
        let npm_pkgs = parse_package_lock_json(npm_lock, "package-lock.json");
        assert_eq!(npm_pkgs.len(), 2);
        assert!(npm_pkgs
            .iter()
            .any(|p| p.name == "@modelcontextprotocol/sdk" && p.version == "1.12.0"));

        let composer_lock = r#"{
          "packages": [
            { "name": "symfony/http-kernel", "version": "v7.2.1" }
          ],
          "packages-dev": []
        }"#;
        let php_pkgs = parse_composer_lock(composer_lock, "composer.lock");
        assert_eq!(php_pkgs.len(), 1);
        assert_eq!(php_pkgs[0].name, "symfony/http-kernel");
        assert_eq!(php_pkgs[0].version, "7.2.1");
        assert_eq!(php_pkgs[0].ecosystem, "Packagist");
    }

    #[test]
    fn extracts_runtime_versions() {
        assert_eq!(
            extract_version_token("PHP 8.3.14 (cli) (built: Nov 20 2026)"),
            Some("8.3.14".to_string())
        );
        assert_eq!(
            extract_version_token("OpenSSL 3.0.15 3 Sep 2024"),
            Some("3.0.15".to_string())
        );
        assert_eq!(
            extract_version_token("v22.11.0"),
            Some("22.11.0".to_string())
        );

        // MariaDB Distrib format must extract 10.6.12 (not client protocol 15.1) and normalize name
        assert_eq!(
            parse_runtime_output(
                "mysql",
                "mysql  Ver 15.1 Distrib 10.6.12-MariaDB, for Linux (x86_64) using EditLine wrapper\n",
                ""
            ),
            Some(("mariadb".to_string(), "10.6.12".to_string()))
        );

        // PHP stderr warning must not prevent stdout version extraction
        assert_eq!(
            parse_runtime_output(
                "php",
                "PHP 8.5.14 (cli) (built: Dec 1 2026)\n",
                "PHP Warning: Failed loading Zend extension 'opcache' in Unknown on line 0\n"
            ),
            Some(("php".to_string(), "8.5.14".to_string()))
        );

        // OpenSSH and Go output formats
        assert_eq!(
            parse_runtime_output("ssh", "", "OpenSSH_9.9p1, OpenSSL 3.2.2 4 Jun 2024\n"),
            Some(("openssh".to_string(), "9.9".to_string()))
        );
        assert_eq!(
            parse_runtime_output("go", "go version go1.24.1 linux/amd64\n", ""),
            Some(("go".to_string(), "1.24.1".to_string()))
        );
        assert_eq!(
            parse_runtime_output("git", "git version 2.47.1\n", ""),
            Some(("git".to_string(), "2.47.1".to_string()))
        );
        assert_eq!(
            parse_runtime_output("svn", "1.14.2\n", ""),
            Some(("svn".to_string(), "1.14.2".to_string()))
        );
        assert_eq!(
            parse_runtime_output(
                "perl",
                "\nThis is perl 5, version 36, subversion 0 (v5.36.0) built for x86_64-linux\n",
                ""
            ),
            Some(("perl".to_string(), "5.36.0".to_string()))
        );
        assert_eq!(
            parse_runtime_output("java", "", "openjdk version \"21.0.5\" 2024-10-15\n"),
            Some(("java".to_string(), "21.0.5".to_string()))
        );
        assert_eq!(
            parse_runtime_output("postconf", "3.7.11\n", ""),
            Some(("postfix".to_string(), "3.7.11".to_string()))
        );
        assert_eq!(
            parse_runtime_output("sqlite3", "3.46.1 2024-08-13\n", ""),
            Some(("sqlite".to_string(), "3.46.1".to_string()))
        );
        assert_eq!(
            parse_runtime_output("varnishd", "", "varnishd (varnish-7.5.0 revision abc)\n"),
            Some(("varnish".to_string(), "7.5.0".to_string()))
        );
    }

    #[test]
    fn parses_alpine_apk_db_and_discovers_lockfiles_with_depth_cap() {
        let apk = "C:Q1abc\nP:musl\nV:1.2.5-r0\n\nP:openssl\nV:3.3.2-r0\n";
        let pkgs = parse_apk_installed(apk);
        assert_eq!(pkgs.len(), 2);
        assert_eq!(pkgs[0].ecosystem, "Alpine");
        assert_eq!(pkgs[1].name, "openssl");

        let tmp = tempfile::TempDir::new().unwrap();
        let app_dir = tmp.path().join("app");
        let nm_dir = app_dir.join("node_modules/nested");
        fs::create_dir_all(&nm_dir).unwrap();
        fs::write(app_dir.join("composer.lock"), "{}").unwrap();
        fs::write(nm_dir.join("package-lock.json"), "{}").unwrap();

        let found = discover_lockfiles(&[tmp.path().to_path_buf()], 3);
        assert_eq!(found.len(), 1);
        assert!(found[0].ends_with("composer.lock"));
    }

    #[test]
    fn parses_python_and_go_lockfiles() {
        let reqs = "\
# production deps
requests==2.32.3
uvicorn[standard]==0.30.6 ; python_version >= \"3.9\"
-r base.txt
flask>=3.0
";
        let py_reqs = parse_requirements_txt(reqs, "requirements.txt");
        assert_eq!(py_reqs.len(), 2);
        assert_eq!(py_reqs[0].name, "requests");
        assert_eq!(py_reqs[0].version, "2.32.3");
        assert_eq!(py_reqs[0].ecosystem, "PyPI");
        assert_eq!(py_reqs[1].name, "uvicorn");
        assert_eq!(py_reqs[1].version, "0.30.6");

        let poetry = r#"
[[package]]
name = "django"
version = "5.1.2"
"#;
        let py_poetry = parse_poetry_lock(poetry, "poetry.lock");
        assert_eq!(py_poetry.len(), 1);
        assert_eq!(py_poetry[0].name, "django");
        assert_eq!(py_poetry[0].ecosystem, "PyPI");

        let gomod = "\
module example.com/app

go 1.23

require github.com/gin-gonic/gin v1.10.0

require (
\tgolang.org/x/crypto v0.28.0 // indirect
\tgithub.com/google/uuid v1.6.0
)
";
        let go_pkgs = parse_go_mod(gomod, "go.mod");
        assert_eq!(go_pkgs.len(), 3);
        assert_eq!(go_pkgs[0].name, "github.com/gin-gonic/gin");
        assert_eq!(go_pkgs[0].version, "1.10.0");
        assert_eq!(go_pkgs[0].ecosystem, "Go");
        assert_eq!(go_pkgs[1].name, "golang.org/x/crypto");
        assert_eq!(go_pkgs[1].version, "0.28.0");
    }
}
