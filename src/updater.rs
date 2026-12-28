use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use aws_lc_rs::digest;
use reqwest::{redirect, Client};
use serde::Deserialize;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

const REPO: &str = "neshala/sentinel-monitor";
const LATEST_RELEASE_API: &str =
    "https://api.github.com/repos/neshala/sentinel-monitor/releases/latest";
const MAX_ARCHIVE_BYTES: usize = 32 * 1024 * 1024;
const MAX_SUMS_BYTES: usize = 64 * 1024;
const MAX_SIG_BYTES: usize = 1024;

/// Compile-time pinned Ed25519 public key (32 bytes hex) used to cryptographically verify
/// `SHA256SUMS.txt.sig` before any opt-in self-update archive is trusted.
pub const RELEASE_SIGNING_PUBLIC_KEY_HEX: &str =
    "64d203a7836d2c4352a6471506225ba4b0c2b4989ac95255006ffafafe1ca507";

/// Verify a detached hex-encoded Ed25519 signature over `message` using a hex-encoded 32-byte
/// Ed25519 public key.
pub fn verify_ed25519_signature(
    message: &[u8],
    sig_hex: &str,
    pub_key_hex: &str,
) -> Result<(), String> {
    let pub_bytes = hex::decode(pub_key_hex.trim())
        .map_err(|e| format!("invalid pinned Ed25519 public key hex: {e}"))?;
    if pub_bytes.len() != 32 {
        return Err("pinned Ed25519 public key must be 32 bytes".to_string());
    }
    let sig_bytes =
        hex::decode(sig_hex.trim()).map_err(|e| format!("invalid release signature hex: {e}"))?;
    if sig_bytes.len() != 64 {
        return Err("release Ed25519 signature must be 64 bytes".to_string());
    }
    let peer_key =
        aws_lc_rs::signature::UnparsedPublicKey::new(&aws_lc_rs::signature::ED25519, pub_bytes);
    peer_key
        .verify(message, &sig_bytes)
        .map_err(|_| "Ed25519 signature verification failed for SHA256SUMS.txt".to_string())
}

#[derive(Deserialize)]
struct GithubRelease {
    tag_name: String,
}

/// Parse a `vX.Y.Z` or `X.Y.Z` version string into `(major, minor, patch)`.
pub fn parse_semver(raw: &str) -> Option<(u64, u64, u64)> {
    let trimmed = raw.trim().trim_start_matches('v');
    let core = trimmed.split(['-', '+']).next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = parts.next()?.parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

/// Return true if `candidate` is strictly newer than `current`.
pub fn is_newer_version(current: &str, candidate: &str) -> bool {
    match (parse_semver(current), parse_semver(candidate)) {
        (Some(cur), Some(cand)) => cand > cur,
        _ => false,
    }
}

/// Extract the expected lowercase hex SHA-256 digest for `filename` from a `SHA256SUMS.txt` file.
pub fn extract_expected_sha256(sums_text: &str, filename: &str) -> Option<String> {
    for line in sums_text.lines() {
        let mut parts = line.split_whitespace();
        let hash = parts.next()?;
        let name = parts.next()?.trim_start_matches('*');
        if name == filename && hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

fn current_linux_musl_target() -> Option<&'static str> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    match std::env::consts::ARCH {
        "x86_64" => Some("x86_64-unknown-linux-musl"),
        "aarch64" => Some("aarch64-unknown-linux-musl"),
        _ => None,
    }
}

fn build_updater_client() -> Result<Client, reqwest::Error> {
    // Allow redirects strictly to GitHub's official release asset hosts only.
    let policy = redirect::Policy::custom(|attempt| {
        if attempt.previous().len() >= 5 {
            return attempt.error("too many redirects");
        }
        let allowed = attempt.url().host_str().is_some_and(|h| {
            h == "github.com"
                || h == "api.github.com"
                || h.ends_with(".githubusercontent.com")
                || h == "release-assets.githubusercontent.com"
        });
        if attempt.url().scheme() == "https" && allowed {
            attempt.follow()
        } else {
            attempt.error("blocked redirect to untrusted host")
        }
    });

    Client::builder()
        .use_preconfigured_tls(crate::tls_client_config())
        .user_agent(concat!("sentinel-monitor/", env!("CARGO_PKG_VERSION")))
        .redirect(policy)
        .timeout(Duration::from_secs(30))
        .build()
}

pub fn is_valid_release_tag(tag: &str) -> bool {
    let t = tag.trim();
    if t.is_empty() || t.len() > 64 {
        return false;
    }
    let body = t.strip_prefix('v').unwrap_or(t);
    let core = body.split(['-', '+']).next().unwrap_or("");
    let mut parts = core.split('.');
    let Some(maj) = parts.next() else {
        return false;
    };
    let Some(min) = parts.next() else {
        return false;
    };
    let Some(patch) = parts.next() else {
        return false;
    };
    if parts.next().is_some() {
        return false;
    }
    !maj.is_empty()
        && maj.bytes().all(|b| b.is_ascii_digit())
        && !min.is_empty()
        && min.bytes().all(|b| b.is_ascii_digit())
        && !patch.is_empty()
        && patch.bytes().all(|b| b.is_ascii_digit())
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+'))
}

/// Lightweight non-blocking check against GitHub Releases API returning `Some("vX.Y.Z")`
/// only when a strictly newer release is available than `CARGO_PKG_VERSION`.
/// Silently returns `None` on offline hosts, rate limits, timeouts, or when
/// `SENTINEL_NO_UPDATE_CHECK=1` is set.
pub async fn check_latest_version(timeout: Duration) -> Option<String> {
    if matches!(
        std::env::var("SENTINEL_NO_UPDATE_CHECK").as_deref(),
        Ok("1" | "true" | "yes")
    ) {
        return None;
    }
    let client = Client::builder()
        .use_preconfigured_tls(crate::tls_client_config())
        .user_agent(concat!("sentinel-monitor/", env!("CARGO_PKG_VERSION")))
        .redirect(reqwest::redirect::Policy::none())
        .timeout(timeout)
        .build()
        .ok()?;
    let resp = client
        .get(LATEST_RELEASE_API)
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let body = crate::security::read_bounded_bytes(resp, 128 * 1024)
        .await
        .ok()?;
    let rel: GithubRelease = serde_json::from_slice(&body).ok()?;
    let tag = rel.tag_name.trim();
    if is_valid_release_tag(tag) && is_newer_version(env!("CARGO_PKG_VERSION"), tag) {
        Some(tag.to_string())
    } else {
        None
    }
}

/// Interactive CLI self-updater (`sentinel-monitor update [--check]`).
/// Downloads, verifies SHA-256 + Ed25519 signature against the compile-time pinned public key,
/// and atomically replaces the current binary in-place on Linux x86_64/aarch64.
pub async fn run_cli_update(check_only: bool) -> Result<(), String> {
    let current = env!("CARGO_PKG_VERSION");
    if check_only {
        match check_latest_version(Duration::from_secs(8)).await {
            Some(latest) => {
                println!("Update available: v{current} -> {latest}");
                println!("Run `sentinel-monitor update` to install it in-place.");
            }
            None => {
                println!("sentinel-monitor v{current} is up to date.");
            }
        }
        return Ok(());
    }

    let Some(target) = current_linux_musl_target() else {
        return Err(format!(
            "in-place binary self-update is only supported on Linux x86_64/aarch64 (current: {}-{}). Run `cargo install sentinel-monitor` instead.",
            std::env::consts::OS,
            std::env::consts::ARCH
        ));
    };
    let client = build_updater_client().map_err(|e| format!("failed to build HTTP client: {e}"))?;
    println!("Checking for updates (current: v{current}, target: {target})...");
    match check_and_apply_update(&client, target).await? {
        Some((new_ver, exe_path)) => {
            println!(
                "Updated sentinel-monitor: v{current} -> {new_ver} (Ed25519 + SHA-256 verified)"
            );
            println!("Installed at: {}", exe_path.display());
            println!("If running as a background daemon, restart it (e.g. `systemctl --user restart sentinel-monitor`).");
        }
        None => {
            println!("sentinel-monitor v{current} is already the latest version.");
        }
    }
    Ok(())
}

/// Spawn a background non-root self-updater task for `run` and `hub` daemons.
///
/// Checks GitHub Releases every `interval_hours` (with an initial delay of 120s so startup
/// telemetry and scans finish first). When a newer static `musl` binary is found and passes
/// strict SHA-256 verification and `--version` sanity check, atomically replaces the current
/// executable, cancels `ct` to release listening ports, and `exec()`s the new binary in-place
/// (preserving the same PID for `systemd --user` and `nohup`).
pub fn spawn_auto_updater(
    enabled: bool,
    interval_hours: u64,
    ct: CancellationToken,
) -> Option<tokio::task::JoinHandle<()>> {
    if !enabled {
        return None;
    }
    let Some(target) = current_linux_musl_target() else {
        debug!("auto-update is only active on Linux x86_64/aarch64 binaries");
        return None;
    };
    let Ok(client) = build_updater_client() else {
        warn!("failed to initialize auto-updater HTTP client");
        return None;
    };

    let interval = Duration::from_secs(interval_hours.max(1).saturating_mul(3600));
    Some(tokio::spawn(async move {
        // Initial delay so startup is never slowed down.
        tokio::select! {
            _ = ct.cancelled() => return,
            _ = tokio::time::sleep(Duration::from_secs(120)) => {}
        }

        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                _ = ct.cancelled() => break,
                _ = ticker.tick() => {
                    match check_and_apply_update(&client, target).await {
                        Ok(Some((new_ver, exe_path))) => {
                            info!(
                                from = env!("CARGO_PKG_VERSION"),
                                to = %new_ver,
                                exe = %exe_path.display(),
                                "auto-update installed and verified; restarting in-place"
                            );
                            // Signal HTTP/MCP listeners to close cleanly before exec().
                            ct.cancel();
                            tokio::time::sleep(Duration::from_millis(800)).await;
                            exec_restart(&exe_path);
                            break;
                        }
                        Ok(None) => {
                            debug!(version = env!("CARGO_PKG_VERSION"), "auto-update: already up to date");
                        }
                        Err(err) => {
                            debug!(error = %err, "auto-update check skipped/failed");
                        }
                    }
                }
            }
        }
    }))
}

async fn check_and_apply_update(
    client: &Client,
    target: &str,
) -> Result<Option<(String, PathBuf)>, String> {
    let exe_path = std::env::current_exe().map_err(|e| format!("current_exe failed: {e}"))?;
    let exe_dir = exe_path
        .parent()
        .ok_or_else(|| "executable has no parent directory".to_string())?;

    // Check latest release metadata.
    let resp = client
        .get(LATEST_RELEASE_API)
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
        .map_err(|e| e.without_url().to_string())?;
    if !resp.status().is_success() {
        return Err(format!(
            "GitHub API returned HTTP {}",
            resp.status().as_u16()
        ));
    }
    let rel_bytes = crate::security::read_bounded_bytes(resp, 128 * 1024).await?;
    let rel: GithubRelease = serde_json::from_slice(&rel_bytes)
        .map_err(|e| format!("failed to parse release JSON: {e}"))?;

    let current = env!("CARGO_PKG_VERSION");
    if !is_newer_version(current, &rel.tag_name) {
        return Ok(None);
    }

    let tag = rel.tag_name.trim();
    if !tag
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return Err("invalid release tag characters".to_string());
    }

    let archive_name = format!("sentinel-monitor-{target}.tar.gz");
    let base = format!("https://github.com/{REPO}/releases/download/{tag}");
    let sums_url = format!("{base}/SHA256SUMS.txt");
    let sig_url = format!("{base}/SHA256SUMS.txt.sig");
    let archive_url = format!("{base}/{archive_name}");

    let sums_resp = client
        .get(&sums_url)
        .send()
        .await
        .map_err(|e| e.without_url().to_string())?;
    if !sums_resp.status().is_success() {
        return Err(format!(
            "SHA256SUMS.txt returned HTTP {}",
            sums_resp.status().as_u16()
        ));
    }
    let sums_bytes = crate::security::read_bounded_bytes(sums_resp, MAX_SUMS_BYTES).await?;

    let sig_resp = client
        .get(&sig_url)
        .send()
        .await
        .map_err(|e| e.without_url().to_string())?;
    if !sig_resp.status().is_success() {
        return Err(format!(
            "SHA256SUMS.txt.sig missing or rejected (HTTP {}); refusing unsigned update",
            sig_resp.status().as_u16()
        ));
    }
    let sig_bytes = crate::security::read_bounded_bytes(sig_resp, MAX_SIG_BYTES).await?;
    let sig_hex = std::str::from_utf8(&sig_bytes)
        .map_err(|_| "SHA256SUMS.txt.sig is not valid UTF-8".to_string())?;
    verify_ed25519_signature(&sums_bytes, sig_hex, RELEASE_SIGNING_PUBLIC_KEY_HEX)?;

    let sums_text = std::str::from_utf8(&sums_bytes)
        .map_err(|_| "SHA256SUMS.txt is not valid UTF-8".to_string())?;
    let expected_sha = extract_expected_sha256(sums_text, &archive_name)
        .ok_or_else(|| format!("checksum entry for {archive_name} missing in SHA256SUMS.txt"))?;

    let mut arch_resp = client
        .get(&archive_url)
        .send()
        .await
        .map_err(|e| e.without_url().to_string())?;
    if !arch_resp.status().is_success() {
        return Err(format!(
            "archive returned HTTP {}",
            arch_resp.status().as_u16()
        ));
    }
    if let Some(len) = arch_resp.content_length() {
        if len as usize > MAX_ARCHIVE_BYTES {
            return Err("downloaded archive exceeds size cap".to_string());
        }
    }
    // Stream response chunks with a hard 32 MiB cap before buffering in memory.
    let mut archive_bytes = Vec::new();
    while let Some(chunk) = arch_resp
        .chunk()
        .await
        .map_err(|e| format!("failed to stream archive: {e}"))?
    {
        if archive_bytes.len().saturating_add(chunk.len()) > MAX_ARCHIVE_BYTES {
            return Err("downloaded archive exceeds size cap".to_string());
        }
        archive_bytes.extend_from_slice(&chunk);
    }

    let actual_sha = hex::encode(digest::digest(&digest::SHA256, &archive_bytes).as_ref());
    if actual_sha != expected_sha {
        return Err(format!(
            "SHA-256 mismatch for {archive_name}: expected {expected_sha}, got {actual_sha}"
        ));
    }

    let exe_path_clone = exe_path.clone();
    let exe_dir_clone = exe_dir.to_path_buf();
    let tag_owned = tag.to_string();
    tokio::task::spawn_blocking(move || {
        install_verified_archive(&archive_bytes, &exe_dir_clone, &exe_path_clone, &tag_owned)
    })
    .await
    .map_err(|e| format!("installer task panicked: {e}"))??;

    Ok(Some((tag.to_string(), exe_path)))
}

fn install_verified_archive(
    archive_bytes: &[u8],
    exe_dir: &Path,
    exe_path: &Path,
    tag: &str,
) -> Result<(), String> {
    let pid = std::process::id();
    let nonce = uuid::Uuid::new_v4().simple().to_string();
    let stage_dir = exe_dir.join(format!(".sentinel-update-{pid}-{nonce}"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&stage_dir)
            .map_err(|e| format!("mkdir private stage dir failed: {e}"))?;
    }
    #[cfg(not(unix))]
    std::fs::create_dir(&stage_dir).map_err(|e| format!("mkdir stage failed: {e}"))?;

    let result = (|| -> Result<(), String> {
        let tar_path = stage_dir.join("release.tar.gz");
        std::fs::write(&tar_path, archive_bytes).map_err(|e| format!("write tar failed: {e}"))?;

        let status = Command::new("tar")
            .arg("-xzf")
            .arg(&tar_path)
            .arg("-C")
            .arg(&stage_dir)
            .arg("sentinel-monitor")
            .status()
            .map_err(|e| format!("tar extraction failed: {e}"))?;
        if !status.success() {
            return Err("tar exited with non-zero status".to_string());
        }

        let extracted = stage_dir.join("sentinel-monitor");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&extracted, std::fs::Permissions::from_mode(0o755))
                .map_err(|e| format!("chmod failed: {e}"))?;
        }

        // Sanity-check new binary before swapping.
        let ver_out = Command::new(&extracted)
            .arg("--version")
            .output()
            .map_err(|e| format!("new binary --version failed: {e}"))?;
        if !ver_out.status.success() {
            return Err("new binary --version exited non-zero".to_string());
        }
        let ver_str = String::from_utf8_lossy(&ver_out.stdout);
        let expected_num = tag.trim_start_matches('v');
        if !ver_str.contains(expected_num) {
            return Err(format!(
                "new binary reported unexpected version '{}'",
                ver_str.trim()
            ));
        }

        // Atomic swap inside same directory using randomized staging name.
        let staged_bin = exe_dir.join(format!(".sentinel-monitor.new.{pid}.{nonce}"));
        std::fs::rename(&extracted, &staged_bin)
            .map_err(|e| format!("stage rename failed: {e}"))?;
        if let Err(err) = std::fs::rename(&staged_bin, exe_path) {
            let _ = std::fs::remove_file(&staged_bin);
            return Err(format!("atomic binary swap failed: {err}"));
        }
        Ok(())
    })();

    let _ = std::fs::remove_dir_all(&stage_dir);
    result
}

#[cfg(unix)]
fn exec_restart(exe_path: &Path) {
    use std::os::unix::process::CommandExt;
    let args: Vec<String> = std::env::args().skip(1).collect();
    let err = Command::new(exe_path).args(&args).exec();
    warn!(error = %err, "exec() restart failed after auto-update");
}

#[cfg(not(unix))]
fn exec_restart(_exe_path: &Path) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_semver_versions_cleanly() {
        assert!(is_newer_version("0.5.9", "v0.6.0"));
        assert!(is_newer_version("0.5.9", "0.5.10"));
        assert!(!is_newer_version("0.6.0", "v0.6.0"));
        assert!(!is_newer_version("0.6.0", "v0.5.9"));
        assert!(!is_newer_version("0.6.0", "invalid"));
    }

    #[test]
    fn parses_sha256sums_lines_correctly() {
        let hash = "a".repeat(64);
        let sums = format!(
            "{hash}  sentinel-monitor-x86_64-unknown-linux-musl.tar.gz\n\
             {hash} *sentinel-monitor-aarch64-unknown-linux-musl.tar.gz\n"
        );
        assert_eq!(
            extract_expected_sha256(&sums, "sentinel-monitor-x86_64-unknown-linux-musl.tar.gz"),
            Some(hash.clone())
        );
        assert_eq!(
            extract_expected_sha256(&sums, "sentinel-monitor-aarch64-unknown-linux-musl.tar.gz"),
            Some(hash)
        );
        assert_eq!(extract_expected_sha256(&sums, "other.tar.gz"), None);
    }

    #[test]
    fn verifies_ed25519_release_signature_and_rejects_tampering() {
        use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};

        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&aws_lc_rs::rand::SystemRandom::new()).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let pub_hex = hex::encode(kp.public_key().as_ref());

        let msg = b"deadbeef  sentinel-monitor-x86_64-unknown-linux-musl.tar.gz\n";
        let sig_hex = hex::encode(kp.sign(msg).as_ref());

        assert!(verify_ed25519_signature(msg, &sig_hex, &pub_hex).is_ok());
        assert!(verify_ed25519_signature(b"tampered\n", &sig_hex, &pub_hex).is_err());
        assert!(verify_ed25519_signature(msg, &"00".repeat(64), &pub_hex).is_err());
        assert_eq!(RELEASE_SIGNING_PUBLIC_KEY_HEX.len(), 64);
    }

    #[test]
    fn install_sh_pubkey_matches_updater_constant() {
        let script = std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/install.sh"),
        )
        .expect("read scripts/install.sh");
        let b64 = script
            .lines()
            .find_map(|l| {
                l.trim()
                    .strip_prefix("RELEASE_PUBKEY_DER_B64=\"")
                    .and_then(|r| r.strip_suffix('"'))
            })
            .expect("RELEASE_PUBKEY_DER_B64 must be present in scripts/install.sh");

        // Build expected Ed25519 SPKI DER (12-byte header + 32-byte raw key) and encode to Base64
        let mut der = hex::decode("302a300506032b6570032100").unwrap();
        der.extend(hex::decode(RELEASE_SIGNING_PUBLIC_KEY_HEX).unwrap());
        let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut expected_b64 = String::new();
        for chunk in der.chunks(3) {
            let b0 = chunk[0] as u32;
            let b1 = *chunk.get(1).unwrap_or(&0) as u32;
            let b2 = *chunk.get(2).unwrap_or(&0) as u32;
            let n = (b0 << 16) | (b1 << 8) | b2;
            expected_b64.push(alphabet[((n >> 18) & 63) as usize] as char);
            expected_b64.push(alphabet[((n >> 12) & 63) as usize] as char);
            expected_b64.push(if chunk.len() > 1 {
                alphabet[((n >> 6) & 63) as usize] as char
            } else {
                '='
            });
            expected_b64.push(if chunk.len() > 2 {
                alphabet[(n & 63) as usize] as char
            } else {
                '='
            });
        }
        assert_eq!(
            b64, expected_b64,
            "RELEASE_PUBKEY_DER_B64 in scripts/install.sh drifted from RELEASE_SIGNING_PUBLIC_KEY_HEX"
        );
    }

    #[test]
    fn validates_release_tags_strictly() {
        assert!(is_valid_release_tag("v0.6.10"));
        assert!(is_valid_release_tag("0.6.10-rc.1"));
        assert!(!is_valid_release_tag("v0.6.10\x1b[31m"));
        assert!(!is_valid_release_tag("v0.6.10;rm -rf /"));
        assert!(!is_valid_release_tag("latest"));
    }
}
