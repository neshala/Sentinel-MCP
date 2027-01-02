pub mod redact;

use std::collections::{HashMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::config::LogSourceConfig;

pub use self::redact::{redact_text, redact_text_cow};

const MAX_TAIL_BYTES: u64 = 256 * 1024;
const MAX_DELTA_BYTES: u64 = 512 * 1024;
const MAX_QUERY_LINES: usize = 500;
const MAX_ALERT_SAMPLES: usize = 5;
const MAX_CALLER_PATTERN_LEN: usize = 512;
const CALLER_REGEX_SIZE_LIMIT: usize = 256 * 1024;

#[derive(Debug, Error)]
pub enum LogError {
    #[error("unknown log source '{0}' (must match an entry in [[logs]] in config.toml)")]
    UnknownSource(String),

    #[error("pattern exceeds maximum allowed length of {MAX_CALLER_PATTERN_LEN} bytes")]
    PatternTooLong,

    #[error("invalid regex pattern: {0}")]
    InvalidRegex(#[from] regex::Error),
}

/// Parameters for querying configured log sources (used by MCP `query_logs`).
#[derive(Debug, Clone, Default)]
pub struct LogQuery {
    /// Optional configured log source name (`[[logs]].name`). When omitted, queries all configured logs.
    pub source: Option<String>,
    /// Optional regex filter applied to redacted log lines.
    pub pattern: Option<String>,
    /// Optional case-insensitive substring filter applied to redacted log lines.
    pub keyword: Option<String>,
    /// Maximum number of redacted lines to return (default 100, max 500).
    pub max_lines: Option<usize>,
    /// If true, only return lines matching each source's configured `error_regex`.
    pub errors_only: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LogLine {
    pub source: String,
    pub line: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LogQueryResult {
    pub lines: Vec<LogLine>,
    pub skipped_sources: Vec<String>,
    pub total_matched: usize,
}

/// Summary of newly matched error lines from one configured log file during a polling tick.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogErrorBatch {
    pub source_name: String,
    pub path: PathBuf,
    pub match_count: usize,
    pub redacted_samples: Vec<String>,
}

/// Safely open a regular log file without following symlinks (`O_NOFOLLOW` on Unix).
///
/// Prevents symlink-based arbitrary file disclosure outside allowlisted paths and ensures
/// special files (FIFOs, device nodes, directories) are never read.
fn open_regular_log_file(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true);

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }

    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "log path is not a regular file",
        ));
    }
    Ok(file)
}

/// Query recent lines strictly from allowlisted `[[logs]]` paths in `config.toml`.
///
/// Security invariants:
/// - Opens files with `O_NOFOLLOW` + regular-file verification + bounded `Read::take`.
/// - Runs multi-line [`redact_text_cow`] on the bounded buffer BEFORE splitting into lines
///   and BEFORE applying caller filters, closing both multi-line PEM bypasses and
///   boolean match-count secret oracles.
/// - Enforces caller regex length and compiled size/DFA caps against ReDoS.
pub fn query_logs(
    sources: &[LogSourceConfig],
    query: &LogQuery,
) -> Result<LogQueryResult, LogError> {
    let selected: Vec<&LogSourceConfig> = if let Some(ref name) = query.source {
        let found: Vec<_> = sources.iter().filter(|s| &s.name == name).collect();
        if found.is_empty() {
            return Err(LogError::UnknownSource(name.clone()));
        }
        found
    } else {
        sources.iter().collect()
    };

    let custom_regex = match query.pattern.as_deref() {
        Some(p) if !p.trim().is_empty() => {
            if p.len() > MAX_CALLER_PATTERN_LEN {
                return Err(LogError::PatternTooLong);
            }
            Some(
                RegexBuilder::new(p)
                    .size_limit(CALLER_REGEX_SIZE_LIMIT)
                    .dfa_size_limit(CALLER_REGEX_SIZE_LIMIT)
                    .build()?,
            )
        }
        _ => None,
    };

    let keyword_lower = query
        .keyword
        .as_deref()
        .map(|k| k.trim().to_ascii_lowercase())
        .filter(|k| !k.is_empty());

    let limit = query.max_lines.unwrap_or(100).clamp(1, MAX_QUERY_LINES);

    let mut matched: VecDeque<LogLine> = VecDeque::with_capacity(limit);
    let mut total_matched = 0usize;
    let mut skipped_sources = Vec::new();

    for src in selected {
        let Ok(tail_text) = (if src.is_journald() {
            read_journald_tail(src.unit.as_deref(), limit)
        } else {
            read_tail_utf8_lossy(&src.path, MAX_TAIL_BYTES)
        }) else {
            skipped_sources.push(src.name.clone());
            continue;
        };

        // Redact the full multi-line buffer BEFORE splitting or applying caller filters:
        // 1. Multi-line PEM private keys are caught and masked intact.
        // 2. Caller filters can never probe raw secrets as a boolean oracle.
        let redacted_buf = redact_text_cow(&tail_text);

        let error_regex = if query.errors_only {
            Regex::new(&src.error_regex).ok()
        } else {
            None
        };

        for line in redacted_buf.lines() {
            if let Some(ref err_re) = error_regex {
                if !err_re.is_match(line) {
                    continue;
                }
            }
            if let Some(ref re) = custom_regex {
                if !re.is_match(line) {
                    continue;
                }
            }
            if let Some(ref kw) = keyword_lower {
                if !line.to_ascii_lowercase().contains(kw) {
                    continue;
                }
            }
            total_matched += 1;
            if matched.len() == limit {
                matched.pop_front();
            }
            matched.push_back(LogLine {
                source: src.name.clone(),
                line: line.to_string(),
            });
        }
    }

    Ok(LogQueryResult {
        lines: matched.into_iter().collect(),
        skipped_sources,
        total_matched,
    })
}

/// Async wrapper that offloads `query_logs` onto Tokio's blocking pool so regex
/// compilation and disk I/O never stall async worker threads.
pub async fn query_logs_async(
    sources: Vec<LogSourceConfig>,
    query: LogQuery,
) -> Result<LogQueryResult, LogError> {
    match tokio::task::spawn_blocking(move || query_logs(&sources, &query)).await {
        Ok(res) => res,
        Err(_) => Ok(LogQueryResult {
            lines: Vec::new(),
            skipped_sources: Vec::new(),
            total_matched: 0,
        }),
    }
}

/// Stateful non-root log tailer that tracks byte offsets and file identity (inode on Unix)
/// to handle log rotation and truncation cleanly without following symlinks.
#[derive(Debug, Default)]
pub struct LogTracker {
    cursors: HashMap<String, FileCursor>,
    journal_cursors: HashMap<String, String>,
}

#[derive(Debug, Clone, Copy)]
struct FileCursor {
    inode: Option<u64>,
    offset: u64,
}

impl LogTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Initialize cursors at the current end of each readable regular log file (or journald
    /// cursor) so historical lines do not trigger false spikes on daemon startup.
    pub fn prime(&mut self, sources: &[LogSourceConfig]) {
        for src in sources {
            if src.is_journald() {
                if let Ok((_, Some(cursor))) = read_journald_delta(src.unit.as_deref(), None, 0) {
                    self.journal_cursors.insert(src.name.clone(), cursor);
                }
                continue;
            }
            if let Ok(file) = open_regular_log_file(&src.path) {
                if let Ok(meta) = file.metadata() {
                    self.cursors.insert(
                        src.name.clone(),
                        FileCursor {
                            inode: file_inode(&meta),
                            offset: meta.len(),
                        },
                    );
                }
            }
        }
    }

    /// Read newly appended lines across all configured log files and journald units,
    /// returning any batches that matched the source's `error_regex` (always redacted across
    /// full multi-line buffers before splitting).
    pub fn poll_errors(&mut self, sources: &[LogSourceConfig]) -> Vec<LogErrorBatch> {
        let mut batches = Vec::new();

        for src in sources {
            let Ok(re) = Regex::new(&src.error_regex) else {
                continue;
            };
            let chunk = if src.is_journald() {
                let prev_cursor = self.journal_cursors.get(&src.name).map(String::as_str);
                match read_journald_delta(src.unit.as_deref(), prev_cursor, 200) {
                    Ok((text, next_cursor)) => {
                        if let Some(c) = next_cursor {
                            self.journal_cursors.insert(src.name.clone(), c);
                        }
                        text
                    }
                    Err(_) => continue,
                }
            } else {
                let Ok(c) = self.read_delta(&src.name, &src.path) else {
                    continue;
                };
                c
            };
            if chunk.is_empty() {
                continue;
            }

            // Redact full multi-line delta first so PEM private keys cannot leak across lines.
            let redacted_chunk = redact_text_cow(&chunk);

            let mut match_count = 0usize;
            let mut samples = Vec::new();
            for line in redacted_chunk.lines() {
                if re.is_match(line) {
                    match_count += 1;
                    if samples.len() < MAX_ALERT_SAMPLES {
                        samples.push(line.to_string());
                    }
                }
            }

            if match_count > 0 {
                batches.push(LogErrorBatch {
                    source_name: src.name.clone(),
                    path: src.path.clone(),
                    match_count,
                    redacted_samples: samples,
                });
            }
        }

        batches
    }

    fn read_delta(&mut self, name: &str, path: &Path) -> io::Result<String> {
        let mut file = open_regular_log_file(path)?;
        let meta = file.metadata()?;
        let current_len = meta.len();
        let current_inode = file_inode(&meta);

        let start_offset = match self.cursors.get(name) {
            Some(cursor) => {
                // Reset to 0 if the file was rotated (inode changed) or truncated (len < offset).
                let rotated = current_inode.is_some() && cursor.inode != current_inode;
                let truncated = current_len < cursor.offset;
                if rotated || truncated {
                    0
                } else {
                    cursor.offset
                }
            }
            None => 0,
        };

        let read_start = if current_len.saturating_sub(start_offset) > MAX_DELTA_BYTES {
            current_len.saturating_sub(MAX_DELTA_BYTES)
        } else {
            start_offset
        };
        file.seek(SeekFrom::Start(read_start))?;

        let mut buf = Vec::new();
        file.take(MAX_DELTA_BYTES).read_to_end(&mut buf)?;
        let new_offset = read_start.saturating_add(buf.len() as u64);

        self.cursors.insert(
            name.to_string(),
            FileCursor {
                inode: current_inode,
                offset: new_offset,
            },
        );

        Ok(String::from_utf8_lossy(&buf).into_owned())
    }
}

fn read_journald_tail(unit: Option<&str>, limit: usize) -> io::Result<String> {
    let (text, _) = read_journald_delta(unit, None, limit.clamp(1, MAX_QUERY_LINES))?;
    Ok(text)
}

/// Poll `journalctl` non-interactively with an optional opaque cursor and return
/// `(log_lines_text, next_cursor)`. Zero shell interpolation and bounded line count.
fn read_journald_delta(
    unit: Option<&str>,
    after_cursor: Option<&str>,
    max_lines: usize,
) -> io::Result<(String, Option<String>)> {
    let mut cmd = std::process::Command::new("journalctl");
    cmd.arg("--no-pager")
        .arg("-o")
        .arg("short-iso")
        .arg("--show-cursor");
    if let Some(u) = unit.map(str::trim).filter(|u| !u.is_empty()) {
        cmd.arg("-u").arg(u);
    }
    if let Some(cur) = after_cursor.filter(|c| !c.is_empty()) {
        cmd.arg(format!("--after-cursor={cur}"));
        cmd.arg("-n").arg(max_lines.to_string());
    } else {
        cmd.arg("-n").arg(max_lines.to_string());
    }
    let output = cmd.output()?;
    if !output.status.success() {
        return Err(io::Error::other("journalctl exited with non-zero status"));
    }
    let raw = String::from_utf8_lossy(&output.stdout);
    let mut cursor: Option<String> = None;
    let mut body = String::with_capacity(raw.len());
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("-- cursor: ") {
            let trimmed = rest.trim();
            if !trimmed.is_empty() {
                cursor = Some(trimmed.to_string());
            }
            continue;
        }
        if line.starts_with("-- No entries --") {
            continue;
        }
        body.push_str(line);
        body.push('\n');
    }
    Ok((body, cursor))
}

fn read_tail_utf8_lossy(path: &Path, max_bytes: u64) -> io::Result<String> {
    let mut file = open_regular_log_file(path)?;
    let len = file.metadata()?.len();
    let start = len.saturating_sub(max_bytes);
    if start > 0 {
        file.seek(SeekFrom::Start(start))?;
    }
    let mut buf = Vec::new();
    file.take(max_bytes).read_to_end(&mut buf)?;

    let text = String::from_utf8_lossy(&buf).into_owned();
    // Drop a potentially split leading line when seeking into the middle of a large file.
    if start > 0 {
        if let Some((_, rest)) = text.split_once('\n') {
            return Ok(rest.to_string());
        }
    }
    Ok(text)
}

#[cfg(unix)]
fn file_inode(meta: &fs::Metadata) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    Some(meta.ino())
}

#[cfg(not(unix))]
fn file_inode(_meta: &fs::Metadata) -> Option<u64> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::TempDir;

    fn sample_source(path: PathBuf) -> LogSourceConfig {
        LogSourceConfig {
            name: "app".to_string(),
            path,
            unit: None,
            error_regex: r"(?i)(error|oom|5\d\d)".to_string(),
        }
    }

    #[test]
    fn query_logs_filters_after_redaction_preventing_secret_oracle_and_pem_leak() {
        let dir = TempDir::new().unwrap();
        let log_path = dir.path().join("app.log");
        fs::write(
            &log_path,
            concat!(
                "INFO startup ok\n",
                "ERROR failed request for alice@example.com with Authorization: Bearer secret_token_123456\n",
                "ERROR leaked key:\n",
                "-----BEGIN OPENSSH PRIVATE KEY-----\n",
                "SUPER_SECRET_PEM_BODY_LINE_1\n",
                "SUPER_SECRET_PEM_BODY_LINE_2\n",
                "-----END OPENSSH PRIVATE KEY-----\n",
                "WARN upstream returned 502 with api_key=abcde12345\n"
            ),
        )
        .unwrap();

        let sources = vec![sample_source(log_path)];

        // Searching for a raw secret value MUST return 0 matches (no boolean oracle!)
        let oracle_probe = query_logs(
            &sources,
            &LogQuery {
                source: Some("app".to_string()),
                keyword: Some("secret_token_123456".to_string()),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(oracle_probe.total_matched, 0);

        let pem_probe = query_logs(
            &sources,
            &LogQuery {
                source: Some("app".to_string()),
                keyword: Some("SUPER_SECRET_PEM_BODY".to_string()),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(pem_probe.total_matched, 0);

        let res = query_logs(
            &sources,
            &LogQuery {
                source: Some("app".to_string()),
                errors_only: true,
                ..Default::default()
            },
        )
        .unwrap();

        let joined: String = res
            .lines
            .iter()
            .map(|l| l.line.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(!joined.contains("alice@example.com"));
        assert!(!joined.contains("secret_token_123456"));
        assert!(!joined.contains("abcde12345"));
        assert!(!joined.contains("SUPER_SECRET_PEM_BODY"));
        assert!(joined.contains("[REDACTED_EMAIL]"));
        assert!(joined.contains("[REDACTED_TOKEN]"));

        // Unknown source must be rejected (allowlist enforcement)
        let err = query_logs(
            &sources,
            &LogQuery {
                source: Some("etc-shadow".to_string()),
                ..Default::default()
            },
        )
        .unwrap_err();
        assert!(matches!(err, LogError::UnknownSource(_)));

        // Overlong caller regex must be rejected
        let long_err = query_logs(
            &sources,
            &LogQuery {
                source: Some("app".to_string()),
                pattern: Some("a".repeat(MAX_CALLER_PATTERN_LEN + 1)),
                ..Default::default()
            },
        )
        .unwrap_err();
        assert!(matches!(long_err, LogError::PatternTooLong));
    }

    #[cfg(unix)]
    #[test]
    fn refuses_to_follow_symlinks_in_log_paths() {
        use std::os::unix::fs::symlink;

        let dir = TempDir::new().unwrap();
        let target = dir.path().join("sensitive.txt");
        fs::write(&target, "ERROR top secret file contents\n").unwrap();

        let link_path = dir.path().join("app.log");
        symlink(&target, &link_path).unwrap();

        let sources = vec![sample_source(link_path)];
        let res = query_logs(&sources, &LogQuery::default()).unwrap();
        assert!(res.lines.is_empty());
        assert_eq!(res.skipped_sources, vec!["app".to_string()]);
    }

    #[test]
    fn log_tracker_handles_append_truncation_rotation_and_multiline_pem() {
        let dir = TempDir::new().unwrap();
        let log_path = dir.path().join("service.log");
        fs::write(&log_path, "ERROR old line before startup\n").unwrap();

        let sources = vec![sample_source(log_path.clone())];
        let mut tracker = LogTracker::new();
        tracker.prime(&sources);

        // No new lines yet
        assert!(tracker.poll_errors(&sources).is_empty());

        // Append a new error with a secret and a multi-line PEM block
        let mut f = fs::OpenOptions::new().append(true).open(&log_path).unwrap();
        writeln!(
            f,
            "ERROR database failed password=MySecretPass99\n-----BEGIN PRIVATE KEY-----\nERROR_INSIDE_KEY_BODY\n-----END PRIVATE KEY-----"
        )
        .unwrap();
        drop(f);

        let batches = tracker.poll_errors(&sources);
        assert_eq!(batches.len(), 1);
        assert_eq!(batches[0].match_count, 1);
        assert!(!batches[0].redacted_samples[0].contains("MySecretPass99"));
        assert!(!batches[0]
            .redacted_samples
            .iter()
            .any(|s| s.contains("ERROR_INSIDE_KEY_BODY")));

        // Simulate log rotation (rename old file and create a new file at the same path)
        let rotated_path = dir.path().join("service.log.1");
        fs::rename(&log_path, &rotated_path).unwrap();
        fs::write(&log_path, "CRITICAL OOM killer invoked\n").unwrap();

        let after_rotate = tracker.poll_errors(&sources);
        assert_eq!(after_rotate.len(), 1);
        assert_eq!(after_rotate[0].match_count, 1);
        assert!(after_rotate[0].redacted_samples[0].contains("OOM"));

        // Simulate copytruncate (file shrunk below previous offset)
        fs::write(&log_path, "500 err\n").unwrap();
        let after_truncate = tracker.poll_errors(&sources);
        assert_eq!(after_truncate.len(), 1);
        assert_eq!(after_truncate[0].match_count, 1);
    }
}
