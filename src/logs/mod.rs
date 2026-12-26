pub mod redact;

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use regex::Regex;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::config::LogSourceConfig;

pub use self::redact::redact_text;

const MAX_TAIL_BYTES: u64 = 256 * 1024;
const MAX_DELTA_BYTES: u64 = 512 * 1024;
const MAX_QUERY_LINES: usize = 500;
const MAX_ALERT_SAMPLES: usize = 5;

#[derive(Debug, Error)]
pub enum LogError {
    #[error("unknown log source '{0}' (must match an entry in [[logs]] in config.toml)")]
    UnknownSource(String),

    #[error("invalid regex pattern: {0}")]
    InvalidRegex(#[from] regex::Error),
}

/// Parameters for querying configured log sources (used by MCP `query_logs`).
#[derive(Debug, Clone, Default)]
pub struct LogQuery {
    /// Optional configured log source name (`[[logs]].name`). When omitted, queries all configured logs.
    pub source: Option<String>,
    /// Optional regex filter applied to log lines.
    pub pattern: Option<String>,
    /// Optional case-insensitive substring filter.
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

/// Query recent lines strictly from allowlisted `[[logs]]` paths in `config.toml`.
///
/// Every returned line passes through [`redact_text`]. Unreadable or missing files
/// are reported in `skipped_sources` without failing the entire query.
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
        Some(p) if !p.trim().is_empty() => Some(Regex::new(p)?),
        _ => None,
    };
    let keyword_lower = query
        .keyword
        .as_deref()
        .map(|k| k.trim().to_ascii_lowercase())
        .filter(|k| !k.is_empty());

    let limit = query.max_lines.unwrap_or(100).clamp(1, MAX_QUERY_LINES);

    let mut matched = Vec::new();
    let mut skipped_sources = Vec::new();

    for src in selected {
        let Ok(tail_text) = read_tail_utf8_lossy(&src.path, MAX_TAIL_BYTES) else {
            skipped_sources.push(src.name.clone());
            continue;
        };

        let error_regex = if query.errors_only {
            Regex::new(&src.error_regex).ok()
        } else {
            None
        };

        for raw_line in tail_text.lines() {
            if let Some(ref err_re) = error_regex {
                if !err_re.is_match(raw_line) {
                    continue;
                }
            }
            if let Some(ref re) = custom_regex {
                if !re.is_match(raw_line) {
                    continue;
                }
            }
            if let Some(ref kw) = keyword_lower {
                if !raw_line.to_ascii_lowercase().contains(kw) {
                    continue;
                }
            }
            matched.push(LogLine {
                source: src.name.clone(),
                line: redact_text(raw_line),
            });
        }
    }

    let total_matched = matched.len();
    // Keep the most recent `limit` matching lines.
    if matched.len() > limit {
        matched = matched.split_off(matched.len() - limit);
    }

    Ok(LogQueryResult {
        lines: matched,
        skipped_sources,
        total_matched,
    })
}

/// Stateful non-root log tailer that tracks byte offsets and file identity (inode on Unix)
/// to handle log rotation and truncation cleanly.
#[derive(Debug, Default)]
pub struct LogTracker {
    cursors: HashMap<String, FileCursor>,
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

    /// Initialize cursors at the current end of each readable log file so historical
    /// lines do not trigger false spikes on daemon startup.
    pub fn prime(&mut self, sources: &[LogSourceConfig]) {
        for src in sources {
            if let Ok(meta) = fs::metadata(&src.path) {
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

    /// Read newly appended lines across all configured log files, returning any
    /// batches that matched the source's `error_regex` (always redacted).
    pub fn poll_errors(&mut self, sources: &[LogSourceConfig]) -> Vec<LogErrorBatch> {
        let mut batches = Vec::new();

        for src in sources {
            let Ok(re) = Regex::new(&src.error_regex) else {
                continue;
            };
            let Ok(chunk) = self.read_delta(&src.name, &src.path) else {
                continue;
            };
            if chunk.is_empty() {
                continue;
            }

            let mut match_count = 0usize;
            let mut samples = Vec::new();
            for line in chunk.lines() {
                if re.is_match(line) {
                    match_count += 1;
                    if samples.len() < MAX_ALERT_SAMPLES {
                        samples.push(redact_text(line));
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

    fn read_delta(&mut self, name: &str, path: &Path) -> std::io::Result<String> {
        let meta = fs::metadata(path)?;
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

        let mut file = File::open(path)?;
        let read_start = if current_len.saturating_sub(start_offset) > MAX_DELTA_BYTES {
            current_len.saturating_sub(MAX_DELTA_BYTES)
        } else {
            start_offset
        };
        file.seek(SeekFrom::Start(read_start))?;

        let mut buf = Vec::new();
        file.read_to_end(&mut buf)?;

        self.cursors.insert(
            name.to_string(),
            FileCursor {
                inode: current_inode,
                offset: current_len,
            },
        );

        Ok(String::from_utf8_lossy(&buf).into_owned())
    }
}

fn read_tail_utf8_lossy(path: &Path, max_bytes: u64) -> std::io::Result<String> {
    let mut file = File::open(path)?;
    let len = file.metadata()?.len();
    let start = len.saturating_sub(max_bytes);
    if start > 0 {
        file.seek(SeekFrom::Start(start))?;
    }
    let mut buf = Vec::new();
    file.read_to_end(&mut buf)?;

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
            error_regex: r"(?i)(error|oom|5\d\d)".to_string(),
        }
    }

    #[test]
    fn query_logs_filters_and_redacts_secrets_and_rejects_unknown_sources() {
        let dir = TempDir::new().unwrap();
        let log_path = dir.path().join("app.log");
        fs::write(
            &log_path,
            concat!(
                "INFO startup ok\n",
                "ERROR failed request for alice@example.com with Authorization: Bearer secret_token_123456\n",
                "WARN upstream returned 502 with api_key=abcde12345\n"
            ),
        )
        .unwrap();

        let sources = vec![sample_source(log_path)];

        let res = query_logs(
            &sources,
            &LogQuery {
                source: Some("app".to_string()),
                errors_only: true,
                ..Default::default()
            },
        )
        .unwrap();

        assert_eq!(res.total_matched, 2);
        assert_eq!(res.lines.len(), 2);
        assert!(!res.lines[0].line.contains("alice@example.com"));
        assert!(!res.lines[0].line.contains("secret_token_123456"));
        assert!(!res.lines[1].line.contains("abcde12345"));
        assert!(res.lines[0].line.contains("[REDACTED_EMAIL]"));
        assert!(res.lines[0].line.contains("[REDACTED_TOKEN]"));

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
    }

    #[test]
    fn log_tracker_handles_append_truncation_and_rotation() {
        let dir = TempDir::new().unwrap();
        let log_path = dir.path().join("service.log");
        fs::write(&log_path, "ERROR old line before startup\n").unwrap();

        let sources = vec![sample_source(log_path.clone())];
        let mut tracker = LogTracker::new();
        tracker.prime(&sources);

        // No new lines yet
        assert!(tracker.poll_errors(&sources).is_empty());

        // Append a new error with a secret
        let mut f = fs::OpenOptions::new().append(true).open(&log_path).unwrap();
        writeln!(f, "ERROR database failed password=MySecretPass99").unwrap();
        drop(f);

        let batches = tracker.poll_errors(&sources);
        assert_eq!(batches.len(), 1);
        assert_eq!(batches[0].match_count, 1);
        assert!(!batches[0].redacted_samples[0].contains("MySecretPass99"));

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
