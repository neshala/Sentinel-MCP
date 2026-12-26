use std::borrow::Cow;
use std::sync::OnceLock;

use regex::{Regex, RegexSet};

struct RedactionPipeline {
    prefilter: RegexSet,
    rules: Vec<RedactionRule>,
}

struct RedactionRule {
    regex: Regex,
    replacement: &'static str,
}

const RULE_SPECS: &[(&str, &str)] = &[
    // Complete PEM private key blocks (multiline)
    (
        r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
        "[REDACTED_PRIVATE_KEY]",
    ),
    // Truncated PEM private key headers/bodies at buffer end (missing END footer)
    (
        r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*",
        "[REDACTED_PRIVATE_KEY]",
    ),
    // Credentials inside URLs (e.g., postgres://user:pass@host)
    (
        r"(?i)\b(postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|amqp|https?)://([^/\s:@]*):([^@\s/]+)@",
        "$1://$2:[REDACTED]@",
    ),
    // Authorization headers: Bearer / Basic tokens
    (
        r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._\-+/=]{8,}",
        "$1 [REDACTED_TOKEN]",
    ),
    // JWTs (header.payload.signature)
    (
        r"\beyJ[A-Za-z0-9_\-]{6,}\.eyJ[A-Za-z0-9_\-]{6,}\.[A-Za-z0-9_\-]{6,}\b",
        "[REDACTED_JWT]",
    ),
    // AWS Access Key IDs
    (r"\b(AKIA|ASIA)[0-9A-Z]{16}\b", "[REDACTED_AWS_KEY]"),
    // GitHub tokens (classic and fine-grained)
    (
        r"\b(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b",
        "[REDACTED_GITHUB_TOKEN]",
    ),
    // OpenAI / Anthropic / Stripe-style sk- keys
    (
        r"\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_\-]{16,}\b",
        "[REDACTED_API_KEY]",
    ),
    // Slack tokens
    (
        r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b",
        "[REDACTED_SLACK_TOKEN]",
    ),
    // Google API keys
    (r"\bAIza[0-9A-Za-z\-_]{35}\b", "[REDACTED_GOOGLE_KEY]"),
    // Telegram bot tokens (<8-10 digits>:<30+ chars>)
    (
        r"\b\d{8,10}:[A-Za-z0-9_\-]{30,}\b",
        "[REDACTED_TELEGRAM_TOKEN]",
    ),
    // Key/value secrets in logs, JSON, or query strings
    (
        r#"(?i)((?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|x-api-key)["']?\s*[:=]\s*["']?)([^\s"',;}\]]{4,})"#,
        "${1}[REDACTED]",
    ),
    // Email addresses (PII)
    (
        r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b",
        "[REDACTED_EMAIL]",
    ),
];

fn pipeline() -> &'static RedactionPipeline {
    static PIPELINE: OnceLock<RedactionPipeline> = OnceLock::new();
    PIPELINE.get_or_init(|| {
        let patterns: Vec<&str> = RULE_SPECS.iter().map(|(p, _)| *p).collect();
        let prefilter = RegexSet::new(&patterns).expect("valid redaction RegexSet");
        let rules = RULE_SPECS
            .iter()
            .map(|(pat, rep)| RedactionRule {
                regex: Regex::new(pat).expect("valid redaction regex"),
                replacement: rep,
            })
            .collect();
        RedactionPipeline { prefilter, rules }
    })
}

/// Fast zero-allocation-when-clean redaction pipeline returning `Cow::Borrowed`
/// when no sensitive pattern matches anywhere in `input`.
///
/// Only runs the individual replacement regexes whose index matched in the
/// pre-filtering `RegexSet`.
pub fn redact_text_cow(input: &str) -> Cow<'_, str> {
    let pipe = pipeline();
    let matches = pipe.prefilter.matches(input);
    if !matches.matched_any() {
        return Cow::Borrowed(input);
    }

    let mut current: Cow<'_, str> = Cow::Borrowed(input);
    for idx in matches.iter() {
        let rule = &pipe.rules[idx];
        match rule.regex.replace_all(&current, rule.replacement) {
            Cow::Borrowed(_) => {}
            Cow::Owned(owned) => current = Cow::Owned(owned),
        }
    }
    current
}

/// Pass text (single-line or multi-line buffer) through the mandatory secret and PII
/// redaction pipeline.
pub fn redact_text(input: &str) -> String {
    redact_text_cow(input).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_bearer_tokens_api_keys_passwords_and_emails() {
        let sample = concat!(
            "2026-12-26 ERROR auth failed Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTYifQ.sig123456 ",
            "user=alice.smith@example.com api_key=supersecretkey99 password=\"hunter2\" ",
            "ghp_1234567890abcdefghij1234567890abcd sk-proj-abcdefghijklmnop123456 ",
            "db=postgres://admin:TopSecret123@10.0.0.5:5432/prod"
        );

        let redacted = redact_text(sample);
        assert!(!redacted.contains("eyJhbGci"));
        assert!(!redacted.contains("alice.smith@example.com"));
        assert!(!redacted.contains("supersecretkey99"));
        assert!(!redacted.contains("hunter2"));
        assert!(!redacted.contains("ghp_1234567890"));
        assert!(!redacted.contains("sk-proj-abcdef"));
        assert!(!redacted.contains("TopSecret123"));

        assert!(redacted.contains("[REDACTED_TOKEN]"));
        assert!(redacted.contains("[REDACTED_EMAIL]"));
        assert!(redacted.contains("[REDACTED]"));
        assert!(redacted.contains("[REDACTED_GITHUB_TOKEN]"));
        assert!(redacted.contains("[REDACTED_API_KEY]"));
        assert!(redacted.contains("postgres://admin:[REDACTED]@10.0.0.5:5432/prod"));
    }

    #[test]
    fn redacts_complete_and_truncated_pem_private_keys_and_telegram_tokens() {
        let pem = "leak:\n-----BEGIN OPENSSH PRIVATE KEY-----\nabc123\ndef456\n-----END OPENSSH PRIVATE KEY-----\nbot=123456789:ABCdefGHIjklMNOpqrsTUVwxyz123456789";
        let redacted = redact_text(pem);
        assert!(!redacted.contains("abc123"));
        assert!(!redacted.contains("ABCdefGHI"));
        assert!(redacted.contains("[REDACTED_PRIVATE_KEY]"));
        assert!(redacted.contains("[REDACTED_TELEGRAM_TOKEN]"));

        // Truncated PEM key without END footer must still be fully masked
        let truncated = "oops:\n-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAsecretbodyline1\nsecretbodyline2";
        let redacted_trunc = redact_text(truncated);
        assert!(!redacted_trunc.contains("secretbodyline1"));
        assert!(!redacted_trunc.contains("secretbodyline2"));
        assert!(redacted_trunc.contains("[REDACTED_PRIVATE_KEY]"));
    }

    #[test]
    fn returns_borrowed_cow_without_allocation_for_clean_lines() {
        let line =
            "2026-12-26T14:00:00Z INFO upstream 127.0.0.1:8080 returned 502 Bad Gateway in 143ms";
        let res = redact_text_cow(line);
        assert!(matches!(res, Cow::Borrowed(_)));
        assert_eq!(res.as_ref(), line);
    }
}
