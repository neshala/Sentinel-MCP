use std::sync::OnceLock;

use regex::Regex;

struct RedactionRule {
    regex: Regex,
    replacement: &'static str,
}

fn rules() -> &'static [RedactionRule] {
    static RULES: OnceLock<Vec<RedactionRule>> = OnceLock::new();
    RULES.get_or_init(|| {
        vec![
            // PEM private key blocks (multiline)
            RedactionRule {
                regex: Regex::new(
                    r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
                )
                .expect("valid PEM regex"),
                replacement: "[REDACTED_PRIVATE_KEY]",
            },
            // Credentials inside URLs (e.g., postgres://user:pass@host)
            RedactionRule {
                regex: Regex::new(
                    r"(?i)\b(postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|amqp|https?)://([^/\s:@]*):([^@\s/]+)@",
                )
                .expect("valid URL creds regex"),
                replacement: "$1://$2:[REDACTED]@",
            },
            // Authorization headers: Bearer / Basic tokens
            RedactionRule {
                regex: Regex::new(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._\-+/=]{8,}")
                    .expect("valid auth header regex"),
                replacement: "$1 [REDACTED_TOKEN]",
            },
            // JWTs (header.payload.signature)
            RedactionRule {
                regex: Regex::new(
                    r"\beyJ[A-Za-z0-9_\-]{6,}\.eyJ[A-Za-z0-9_\-]{6,}\.[A-Za-z0-9_\-]{6,}\b",
                )
                .expect("valid JWT regex"),
                replacement: "[REDACTED_JWT]",
            },
            // AWS Access Key IDs
            RedactionRule {
                regex: Regex::new(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b").expect("valid AWS key regex"),
                replacement: "[REDACTED_AWS_KEY]",
            },
            // GitHub tokens (classic and fine-grained)
            RedactionRule {
                regex: Regex::new(r"\b(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")
                    .expect("valid GitHub token regex"),
                replacement: "[REDACTED_GITHUB_TOKEN]",
            },
            // OpenAI / Anthropic / Stripe-style sk- keys
            RedactionRule {
                regex: Regex::new(r"\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_\-]{16,}\b")
                    .expect("valid sk- key regex"),
                replacement: "[REDACTED_API_KEY]",
            },
            // Slack tokens
            RedactionRule {
                regex: Regex::new(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b")
                    .expect("valid Slack token regex"),
                replacement: "[REDACTED_SLACK_TOKEN]",
            },
            // Google API keys
            RedactionRule {
                regex: Regex::new(r"\bAIza[0-9A-Za-z\-_]{35}\b").expect("valid Google key regex"),
                replacement: "[REDACTED_GOOGLE_KEY]",
            },
            // Telegram bot tokens (<8-10 digits>:<35 chars>)
            RedactionRule {
                regex: Regex::new(r"\b\d{8,10}:[A-Za-z0-9_\-]{30,}\b")
                    .expect("valid Telegram token regex"),
                replacement: "[REDACTED_TELEGRAM_TOKEN]",
            },
            // Key/value secrets in logs, JSON, or query strings
            RedactionRule {
                regex: Regex::new(
                    r#"(?i)((?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|x-api-key)["']?\s*[:=]\s*["']?)([^\s"',;}\]]{4,})"#,
                )
                .expect("valid kv secret regex"),
                replacement: "${1}[REDACTED]",
            },
            // Email addresses (PII)
            RedactionRule {
                regex: Regex::new(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
                    .expect("valid email regex"),
                replacement: "[REDACTED_EMAIL]",
            },
        ]
    })
}

/// Pass text through the mandatory secret and PII redaction pipeline.
pub fn redact_text(input: &str) -> String {
    let mut output = input.to_string();
    for rule in rules() {
        output = rule
            .regex
            .replace_all(&output, rule.replacement)
            .into_owned();
    }
    output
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
    fn redacts_pem_private_keys_and_telegram_tokens() {
        let pem = "leak:\n-----BEGIN OPENSSH PRIVATE KEY-----\nabc123\ndef456\n-----END OPENSSH PRIVATE KEY-----\nbot=123456789:ABCdefGHIjklMNOpqrsTUVwxyz123456789";
        let redacted = redact_text(pem);
        assert!(!redacted.contains("abc123"));
        assert!(!redacted.contains("ABCdefGHI"));
        assert!(redacted.contains("[REDACTED_PRIVATE_KEY]"));
        assert!(redacted.contains("[REDACTED_TELEGRAM_TOKEN]"));
    }

    #[test]
    fn preserves_non_sensitive_log_messages() {
        let line =
            "2026-12-26T14:00:00Z INFO upstream 127.0.0.1:8080 returned 502 Bad Gateway in 143ms";
        assert_eq!(redact_text(line), line);
    }
}
