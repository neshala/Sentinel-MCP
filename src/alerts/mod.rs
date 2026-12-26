pub mod channels;
pub mod rules;

use chrono::Utc;
use reqwest::Client;
use tracing::{info, warn};

use crate::config::Config;
use crate::logs::LogErrorBatch;
use crate::models::{
    AlertRecord, CveFinding, DatabaseCheckResult, EndpointCheckResult, EolCheckResult,
    SystemSnapshot,
};
use crate::storage::Storage;

use self::rules::{PendingAlert, RuleEvaluator};

/// Evaluates alert rules, enforces SQLite cooldowns/deduplication, and dispatches
/// notifications asynchronously without blocking the collector loop.
pub struct AlertEngine {
    config: Config,
    storage: Storage,
    client: Client,
    evaluator: RuleEvaluator,
}

impl AlertEngine {
    pub fn new(config: Config, storage: Storage) -> Result<Self, reqwest::Error> {
        let client = Client::builder()
            .user_agent(concat!("sentinel-monitor/", env!("CARGO_PKG_VERSION")))
            .build()?;
        Ok(Self {
            config,
            storage,
            client,
            evaluator: RuleEvaluator::new(),
        })
    }

    /// Evaluate a newly collected snapshot, endpoint checks, database checks, and log error batches,
    /// dispatching any non-cooled-down alerts asynchronously.
    pub fn process_collection(
        &mut self,
        snapshot: &SystemSnapshot,
        endpoints: &[EndpointCheckResult],
        databases: &[DatabaseCheckResult],
        log_batches: &[LogErrorBatch],
    ) {
        let mut pending = self
            .evaluator
            .evaluate_metrics(snapshot, &self.config.thresholds);
        pending.extend(RuleEvaluator::evaluate_endpoints(
            &snapshot.hostname,
            snapshot.recorded_at,
            &self.config.endpoints,
            endpoints,
        ));
        pending.extend(self.evaluator.evaluate_databases(
            &snapshot.hostname,
            snapshot.recorded_at,
            &self.config.databases,
            databases,
        ));
        pending.extend(RuleEvaluator::evaluate_logs(
            &snapshot.hostname,
            snapshot.recorded_at,
            log_batches,
        ));

        self.dispatch_all(pending);
    }

    /// Evaluate newly discovered CVE findings and EOL/outdated software results.
    pub fn process_security_results(
        &self,
        hostname: &str,
        new_findings: &[CveFinding],
        eol_results: &[EolCheckResult],
    ) {
        let now = Utc::now().timestamp();
        let mut pending = RuleEvaluator::evaluate_new_cves(hostname, now, new_findings);
        pending.extend(RuleEvaluator::evaluate_eol_results(
            hostname,
            now,
            eol_results,
        ));
        self.dispatch_all(pending);
    }

    /// Dispatch a list of evaluated alerts across enabled channels respecting
    /// per-channel severity filters and SQLite cooldown windows.
    pub fn dispatch_all(&self, alerts: Vec<PendingAlert>) {
        if alerts.is_empty() {
            return;
        }
        let now = Utc::now().timestamp();

        for alert in alerts {
            // 1. Optional Telegram channel
            if let Some(ref tg) = self.config.alerts.telegram {
                if tg.enabled {
                    let channel_name = "telegram".to_string();
                    let cooldown_secs = (tg.cooldown_minutes as i64).saturating_mul(60);
                    if self.claim_cooldown(&alert.rule_key, &channel_name, now, cooldown_secs) {
                        let client = self.client.clone();
                        let tg_cfg = tg.clone();
                        let storage = self.storage.clone();
                        let pending = alert.clone();

                        tokio::spawn(async move {
                            let res =
                                channels::send_telegram(&client, &tg_cfg, &pending.payload).await;
                            let delivered = res.is_ok();
                            if let Err(err) = res {
                                warn!(channel = "telegram", rule = %pending.rule_key, error = %err, "alert delivery failed");
                            } else {
                                info!(channel = "telegram", rule = %pending.rule_key, "alert delivered");
                            }
                            record_history(&storage, &pending, &channel_name, now, delivered);
                        });
                    }
                }
            }

            // 2. Zero or more named Webhook channels
            for wh in &self.config.alerts.webhooks {
                if !wh.enabled {
                    continue;
                }
                if alert.payload.severity < wh.min_severity {
                    continue;
                }
                let channel_name = format!("webhook:{}", wh.name);
                let cooldown_secs = (wh.cooldown_minutes as i64).saturating_mul(60);
                if self.claim_cooldown(&alert.rule_key, &channel_name, now, cooldown_secs) {
                    let client = self.client.clone();
                    let wh_cfg = wh.clone();
                    let storage = self.storage.clone();
                    let pending = alert.clone();

                    tokio::spawn(async move {
                        let res = channels::send_webhook(&client, &wh_cfg, &pending.payload).await;
                        let delivered = res.is_ok();
                        if let Err(err) = res {
                            warn!(channel = %channel_name, rule = %pending.rule_key, error = %err, "webhook alert delivery failed");
                        } else {
                            info!(channel = %channel_name, rule = %pending.rule_key, "webhook alert delivered");
                        }
                        record_history(&storage, &pending, &channel_name, now, delivered);
                    });
                }
            }

            // If no channels are enabled at all, still record local alert history (deduped with 15m cooldown)
            // so `get_recent_alerts` MCP tool remains informative.
            let any_channel_enabled = self
                .config
                .alerts
                .telegram
                .as_ref()
                .map(|t| t.enabled)
                .unwrap_or(false)
                || self.config.alerts.webhooks.iter().any(|w| w.enabled);

            if !any_channel_enabled && self.claim_cooldown(&alert.rule_key, "local", now, 15 * 60) {
                record_history(&self.storage, &alert, "local", now, true);
            }
        }
    }

    fn claim_cooldown(
        &self,
        rule_key: &str,
        channel: &str,
        now_secs: i64,
        cooldown_secs: i64,
    ) -> bool {
        match self
            .storage
            .is_in_cooldown(rule_key, channel, now_secs, cooldown_secs)
        {
            Ok(true) => false,
            Ok(false) => {
                if let Err(err) = self.storage.record_cooldown(rule_key, channel, now_secs) {
                    warn!(error = %err, "failed to record alert cooldown");
                }
                true
            }
            Err(err) => {
                warn!(error = %err, "failed to check alert cooldown");
                true
            }
        }
    }
}

fn record_history(
    storage: &Storage,
    pending: &PendingAlert,
    channel: &str,
    recorded_at: i64,
    delivered: bool,
) {
    let record = AlertRecord {
        event_id: pending.payload.event_id.clone(),
        recorded_at,
        rule_key: pending.rule_key.clone(),
        channel: channel.to_string(),
        category: pending.payload.category.as_str().to_string(),
        severity: format!("{:?}", pending.payload.severity).to_ascii_lowercase(),
        title: pending.payload.title.clone(),
        summary: pending.payload.summary.clone(),
        details: pending.payload.details.clone(),
        delivered,
    };
    if let Err(err) = storage.insert_alert_history(&record) {
        warn!(error = %err, "failed to persist alert history");
    }
}
