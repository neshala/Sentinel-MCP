pub mod channels;
pub mod rules;

use std::sync::Mutex;

use chrono::Utc;
use reqwest::Client;
use tracing::{info, warn};

use crate::config::{Config, WebhookAlertConfig};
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
    evaluator: Mutex<RuleEvaluator>,
}

enum PlannedDelivery {
    Telegram(PendingAlert),
    Webhook {
        alert: PendingAlert,
        config: WebhookAlertConfig,
        channel_name: String,
    },
    Local(PendingAlert),
}

impl AlertEngine {
    pub fn new(config: Config, storage: Storage) -> Result<Self, reqwest::Error> {
        let client = Client::builder()
            .user_agent(concat!("sentinel-monitor/", env!("CARGO_PKG_VERSION")))
            // Never follow redirects on outbound alert webhooks/Telegram calls (SSRF & header leak protection).
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        Ok(Self {
            config,
            storage,
            client,
            evaluator: Mutex::new(RuleEvaluator::new()),
        })
    }

    /// Evaluate a newly collected snapshot, endpoint checks, database checks, and log error batches,
    /// dispatching any non-cooled-down alerts asynchronously.
    pub fn process_collection(
        &self,
        snapshot: &SystemSnapshot,
        endpoints: &[EndpointCheckResult],
        databases: &[DatabaseCheckResult],
        log_batches: &[LogErrorBatch],
    ) {
        let pending = {
            let mut evaluator = self.evaluator.lock().expect("alert evaluator poisoned");
            let mut list = evaluator.evaluate_metrics(snapshot, &self.config.thresholds);
            list.extend(RuleEvaluator::evaluate_endpoints(
                &snapshot.hostname,
                snapshot.recorded_at,
                &self.config.endpoints,
                endpoints,
            ));
            list.extend(evaluator.evaluate_databases(
                &snapshot.hostname,
                snapshot.recorded_at,
                &self.config.databases,
                databases,
            ));
            list.extend(RuleEvaluator::evaluate_logs(
                &snapshot.hostname,
                snapshot.recorded_at,
                log_batches,
            ));
            list
        };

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
    ///
    /// All cooldown claims and fallback local history inserts are batched into
    /// single SQLite transactions off the Tokio async worker pool.
    pub fn dispatch_all(&self, alerts: Vec<PendingAlert>) {
        if alerts.is_empty() {
            return;
        }
        let now = Utc::now().timestamp();

        let any_channel_enabled = self
            .config
            .alerts
            .telegram
            .as_ref()
            .map(|t| t.enabled)
            .unwrap_or(false)
            || self.config.alerts.webhooks.iter().any(|w| w.enabled);

        let mut planned: Vec<PlannedDelivery> = Vec::new();
        let mut cooldown_requests: Vec<(String, String, i64)> = Vec::new();

        for alert in alerts {
            if let Some(ref tg) = self.config.alerts.telegram {
                if tg.enabled {
                    let cooldown_secs = (tg.cooldown_minutes as i64).saturating_mul(60);
                    cooldown_requests.push((
                        alert.rule_key.clone(),
                        "telegram".to_string(),
                        cooldown_secs,
                    ));
                    planned.push(PlannedDelivery::Telegram(alert.clone()));
                }
            }

            for wh in &self.config.alerts.webhooks {
                if !wh.enabled || alert.payload.severity < wh.min_severity {
                    continue;
                }
                let channel_name = format!("webhook:{}", wh.name);
                let cooldown_secs = (wh.cooldown_minutes as i64).saturating_mul(60);
                cooldown_requests.push((
                    alert.rule_key.clone(),
                    channel_name.clone(),
                    cooldown_secs,
                ));
                planned.push(PlannedDelivery::Webhook {
                    alert: alert.clone(),
                    config: wh.clone(),
                    channel_name,
                });
            }

            if !any_channel_enabled {
                cooldown_requests.push((alert.rule_key.clone(), "local".to_string(), 15 * 60));
                planned.push(PlannedDelivery::Local(alert));
            }
        }

        if planned.is_empty() {
            return;
        }

        let storage = self.storage.clone();
        let client = self.client.clone();
        let telegram_cfg = self.config.alerts.telegram.clone();

        tokio::spawn(async move {
            let storage_for_claim = storage.clone();
            let claimed = tokio::task::spawn_blocking(move || {
                storage_for_claim.claim_cooldowns_batch(&cooldown_requests, now)
            })
            .await;

            let mask = match claimed {
                Ok(Ok(flags)) => flags,
                Ok(Err(err)) => {
                    warn!(error = %err, "failed to check alert cooldown batch");
                    vec![true; planned.len()]
                }
                Err(err) => {
                    warn!(error = %err, "alert cooldown batch task failed");
                    vec![true; planned.len()]
                }
            };

            let mut local_records: Vec<AlertRecord> = Vec::new();

            for (item, should_send) in planned.into_iter().zip(mask) {
                if !should_send {
                    continue;
                }
                match item {
                    PlannedDelivery::Telegram(pending) => {
                        if let Some(ref tg_cfg) = telegram_cfg {
                            let client = client.clone();
                            let tg_cfg = tg_cfg.clone();
                            let storage = storage.clone();
                            tokio::spawn(async move {
                                let res =
                                    channels::send_telegram(&client, &tg_cfg, &pending.payload)
                                        .await;
                                let delivered = res.is_ok();
                                if let Err(err) = res {
                                    warn!(channel = "telegram", rule = %pending.rule_key, error = %err, "alert delivery failed");
                                } else {
                                    info!(channel = "telegram", rule = %pending.rule_key, "alert delivered");
                                }
                                let record = build_record(&pending, "telegram", now, delivered);
                                let _ = tokio::task::spawn_blocking(move || {
                                    if let Err(err) = storage.insert_alert_history(&record) {
                                        warn!(error = %err, "failed to persist alert history");
                                    }
                                })
                                .await;
                            });
                        }
                    }
                    PlannedDelivery::Webhook {
                        alert: pending,
                        config: wh_cfg,
                        channel_name,
                    } => {
                        let client = client.clone();
                        let storage = storage.clone();
                        tokio::spawn(async move {
                            let res =
                                channels::send_webhook(&client, &wh_cfg, &pending.payload).await;
                            let delivered = res.is_ok();
                            if let Err(err) = res {
                                warn!(channel = %channel_name, rule = %pending.rule_key, error = %err, "webhook alert delivery failed");
                            } else {
                                info!(channel = %channel_name, rule = %pending.rule_key, "webhook alert delivered");
                            }
                            let record = build_record(&pending, &channel_name, now, delivered);
                            let _ = tokio::task::spawn_blocking(move || {
                                if let Err(err) = storage.insert_alert_history(&record) {
                                    warn!(error = %err, "failed to persist alert history");
                                }
                            })
                            .await;
                        });
                    }
                    PlannedDelivery::Local(pending) => {
                        local_records.push(build_record(&pending, "local", now, true));
                    }
                }
            }

            if !local_records.is_empty() {
                let _ = tokio::task::spawn_blocking(move || {
                    if let Err(err) = storage.insert_alert_history_batch(&local_records) {
                        warn!(error = %err, "failed to persist local alert history batch");
                    }
                })
                .await;
            }
        });
    }
}

fn build_record(
    pending: &PendingAlert,
    channel: &str,
    recorded_at: i64,
    delivered: bool,
) -> AlertRecord {
    AlertRecord {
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
    }
}
