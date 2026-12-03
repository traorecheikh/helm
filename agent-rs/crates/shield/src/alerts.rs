//! Ban and threat alerts (Python `emit`, `ban_watcher`).

use crate::ShieldState;
use crate::bans::{f2b_bans, stalwart_bans};
use crate::crowdsec::{crowdsec_decisions, cscli_resolve};
use crate::util::{py_str, warn};
use helm_core::i18n::ev;
use helm_core::prelude::*;
use std::collections::{HashMap, HashSet};

/// Python `ALERT_EVERY`: one alert per address and kind per 30 minutes.
pub const ALERT_EVERY: f64 = 1800.0;
/// Python `ALERTS_PER_MINUTE`: past this, a minute's alerts become one digest.
pub const ALERTS_PER_MINUTE: usize = 10;
/// Upper bound of remembered alerts (Python's dict only expired entries; bounded here against floods).
const ALERTED_MAX: usize = 50_000;

/// Python `alerted` and `alert_minute`.
#[derive(Default)]
pub struct Alerts {
    alerted: HashMap<(String, String), f64>,
    minute: (i64, usize),
}

/// One alert: the event topic (`ban` or a threat kind) and its data (`ip` required).
pub type Alert = (String, Map<String, Value>);

fn ip_of(data: &Map<String, Value>) -> String {
    data.get("ip").map(py_str).unwrap_or_default()
}

/// Python `emit(batch)`: publishes ban and threat alerts, at most once per address and kind every 30 minutes, and as
/// one `system`/`threat_digest` event past 10 a minute.
pub fn emit(s: &AppState, batch: Vec<Alert>) {
    let now = s.now();
    let (batch, overflow) = {
        let shield = s.module::<ShieldState>();
        let Ok(mut a) = shield.alerts.lock() else { return };
        a.alerted.retain(|_, at| now - *at <= ALERT_EVERY);
        let mut fresh = Vec::new();
        for (kind, data) in batch {
            let key = (kind.clone(), ip_of(&data));
            if a.alerted.contains_key(&key) {
                continue;
            }
            a.alerted.insert(key, now);
            fresh.push((kind, data));
        }
        if a.alerted.len() > ALERTED_MAX {
            let mut ages: Vec<((String, String), f64)> = a.alerted.iter().map(|(k, v)| (k.clone(), *v)).collect();
            ages.sort_by(|x, y| x.1.total_cmp(&y.1));
            for (k, _) in ages.into_iter().take(ALERTED_MAX / 10) {
                a.alerted.remove(&k);
            }
        }
        let minute = (now / 60.0).floor() as i64;
        if a.minute.0 != minute {
            a.minute = (minute, 0);
        }
        let overflow = a.minute.1 + fresh.len() > ALERTS_PER_MINUTE;
        a.minute.1 += fresh.len();
        (fresh, overflow)
    };
    if batch.is_empty() {
        return;
    }
    if overflow {
        let mut ips = batch.iter().take(5).map(|(_, d)| ip_of(d)).collect::<Vec<_>>().join(", ");
        if batch.len() > 5 {
            ips.push('…');
        }
        let n = batch.len();
        s.publish(
            "system",
            ev(
                "threat_digest",
                &format!("{n} more IPs banned or probing"),
                &ips,
                &format!("{n} IP de plus bannies ou en sondage"),
                &ips,
                json!({}),
            ),
            false,
        );
        return;
    }
    for (kind, data) in batch {
        s.publish(&kind, data, false);
    }
}

fn ban_alert(id: String, ip: Value, source: Value, reason: Value, reason_fr: Value) -> Alert {
    let mut data = Map::new();
    data.insert("id".into(), Value::String(id));
    data.insert("ip".into(), ip);
    data.insert("source".into(), source);
    data.insert("reason".into(), reason);
    data.insert("reasonFr".into(), reason_fr);
    ("ban".to_owned(), data)
}

/// The state of Python `ban_watcher()` between rounds.
#[derive(Default)]
pub struct BanWatch {
    seen: HashSet<(String, String, i64)>,
    seen_mail: HashSet<String>,
    seen_cs: Option<HashSet<String>>,
}

async fn f2b_keys(s: &AppState) -> ApiResult<HashSet<(String, String, i64)>> {
    Ok(f2b_bans(s, Some(200), None, false).await?.into_iter().map(|b| (b.jail.unwrap_or_default(), b.ip, b.banned_at)).collect())
}

impl BanWatch {
    /// What is banned now is not news: only later bans become alerts.
    pub async fn start(s: &AppState) -> Self {
        let seen = f2b_keys(s).await.unwrap_or_default();
        let seen_mail = stalwart_bans(s).await.into_iter().map(|b| b.ip).collect();
        Self { seen, seen_mail, seen_cs: None }
    }

    async fn collect(&mut self, s: &AppState, batch: &mut Vec<Alert>) -> ApiResult<()> {
        for b in f2b_bans(s, Some(200), None, false).await?.into_iter().rev() {
            let key = (b.jail.clone().unwrap_or_default(), b.ip.clone(), b.banned_at);
            if self.seen.insert(key) {
                batch.push(ban_alert(
                    format!("{}-{}", b.ip, b.banned_at),
                    json!(b.ip),
                    json!(b.source),
                    json!(b.reason),
                    json!(b.reason_fr),
                ));
            }
        }
        if self.seen.len() > 5000 {
            self.seen = f2b_keys(s).await?;
        }
        for b in stalwart_bans(s).await {
            if self.seen_mail.insert(b.ip.clone()) {
                batch.push(ban_alert(format!("{}-{}", b.ip, b.banned_at), json!(b.ip), json!("mail"), json!(b.reason), json!(b.reason_fr)));
            }
        }
        if cscli_resolve(s).await.is_some() {
            let own: Vec<Value> = crowdsec_decisions(s, None)
                .await?
                .into_iter()
                .filter(|d| {
                    let reason = d.get("reason").map(py_str).unwrap_or_default();
                    !(reason.starts_with("fail2ban") || reason.starts_with("helm"))
                })
                .collect();
            let id_of = |d: &Value| d.get("id").map(|v| v.to_string()).unwrap_or_default();
            if let Some(seen) = &self.seen_cs {
                for d in own.iter().filter(|d| !seen.contains(&id_of(d))) {
                    let field = |k: &str| d.get(k).cloned().unwrap_or(Value::Null);
                    let id = format!("cs-{}", d.get("id").map(py_str).unwrap_or_default());
                    batch.push(ban_alert(id, field("ip"), json!("crowdsec"), field("reason"), field("reason")));
                }
            }
            self.seen_cs = Some(own.iter().map(id_of).collect());
        }
        Ok(())
    }

    /// One round: new fail2ban, Stalwart and CrowdSec bans (CrowdSec's own decisions only, not those fail2ban or
    /// Helm pushed) become `ban` alerts. A read error is logged and ends the round early; what was found is still sent.
    pub async fn round(&mut self, s: &AppState) {
        let mut batch = Vec::new();
        if let Err(e) = self.collect(s, &mut batch).await {
            warn("ban watcher", &e);
        }
        emit(s, batch);
    }
}

/// Python `ban_watcher()`: a round every 15 s.
pub async fn ban_watcher(s: AppState) -> ApiResult<()> {
    let mut watch = BanWatch::start(&s).await;
    loop {
        tokio::select! {
            () = tokio::time::sleep(std::time::Duration::from_secs(15)) => {}
            () = s.shutdown.cancelled() => return Ok(()),
        }
        watch.round(&s).await;
    }
}
