//! Ban and threat alerts (Python `emit`, `ban_watcher`).

use crate::ShieldState;
use crate::bans::{ban_state, f2b_bans, manual_bans, stalwart_bans};
use crate::crowdsec::{crowdsec_decisions, cscli_resolve};
use crate::util::{py_str, warn};
use helm_core::i18n::ev;
use helm_core::prelude::*;
use helm_core::runner::{Cmd, RunnerExt};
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
    /// Addresses of this round's CrowdSec decisions, read once for the alerts and the operator rescue.
    cs_ips: Vec<String>,
}

async fn f2b_keys(s: &AppState) -> ApiResult<HashSet<(String, String, i64)>> {
    Ok(f2b_bans(s, Some(200), None, false).await?.into_iter().map(|b| (b.jail.unwrap_or_default(), b.ip, b.banned_at)).collect())
}

impl BanWatch {
    /// What is banned now is not news: only later bans become alerts.
    pub async fn start(s: &AppState) -> Self {
        let seen = f2b_keys(s).await.unwrap_or_default();
        let seen_mail = stalwart_bans(s).await.into_iter().map(|b| b.ip).collect();
        Self { seen, seen_mail, seen_cs: None, cs_ips: Vec::new() }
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
            let decisions = crowdsec_decisions(s, None).await?;
            self.cs_ips = decisions.iter().filter_map(|d| d.get("ip")).map(py_str).collect();
            let own: Vec<Value> = decisions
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

    async fn rescue(&self, s: &AppState, batch: &mut Vec<Alert>) -> ApiResult<()> {
        let mut banned: Vec<String> = f2b_bans(s, Some(50), None, false).await?.into_iter().map(|b| b.ip).collect();
        banned.extend(self.cs_ips.iter().cloned());
        let rescue = rescue_operators(s, &banned).await?;
        let alert = |kind: &str, ip: &String, reason: &str, reason_fr: &str| {
            let mut data = Map::new();
            data.insert("id".into(), json!(format!("op-{ip}-{}", s.unix())));
            data.insert("ip".into(), json!(ip));
            data.insert("source".into(), json!("operator"));
            data.insert("reason".into(), json!(reason));
            data.insert("reasonFr".into(), json!(reason_fr));
            (kind.to_owned(), data)
        };
        for ip in &rescue.lifted {
            batch.push(alert("operator_unbanned", ip, "Operator address unbanned", "Adresse d\u{2019}op\u{e9}rateur d\u{e9}bannie"));
        }
        for ip in &rescue.held {
            batch.push(alert(
                "operator_banned",
                ip,
                "An operator address is banned by hand: lift it yourself if it is a mistake",
                "Une adresse d\u{2019}op\u{e9}rateur est bannie \u{e0} la main : levez le ban vous-m\u{ea}me si c\u{2019}est une erreur",
            ));
        }
        Ok(())
    }

    /// One round: new fail2ban, Stalwart and CrowdSec bans (CrowdSec's own decisions only, not those fail2ban or
    /// Helm pushed) become `ban` alerts. A read error is logged and ends the round early; what was found is still sent.
    pub async fn round(&mut self, s: &AppState) {
        let mut batch = Vec::new();
        self.cs_ips.clear();
        if let Err(e) = self.collect(s, &mut batch).await {
            warn("ban watcher", &e);
        }
        if let Err(e) = self.rescue(s, &mut batch).await {
            warn("operator rescue", &e);
        }
        emit(s, batch);
    }
}

/// What [`rescue_operators`] did.
#[derive(Debug, Default, PartialEq)]
pub struct Rescue {
    /// Operators whose automated bans were lifted.
    pub lifted: Vec<String>,
    /// Operators under a deliberate ban, left as is.
    pub held: Vec<String>,
}

/// CrowdSec scenarios that only mean "crawled or probed the web site"; CVE, backdoor and brute-force ones are not here.
const WEB_SCAN_SCENARIOS: &[&str] = &[
    "crowdsecurity/http-probing",
    "crowdsecurity/http-crawl-non_statics",
    "crowdsecurity/http-sensitive-files",
    "crowdsecurity/http-bad-user-agent",
];

/// A CrowdSec decision Helm or a person pushed, not one of CrowdSec's scenarios.
fn deliberate_decision(d: &Value) -> bool {
    let reason = d.get("reason").map(py_str).unwrap_or_default().to_lowercase();
    let origin = d.get("origin").map(py_str).unwrap_or_default().to_lowercase();
    // fail2ban relays its own bans through cscli: origin "cscli" with a "fail2ban <jail>" reason is still automated.
    !reason.starts_with("fail2ban") && (["helm", "manual", "panic", "judge"].iter().any(|w| reason.starts_with(w)) || origin == "cscli")
}

/// Lifts the automated bans (fail2ban jails, CrowdSec scenarios) that reached an operator anyway. A deliberate ban
/// (Helm's manual table, a Helm or hand-made CrowdSec decision, a firewall ban no jail explains) is never undone:
/// the address is reported in `held` instead. An operator whose ban already expired is left alone.
pub async fn rescue_operators(s: &AppState, banned: &[String]) -> ApiResult<Rescue> {
    let ops = helm_core::hostinfo::operator_ips(s).await?;
    let candidates: std::collections::BTreeSet<&String> = banned.iter().filter(|ip| ops.contains(*ip)).collect();
    let manual: HashSet<String> =
        if candidates.is_empty() { HashSet::new() } else { manual_bans(s).await?.into_iter().map(|b| b.ip).collect() };
    // Fail closed: if a source cannot be read, nothing is lifted this round.
    let helm = if candidates.is_empty() { Default::default() } else { crate::nft::helm_banned(s).await? };
    let key_logins = std::fs::read_to_string(s.config.paths.perimeter_file("operators.txt")).unwrap_or_default();
    let key_logins: HashSet<&str> = key_logins.lines().map(str::trim).collect();
    let mut out = Rescue::default();
    for ip in candidates {
        let state = ban_state(s, ip).await?;
        let in_cs = match state.crowdsec {
            Some(b) => b,
            None if cscli_resolve(s).await.is_none() => false,
            None => {
                out.held.push(ip.clone());
                continue;
            }
        };
        let decisions = if in_cs { crowdsec_decisions(s, Some(ip)).await? } else { Vec::new() };
        // A range decision (a /24, a country) covers others too: never deleted for one operator.
        let range = decisions.iter().any(|d| d.get("ip").map(py_str).as_deref() != Some(ip.as_str()));
        if range || manual.contains(ip) || helm.contains(ip.as_str()) || decisions.iter().any(deliberate_decision) {
            out.held.push(ip.clone());
            continue;
        }
        if state.jails.is_empty() && decisions.is_empty() {
            continue;
        }
        // Only the automated bans are lifted, one by one; Helm's table, Stalwart and other sources stay untouched.
        // On a phone's address alone (shared mobile NAT), only web-scan bans are lifted; any other jail or
        // scenario (SSH, recidive, brute force) needs a recent SSH key login from that address.
        let web_only = state.jails.iter().all(|j| j.starts_with("traefik-"))
            && decisions.iter().all(|d| {
                let r = d.get("reason").map(py_str).unwrap_or_default().to_lowercase();
                r.starts_with("fail2ban traefik-") || WEB_SCAN_SCENARIOS.contains(&r.as_str())
            });
        if !web_only && !key_logins.contains(ip.as_str()) {
            out.held.push(ip.clone());
            continue;
        }
        let mut lifted = true;
        for jail in &state.jails {
            if let Err(e) = s.runner.must(&["fail2ban-client", "set", jail, "unbanip", ip], 30).await {
                warn("operator unban", &e);
                lifted = false;
            }
        }
        if let Some(argv) = cscli_resolve(s).await {
            for id in decisions.iter().filter_map(|d| d.get("id")).map(py_str) {
                let mut argv = argv.clone();
                argv.extend(["decisions".into(), "delete".into(), "--id".into(), id]);
                if s.runner.run(Cmd::new(argv, std::time::Duration::from_secs(30))).await.is_err() {
                    lifted = false;
                }
            }
        }
        if lifted {
            out.lifted.push(ip.clone());
        }
    }
    Ok(out)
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

#[cfg(test)]
mod deliberate_tests {
    use super::deliberate_decision;
    use serde_json::json;

    #[test]
    fn fail2ban_relay_through_cscli_is_automated() {
        assert!(!deliberate_decision(&json!({"origin": "cscli", "reason": "fail2ban traefik-scan-sn"})));
        assert!(!deliberate_decision(&json!({"origin": "crowdsec", "reason": "crowdsecurity/http-probing"})));
        assert!(deliberate_decision(&json!({"origin": "cscli", "reason": "manual 'ban' from 'localhost'"})));
        assert!(deliberate_decision(&json!({"origin": "cscli", "reason": "helm judge"})));
    }
}
