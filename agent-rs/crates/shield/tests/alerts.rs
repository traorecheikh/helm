//! Ban and threat alerts (Python `test_shield.py` AlertTest and the ban watcher cases of EdgeTest).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::*;
use helm_shield::alerts::{ALERT_EVERY, ALERTS_PER_MINUTE, Alert, BanWatch, emit};
use serde_json::{Map, Value, json};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

fn alert(kind: &str, ip: &str) -> Alert {
    let mut m = Map::new();
    m.insert("ip".into(), json!(ip));
    (kind.to_owned(), m)
}

fn alerted(t: &helm_core::testing::TestApp) -> Vec<(String, String)> {
    let mut v: Vec<(String, String)> = published(t)
        .into_iter()
        .filter(|(k, _)| k == "ban")
        .map(|(_, d)| (d["ip"].as_str().unwrap().to_owned(), d["source"].as_str().unwrap().to_owned()))
        .collect();
    v.sort();
    v
}

#[tokio::test]
async fn one_alert_per_ip_and_kind() {
    let t = app();
    emit(&t.state, vec![alert("ban", "45.1.1.1"), alert("probe", "45.1.1.1")]);
    emit(&t.state, vec![alert("ban", "45.1.1.1")]);
    let kinds: Vec<String> = published(&t).into_iter().map(|e| e.0).collect();
    assert_eq!(kinds, ["ban", "probe"]);
    helm_shield::emit(&t.state, vec![]);
    assert_eq!(published(&t).len(), 2, "an empty batch publishes nothing");
}

#[tokio::test]
async fn a_flood_becomes_a_digest() {
    let t = app();
    emit(&t.state, (0..ALERTS_PER_MINUTE + 3).map(|i| alert("ban", &format!("45.1.1.{i}"))).collect());
    let events = published(&t);
    assert_eq!(events.len(), 1);
    let (topic, data) = &events[0];
    assert_eq!(topic, "system");
    assert_eq!(data["kind"], "threat_digest");
    assert_eq!(data["title"], "13 more IPs banned or probing");
    assert_eq!(data["titleFr"], "13 IP de plus bannies ou en sondage");
    assert_eq!(data["message"], "45.1.1.0, 45.1.1.1, 45.1.1.2, 45.1.1.3, 45.1.1.4…");
}

#[tokio::test]
async fn the_minute_budget_is_shared_between_batches() {
    let t = app();
    emit(&t.state, (0..8).map(|i| alert("ban", &format!("45.1.1.{i}"))).collect());
    emit(&t.state, (8..11).map(|i| alert("ban", &format!("45.1.1.{i}"))).collect());
    let events = published(&t);
    assert_eq!(events.len(), 9, "8 alerts, then the 3 that overflow the minute as a digest");
    assert_eq!(events[8].1["message"], "45.1.1.8, 45.1.1.9, 45.1.1.10");
    t.clock.advance(60.0);
    emit(&t.state, vec![alert("ban", "45.1.2.1")]);
    assert_eq!(published(&t).last().unwrap().0, "ban", "a new minute, a new budget");
}

#[tokio::test]
async fn old_keys_expire() {
    let t = app();
    emit(&t.state, vec![alert("ban", "45.1.1.1")]);
    t.clock.advance(ALERT_EVERY + 1.0);
    emit(&t.state, vec![alert("ban", "45.1.1.1")]);
    assert_eq!(published(&t).len(), 2);
    t.clock.advance(ALERT_EVERY - 1.0);
    emit(&t.state, vec![alert("ban", "45.1.1.1")]);
    assert_eq!(published(&t).len(), 2, "still within 30 minutes");
}

#[tokio::test]
async fn watcher_alerts_a_second_ban_of_the_same_ip() {
    let t = app();
    let now = t.state.unix();
    f2b_db(&t, &[("sshd", "45.1.1.1", now - 3000, -1, "{}")]);
    let mut w = BanWatch::start(&t.state).await;
    f2b_db(
        &t,
        &[("sshd", "45.1.1.1", now - 3000, -1, "{}"), ("recidive", "45.1.1.1", now, -1, "{}"), ("sshd", "45.1.1.2", now, 600, "{}")],
    );
    w.round(&t.state).await;
    assert_eq!(alerted(&t), [("45.1.1.1".into(), "repeat".into()), ("45.1.1.2".into(), "ssh".into())]);
    let (_, data) = published(&t).into_iter().find(|e| e.1["ip"] == "45.1.1.2").unwrap();
    assert_eq!(data["id"], format!("45.1.1.2-{now}"));
    assert_eq!(data["reason"], "1 SSH attempts");
    w.round(&t.state).await;
    assert_eq!(alerted(&t).len(), 2, "nothing new");
}

#[tokio::test]
async fn watcher_survives_a_missing_database() {
    let t = app();
    let mut w = BanWatch::start(&t.state).await;
    w.round(&t.state).await;
    assert!(published(&t).is_empty());
    write(&t.state.config.paths.f2b_db, "not sqlite");
    let mut w = BanWatch::start(&t.state).await;
    w.round(&t.state).await;
    assert!(published(&t).is_empty(), "a broken database ends the round, logged");
}

#[tokio::test]
async fn watcher_other_sources() {
    let (url, jmap) = stalwart_server().await;
    let t = app_with(|c| {
        c.stalwart_url = url;
        c.stalwart_env = Some(c.root.join("etc/stalwart.env"));
    });
    write(&t.state.config.stalwart_env.clone().unwrap(), "STALWART_ADMIN_KEY=k\n");
    write(&t.state.config.paths.cscli_bins[0], "");
    let answers = [
        json!([{"decisions": [{"id": 1, "value": "45.5.5.1", "scenario": "crowdsecurity/ssh-bf"},
                              {"id": 2, "value": "45.5.5.2", "scenario": "fail2ban sshd"}]}]),
        json!([{"decisions": [{"id": 1, "value": "45.5.5.1", "scenario": "crowdsecurity/ssh-bf"},
                              {"id": 3, "value": "45.5.5.3", "scenario": "crowdsecurity/http-probing"},
                              {"id": 4, "value": "45.5.5.4", "scenario": "helm"}]}]),
    ];
    let calls = Arc::new(AtomicUsize::new(0));
    let c = calls.clone();
    t.runner.on_fn(&["cscli", "decisions", "list"], move |_| {
        let i = c.fetch_add(1, Ordering::SeqCst);
        match answers.get(i) {
            Some(a) => ok(&a.to_string()),
            None => fail(1, "lapi down"),
        }
    });
    let mut w = BanWatch::start(&t.state).await;
    let created = chrono::DateTime::from_timestamp(t.state.unix(), 0).unwrap().format("%Y-%m-%dT%H:%M:%SZ").to_string();
    jmap.lock().unwrap().answers.insert(
        "x:BlockedIp/get".into(),
        jmap_reply("x:BlockedIp/get", json!({"list": [{"id": "m1", "address": "45.6.6.6", "createdAt": created}]})),
    );
    for _ in 0..3 {
        w.round(&t.state).await;
    }
    assert_eq!(calls.load(Ordering::SeqCst), 3);
    assert_eq!(
        alerted(&t),
        [("45.5.5.3".into(), "crowdsec".into()), ("45.6.6.6".into(), "mail".into())],
        "CrowdSec's first answer is the baseline; its echoes of fail2ban and Helm bans are not news"
    );
    let (_, cs) = published(&t).into_iter().find(|e| e.1["ip"] == "45.5.5.3").unwrap();
    assert_eq!(
        (cs["id"].as_str(), cs["reason"].as_str(), cs["reasonFr"].as_str()),
        (Some("cs-3"), Some("crowdsecurity/http-probing"), Some("crowdsecurity/http-probing"))
    );
}

#[tokio::test]
async fn watcher_with_a_long_history_reports_nothing_old() {
    let t = app();
    let now = t.state.unix();
    let rows: Vec<(String, String, i64)> =
        (0..5001).map(|i| ("sshd".to_owned(), format!("45.{}.{}.1", i / 250, i % 250), now - i)).collect();
    let refs: Vec<(&str, &str, i64, i64, &str)> = rows.iter().map(|(j, ip, at)| (j.as_str(), ip.as_str(), *at, -1, "{}")).collect();
    f2b_db(&t, &refs);
    let mut w = BanWatch::start(&t.state).await;
    w.round(&t.state).await;
    assert!(published(&t).is_empty());
}

#[tokio::test]
async fn ban_watcher_job_stops_on_shutdown() {
    let t = app();
    t.state.shutdown.cancel();
    helm_shield::ban_watcher(t.state.clone()).await.unwrap();
    helm_shield::panic_watcher(t.state.clone()).await.unwrap();
    let _: Value = json!(null);
}

fn seen_now(t: &helm_core::testing::TestApp, device: &str) {
    let (now, device) = (t.state.unix(), device.to_owned());
    t.state.db.with(move |con| con.execute("UPDATE devices SET last_seen_at=? WHERE id=?", rusqlite::params![now, device])).unwrap();
}

fn operators(t: &helm_core::testing::TestApp, ips: &str) {
    write(&t.state.config.paths.perimeter_file("operators.txt"), ips);
}

#[tokio::test]
async fn banned_operator_is_rescued_and_stranger_is_not() {
    let t = app();
    fake_nft(&t);
    let f2b = fake_f2b(&t, &[("8.8.4.4", &["traefik-scan-sn"]), ("198.51.100.66", &["traefik-scan-sn"])]);
    operators(&t, "8.8.4.4\nnot-an-ip\n");
    let banned = ["8.8.4.4".to_owned(), "198.51.100.66".to_owned()];
    let r = helm_shield::alerts::rescue_operators(&t.state, &banned).await.unwrap();
    assert_eq!((r.lifted, r.held), (vec!["8.8.4.4".to_owned()], vec![]));
    let f = f2b.lock().unwrap();
    assert!(f.banned["198.51.100.66"].contains(&"traefik-scan-sn".to_owned()), "a stranger stays banned");
    assert!(f.banned["8.8.4.4"].is_empty());
}

#[tokio::test]
async fn expired_operator_ban_is_left_alone() {
    let t = app();
    fake_nft(&t);
    let f2b = fake_f2b(&t, &[]);
    operators(&t, "8.8.4.4\n");
    assert_eq!(helm_shield::alerts::rescue_operators(&t.state, &["8.8.4.4".to_owned()]).await.unwrap(), Default::default());
    assert!(!f2b.lock().unwrap().calls.iter().any(|c| c.iter().any(|a| a == "unbanip")));
}

#[tokio::test]
async fn watcher_rescues_a_phone_banned_by_a_jail() {
    let t = app();
    fake_nft(&t);
    fake_f2b(&t, &[("45.1.1.9", &["sshd"])]);
    phone(&t, "45.1.1.9", "p1", None);
    seen_now(&t, "p1");
    operators(&t, "45.1.1.9\n");
    let now = t.state.unix();
    f2b_db(&t, &[("sshd", "45.1.1.9", now, -1, "{}")]);
    let mut w = BanWatch::start(&t.state).await;
    w.round(&t.state).await;
    let (_, data) = published(&t).into_iter().find(|(k, _)| k == "operator_unbanned").unwrap();
    assert_eq!((data["ip"].as_str(), data["reasonFr"].as_str()), (Some("45.1.1.9"), Some("Adresse d\u{2019}opérateur débannie")));
}

#[tokio::test]
async fn deliberate_ban_of_an_operator_is_held_not_lifted() {
    let t = app();
    let rules = fake_nft(&t);
    fake_f2b(&t, &[]);
    operators(&t, "45.33.2.3\n");
    helm_shield::bans::ban(&t.state, "45.33.2.3", "owner", "24h").await.unwrap();
    let r = helm_shield::alerts::rescue_operators(&t.state, &["45.33.2.3".to_owned()]).await.unwrap();
    assert_eq!((r.lifted, r.held), (vec![], vec!["45.33.2.3".to_owned()]));
    assert!(rules.lock().unwrap().has("helm-ban", "ban4", "45.33.2.3"), "the owner's ban stays");
    assert_eq!(manual(&t).await.len(), 1);
}

#[tokio::test]
async fn only_a_phone_current_address_is_an_operator() {
    let t = app();
    phone(&t, "45.1.1.9", "p1", None);
    assert!(!helm_core::hostinfo::operator_ips(&t.state).await.unwrap().contains("45.1.1.9"), "silent for an hour: no longer an operator");
    seen_now(&t, "p1");
    t.state.db.with(|con| con.execute("INSERT INTO device_ips VALUES('p1', '45.1.1.8', ?)", [t.state.unix()])).unwrap();
    let ops = helm_core::hostinfo::operator_ips(&t.state).await.unwrap();
    assert!(ops.contains("45.1.1.9") && !ops.contains("45.1.1.8"), "{ops:?}");
}

#[tokio::test]
async fn a_phone_address_alone_never_lifts_an_ssh_jail() {
    let t = app();
    fake_nft(&t);
    let f2b = fake_f2b(&t, &[("45.1.1.9", &["sshd"])]);
    phone(&t, "45.1.1.9", "p1", None);
    seen_now(&t, "p1");
    let r = helm_shield::alerts::rescue_operators(&t.state, &["45.1.1.9".to_owned()]).await.unwrap();
    assert_eq!((r.lifted, r.held), (vec![], vec!["45.1.1.9".to_owned()]));
    assert!(f2b.lock().unwrap().banned["45.1.1.9"].contains(&"sshd".to_owned()));
}
