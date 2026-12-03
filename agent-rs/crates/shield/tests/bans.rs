//! Bans, unbans and the allow list against fake `nft`, `fail2ban-client`, `cscli` and Stalwart (Python
//! `test_shield.py` BanTest, AllowTest, IgnoreListTest, F2bBansTest and the EdgeTest ban cases, `test_web_threats.py`
//! Blocklist, NftCount and Stalwart).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::*;
use helm_core::ApiError;
use helm_core::hostinfo::{allowed_ips, ignore_list, is_allowed};
use helm_shield::bans::{add_ignoreip, allow, ban, ban_element, ban_protected, ban_reconcile, f2b_bans, f2b_jails, stalwart_bans, unban};
use helm_shield::nft::{banned_ips, blocklist_ranges, firewall_banned, firewall_has, ip_blocked, nft_count};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

fn set(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

// ------------------------------------------------------------------------------------------------------ ban

#[tokio::test]
async fn ban_blocks_in_input_and_forward() {
    let t = app();
    let nft = fake_nft(&t);
    let state = ban(&t.state, STRANGER, "owner", "24h").await.unwrap();
    assert!(state.firewall);
    assert_eq!(state.crowdsec, None, "no CrowdSec");
    assert!(state.jails.is_empty());
    {
        let n = nft.lock().unwrap();
        assert!(n.has("helm-ban", "ban4", STRANGER));
        let text = n.text("helm-ban");
        assert_eq!(text.matches("ip saddr @ban4 drop").count(), 2, "Docker-published ports go through forward");
        assert!(text.contains("chain forward { type filter hook forward"));
        let elems = n.elements("helm-ban", "ban4");
        assert!(elems[0].1.unwrap() > 86000, "the kernel ends the ban on its own");
    }
    let bans = manual(&t).await;
    assert_eq!(bans.len(), 1);
    assert_eq!(bans[0].0, STRANGER);
    assert!(bans[0].1.unwrap() > t.state.unix() + 86000);
}

#[tokio::test]
async fn ban_permanent_and_ipv6() {
    let t = app();
    let nft = fake_nft(&t);
    ban(&t.state, "2a01:cb00::66", "owner", "permanent").await.unwrap();
    assert!(nft.lock().unwrap().has("helm-ban", "ban6", "2a01:cb00::66"));
    assert_eq!(nft.lock().unwrap().elements("helm-ban", "ban6")[0].1, None, "no timeout");
    assert_eq!(manual(&t).await, [("2a01:cb00::66".to_owned(), None)]);
    assert!(firewall_banned(&t.state).await.unwrap().contains("2a01:cb00::66"));
}

#[tokio::test]
async fn rebanning_extends() {
    let t = app();
    fake_nft(&t);
    ban(&t.state, STRANGER, "owner", "24h").await.unwrap();
    ban(&t.state, STRANGER, "owner", "permanent").await.unwrap();
    assert_eq!(manual(&t).await, [(STRANGER.to_owned(), None)]);
}

#[tokio::test]
async fn ban_unknown_duration() {
    let t = app();
    let nft = fake_nft(&t);
    let e = ban(&t.state, STRANGER, "owner", "1y").await.unwrap_err();
    assert_eq!(e.to_string(), "Choose 24h or permanent");
    assert!(!nft.lock().unwrap().has_table("helm-ban"));
    assert!(manual(&t).await.is_empty());
}

#[tokio::test]
async fn ban_table_refused_by_nft() {
    let t = app();
    let nft = fake_nft(&t);
    nft.lock().unwrap().refuse = Some((String::new(), "Error: no".into()));
    let e = ban(&t.state, STRANGER, "owner", "24h").await.unwrap_err();
    assert_eq!(e.to_string(), "Firewall refused the ban rules: Error: no");
}

#[tokio::test]
async fn ban_element_failure_is_reported() {
    let t = app();
    fake_nft(&t);
    t.runner.on_fail(&["nft", "add", "element"], 1, "Error: interval overlaps");
    let e = ban(&t.state, STRANGER, "owner", "24h").await.unwrap_err();
    assert_eq!(e.to_string(), "Command failed: nft: Error: interval overlaps");
}

#[tokio::test]
async fn unban_removes_from_set_and_database() {
    let t = app();
    let nft = fake_nft(&t);
    ban(&t.state, STRANGER, "owner", "24h").await.unwrap();
    let state = unban(&t.state, STRANGER).await.unwrap();
    assert!(!state.firewall);
    assert!(!nft.lock().unwrap().has("helm-ban", "ban4", STRANGER));
    assert!(manual(&t).await.is_empty());
    assert!(!unban(&t.state, "45.33.99.99").await.unwrap().firewall, "unbanning a stranger is harmless");
}

#[tokio::test]
async fn bans_come_back_after_a_reboot() {
    let t = app();
    let nft = fake_nft(&t);
    ban(&t.state, STRANGER, "owner", "24h").await.unwrap();
    ban(&t.state, "2a01:cb00::66", "owner", "permanent").await.unwrap();
    sql(&t, "INSERT INTO manual_bans VALUES('45.33.3.3', ?, 'owner', 1)", vec![(t.state.unix() - 5).into()]);
    nft.lock().unwrap().tables.clear();
    ban_reconcile(&t.state).await.unwrap();
    {
        let n = nft.lock().unwrap();
        assert!(n.has("helm-ban", "ban4", STRANGER));
        assert!(n.has("helm-ban", "ban6", "2a01:cb00::66"));
        assert!(!n.has("helm-ban", "ban4", "45.33.3.3"));
    }
    let ips: BTreeSet<String> = manual(&t).await.into_iter().map(|b| b.0).collect();
    assert_eq!(ips, set(&[STRANGER, "2a01:cb00::66"]));
    let loads = nft.lock().unwrap().loads.len();
    ban_reconcile(&t.state).await.unwrap(); // already there: nothing to do
    assert_eq!(nft.lock().unwrap().loads.len(), loads);
}

#[tokio::test]
async fn reconcile_without_bans_adds_nothing() {
    let t = app();
    let nft = fake_nft(&t);
    ban_reconcile(&t.state).await.unwrap();
    assert!(!nft.lock().unwrap().has_table("helm-ban"));
}

#[tokio::test]
async fn reconcile_job_reports_nft_refusals() {
    let t = app();
    let nft = fake_nft(&t);
    sql(&t, "INSERT INTO manual_bans VALUES(?, 0, 'owner', 1)", vec![STRANGER.to_owned().into()]);
    nft.lock().unwrap().refuse = Some((String::new(), "Error: no".into()));
    let e = helm_shield::ban_reconcile(t.state.clone()).await.unwrap_err();
    assert!(e.to_string().contains("Firewall refused the ban rules"), "{e:?}");
}

#[tokio::test]
async fn fail2ban_sets_are_read_whatever_their_family() {
    let t = app();
    let nft = fake_nft(&t);
    nft.lock().unwrap().apply("table ip f2b-table { set addr-set-sshd { type ipv4_addr; elements = { 45.9.9.9 }; }; }").unwrap();
    nft.lock().unwrap().apply("table inet other { set x { type ipv4_addr; elements = { 45.9.9.7 }; }; }").unwrap();
    assert_eq!(firewall_banned(&t.state).await.unwrap(), set(&["45.9.9.9"]), "other tables are not bans");
    assert!(firewall_has(&t.state, "45.9.9.9").await);
    assert!(!firewall_has(&t.state, "45.9.9.8").await);
}

#[tokio::test]
async fn interval_elements_in_fail2ban_sets_are_skipped() {
    let t = app();
    let nft = fake_nft(&t);
    nft.lock()
        .unwrap()
        .apply("table inet f2b-table { set addr-set-x { type ipv4_addr; flags interval; elements = { 45.9.0.0/16, 45.8.8.8 }; }; }")
        .unwrap();
    assert_eq!(firewall_banned(&t.state).await.unwrap(), set(&["45.8.8.8"]));
}

#[tokio::test]
async fn firewall_banned_errors_and_firewall_has_survives_them() {
    let t = app();
    t.runner.on_fail(&["nft"], 1, "nft gone");
    assert_eq!(firewall_banned(&t.state).await.unwrap_err().to_string(), "Command failed: nft: nft gone");
    assert!(!firewall_has(&t.state, STRANGER).await);
    t.runner.on(&["nft", "-j", "list", "tables"], "not json");
    assert!(firewall_banned(&t.state).await.is_err());
    assert!(!firewall_has(&t.state, STRANGER).await);
    t.runner.on(&["nft", "-j", "list", "tables"], r#"{"other": []}"#);
    assert!(firewall_banned(&t.state).await.is_err());
    t.runner.on(&["nft", "-j", "list", "tables"], r#"{"nftables": [{"table": {"family": "inet", "name": "helm-ban"}}]}"#);
    t.runner.on(
        &["nft", "-j", "list", "table"],
        r#"{"nftables": [{"set": {"elem": ["45.1.1.1", {"elem": {"val": "45.1.1.2"}}, {"elem": {}}, 7]}}]}"#,
    );
    assert_eq!(firewall_banned(&t.state).await.unwrap(), set(&["45.1.1.1", "45.1.1.2"]));
}

#[tokio::test]
async fn perimeter_scripts_take_over_when_installed() {
    let t = app();
    let nft = fake_nft(&t);
    let (ban_script, unban_script) = (t.state.config.paths.perimeter_ban.clone(), t.state.config.paths.perimeter_unban.clone());
    script(&ban_script);
    script(&unban_script);
    let n = nft.clone();
    t.runner.on_fn(&[ban_script.to_str().unwrap()], move |cmd| {
        let mut r = n.lock().unwrap();
        if !r.has_table("helm-ban") {
            r.apply(&helm_shield::nft::ban_table_rules()).unwrap();
        }
        r.tables.get_mut("helm-ban").unwrap().sets.get_mut("ban4").unwrap().elems.push((cmd.argv[1].clone(), None));
        ok("")
    });
    let n = nft.clone();
    t.runner.on_fn(&[unban_script.to_str().unwrap()], move |cmd| {
        if let Some(t) = n.lock().unwrap().tables.get_mut("helm-ban") {
            t.sets.get_mut("ban4").unwrap().elems.retain(|e| e.0 != cmd.argv[1]);
        }
        ok("")
    });
    ban(&t.state, STRANGER, "owner", "permanent").await.unwrap();
    unban(&t.state, STRANGER).await.unwrap();
    let calls: Vec<Vec<String>> = t
        .runner
        .calls()
        .into_iter()
        .filter(|c| c.argv[0] == ban_script.to_str().unwrap() || c.argv[0] == unban_script.to_str().unwrap())
        .map(|c| c.argv[1..].to_vec())
        .collect();
    assert_eq!(calls, [vec![STRANGER.to_owned(), "perm".to_owned()], vec![STRANGER.to_owned()]]);
    assert!(manual(&t).await.is_empty(), "the perimeter keeps its own list");
    ban(&t.state, STRANGER, "owner", "24h").await.unwrap();
    assert_eq!(t.runner.calls_to(&[ban_script.to_str().unwrap()]).last().unwrap().argv[2], "24h");
    t.runner.on_fail(&[ban_script.to_str().unwrap()], 2, "perimeter: busy");
    assert_eq!(
        ban(&t.state, STRANGER, "owner", "24h").await.unwrap_err().to_string(),
        format!("Command failed: {}: perimeter: busy", ban_script.display())
    );
}

#[tokio::test]
async fn ban_that_does_not_stick_is_an_error() {
    let t = app();
    fake_nft(&t);
    t.runner.on(&["nft", "-j", "list", "tables"], r#"{"nftables": []}"#);
    let e = ban(&t.state, STRANGER, "owner", "24h").await.unwrap_err();
    assert_eq!(e.to_string(), "Not applied by the firewall: 45.33.2.3");
}

#[tokio::test]
async fn fail2ban_is_unbanned_and_checked() {
    let t = app();
    fake_nft(&t);
    let f2b = fake_f2b(&t, &[(STRANGER, &["sshd", "recidive"])]);
    let state = unban(&t.state, STRANGER).await.unwrap();
    assert!(state.jails.is_empty());
    let calls = f2b.lock().unwrap().calls.clone();
    let want = |j: &str| vec!["set".to_owned(), j.to_owned(), "unbanip".to_owned(), STRANGER.to_owned()];
    assert!(calls.contains(&want("sshd")));
    assert!(calls.contains(&want("recidive")));
}

#[tokio::test]
async fn unban_that_does_not_stick_is_an_error() {
    let t = app();
    fake_nft(&t);
    let f2b = fake_f2b(&t, &[(STRANGER, &["sshd"])]);
    f2b.lock().unwrap().sticky = true;
    let e = unban(&t.state, STRANGER).await.unwrap_err();
    assert_eq!(e.to_string(), "Still banned after unban: 45.33.2.3 (sshd)");
}

#[tokio::test]
async fn unban_still_in_the_firewall_is_an_error() {
    let t = app();
    let nft = fake_nft(&t);
    nft.lock()
        .unwrap()
        .apply(&format!("table ip f2b-table {{ set addr-set-sshd {{ type ipv4_addr; elements = {{ {STRANGER} }}; }}; }}"))
        .unwrap();
    let e = unban(&t.state, STRANGER).await.unwrap_err();
    assert_eq!(e.to_string(), "Still banned after unban: 45.33.2.3 (firewall)");
}

#[tokio::test]
async fn fail2ban_failures_during_unban_are_reported() {
    let t = app();
    fake_nft(&t);
    t.runner.install("fail2ban-client");
    t.runner.on_fail(&["fail2ban-client"], 255, "Failed to access socket path");
    let e = unban(&t.state, STRANGER).await.unwrap_err();
    assert_eq!(e.to_string(), "Command failed: fail2ban-client: Failed to access socket path");
}

#[tokio::test]
async fn protected_addresses() {
    let t = app();
    phone(&t, PHONE, "owner", None);
    sql(&t, "INSERT INTO allowed_ips VALUES('45.33.6.6','owner',1)", vec![]);
    t.runner.on(&["ip", "-o"], "2: eth0    inet 45.33.4.4/24 brd 45.33.4.255 scope global eth0\n");
    t.runner.on(&["ip", "route"], "1.1.1.1 via 45.33.4.1 dev eth0 src 45.33.4.5 uid 0\n");
    let cases = [
        ("10.0.0.1", "private"),
        ("45.33.0.1", "one of your phones"),
        (PHONE, "one of your phones"),
        ("45.33.4.4", "this server"),
        ("45.33.4.5", "this server"),
        ("173.245.48.2", "Cloudflare"),
        ("45.33.6.6", "allowed"),
        ("41.82.5.5", "always-allowed country"),
        ("::ffff:10.0.0.1", "private"),
    ];
    for (ip, why) in cases {
        let got = ban_protected(&t.state, ip, "45.33.0.1").await.unwrap();
        assert!(got.is_some_and(|g| g.contains(why)), "{ip}: {got:?}");
    }
    assert_eq!(ban_protected(&t.state, STRANGER, "45.33.0.1").await.unwrap(), None);
}

#[tokio::test]
async fn ban_element_in_the_past_is_not_added() {
    let t = app();
    let nft = fake_nft(&t);
    ban(&t.state, STRANGER, "owner", "24h").await.unwrap();
    ban_element(&t.state, STRANGER, t.state.unix() - 5).await.unwrap();
    assert!(!nft.lock().unwrap().has("helm-ban", "ban4", STRANGER));
}

#[tokio::test]
async fn crowdsec_is_used_when_installed() {
    let t = app();
    fake_nft(&t);
    write(&t.state.config.paths.cscli_bins[0], "");
    t.runner.on(&["cscli"], "");
    t.runner.on(&["cscli", "decisions", "list"], r#"[{"decisions": [{"id": 1, "value": "45.33.2.3"}]}]"#);
    let state = ban(&t.state, STRANGER, "owner", "permanent").await.unwrap();
    assert_eq!(state.crowdsec, Some(true));
    assert!(t.runner.called(&["cscli", "decisions", "add", "--ip", STRANGER, "--duration", "876000h", "--reason", "helm"]));
    ban(&t.state, STRANGER, "owner", "24h").await.unwrap();
    assert!(t.runner.called(&["cscli", "decisions", "add", "--ip", STRANGER, "--duration", "24h", "--reason", "helm"]));
    t.runner.on_fail(&["cscli", "decisions", "list"], 1, "lapi down");
    let state = unban(&t.state, STRANGER).await.unwrap();
    assert_eq!(state.crowdsec, None, "unknown, not a false 'not banned'");
    assert!(t.runner.called(&["cscli", "decisions", "delete", "--ip", STRANGER]));
    t.runner.on(&["cscli", "decisions", "list"], "null");
    assert_eq!(unban(&t.state, STRANGER).await.unwrap().crowdsec, Some(false));
}

#[tokio::test]
async fn crowdsec_add_failures_do_not_stop_a_ban() {
    let t = app();
    fake_nft(&t);
    write(&t.state.config.paths.cscli_bins[1], "");
    t.runner.on_timeout(&["cscli"]);
    let state = ban(&t.state, STRANGER, "owner", "24h").await.unwrap();
    assert!(state.firewall);
    assert_eq!(state.crowdsec, None);
}

// ---------------------------------------------------------------------------------------------------- Stalwart

async fn stalwart_app() -> (common::Stalwart, helm_core::testing::TestApp) {
    let (url, jmap) = stalwart_server().await;
    let t = app_with(|c| {
        c.stalwart_url = url;
        c.stalwart_env = Some(c.root.join("etc/stalwart.env"));
    });
    write(&t.state.config.stalwart_env.clone().unwrap(), "STALWART_HOSTNAME=mail.example.com\nSTALWART_ADMIN_KEY=\"s3cr3t-key\"\n");
    (jmap, t)
}

fn blocked(rows: Value) -> Vec<u8> {
    jmap_reply("x:BlockedIp/get", json!({"list": rows}))
}

#[tokio::test]
async fn stalwart_bans_are_read_with_the_admin_key() {
    let (jmap, t) = stalwart_app().await;
    let rows = json!([
        {"id": "b1", "address": "81.2.69.16", "createdAt": "2026-12-01T10:00:00Z", "reason": "portScanning"},
        {"id": "b2", "address": "36.1.0.0/16", "createdAt": "2026-12-01T11:00:00Z", "reason": "authFailure"},
        {"id": "b3", "address": "192.168.1.9", "createdAt": "2026-12-01T11:00:00Z"},
        {"id": "b4", "address": "85.214.1.1", "createdAt": "1 Dec 2026"},
        {"id": "b5", "createdAt": "2026-12-01T11:00:00Z"},
        {"id": "b6", "address": "nope", "createdAt": "2026-12-01T11:00:00Z"},
        {"id": "b7", "address": "100.64.0.0/10", "createdAt": "2026-12-01T11:00:00Z"}
    ]);
    jmap.lock().unwrap().answers.insert("x:BlockedIp/get".into(), blocked(rows));
    let bans = serde_json::to_value(stalwart_bans(&t.state).await).unwrap();
    let at = |h: u32| chrono::NaiveDate::from_ymd_opt(2026, 12, 1).unwrap().and_hms_opt(h, 0, 0).unwrap().and_utc().timestamp();
    assert_eq!(
        bans,
        json!([
            {"ip": "81.2.69.16", "source": "mail", "reason": "Port scan on mail", "reasonFr": "Scan de ports sur le mail",
             "bannedAt": at(10), "evidence": [], "stalwartId": "b1"},
            {"ip": "36.1.0.0/16", "source": "mail", "reason": "Failed mail logins", "reasonFr": "Connexions mail échouées",
             "bannedAt": at(11), "evidence": [], "stalwartId": "b2"}
        ])
    );
    let (auth, body) = jmap.lock().unwrap().calls[0].clone();
    assert_eq!(auth, "Bearer s3cr3t-key");
    assert_eq!(body["methodCalls"], json!([["x:BlockedIp/get", {"accountId": "c", "ids": null}, "0"]]));
}

#[tokio::test]
async fn stalwart_unreachable_or_unconfigured() {
    let (jmap, t) = stalwart_app().await;
    jmap.lock().unwrap().answers.insert("x:BlockedIp/get".into(), b"<html>502 Bad Gateway</html>".to_vec());
    assert!(stalwart_bans(&t.state).await.is_empty());
    jmap.lock()
        .unwrap()
        .answers
        .insert("x:BlockedIp/get".into(), json!({"methodResponses": [["error", {"type": "unknownMethod"}, "0"]]}).to_string().into_bytes());
    assert!(stalwart_bans(&t.state).await.is_empty());
    jmap.lock().unwrap().answers.insert("x:BlockedIp/get".into(), json!({"sessionState": "1"}).to_string().into_bytes());
    assert!(stalwart_bans(&t.state).await.is_empty(), "no methodResponses (Python: KeyError)");
    write(&t.state.config.stalwart_env.clone().unwrap(), "STALWART_HOSTNAME=mail.example.com\n");
    assert!(stalwart_bans(&t.state).await.is_empty(), "no admin key");
    let t = app(); // mail not installed, and nothing listens on the default URL
    assert!(stalwart_bans(&t.state).await.is_empty());
    let t = app_with(|c| c.stalwart_env = Some(c.root.join("etc/stalwart.env")));
    write(&t.state.config.stalwart_env.clone().unwrap(), "STALWART_ADMIN_KEY=k\n");
    assert!(stalwart_bans(&t.state).await.is_empty(), "connection refused");
}

#[tokio::test]
async fn unban_clears_mail_bans_and_syncs() {
    let (jmap, t) = stalwart_app().await;
    fake_nft(&t);
    jmap.lock().unwrap().answers.insert(
        "x:BlockedIp/get".into(),
        blocked(json!([
            {"id": "b1", "address": STRANGER, "createdAt": "2026-12-01T10:00:00Z"},
            {"id": "b2", "address": "45.0.0.9", "createdAt": "2026-12-01T10:00:00Z"}
        ])),
    );
    let sync = t.state.config.paths.stalwart_ban_sync.clone();
    script(&sync);
    t.runner.on(&[sync.to_str().unwrap()], "synced\n");
    unban(&t.state, STRANGER).await.unwrap();
    let sets: Vec<Value> = jmap
        .lock()
        .unwrap()
        .calls
        .iter()
        .filter(|c| c.1.pointer("/methodCalls/0/0") == Some(&json!("x:BlockedIp/set")))
        .map(|c| c.1["methodCalls"][0][1].clone())
        .collect();
    assert_eq!(sets, [json!({"accountId": "c", "destroy": ["b1"]})]);
    assert_eq!(t.runner.calls_to(&[sync.to_str().unwrap()]).len(), 1);
}

#[tokio::test]
async fn unban_with_a_broken_stalwart_is_an_internal_error() {
    let (jmap, t) = stalwart_app().await;
    fake_nft(&t);
    {
        let mut j = jmap.lock().unwrap();
        j.answers
            .insert("x:BlockedIp/get".into(), blocked(json!([{"id": "b1", "address": STRANGER, "createdAt": "2026-12-01T10:00:00Z"}])));
        j.answers.insert("x:BlockedIp/set".into(), b"oops".to_vec());
    }
    let e = unban(&t.state, STRANGER).await.unwrap_err();
    assert!(matches!(e, ApiError::Internal(_)), "Python let the error through: {e:?}");
}

// ------------------------------------------------------------------------------------------------------ allow

fn count_refreshes(t: &helm_core::testing::TestApp) -> Arc<AtomicUsize> {
    let n = Arc::new(AtomicUsize::new(0));
    let c = n.clone();
    let hook: helm_core::state::Hook = Arc::new(move |_| {
        let c = c.clone();
        Box::pin(async move {
            c.fetch_add(1, Ordering::SeqCst);
        })
    });
    let _ = t.state.hooks.firewall_refresh.set(hook);
    n
}

#[tokio::test]
async fn allow_refuses_non_public() {
    let t = app();
    for ip in ["10.0.0.1", "127.0.0.1", "fe80::1%eth0", "nonsense", "0.0.0.0", "::ffff:192.168.1.1"] {
        let e = allow(&t.state, ip, "owner").await.unwrap_err();
        assert_eq!(e.to_string(), "Only a public IP address can be allowed", "{ip}");
    }
    assert!(allowed_ips(&t.state).await.unwrap().is_empty());
}

#[tokio::test]
async fn allow_unbans_and_refreshes_the_firewall() {
    let t = app();
    let nft = fake_nft(&t);
    let refreshes = count_refreshes(&t);
    ban(&t.state, STRANGER, "owner", "24h").await.unwrap();
    allow(&t.state, STRANGER, "owner").await.unwrap();
    assert!(!nft.lock().unwrap().has("helm-ban", "ban4", STRANGER));
    assert_eq!(allowed_ips(&t.state).await.unwrap(), [STRANGER]);
    assert!(is_allowed(&t.state, STRANGER).await.unwrap());
    for _ in 0..100 {
        if refreshes.load(Ordering::SeqCst) > 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert_eq!(refreshes.load(Ordering::SeqCst), 1);
    assert!(!t.state.config.paths.jail_local.exists(), "no fail2ban, no jail.local edits");
}

#[tokio::test]
async fn allow_tells_fail2ban() {
    let t = app();
    fake_nft(&t);
    let f2b = fake_f2b(&t, &[]);
    write(&t.state.config.paths.jail_local, "[DEFAULT]\nignoreip = 127.0.0.1/8\n");
    allow(&t.state, "::ffff:45.33.6.6", "owner").await.unwrap();
    assert_eq!(allowed_ips(&t.state).await.unwrap(), ["45.33.6.6"], "IPv4-mapped is stored as IPv4");
    assert!(ignore_list(&t.state).contains(&"45.33.6.6".to_owned()));
    let ignored = f2b.lock().unwrap().ignored.clone();
    assert_eq!(serde_json::to_value(ignored).unwrap(), json!({"recidive": ["45.33.6.6"], "sshd": ["45.33.6.6"]}));
    allow(&t.state, "45.33.6.6", "owner").await.unwrap();
    let text = std::fs::read_to_string(&t.state.config.paths.jail_local).unwrap();
    assert_eq!(text.matches("45.33.6.6").count(), 1, "no duplicate in jail.local");
}

#[tokio::test]
async fn allowed_network_from_jail_local() {
    let t = app();
    write(&t.state.config.paths.jail_local, "[DEFAULT]\nignoreip = 45.40.0.0/16\n");
    assert!(is_allowed(&t.state, "45.40.3.3").await.unwrap());
    assert!(!is_allowed(&t.state, "45.41.3.3").await.unwrap());
}

// ------------------------------------------------------------------------------------------------- ignore list

#[tokio::test]
async fn ignore_list_reads_the_default_section() {
    let t = app();
    write(
        &t.state.config.paths.jail_local,
        "[DEFAULT]\nignoreip = 127.0.0.1/8 ::1, 45.33.9.9 # office\n    10.1.0.0/16,host.example.com\nbantime = 1h\n\n[sshd]\nignoreip = 45.33.8.8\n",
    );
    assert_eq!(ignore_list(&t.state), ["127.0.0.0/8", "::1", "45.33.9.9", "10.1.0.0/16"]);
    write(&t.state.config.paths.jail_local, "ignoreip = 1.2.3.4\n");
    assert!(ignore_list(&t.state).is_empty(), "a line before any section is a broken file");
}

#[tokio::test]
async fn add_ignoreip_edits_only_default() {
    let t = app();
    let path = &t.state.config.paths.jail_local;
    write(path, "[sshd]\nignoreip = 1.1.1.1\n\n[DEFAULT]\nbantime = 1h\nignoreip = 127.0.0.1/8\n");
    add_ignoreip(&t.state, "45.33.7.7").unwrap();
    let text = std::fs::read_to_string(path).unwrap();
    assert!(text.contains("[sshd]\nignoreip = 1.1.1.1\n"));
    assert!(text.contains("ignoreip = 127.0.0.1/8 45.33.7.7\n"));
    assert_eq!(ignore_list(&t.state), ["127.0.0.0/8", "45.33.7.7"]);
}

#[tokio::test]
async fn add_ignoreip_creates_what_is_missing() {
    let t = app();
    let path = &t.state.config.paths.jail_local;
    write(path, "[DEFAULT]\nbantime = 1h\n");
    add_ignoreip(&t.state, "45.33.7.7").unwrap();
    assert!(ignore_list(&t.state).contains(&"45.33.7.7".to_owned()));
    std::fs::remove_file(path).unwrap();
    add_ignoreip(&t.state, "45.33.7.8").unwrap();
    assert!(ignore_list(&t.state).contains(&"45.33.7.8".to_owned()));
    write(path, "[sshd]\nenabled = true\n");
    add_ignoreip(&t.state, "45.33.7.9").unwrap();
    assert!(ignore_list(&t.state).contains(&"45.33.7.9".to_owned()));
    assert!(std::fs::read_to_string(path).unwrap().contains("[sshd]\nenabled = true"));
}

// ---------------------------------------------------------------------------------------------- fail2ban reads

#[tokio::test]
async fn only_running_fail2ban_bans_count() {
    let t = app();
    let now = t.state.unix();
    f2b_db(
        &t,
        &[
            ("sshd", "45.1.1.1", now - 100, 600, r#"{"failures": 5}"#),
            ("sshd", "45.1.1.2", now - 7200, 600, "{}"),
            ("recidive", "45.1.1.3", now - 999_999, -1, "not json"),
            ("traefik-probe", "45.1.1.4", now - 50, 3600, r#"{"matches": [["GET", "/.env"]]}"#),
        ],
    );
    let active = f2b_bans(&t.state, None, None, true).await.unwrap();
    let ips: BTreeSet<String> = active.iter().map(|b| b.ip.clone()).collect();
    assert_eq!(ips, set(&["45.1.1.1", "45.1.1.3", "45.1.1.4"]));
    let by = |ip: &str| active.iter().find(|b| b.ip == ip).unwrap().clone();
    assert_eq!(by("45.1.1.1").reason, "5 SSH attempts");
    assert_eq!(by("45.1.1.3").reason, "Banned again after earlier bans");
    assert_eq!(by("45.1.1.4").evidence, Some(vec!["GET /.env".to_owned()]));
    assert_eq!(f2b_bans(&t.state, None, None, false).await.unwrap().len(), 4, "history keeps all of them");
    assert!(f2b_bans(&t.state, None, Some("45.1.1.2"), true).await.unwrap().is_empty());
    assert_eq!(f2b_bans(&t.state, Some(1), None, false).await.unwrap().len(), 1);
    assert_eq!(f2b_bans(&t.state, None, None, false).await.unwrap()[0].ip, "45.1.1.4", "newest first");
}

#[tokio::test]
async fn fail2ban_old_schema_without_bantime() {
    let t = app();
    let path = &t.state.config.paths.f2b_db;
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let con = rusqlite::Connection::open(path).unwrap();
    con.execute("CREATE TABLE bans(jail TEXT, ip TEXT, timeofban INT, data JSON)", []).unwrap();
    con.execute("INSERT INTO bans VALUES('sshd','45.1.1.1',1,'{}')", []).unwrap();
    drop(con);
    assert_eq!(f2b_bans(&t.state, None, None, true).await.unwrap().len(), 1);
}

#[tokio::test]
async fn fail2ban_without_a_database_or_with_a_broken_one() {
    let t = app();
    assert!(f2b_bans(&t.state, None, None, true).await.unwrap().is_empty());
    write(&t.state.config.paths.f2b_db, "not sqlite");
    assert!(f2b_bans(&t.state, None, None, true).await.is_err());
}

#[tokio::test]
async fn fail2ban_jails() {
    let t = app();
    fake_f2b(&t, &[(STRANGER, &["sshd"]), ("45.1.1.1", &["sshd", "recidive"])]);
    let jails = serde_json::to_value(f2b_jails(&t.state).await.unwrap()).unwrap();
    assert_eq!(jails[0]["name"], "sshd");
    assert_eq!(jails[0]["banned"], 2);
    assert_eq!(jails[0]["ips"], json!(["45.1.1.1", STRANGER]));
    assert_eq!(jails[1]["name"], "recidive");
    let t = app();
    t.runner.on_missing(&["fail2ban-client"]);
    assert!(f2b_jails(&t.state).await.unwrap_err().to_string().starts_with("Could not run: fail2ban-client"));
}

#[tokio::test]
async fn banned_ips_from_fail2ban() {
    let t = plain_app();
    t.runner.on(
        &["fail2ban-client", "banned"],
        "[{'sshd': ['81.2.69.16', '2a01:cb00::5']}, {'traefik-scan': ['bogus', '85.214.1.1']}, {'recidive': []}]\n",
    );
    assert_eq!(banned_ips(&t.state).await, set(&["81.2.69.16", "2a01:cb00::5", "85.214.1.1"]));
}

#[tokio::test]
async fn banned_ips_without_fail2ban() {
    let t = plain_app();
    assert!(banned_ips(&t.state).await.is_empty());
    t.runner.on_fail(&["fail2ban-client"], 1, "Permission denied");
    assert!(banned_ips(&t.state).await.is_empty());
}

fn v4(n: u128) -> String {
    std::net::Ipv4Addr::from(n as u32).to_string()
}

#[tokio::test]
async fn blocklist_ranges_merge_every_element_shape() {
    let t = plain_app();
    let nft = json!({"nftables": [{"metainfo": {"version": "1.0.6", "json_schema_version": 1}},
        {"set": {"family": "inet", "name": "v4", "table": "blocklist", "type": "ipv4_addr", "flags": ["interval"],
                 "elem": ["45.9.20.1", {"prefix": {"addr": "45.9.20.0", "len": 24}}, {"range": ["45.9.21.0", "45.9.21.255"]},
                          {"elem": {"val": {"prefix": {"addr": "92.118.39.0", "len": 24}}, "timeout": 86400, "expires": 500}},
                          "203.0.113.5", "not-an-ip", {"weird": 1}, 7, {"prefix": {"addr": "1.2.3.0"}},
                          {"prefix": {"addr": "10.0.0.0", "len": 30}}, {"elem": {"timeout": 5}}]}}]});
    t.runner.on(&["nft", "-j", "list", "set", "inet", "blocklist", "v4"], &nft.to_string());
    let (starts, ends) = blocklist_ranges(&t.state).await;
    let spans: Vec<(String, String)> = starts.iter().zip(&ends).map(|(a, b)| (v4(*a), v4(*b))).collect();
    let want = [("10.0.0.0", "10.0.0.3"), ("45.9.20.0", "45.9.21.255"), ("92.118.39.0", "92.118.39.255"), ("203.0.113.5", "203.0.113.5")];
    assert_eq!(spans, want.map(|(a, b)| (a.to_owned(), b.to_owned())));
}

#[tokio::test]
async fn blocklist_ranges_without_the_set() {
    let t = plain_app();
    t.runner.on(&["nft"], "");
    assert_eq!(blocklist_ranges(&t.state).await, (vec![], vec![]));
    t.runner.on_missing(&["nft"]);
    assert_eq!(blocklist_ranges(&t.state).await, (vec![], vec![]));
    t.runner.on(&["nft"], r#"{"nftables": [{"metainfo": {}}]}"#);
    assert_eq!(blocklist_ranges(&t.state).await, (vec![], vec![]));
}

#[test]
fn ip_blocked_finds_the_range() {
    let n = |ip: &str| u128::from(u32::from(ip.parse::<std::net::Ipv4Addr>().unwrap()));
    let (starts, ends) = (vec![n("45.9.20.0"), n("92.118.39.0")], vec![n("45.9.21.255"), n("92.118.39.255")]);
    assert!(ip_blocked("45.9.20.0", &starts, &ends));
    assert!(ip_blocked("45.9.21.255", &starts, &ends));
    assert!(ip_blocked("92.118.39.77", &starts, &ends));
    assert!(!ip_blocked("45.9.22.0", &starts, &ends), "between ranges");
    assert!(!ip_blocked("1.1.1.1", &starts, &ends), "before the first");
    assert!(!ip_blocked("2a01:cb00::5", &starts, &ends));
    assert!(!ip_blocked("garbage", &starts, &ends));
    assert!(!ip_blocked("45.9.20.1", &[], &[]));
}

#[tokio::test]
async fn nft_count_sums_elements_of_each_set() {
    let t = plain_app();
    t.runner.on_fn(&["nft"], |cmd| {
        let answer = match cmd.argv.last().unwrap().as_str() {
            "allow4" => json!({"nftables": [{"metainfo": {}}, {"set": {"name": "allow4", "elem": ["41.82.0.0/16", {"prefix": {"addr": "2.0.0.0", "len": 16}}]}}]}).to_string(),
            "allow6" => json!({"nftables": [{"set": {"name": "allow6"}}]}).to_string(),
            "blocked4" => "nope".to_owned(),
            _ => json!({"error": 1}).to_string(),
        };
        ok(&answer)
    });
    assert_eq!(nft_count(&t.state, "helm-geo", &["allow4", "allow6", "blocked4", "blocked6"]).await, 2);
    assert_eq!(t.runner.calls()[0].argv, ["nft", "-j", "list", "set", "inet", "helm-geo", "allow4"]);
    assert_eq!(nft_count(&t.state, "helm-geo", &[]).await, 0);
}
