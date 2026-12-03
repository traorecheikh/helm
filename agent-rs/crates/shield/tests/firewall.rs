//! Region blocking, the SSH lock, lockdown, perimeter controls and `firewall_refresh` against a stateful fake `nft`
//! (Python `test_shield.py` GeoTest, SshLockTest, PanicTest and the matching EdgeTest cases).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::*;
use helm_core::geo::{COUNTRIES, zone_path};
use helm_core::hostinfo::phone_ips;
use helm_shield::lockdown::{PANIC_EXPIRY_UNIT, panic_apply, panic_round, panic_state};
use helm_shield::nft::{nft_elements, nft_table_live, perimeter_set, perimeter_state};
use helm_shield::region::{GeoWatch, blocked_codes, firewall_refresh, geo_applied, geo_apply, geo_overview, geo_refresh, ssh_lock_apply};
use serde_json::{Value, json};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

fn keep(ips: &[&str]) -> Vec<String> {
    ips.iter().map(|s| (*s).to_owned()).collect()
}

// ------------------------------------------------------------------------------------------------------ geo

#[tokio::test]
async fn blocked_codes_skip_unknown_and_always_allowed() {
    let t = app();
    assert_eq!(blocked_codes(&t.state, &json!({"countries": ["fr", "XX", "SN"]})), ["FR"]);
    let africa = blocked_codes(&t.state, &json!({"continents": ["Africa", "Atlantis"]}));
    assert!(africa.contains(&"NG".to_owned()));
    assert!(!africa.contains(&"SN".to_owned()), "always allowed wins over a continent");
    assert!(!africa.contains(&"FR".to_owned()));
    assert!(blocked_codes(&t.state, &json!({})).is_empty());
    assert!(blocked_codes(&t.state, &json!({"countries": 5, "continents": [7]})).is_empty());
}

#[tokio::test]
async fn geo_blocks_both_families_and_keeps_trusted_open() {
    let t = app();
    let nft = fake_nft(&t);
    phone(&t, PHONE, "owner", None);
    write(&t.state.config.paths.jail_local, "[DEFAULT]\nignoreip = 2.0.9.9\n");
    let count = geo_apply(&t.state, &json!({"countries": ["FR", "US"]}), &keep(&["2.0.8.8"])).await.unwrap();
    assert_eq!(count, 3);
    {
        let n = nft.lock().unwrap();
        assert!(n.has("helm-geo", "blocked4", "2.0.1.1"));
        assert!(n.has("helm-geo", "blocked4", "3.0.1.1"));
        assert!(n.has("helm-geo", "blocked6", "2a01:cb00::5"), "IPv6 is blocked too");
        assert!(!n.has("helm-geo", "blocked4", "41.82.1.1"));
        for ip in ["2.0.9.9", "2.0.8.8", PHONE, "173.245.48.9", "10.2.3.4", "100.64.0.1"] {
            assert!(n.has("helm-geo", "allow4", ip), "{ip}");
        }
        assert!(n.has("helm-geo", "allow6", "2400:cb00::1"));
        assert!(n.has("helm-geo", "allow6", "fd00::1"));
        let text = n.text("helm-geo");
        for hook in ["input", "forward"] {
            let chain = text.lines().find(|l| l.contains(&format!("chain {hook} "))).unwrap();
            assert!(chain.contains("tcp dport { 25, 80 } accept"), "mail and certificate checks stay open");
            assert!(chain.find("@allow4").unwrap() < chain.find("@blocked4").unwrap());
            assert!(chain.contains("ip6 saddr @blocked6 drop"));
        }
    }
    let applied = serde_json::to_value(geo_applied(&t.state).await).unwrap();
    assert_eq!(applied, json!({"active": true, "ranges": 3, "requested": 0, "ipv6": true, "openPorts": [25, 80]}));
}

#[tokio::test]
async fn geo_reapply_replaces_the_table() {
    let t = app();
    let nft = fake_nft(&t);
    geo_apply(&t.state, &json!({"countries": ["FR"]}), &[]).await.unwrap();
    geo_apply(&t.state, &json!({"countries": ["US"]}), &[]).await.unwrap();
    let n = nft.lock().unwrap();
    assert!(!n.has("helm-geo", "blocked4", "2.0.1.1"));
    assert!(n.has("helm-geo", "blocked4", "3.0.1.1"));
    assert!(!n.has("helm-geo", "blocked6", "2a01:cb00::5"), "an empty set is still valid");
    assert!(n.text("helm-geo").contains("set blocked6 { type ipv6_addr; flags interval; auto-merge; }"));
}

#[tokio::test]
async fn geo_nothing_blocked_removes_the_table() {
    let t = app();
    let nft = fake_nft(&t);
    geo_apply(&t.state, &json!({"countries": ["FR"]}), &[]).await.unwrap();
    assert_eq!(geo_apply(&t.state, &json!({"countries": []}), &[]).await.unwrap(), 0);
    assert!(!nft.lock().unwrap().has_table("helm-geo"));
    assert_eq!(geo_apply(&t.state, &json!({}), &[]).await.unwrap(), 0, "removing what is not there is fine");
    let applied = geo_applied(&t.state).await;
    assert!(!applied.active);
    assert_eq!((applied.ranges, applied.ipv6), (0, false));
}

#[tokio::test]
async fn geo_refuses_without_zone_lists() {
    let t = app();
    let nft = fake_nft(&t);
    let e = geo_apply(&t.state, &json!({"countries": ["DE"]}), &[]).await.unwrap_err();
    assert_eq!(e.to_string(), "The country IP lists are not downloaded yet, nothing was blocked. Try again in a few minutes.");
    assert!(!nft.lock().unwrap().has_table("helm-geo"));
}

#[tokio::test]
async fn geo_nft_failure_is_reported() {
    let t = app();
    let nft = fake_nft(&t);
    nft.lock().unwrap().refuse = Some((String::new(), "Error: Could not process rule".into()));
    let e = geo_apply(&t.state, &json!({"countries": ["FR"]}), &[]).await.unwrap_err();
    assert!(matches!(e, helm_core::ApiError::BadRequest(_)));
    assert_eq!(e.to_string(), "Firewall refused the region rules: Error: Could not process rule");
}

#[tokio::test]
async fn geo_nft_missing_is_an_internal_error() {
    let t = app();
    t.runner.on_missing(&["nft"]);
    let e = geo_apply(&t.state, &json!({"countries": ["FR"]}), &[]).await.unwrap_err();
    assert!(matches!(e, helm_core::ApiError::Internal(_)), "{e:?}");
}

#[tokio::test]
async fn geo_overview_counts_bans_and_attempts() {
    let t = app();
    let now = t.state.unix();
    f2b_db(&t, &[("sshd", "2.0.3.3", now, 600, "{}"), ("sshd", "10.0.0.1", now, 600, "{}"), ("sshd", "2.0.3.4", now - 9999, 600, "{}")]);
    save_state(&t, "geo.json", &json!({"countries": ["US"], "continents": []}));
    t.runner.on(&["journalctl"], "Invalid user admin from 2.0.4.4 port 22\nFailed password for root from 3.0.0.9 port 1\nnoise\n");
    let o = geo_overview(&t.state).await.unwrap();
    let row = |cc: &str| o.countries.iter().find(|r| r.code == cc).unwrap().clone();
    assert_eq!(row("FR").bans, 1, "expired and private bans are not counted");
    assert_eq!(row("FR").attempts_24h, 1);
    assert_eq!(row("US").attempts_24h, 1);
    assert!(row("US").blocked);
    assert!(row("SN").protected);
    assert_eq!(o.total_bans, 1);
    assert!(o.zones_loaded);
    assert_eq!(o.recent[0].country, "FR");
    assert_eq!(o.countries.len(), COUNTRIES.len());
    assert_eq!(o.blocked_countries, ["US"]);
    assert_eq!(o.always_allowed, ["SN"]);
    let europe = o.continents.iter().find(|c| c.name == "Europe").unwrap();
    assert_eq!(europe.bans, 1);
    assert!(!europe.blocked);
    let journal = t.runner.calls_to(&["journalctl"]);
    assert_eq!(journal[0].argv, ["journalctl", "-u", "ssh", "--since", "-24h", "--no-pager", "-q", "-o", "cat"]);
}

#[tokio::test]
async fn geo_overview_counts_unknown_countries_nowhere() {
    let t = app();
    f2b_db(&t, &[("sshd", "9.9.9.9", t.state.unix(), 600, "{}")]);
    t.runner.on(&["journalctl"], "");
    let o = geo_overview(&t.state).await.unwrap();
    assert_eq!(o.total_bans, 1);
    assert_eq!(o.countries.iter().map(|r| r.bans).sum::<i64>(), 0);
    assert_eq!(o.recent[0].country, "");
}

// --------------------------------------------------------------------------------------------------- SSH lock

#[tokio::test]
async fn ssh_lock_is_off_without_home_countries() {
    let t = app_with(|c| c.ssh_allow_countries = Vec::new());
    let nft = fake_nft(&t);
    nft.lock().unwrap().apply("table inet helm-ssh").unwrap();
    assert_eq!(ssh_lock_apply(&t.state).await.unwrap(), 0);
    assert!(!nft.lock().unwrap().has_table("helm-ssh"));
}

#[tokio::test]
async fn ssh_lock_is_off_while_a_home_list_is_missing() {
    let t = app_with(|c| c.ssh_allow_countries = vec!["SN".into(), "DE".into()]);
    let nft = fake_nft(&t);
    nft.lock().unwrap().apply("table inet helm-ssh").unwrap();
    assert_eq!(ssh_lock_apply(&t.state).await.unwrap(), 0);
    assert!(!nft.lock().unwrap().has_table("helm-ssh"), "never lock the owner out on a guess");
}

#[tokio::test]
async fn ssh_lock_allows_home_phones_allowed_and_carrier_nat() {
    let t = app();
    let nft = fake_nft(&t);
    phone(&t, PHONE, "owner", None);
    phone(&t, "2a01:cb00::77", "owner2", None);
    write(&t.state.config.paths.jail_local, "[DEFAULT]\nignoreip = 3.0.0.5\n");
    assert!(ssh_lock_apply(&t.state).await.unwrap() > 0);
    let n = nft.lock().unwrap();
    for ip in ["41.82.1.1", PHONE, "3.0.0.5", "100.64.3.3", "10.0.0.1", "127.0.0.1"] {
        assert!(n.has("helm-ssh", "allow4", ip), "{ip}");
    }
    for ip in ["2c0f:f0f8::1", "2a01:cb00::77", "fe80::1"] {
        assert!(n.has("helm-ssh", "allow6", ip), "{ip}");
    }
    assert!(!n.has("helm-ssh", "allow4", "173.245.48.9"), "Cloudflare never needs SSH");
    assert!(!n.has("helm-ssh", "allow4", "2.0.1.1"));
    let text = n.text("helm-ssh");
    assert!(text.contains("tcp dport 22 meta nfproto ipv4 drop"));
    assert!(text.contains("tcp dport 22 meta nfproto ipv6 drop"), "IPv6 SSH is locked as well");
}

#[tokio::test]
async fn ssh_lock_leaves_ipv6_open_without_a_home_ipv6_list() {
    let t = app();
    let nft = fake_nft(&t);
    std::fs::remove_file(zone_path(&t.state.config.paths.state, "sn", 6)).unwrap();
    ssh_lock_apply(&t.state).await.unwrap();
    let text = nft.lock().unwrap().text("helm-ssh");
    assert!(text.contains("ipv4 drop"));
    assert!(!text.contains("ipv6 drop"));
}

#[tokio::test]
async fn ssh_lock_refused_by_nft_keeps_ssh_open() {
    let t = app();
    let nft = fake_nft(&t);
    nft.lock().unwrap().refuse = Some((String::new(), "boom".into()));
    assert_eq!(ssh_lock_apply(&t.state).await.unwrap(), 0);
    assert!(!nft.lock().unwrap().has_table("helm-ssh"));
}

#[tokio::test]
async fn old_phone_addresses_expire() {
    let t = app();
    phone(&t, PHONE, "owner", Some(t.state.unix() - 8 * 86400));
    sql(&t, "UPDATE devices SET last_ip=NULL", vec![]);
    assert!(!phone_ips(&t.state).await.unwrap().contains(&PHONE.to_owned()));
    phone(&t, PHONE, "owner", None);
    assert!(phone_ips(&t.state).await.unwrap().contains(&PHONE.to_owned()));
    sql(&t, "UPDATE devices SET revoked=1", vec![]);
    assert!(!phone_ips(&t.state).await.unwrap().contains(&PHONE.to_owned()), "a revoked phone keeps nothing open");
}

// ----------------------------------------------------------------------------------------------------- lockdown

#[tokio::test]
async fn lockdown_allows_only_trusted_and_keeps_ipv6_neighbours() {
    let t = app();
    let nft = fake_nft(&t);
    phone(&t, PHONE, "owner", None);
    panic_apply(&t.state, t.state.now() + 600.0, Some("45.33.5.5")).await.unwrap();
    {
        let n = nft.lock().unwrap();
        for ip in ["45.33.5.5", PHONE, "41.82.1.1", "173.245.48.1", "192.168.1.1"] {
            assert!(n.has("helm-panic", "allow4", ip), "{ip}");
        }
        assert!(n.has("helm-panic", "allow6", "2c0f:f0f8::1"), "home country over IPv6");
        assert!(!n.has("helm-panic", "allow4", "2.0.1.1"));
        let text = n.text("helm-panic");
        assert!(text.contains("nd-neighbor-solicit"), "without neighbour discovery the server drops off IPv6");
        for hook in ["input", "forward"] {
            let chain = text.lines().find(|l| l.contains(&format!("chain {hook} "))).unwrap();
            assert!(chain.trim_end().ends_with("ip6 saddr @allow6 accept; drop; }"), "everything else is dropped: {chain}");
        }
    }
    let state = panic_state(&t.state).await;
    assert!(state.active && state.enforced);
    assert_eq!(load_state(&t, "panic.json")["extra"], "45.33.5.5");
}

#[tokio::test]
async fn lockdown_requester_stays_allowed_after_a_reapply() {
    let t = app();
    let nft = fake_nft(&t);
    panic_apply(&t.state, t.state.now() + 600.0, Some("45.33.5.5")).await.unwrap();
    nft.lock().unwrap().tables.remove("helm-panic");
    assert!(!panic_state(&t.state).await.enforced);
    let until = load_state(&t, "panic.json")["until"].as_f64().unwrap();
    panic_apply(&t.state, until, None).await.unwrap();
    assert!(nft.lock().unwrap().has("helm-panic", "allow4", "45.33.5.5"));
}

#[tokio::test]
async fn lockdown_ignores_a_bad_extra_ip() {
    let t = app();
    fake_nft(&t);
    panic_apply(&t.state, t.state.now() + 600.0, Some("not an ip")).await.unwrap();
    assert_eq!(load_state(&t, "panic.json")["extra"], Value::Null);
}

#[tokio::test]
async fn lockdown_off() {
    let t = app();
    let nft = fake_nft(&t);
    panic_apply(&t.state, t.state.now() + 600.0, None).await.unwrap();
    panic_apply(&t.state, 0.0, None).await.unwrap();
    assert!(!nft.lock().unwrap().has_table("helm-panic"));
    assert_eq!(serde_json::to_value(panic_state(&t.state).await).unwrap(), json!({"active": false, "enforced": false, "until": null}));
    assert_eq!(load_state(&t, "panic.json"), json!({}));
}

#[tokio::test]
async fn lockdown_refused_by_nft_is_not_saved() {
    let t = app();
    let nft = fake_nft(&t);
    nft.lock().unwrap().refuse = Some(("helm-panic".into(), "Error: nope".into()));
    let e = panic_apply(&t.state, t.state.now() + 600.0, None).await.unwrap_err();
    assert_eq!(e.to_string(), "Firewall refused the lockdown rules: Error: nope");
    assert_eq!(load_state(&t, "panic.json"), json!({}));
    assert!(!panic_state(&t.state).await.active);
}

#[tokio::test]
async fn lockdown_dead_man_switch_is_scheduled_and_cleared() {
    let t = app();
    fake_nft(&t);
    std::fs::create_dir_all(&t.state.config.paths.systemd_runtime).unwrap();
    t.runner.install("systemd-run");
    t.runner.on(&["systemd-run"], "");
    t.runner.on(&["systemctl"], "");
    let until = t.state.unix() + 600;
    panic_apply(&t.state, until as f64, None).await.unwrap();
    let runs = t.runner.calls_to(&["systemd-run"]);
    assert_eq!(runs.len(), 1);
    let argv = &runs[0].argv;
    assert!(argv.contains(&format!("--unit={PANIC_EXPIRY_UNIT}")));
    assert!(argv.contains(&"--collect".to_owned()));
    assert!(argv.contains(&"--timer-property=AccuracySec=1s".to_owned()));
    let stamp = chrono::DateTime::from_timestamp(until, 0).unwrap().format("%Y-%m-%d %H:%M:%S").to_string();
    assert!(argv.contains(&format!("--on-calendar={stamp} UTC")), "{argv:?}");
    assert_eq!(argv[argv.len() - 4..], ["delete", "table", "inet", "helm-panic"]);
    assert_eq!(argv[argv.len() - 5], "/usr/bin/nft", "the nft found on PATH");
    panic_apply(&t.state, (until + 60) as f64, None).await.unwrap();
    let runs = t.runner.calls_to(&["systemd-run"]);
    assert_eq!(runs.len(), 2, "a changed end time replaces the switch");
    let later = chrono::DateTime::from_timestamp(until + 60, 0).unwrap().format("%H:%M:%S").to_string();
    assert!(runs[1].argv.join(" ").contains(&later));
    let stops = t.runner.calls_to(&["systemctl", "stop", "helm-panic-expire.timer", "helm-panic-expire.service"]).len();
    assert_eq!(stops, 2, "the old switch is stopped first");
    panic_apply(&t.state, 0.0, None).await.unwrap();
    assert_eq!(t.runner.calls_to(&["systemd-run"]).len(), 2, "off schedules nothing");
    assert_eq!(t.runner.calls_to(&["systemctl", "stop"]).len(), 3);
    assert_eq!(t.runner.calls_to(&["systemctl", "reset-failed"]).len(), 3);
}

#[tokio::test]
async fn lockdown_without_systemd_has_no_switch() {
    let t = app();
    fake_nft(&t);
    t.runner.install("systemd-run");
    panic_apply(&t.state, t.state.now() + 600.0, None).await.unwrap();
    assert!(!t.runner.called(&["systemd-run"]), "no /run/systemd/system: not a systemd host");
    std::fs::create_dir_all(&t.state.config.paths.systemd_runtime).unwrap();
    let t2 = app();
    fake_nft(&t2);
    std::fs::create_dir_all(&t2.state.config.paths.systemd_runtime).unwrap();
    panic_apply(&t2.state, t2.state.now() + 600.0, None).await.unwrap();
    assert!(!t2.runner.called(&["systemd-run"]), "systemd-run missing");
}

#[tokio::test]
async fn panic_watcher_reapplies_a_lost_lockdown_and_ends_it_on_time() {
    let t = app();
    let nft = fake_nft(&t);
    panic_apply(&t.state, t.state.now() + 600.0, None).await.unwrap();
    nft.lock().unwrap().tables.clear();
    panic_round(&t.state).await.unwrap();
    assert!(nft.lock().unwrap().has_table("helm-panic"));
    save_state(&t, "panic.json", &json!({"until": t.state.unix() - 1}));
    panic_round(&t.state).await.unwrap();
    assert!(!nft.lock().unwrap().has_table("helm-panic"));
    let events = published(&t);
    let (topic, data) = events.last().unwrap();
    assert_eq!(topic, "system");
    assert_eq!(data["kind"], "panic_off");
    assert_eq!(data["title"], "Lockdown ended");
    assert_eq!(data["titleFr"], "Verrouillage terminé");
    assert_eq!(load_state(&t, "panic.json"), json!({}));
}

#[tokio::test]
async fn panic_watcher_leaves_a_live_lockdown_alone() {
    let t = app();
    let nft = fake_nft(&t);
    panic_apply(&t.state, t.state.now() + 600.0, None).await.unwrap();
    let loads = nft.lock().unwrap().loads.len();
    panic_round(&t.state).await.unwrap();
    panic_round(&t.state).await.unwrap();
    assert_eq!(nft.lock().unwrap().loads.len(), loads, "nothing to do");
    assert!(published(&t).is_empty());
}

#[tokio::test]
async fn panic_watcher_without_a_lockdown_does_nothing() {
    let t = app();
    let nft = fake_nft(&t);
    panic_round(&t.state).await.unwrap();
    assert!(nft.lock().unwrap().loads.is_empty());
    assert!(!t.runner.called(&["nft", "list"]));
}

#[tokio::test]
async fn panic_watcher_error_ends_the_round() {
    let t = app();
    let nft = fake_nft(&t);
    panic_apply(&t.state, t.state.now() + 600.0, None).await.unwrap();
    {
        let mut n = nft.lock().unwrap();
        n.tables.clear();
        n.refuse = Some((String::new(), "Error: nope".into()));
    }
    assert!(panic_round(&t.state).await.is_err(), "the supervisor restarts the watcher");
}

#[tokio::test]
async fn firewall_refresh_rebuilds_everything_wanted() {
    let t = app();
    let nft = fake_nft(&t);
    save_state(&t, "geo.json", &json!({"countries": ["FR"], "continents": []}));
    panic_apply(&t.state, t.state.now() + 600.0, None).await.unwrap();
    nft.lock().unwrap().tables.clear();
    firewall_refresh(&t.state).await.unwrap();
    for table in ["helm-geo", "helm-panic", "helm-ssh"] {
        assert!(nft.lock().unwrap().has_table(table), "{table}");
    }
}

#[tokio::test]
async fn firewall_refresh_survives_failures() {
    let t = app();
    let nft = fake_nft(&t);
    save_state(&t, "geo.json", &json!({"countries": ["DE"], "continents": []})); // no zone list
    save_state(&t, "panic.json", &json!({"until": t.state.unix() + 600}));
    nft.lock().unwrap().refuse = Some(("table inet helm-panic {".into(), "Error: nope".into()));
    firewall_refresh(&t.state).await.unwrap();
    let n = nft.lock().unwrap();
    assert!(n.has_table("helm-ssh"));
    assert!(!n.has_table("helm-geo"));
    assert!(!n.has_table("helm-panic"));
}

#[tokio::test]
async fn firewall_refresh_with_nothing_wanted() {
    let t = app();
    let nft = fake_nft(&t);
    save_state(&t, "panic.json", &json!({"until": t.state.unix() - 10}));
    firewall_refresh(&t.state).await.unwrap();
    let n = nft.lock().unwrap();
    assert!(!n.has_table("helm-geo"));
    assert!(!n.has_table("helm-panic"));
    assert!(n.has_table("helm-ssh"));
}

#[tokio::test]
async fn firewall_refresh_hook_logs_and_never_fails() {
    let t = app();
    t.runner.on_missing(&["nft"]);
    let hook = helm_shield::firewall_refresh_hook();
    hook(t.state.clone()).await;
}

// ------------------------------------------------------------------------------------------------- zone refresh

/// A tar.gz with the given members (raw names, so `../` survives).
fn tarball(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    let mut b = tar::Builder::new(gz);
    for (name, data) in entries {
        let mut h = tar::Header::new_gnu();
        let raw = &mut h.as_gnu_mut().unwrap().name;
        raw[..name.len()].copy_from_slice(name.as_bytes());
        h.set_size(data.len() as u64);
        h.set_mode(0o644);
        h.set_entry_type(tar::EntryType::Regular);
        h.set_cksum();
        b.append(&h, *data).unwrap();
    }
    b.into_inner().unwrap().finish().unwrap()
}

/// What the fake ipdeny answers next: a tarball per family, an HTTP error or a broken archive.
#[derive(Clone)]
enum Zones {
    Ok(Vec<u8>, Vec<u8>),
    Down,
    Broken,
}

async fn ipdeny(outcomes: Vec<Zones>) -> (String, String, Arc<AtomicUsize>) {
    use axum::http::StatusCode;
    let hits = Arc::new(AtomicUsize::new(0));
    let queue = Arc::new(Mutex::new(outcomes));
    let current = Arc::new(Mutex::new(Zones::Down));
    let (h, q, c) = (hits.clone(), queue.clone(), current.clone());
    let v4 = axum::routing::get(move || {
        let (h, q, c) = (h.clone(), q.clone(), c.clone());
        async move {
            h.fetch_add(1, Ordering::SeqCst);
            let mut q = q.lock().unwrap();
            let next = if q.is_empty() { Zones::Down } else { q.remove(0) };
            *c.lock().unwrap() = next.clone();
            match next {
                Zones::Ok(a, _) => (StatusCode::OK, a),
                Zones::Down => (StatusCode::BAD_GATEWAY, b"down".to_vec()),
                Zones::Broken => (StatusCode::OK, b"not a tarball at all".to_vec()),
            }
        }
    });
    let c6 = current.clone();
    let v6 = axum::routing::get(move || {
        let c = c6.clone();
        async move {
            match c.lock().unwrap().clone() {
                Zones::Ok(_, b) => (StatusCode::OK, b),
                _ => (StatusCode::BAD_GATEWAY, b"down".to_vec()),
            }
        }
    });
    let app = axum::Router::new().route("/v4.tar.gz", v4).route("/v6.tar.gz", v6);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}/v4.tar.gz"), format!("http://{addr}/v6.tar.gz"), hits)
}

fn good_zones() -> Zones {
    Zones::Ok(
        tarball(&[("./de.zone", b"5.1.0.0/16\n"), ("./zz.zone", b"6.0.0.0/8\n"), ("./../evil.zone", b"7.0.0.0/8\n")]),
        tarball(&[("./de.zone", b"2a00:1::/32\n")]),
    )
}

#[tokio::test]
async fn geo_refresh_reads_both_tarballs() {
    let (v4, v6, _) = ipdeny(vec![good_zones()]).await;
    let t = app_with(|c| {
        c.no_lookups = false;
        c.zone_sources = [(4, v4), (6, v6)];
    });
    geo_refresh(&t.state).await.unwrap();
    assert_eq!(t.state.geo.local_country("5.1.2.3"), "DE");
    assert_eq!(t.state.geo.local_country("2a00:1::5"), "DE");
    assert!(!zone_path(&t.state.config.paths.state, "zz", 4).exists(), "not a country");
    assert_eq!(t.state.geo.local_country("7.1.1.1"), "");
    assert_eq!(t.state.geo.local_country("41.82.0.1"), "SN", "the other lists stay");
}

#[tokio::test]
async fn geo_refresh_failures_are_errors() {
    let (v4, v6, hits) = ipdeny(vec![Zones::Down, Zones::Broken]).await;
    let t = app_with(|c| {
        c.no_lookups = false;
        c.zone_sources = [(4, v4), (6, v6)];
    });
    assert!(geo_refresh(&t.state).await.is_err(), "HTTP error");
    assert!(geo_refresh(&t.state).await.is_err(), "not a tarball");
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    assert_eq!(t.state.geo.local_country("2.0.0.1"), "FR", "the lists in place are kept");
}

#[tokio::test]
async fn geo_refresh_is_off_without_lookups() {
    let (v4, v6, hits) = ipdeny(vec![good_zones()]).await;
    let t = app_with(|c| c.zone_sources = [(4, v4), (6, v6)]);
    geo_refresh(&t.state).await.unwrap();
    assert_eq!(hits.load(Ordering::SeqCst), 0, "no network");
}

#[tokio::test]
async fn geo_watcher_refreshes_daily_and_survives_errors() {
    let (v4, v6, hits) = ipdeny(vec![good_zones(), Zones::Down, Zones::Broken]).await;
    let t = app_with(|c| {
        c.no_lookups = false;
        c.zone_sources = [(4, v4), (6, v6)];
    });
    let nft = fake_nft(&t);
    let mut w = GeoWatch::start(&t.state).await.unwrap();
    assert!(nft.lock().unwrap().has_table("helm-ssh"), "the rules are rebuilt at start");
    w.round(&t.state).await;
    w.round(&t.state).await; // fresh: skipped
    t.clock.advance(86401.0);
    w.round(&t.state).await; // ipdeny down
    t.clock.advance(600.0);
    w.round(&t.state).await; // broken tarball: retried at once since the last success is a day old
    assert_eq!(hits.load(Ordering::SeqCst), 3, "first run, skipped while fresh, then daily retries after failures");
    assert!(nft.lock().unwrap().has_table("helm-ssh"));
}

#[tokio::test]
async fn geo_watcher_downloads_at_once_while_no_zone_is_loaded() {
    let (v4, v6, hits) = ipdeny(vec![Zones::Down, Zones::Down]).await;
    let t = app_with(|c| {
        c.no_lookups = false;
        c.zone_sources = [(4, v4), (6, v6)];
    });
    fake_nft(&t);
    std::fs::remove_dir_all(t.state.config.paths.state.join("zones")).unwrap();
    let mut w = GeoWatch::start(&t.state).await.unwrap();
    assert!(!t.state.geo.zones_loaded());
    w.round(&t.state).await;
    w.round(&t.state).await;
    assert_eq!(hits.load(Ordering::SeqCst), 2);
}

// ---------------------------------------------------------------------------------------------------- perimeter

#[tokio::test]
async fn tools_missing() {
    let t = app();
    t.runner.on_missing(&["nft"]);
    assert!(!nft_table_live(&t.state, "helm-geo").await);
    assert_eq!(nft_elements(&t.state, "helm-geo", "blocked4").await, None);
    assert!(!perimeter_state(&t.state, "lowtrust").await.unwrap().active);
    let t = app();
    fake_nft(&t);
    assert_eq!(nft_elements(&t.state, "helm-geo", "blocked4").await, None, "no such table");
    t.runner.on(&["nft", "-j"], "not json");
    assert_eq!(nft_elements(&t.state, "helm-geo", "blocked4").await, None);
    t.runner.on_timeout(&["nft"]);
    assert_eq!(nft_elements(&t.state, "helm-geo", "blocked4").await, None);
}

#[tokio::test]
async fn perimeter_tables() {
    let t = app();
    let nft = fake_nft(&t);
    let e = perimeter_set(&t.state, "lowtrust", true, "").await.unwrap_err();
    assert!(e.to_string().starts_with("Missing on the server: "), "{e}");
    assert!(e.to_string().ends_with("web-limit.nft"));
    let rules = t.state.config.paths.perimeter_file("web-limit.nft");
    let off = t.state.config.paths.perimeter_file("web-limit.off");
    write(
        &rules,
        "table inet web-limit\ndelete table inet web-limit\n\
         table inet web-limit { chain low_trust { type filter hook input priority 0; policy accept; }; }\n",
    );
    let state = perimeter_set(&t.state, "lowtrust", true, "").await.unwrap();
    assert_eq!(serde_json::to_value(state).unwrap(), json!({"wanted": true, "active": true}));
    assert!(!off.exists());
    let state = perimeter_set(&t.state, "lowtrust", false, "").await.unwrap();
    assert_eq!(serde_json::to_value(state).unwrap(), json!({"wanted": false, "active": false}));
    assert!(off.exists(), "off is remembered across reboots");
    assert!(!nft.lock().unwrap().has_table("web-limit"));
    perimeter_set(&t.state, "lowtrust", false, "").await.unwrap();
    write(&rules, "table inet something-else { }\n");
    let e = perimeter_set(&t.state, "lowtrust", true, "").await.unwrap_err();
    assert_eq!(e.to_string(), "The firewall did not take the change, check the agent log");
    nft.lock().unwrap().refuse = None;
    write(&rules, "nonsense\n");
    let e = perimeter_set(&t.state, "lowtrust", true, "").await.unwrap_err();
    assert!(e.to_string().starts_with("Command failed: nft: "), "{e}");
    assert!(perimeter_state(&t.state, "nothing").await.is_err());
}

#[tokio::test]
async fn origin_lock_flag_means_on() {
    let t = app();
    let nft = fake_nft(&t);
    t.state.cache.set(
        "dns",
        vec![helm_watch::dto::DnsRow {
            host: "helm.example.com".into(),
            a: vec![],
            aaaa: vec![],
            status: "proxied".into(),
            server_ip: String::new(),
        }],
    );
    write(
        &t.state.config.paths.perimeter_file("origin-lock.nft"),
        "table inet origin-lock { chain gate { type filter hook input priority 0; policy accept; }; }\n",
    );
    let flag = t.state.config.paths.perimeter_file("origin-lock.on");
    assert!(!perimeter_state(&t.state, "originlock").await.unwrap().wanted);
    perimeter_set(&t.state, "originlock", true, "HELM.example.com:443").await.unwrap();
    assert!(flag.exists());
    assert!(nft.lock().unwrap().has_table("origin-lock"));
    assert!(perimeter_state(&t.state, "originlock").await.unwrap().wanted);
    let e = perimeter_set(&t.state, "originlock", true, "").await.unwrap_err();
    assert_eq!(
        e.to_string(),
        "This phone reaches the server through an address without Cloudflare: origin lock would cut it off. Turn on \
         the Cloudflare proxy for it first."
    );
    perimeter_set(&t.state, "originlock", false, "").await.unwrap();
    assert!(!flag.exists());
}
