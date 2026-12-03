//! Background passes and the CLI of the access module (Python `test_threads.py` LoginWatcherTest, `test_routes.py`
//! EntryPointsTest reset and ServeTest pairing code).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::*;
use helm_access::logins::{LOGIN_COUNTRIES, LoginWatch};
use helm_core::runner::{Output, RunError};
use helm_core::testing::TestApp;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

fn zones(t: &TestApp, cc: &str, net: &str) {
    let path = helm_core::geo::zone_path(&t.state.config.paths.state, cc, 4);
    t.write(&path, &format!("{net}\n"));
    t.state.geo.reload(&t.state.config.paths.state);
}

fn saved_countries(t: &TestApp) -> Vec<String> {
    helm_core::jsonfile::load_json(&t.state.config.paths.state, LOGIN_COUNTRIES, Vec::new())
}

fn line(at: i64, ip: &str) -> String {
    format!("{at}.0 srv sshd[1]: Accepted publickey for root from {ip} port 1 ssh2\n")
}

#[tokio::test]
async fn new_country_alert_and_errors() {
    let t = app();
    zones(&t, "fr", "45.1.0.0/16");
    helm_core::jsonfile::save_json(&t.state.config.paths.state, LOGIN_COUNTRIES, &["SN"]).unwrap();
    let rounds = Arc::new(AtomicUsize::new(0));
    let r = rounds.clone();
    t.runner.on_fn(&["journalctl"], move |_| {
        let out = match r.fetch_add(1, Ordering::SeqCst) {
            0 => format!("{}{}", line(10, "45.1.1.1"), line(11, "10.0.0.1")),
            1 => return Err(RunError::Timeout("journalctl".into(), 60)),
            _ => line(12, "45.1.1.2"),
        };
        Ok(Output { code: Some(0), stdout: out, stderr: String::new() })
    });
    let mut watch = LoginWatch::start(&t.state).await;
    assert_eq!(rounds.load(Ordering::SeqCst), 0, "known countries: no first-run scan");
    let start = watch.last;
    assert_eq!(start, t.state.unix());
    for _ in 0..3 {
        watch.round(&t.state).await;
    }
    let calls = t.runner.calls_to(&["journalctl"]);
    assert_eq!(calls[0].argv[4], format!("@{start}"));
    let events: Vec<_> = t.state.events.history().into_iter().filter(|e| e["type"] == "system").collect();
    assert_eq!(events.len(), 1, "one alert per new country");
    let e = &events[0];
    assert_eq!(e["kind"], "new_login_place");
    assert_eq!(e["title"], "SSH login from a new country: FR");
    assert_eq!(e["message"], "root from 45.1.1.1 by publickey. If this was not you, revoke the key now.");
    assert_eq!(e["titleFr"], "Connexion SSH depuis un nouveau pays : FR");
    assert_eq!(e["messageFr"], "root depuis 45.1.1.1 par publickey. Si ce n’était pas vous, révoquez la clé maintenant.");
    assert_eq!(saved_countries(&t), ["FR", "SN"]);
    assert_eq!(watch.seen.iter().cloned().collect::<Vec<_>>(), ["FR", "SN"]);
}

#[tokio::test]
async fn first_run_learns_known_countries() {
    let t = app();
    zones(&t, "sn", "45.1.0.0/16");
    t.runner.on(&["journalctl"], &format!("{}{}{}", line(10, "45.1.1.1"), line(11, "10.0.0.1"), line(12, "85.1.1.1")));
    let watch = LoginWatch::start(&t.state).await;
    assert_eq!(t.runner.calls_to(&["journalctl"])[0].argv[4], "-30d");
    assert_eq!(saved_countries(&t), ["SN"], "unknown countries ('') are not remembered");
    assert_eq!(watch.seen.len(), 1);
    assert!(t.state.events.history().is_empty(), "the first run never alerts");
}

#[tokio::test]
async fn journal_position_moves_past_each_login() {
    let t = app();
    helm_core::jsonfile::save_json(&t.state.config.paths.state, LOGIN_COUNTRIES, &["SN"]).unwrap();
    let mut watch = LoginWatch::start(&t.state).await;
    let ahead = watch.last + 100;
    t.runner.on(&["journalctl"], &line(ahead, "10.0.0.1"));
    watch.round(&t.state).await;
    assert_eq!(watch.last, ahead + 1, "private logins still move the position");
    t.runner.on(&["journalctl"], &line(5, "10.0.0.1"));
    watch.round(&t.state).await;
    assert_eq!(watch.last, ahead + 1, "never backwards");
}

#[tokio::test]
async fn login_watcher_stops_with_the_agent() {
    let t = app();
    helm_core::jsonfile::save_json(&t.state.config.paths.state, LOGIN_COUNTRIES, &["SN"]).unwrap();
    t.state.shutdown.cancel();
    helm_access::login_watcher(t.state.clone()).await.unwrap();
}

#[tokio::test]
async fn reset_removes_every_phone_and_rotates_the_code() {
    let t = app();
    let now = t.state.unix();
    sql(
        &t,
        &format!(
            "INSERT INTO pair_requests VALUES('r1','k','Phone','1.2.3.4',{now}, 'pending', NULL);
             INSERT INTO pair_requests VALUES('r2','k','Phone','1.2.3.4',{now}, 'approved', 'member');"
        ),
    );
    let before = code(&t);
    let line = helm_access::reset_cli(&t.state).unwrap();
    let revoked: Vec<i64> =
        t.state.db.with(|con| con.prepare("SELECT DISTINCT revoked FROM devices")?.query_map([], |r| r.get(0))?.collect()).unwrap();
    assert_eq!(revoked, [1]);
    let requests: Vec<(String, String)> = t
        .state
        .db
        .with(|con| {
            con.prepare("SELECT id, status FROM pair_requests ORDER BY id")?.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect()
        })
        .unwrap();
    assert_eq!(requests, [("r1".to_owned(), "expired".to_owned()), ("r2".to_owned(), "approved".to_owned())]);
    assert_eq!(t.audit_rows(), [("root".to_owned(), "reset".to_owned(), "all phones removed".to_owned(), "local".to_owned())]);
    let c = code(&t);
    assert_ne!(c, before);
    assert_eq!(line, format!("All phones removed. New pairing code: {c}"));
    assert!(!helm_access::is_claimed(&t.state).await.unwrap());
    let r = claim(&t, Some(&c), &phone("again"), "45.1.1.1", "x").await;
    assert_eq!(r.status, 200, "the printed code claims the server again");
}

#[tokio::test]
async fn startup_writes_a_code_only_when_unclaimed() {
    let t = app();
    helm_access::startup(&t.state).await.unwrap();
    assert!(!t.state.config.paths.code_file.exists(), "already claimed: no pairing code");
    let t = fresh();
    helm_access::startup(&t.state).await.unwrap();
    let text = std::fs::read_to_string(&t.state.config.paths.code_file).unwrap();
    assert_eq!(text.trim().len(), 10);
}

#[test]
fn jobs_have_the_python_schedules() {
    use helm_core::jobs::Schedule;
    use std::time::Duration;
    let jobs = helm_access::jobs();
    let got: Vec<(&str, Schedule)> = jobs.iter().map(|j| (j.name, j.schedule)).collect();
    let every = |e, d| Schedule::Every { every: Duration::from_secs(e), delay: Duration::from_secs(d) };
    assert_eq!(
        got,
        [
            ("code_pass", every(30, 0)),
            ("housekeeping", every(3600, 60)),
            ("login_watcher", Schedule::Supervised { backoff: Duration::from_secs(30) }),
            ("warm_access", every(8, 0)),
        ]
    );
}
