//! Passes and helpers against a fake Dokploy (Python test_platform.py `EnvWatchdogTest`, `CronLateTest`,
//! `CronCheckTest`, `AllSchedulesTest`, `BackupSlotsTest`, `AppNamesTest`, `PlatformRoutesTest`; test_routes.py
//! `ExtraGetTest` env and schedule cases, `AllSchedulesTest`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use bytes::Bytes;
use chrono::{DateTime, Utc};
use common::{Fake, app, events, project};
use helm_core::clients::Passthrough;
use helm_core::testing::TestApp;
use helm_proxy::cron::utc;
use http::StatusCode;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex};

fn sha(c: &str) -> String {
    hex::encode(Sha256::digest(c.as_bytes()))
}

fn stored(t: &TestApp) -> Vec<(String, String, String)> {
    t.state
        .db
        .with(|con| {
            let mut s = con.prepare("SELECT service_id, kind, content FROM env_versions ORDER BY rowid")?;
            let rows = s.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
            rows.collect()
        })
        .unwrap()
}

fn add_version(t: &TestApp, sid: &str, content: &str, kind: &str) {
    let (sid, content, kind, at, sha) = (sid.to_owned(), content.to_owned(), kind.to_owned(), t.state.unix(), sha(content));
    t.state
        .db
        .with(move |con| con.execute("INSERT INTO env_versions VALUES(?,?,?,?,?)", rusqlite::params![sid, kind, at, sha, content]))
        .unwrap();
}

// ---------------------------------------------------------------------------------------------- env watchdog

type Envs = Arc<Mutex<HashMap<String, Value>>>;

async fn env_setup() -> (Fake, TestApp, Envs) {
    let f = Fake::dokploy().await;
    let envs: Envs = Arc::new(Mutex::new(HashMap::from([("a1".to_owned(), json!("A=1\nB=2")), ("c1".to_owned(), Value::Null)])));
    f.route(
        "project.all",
        200,
        json!([project(json!([{"applicationId": "a1", "name": "web", "appName": "shop-web"}, {"applicationId": "a2", "name": "worker", "appName": "shop-worker"}]),
            json!([{"composeId": "c1", "name": "stack", "appName": "shop-stack"}]), json!([]), json!({}))]),
    );
    let e = envs.clone();
    f.route_json("application.one", move |r| {
        let id = r.query["applicationId"].clone();
        match e.lock().unwrap().get(&id) {
            Some(v) => (200, json!({"applicationId": id, "env": v})),
            None => (404, json!({"message": "Application not found"})),
        }
    });
    let e = envs.clone();
    f.route_json("compose.one", move |r| {
        (200, json!({"composeId": r.query["composeId"], "env": e.lock().unwrap()[&r.query["composeId"]]}))
    });
    let t = app(Some(&f), None);
    (f, t, envs)
}

#[tokio::test]
async fn env_pass_records_only_changes() {
    let (f, t, envs) = env_setup().await;
    helm_proxy::env_pass(t.state.clone()).await.unwrap();
    let want = |a: &str| vec![("a1".to_owned(), "application".to_owned(), a.to_owned()), ("c1".into(), "compose".into(), "".into())];
    assert_eq!(stored(&t), want("A=1\nB=2"));
    helm_proxy::env_pass(t.state.clone()).await.unwrap();
    assert_eq!(stored(&t).len(), 2);
    envs.lock().unwrap().insert("a1".into(), json!("A=1\nB=3"));
    t.state.cache.clear();
    helm_proxy::env_pass(t.state.clone()).await.unwrap();
    assert_eq!(stored(&t).last().unwrap(), &("a1".to_owned(), "application".to_owned(), "A=1\nB=3".to_owned()));
    let ids: BTreeSet<String> = f.called("application.one").into_iter().map(|q| q["applicationId"].clone()).collect();
    assert_eq!(ids, BTreeSet::from(["a1".to_owned(), "a2".to_owned()]));
    let (sha_row, at): (String, i64) = t
        .state
        .db
        .with(|con| {
            con.query_row("SELECT sha, at FROM env_versions WHERE service_id='a1' ORDER BY rowid DESC", [], |r| Ok((r.get(0)?, r.get(1)?)))
        })
        .unwrap();
    assert_eq!((sha_row, at), (sha("A=1\nB=3"), t.state.unix()));
}

#[tokio::test]
async fn env_pass_keeps_fifty_versions_per_service() {
    let (_f, t, envs) = env_setup().await;
    for i in 0..53 {
        envs.lock().unwrap().insert("a1".into(), json!(format!("N={i}")));
        helm_proxy::env_pass(t.state.clone()).await.unwrap();
    }
    let rows: Vec<String> = stored(&t).into_iter().filter(|r| r.0 == "a1").map(|r| r.2).collect();
    assert_eq!((rows.len(), rows[0].as_str(), rows[49].as_str()), (50, "N=3", "N=52"));
}

#[tokio::test]
async fn env_pass_dokploy_down() {
    let (f, t, _envs) = env_setup().await;
    f.route("project.all", 500, json!({"message": "Internal error"}));
    helm_proxy::env_pass(t.state.clone()).await.unwrap();
    assert!(stored(&t).is_empty());
    assert!(f.called("application.one").is_empty());
}

#[tokio::test]
async fn env_pass_skips_odd_services() {
    let f = Fake::dokploy().await;
    f.route("project.all", 200, json!([project(json!([{"name": "no-id"}, {"applicationId": "a1", "appName": "x"}, "junk"]), json!(null), json!([]), json!({})), {"name": "bare"}, 5]));
    f.route("application.one", 200, json!({"env": ["not", "text"]}));
    let t = app(Some(&f), None);
    helm_proxy::env_pass(t.state.clone()).await.unwrap();
    assert!(stored(&t).is_empty(), "an env that is not text is not recorded");
    assert_eq!(f.called("application.one").len(), 1);
}

#[tokio::test]
async fn env_history_and_diff() {
    let t = TestApp::new(helm_proxy::router());
    let s = &t.state;
    let v1 = "DATABASE_URL=postgres://u:pw@db/app\nDEBUG=1\nOLD=gone";
    let v2 = "DATABASE_URL=postgres://u:newpw@db/app\nDEBUG=1\nNEW=abcdefgh\nOLD=gone";
    let v3 = "DATABASE_URL=postgres://u:newpw@db/app\nDEBUG=1\nNEW=abcdefgh";
    for v in [v1, v2, v3] {
        add_version(&t, "a1", v, "application");
    }
    add_version(&t, "a1", "OTHER=1", "compose");
    add_version(&t, "a9", "X=1", "application");
    let history = helm_proxy::env_history(s, "application", "a1").await.unwrap();
    let got: Vec<(String, String, Vec<String>)> = history.into_iter().map(|h| (h.sha, h.prev_sha, h.changed_keys)).collect();
    assert_eq!(
        got,
        [
            (sha(v3)[..12].to_owned(), sha(v2)[..12].to_owned(), vec!["OLD".to_owned()]),
            (sha(v2)[..12].to_owned(), sha(v1)[..12].to_owned(), vec!["DATABASE_URL".to_owned(), "NEW".to_owned()]),
        ]
    );
    assert!(helm_proxy::env_history(s, "compose", "a1").await.unwrap().is_empty());
    assert!(helm_proxy::env_history(s, "application", "nothing").await.unwrap().is_empty());

    let masked = helm_proxy::env_diff(s, "application", "a1", &sha(v1)[..8], &sha(v3), false).await.unwrap();
    assert_eq!(
        serde_json::to_value(&masked).unwrap(),
        json!([
            {"key": "DATABASE_URL", "type": "changed", "old": "••••pp", "new": "••••pp"},
            {"key": "DEBUG", "type": "same", "old": "••••", "new": "••••"},
            {"key": "NEW", "type": "added", "old": null, "new": "••••gh"},
            {"key": "OLD", "type": "removed", "old": "••••", "new": null}])
    );
    let revealed = helm_proxy::env_diff(s, "application", "a1", &sha(v1), &sha(v3), true).await.unwrap();
    assert_eq!(
        serde_json::to_value(&revealed[0]).unwrap(),
        json!({"key": "DATABASE_URL", "type": "changed", "old": "postgres://u:pw@db/app", "new": "postgres://u:newpw@db/app"})
    );
    let err = |r: Result<_, helm_core::ApiError>| r.unwrap_err().to_string();
    assert_eq!(err(helm_proxy::env_diff(s, "application", "a1", "XYZXYZ", &sha(v1), false).await), "Bad version");
    assert_eq!(err(helm_proxy::env_diff(s, "compose", "a1", &sha(v1), &sha(v3), false).await), "Unknown version");
    assert_eq!(err(helm_proxy::env_diff(s, "application", "a1", &sha(v1), "abc", false).await), "Bad version");
    assert_eq!(err(helm_proxy::env_diff(s, "application", "a1", "abcde", "zz", false).await), "Bad version", "a first");
    assert_eq!(
        err(helm_proxy::env_diff(s, "application", "a1", "000000", "zz", false).await),
        "Unknown version",
        "a is looked up before b is checked"
    );
    assert_eq!(err(helm_proxy::env_diff(s, "application", "a1", &sha(v1).to_uppercase()[..8], &sha(v3), false).await), "Bad version");
}

#[tokio::test]
async fn env_history_keeps_51_versions() {
    let t = TestApp::new(helm_proxy::router());
    for i in 0..60 {
        add_version(&t, "a1", &format!("N={i}"), "application");
    }
    let h = helm_proxy::env_history(&t.state, "application", "a1").await.unwrap();
    assert_eq!(h.len(), 50);
    assert_eq!(h[0].sha, sha("N=59")[..12]);
    assert_eq!(h[49].prev_sha, sha("N=9")[..12]);
}

#[tokio::test]
async fn env_targets_are_checked() {
    let t = TestApp::new(helm_proxy::router());
    let long = "x".repeat(129);
    for (kind, sid, message) in [
        ("postgres", "a1", "Unknown service kind"),
        ("application", "a/b", "Bad service id"),
        ("compose", "", "Bad service id"),
        ("application", long.as_str(), "Bad service id"),
        ("application", "a1\n", "Bad service id"),
    ] {
        assert_eq!(helm_proxy::env_target(kind, sid).unwrap_err().to_string(), message);
        assert_eq!(helm_proxy::env_history(&t.state, kind, sid).await.unwrap_err().to_string(), message);
        assert_eq!(helm_proxy::env_diff(&t.state, kind, sid, "abcdef", "abcdef", false).await.unwrap_err().to_string(), message);
    }
}

#[tokio::test]
async fn env_diff_is_owner_only_and_reveal_is_audited() {
    let t = TestApp::new(helm_proxy::router());
    for c in ["TOKEN=abcdefgh", "TOKEN=ijklmnop"] {
        add_version(&t, "a1", c, "application");
    }
    let path = format!("/env/diff?kind=application&id=a1&a={}&b={}", &sha("TOKEN=abcdefgh")[..12], &sha("TOKEN=ijklmnop")[..12]);
    let r = t.get(&t.member, &path).await;
    assert_eq!((r.status.as_u16(), r.error()), (403, "Only the owner phone can do this".to_owned()));
    let r = t.get(&t.owner, &path).await;
    assert_eq!((r.status.as_u16(), r.json()), (200, json!([{"key": "TOKEN", "type": "changed", "old": "••••gh", "new": "••••op"}])));
    assert!(r.text().contains(r#""old": "\u2022\u2022\u2022\u2022gh""#), "Python ensure_ascii bytes: {}", r.text());
    assert!(t.audit_rows().is_empty(), "a masked diff is not audited");
    let r = t.get(&t.owner, &format!("{path}&reveal=1")).await;
    assert_eq!(r.json()[0]["new"], "ijklmnop");
    assert_eq!(t.audit_rows(), [("owner".into(), "env_reveal".into(), "application:a1".into(), "127.0.0.1".into())]);
    assert_eq!(t.get(&t.owner, &format!("{path}&reveal=yes")).await.json()[0]["new"], "••••op");
    let r = t.get(&t.owner, "/env/history?kind=application&id=a1").await;
    assert_eq!(r.json()[0]["changedKeys"], json!(["TOKEN"]));
    assert_eq!(r.json()[0]["prevSha"], json!(&sha("TOKEN=abcdefgh")[..12]));
    assert_eq!(r.json()[0]["at"], json!(t.state.unix()));
}

#[tokio::test]
async fn env_bad_parameters() {
    let t = TestApp::new(helm_proxy::router());
    for path in ["/env/history?kind=application&id=a1", "/env/diff?kind=application&id=a1&a=abcdef&b=123456&reveal=1"] {
        assert_eq!(t.get(&t.member, path).await.status, 403, "{path}");
    }
    let r = t.get(&t.owner, "/env/history?kind=postgres&id=a1").await;
    assert_eq!((r.status.as_u16(), r.json()), (400, json!({"error": "Unknown service kind"})));
    let r = t.get(&t.owner, "/env/diff?kind=application&id=..%2F&a=abcdef&b=123456").await;
    assert_eq!((r.status.as_u16(), r.json()), (400, json!({"error": "Bad service id"})));
    let r = t.get(&t.owner, "/env/diff?kind=compose&id=c1&a=abcdef&b=123456&reveal=1").await;
    assert_eq!((r.status.as_u16(), r.json()), (400, json!({"error": "Unknown version"})));
    let r = t.get(&t.owner, "/env/diff?kind=compose&id=c1&b=123456").await;
    assert_eq!(r.json(), json!({"error": "Bad version"}), "a missing version is blank");
    assert_eq!(t.get(&t.owner, "/env/history").await.json(), json!({"error": "Unknown service kind"}));
    assert!(t.audit_rows().is_empty());
    let r = t.request(http::Method::GET, "/env/history?kind=compose&id=a%2Fb").signed(&t.owner).french().send().await;
    assert_eq!(r.error(), "Identifiant de service invalide");
}

// ---------------------------------------------------------------------------------------------- cron_late

struct Late {
    _f: Fake,
    t: TestApp,
    runs: Arc<Mutex<(u16, Value)>>,
    fake: Fake,
}

async fn late_setup() -> Late {
    let f = Fake::dokploy().await;
    let runs = Arc::new(Mutex::new((200u16, json!([]))));
    let r = runs.clone();
    f.route_json("deployment.allByType", move |_| r.lock().unwrap().clone());
    let t = app(Some(&f), None);
    Late { _f: f.clone(), t, runs, fake: f }
}

fn job(changes: Value) -> Map<String, Value> {
    let mut j = json!({"scheduleId": "s1", "name": "nightly", "cronExpression": "0 3 * * *", "timezone": "UTC", "enabled": true,
        "createdAt": "2026-11-01T00:00:00.000Z"});
    for (k, v) in changes.as_object().unwrap() {
        j[k] = v.clone();
    }
    j.as_object().unwrap().clone()
}

impl Late {
    async fn late(&self, now: DateTime<Utc>, changes: Value) -> Vec<Value> {
        helm_proxy::cron_late(&self.t.state, &job(changes), "web", now).await.unwrap();
        events(&self.t, "cron_late")
    }

    fn set_runs(&self, code: u16, runs: Value) {
        *self.runs.lock().unwrap() = (code, runs);
    }
}

#[tokio::test]
async fn cron_late_ran_on_time() {
    let l = late_setup().await;
    l.set_runs(200, json!([{"deploymentId": "d1", "createdAt": "2026-12-01T03:00:02.100Z"}, {"deploymentId": "d2", "createdAt": "2026-12-02T03:00:04.512Z"}]));
    assert!(l.late(utc(2026, 12, 2, 10, 0), json!({})).await.is_empty());
    let calls = l.fake.calls();
    assert_eq!(
        (calls[0].method.as_str(), calls[0].name.as_str(), calls[0].raw_query.as_str()),
        ("GET", "deployment.allByType", "id=s1&type=schedule")
    );
}

#[tokio::test]
async fn cron_late_a_run_a_minute_early_counts() {
    let l = late_setup().await;
    l.set_runs(200, json!([{"createdAt": "2026-12-02T02:59:30Z"}]));
    assert!(l.late(utc(2026, 12, 2, 10, 0), json!({})).await.is_empty());
    l.set_runs(200, json!([{"createdAt": "2026-12-02T02:58:59Z"}]));
    assert_eq!(l.late(utc(2026, 12, 2, 10, 0), json!({})).await.len(), 1, "more than a minute early is another run");
}

#[tokio::test]
async fn cron_late_missed_run_alerts_once() {
    let l = late_setup().await;
    l.set_runs(200, json!([{"createdAt": "2026-12-01T03:00:02Z"}, "garbage", {"deploymentId": "no-date"}, {"createdAt": "not a date"}]));
    let events = l.late(utc(2026, 12, 2, 10, 0), json!({})).await;
    assert_eq!(events.len(), 1);
    let e = &events[0];
    assert_eq!(
        (&e["title"], &e["message"], &e["scheduleId"]),
        (&json!("Scheduled job nightly did not run"), &json!("It was due 420 minutes ago on web."), &json!("s1"))
    );
    assert_eq!(e["messageFr"], "Elle était attendue il y a 420 minutes sur web.");
    assert_eq!(e["titleFr"], "La tâche planifiée nightly ne s’est pas exécutée");
    assert_eq!((&e["type"], &e["kind"]), (&json!("system"), &json!("cron_late")));
    assert_eq!(l.late(utc(2026, 12, 2, 10, 30), json!({})).await.len(), 1, "the same missed run is reported once");
    let key = format!("cron:s1:{}", utc(2026, 12, 2, 3, 0).timestamp());
    let found: i64 = l.t.state.db.with(move |con| con.query_row("SELECT count(*) FROM notices WHERE key=?", [key], |r| r.get(0))).unwrap();
    assert_eq!(found, 1);
}

#[tokio::test]
async fn cron_late_never_ran_and_unnamed() {
    let l = late_setup().await;
    let events = l.late(utc(2026, 12, 2, 10, 0), json!({"name": ""})).await;
    assert_eq!(events[0]["title"], "Scheduled job web did not run");
}

#[tokio::test]
async fn cron_late_not_due_yet_or_too_recent() {
    let l = late_setup().await;
    assert!(l.late(utc(2026, 12, 2, 3, 9), json!({})).await.is_empty());
    assert!(l.late(utc(2026, 12, 2, 10, 0), json!({"createdAt": "2026-12-02T05:00:00Z"})).await.is_empty(), "created after the due time");
    assert!(l.late(utc(2026, 12, 2, 10, 0), json!({"cronExpression": "0 0 30 2 *"})).await.is_empty(), "never due");
    assert!(l.fake.calls().is_empty());
}

#[tokio::test]
async fn cron_late_unreadable_jobs_are_skipped() {
    let l = late_setup().await;
    for changes in [
        json!({"cronExpression": "@reboot"}),
        json!({"cronExpression": "0 0 * * FUNDAY"}),
        json!({"cronExpression": "0 3 * *"}),
        json!({"cronExpression": 5}),
        json!({"createdAt": "yesterday"}),
    ] {
        assert!(l.late(utc(2026, 12, 2, 10, 0), changes.clone()).await.is_empty(), "{changes}");
    }
    let mut j = job(json!({}));
    j.remove("cronExpression");
    helm_proxy::cron_late(&l.t.state, &j, "web", utc(2026, 12, 2, 10, 0)).await.unwrap();
    let mut j = job(json!({}));
    j.remove("scheduleId");
    helm_proxy::cron_late(&l.t.state, &j, "web", utc(2026, 12, 2, 10, 0)).await.unwrap();
    assert!(l.fake.calls().is_empty());
}

#[tokio::test]
async fn cron_late_bad_timezones_fall_back_to_utc() {
    let l = late_setup().await;
    for tz in [json!("Mars/Olympus"), json!(""), json!(null), json!("../../etc/passwd")] {
        l.t.state.db.with(|con| con.execute("DELETE FROM notices", [])).unwrap();
        l.t.state.events.clear_history();
        let events = l.late(utc(2026, 12, 2, 10, 0), json!({"timezone": tz})).await;
        assert_eq!(events[0]["message"], "It was due 420 minutes ago on web.", "{tz}");
    }
}

#[tokio::test]
async fn cron_late_timezone_is_respected() {
    let l = late_setup().await;
    let events = l.late(utc(2026, 12, 2, 15, 0), json!({"cronExpression": "0 9 * * *", "timezone": "America/New_York"})).await;
    assert_eq!(events[0]["message"], "It was due 60 minutes ago on web.");
}

#[tokio::test]
async fn cron_late_spring_forward_gap() {
    // 02:30 does not exist in Paris on 2026-03-29: the run is expected at 01:30 UTC (03:30 local)
    let l = late_setup().await;
    let paris = json!({"cronExpression": "30 2 * * *", "timezone": "Europe/Paris", "createdAt": "2026-01-01T00:00:00Z"});
    l.set_runs(200, json!([{"createdAt": "2026-03-29T01:30:03Z"}]));
    assert!(l.late(utc(2026, 3, 29, 10, 0), paris.clone()).await.is_empty());
    l.set_runs(200, json!([{"createdAt": "2026-03-28T01:30:03Z"}]));
    let events = l.late(utc(2026, 3, 29, 10, 0), paris).await;
    assert_eq!(events[0]["message"], "It was due 510 minutes ago on web.");
}

#[tokio::test]
async fn cron_late_fall_back_repeated_hour() {
    // 02:30 happens twice in Paris on 2026-10-25: the first one (00:30 UTC) is the due time
    let l = late_setup().await;
    let paris = json!({"cronExpression": "30 2 * * *", "timezone": "Europe/Paris", "createdAt": "2026-01-01T00:00:00Z"});
    l.set_runs(200, json!([{"createdAt": "2026-10-25T00:30:05Z"}]));
    assert!(l.late(utc(2026, 10, 25, 6, 0), paris.clone()).await.is_empty());
    l.set_runs(200, json!([]));
    let events = l.late(utc(2026, 10, 25, 6, 0), paris).await;
    assert_eq!(events[0]["message"], "It was due 330 minutes ago on web.");
}

#[tokio::test]
async fn cron_late_unknown_history_is_not_a_missed_run() {
    let l = late_setup().await;
    l.set_runs(503, json!({"error": "down"}));
    assert!(l.late(utc(2026, 12, 2, 10, 0), json!({})).await.is_empty());
    l.fake.route_raw("deployment.allByType", 200, b"not json");
    assert!(l.late(utc(2026, 12, 2, 10, 0), json!({})).await.is_empty());
}

#[tokio::test]
async fn cron_late_history_that_is_not_a_list_has_no_runs() {
    let l = late_setup().await;
    l.set_runs(200, json!({"createdAt": "2026-12-02T03:00:00Z"}));
    assert_eq!(l.late(utc(2026, 12, 2, 10, 0), json!({})).await.len(), 1);
}

// ---------------------------------------------------------------------------------------------- cron_check

async fn check_setup() -> (Fake, TestApp, Arc<Mutex<HashMap<(String, String), (u16, Value)>>>) {
    let f = Fake::dokploy().await;
    let schedules = Arc::new(Mutex::new(HashMap::from([
        (
            ("a1".to_owned(), "application".to_owned()),
            (
                200u16,
                json!([{"scheduleId": "s1", "name": "nightly", "cronExpression": "0 0 1 1 *", "timezone": "UTC", "enabled": true},
                {"scheduleId": "s2", "name": "off", "cronExpression": "0 3 * * *", "enabled": false}, "garbage"]),
            ),
        ),
        (("c1".to_owned(), "compose".to_owned()), (200, json!([{"scheduleId": "s3", "name": "", "cronExpression": "30 0 1 1 *"}]))),
        (("a2".to_owned(), "application".to_owned()), (500, json!({"message": "boom"}))),
    ])));
    f.route(
        "project.all",
        200,
        json!([project(
            json!([{"applicationId": "a1", "name": "web", "appName": "shop-web"}, {"applicationId": "a2", "appName": "w"}]),
            json!([{"composeId": "c1", "name": "stack", "appName": "shop-stack"}]),
            json!([]),
            json!({})
        )]),
    );
    let s = schedules.clone();
    f.route_json("schedule.list", move |r| s.lock().unwrap()[&(r.query["id"].clone(), r.query["scheduleType"].clone())].clone());
    f.route("deployment.allByType", 200, json!([]));
    let t = app(Some(&f), None);
    t.clock.set(utc(2026, 12, 2, 10, 0).timestamp() as f64);
    (f, t, schedules)
}

#[tokio::test]
async fn cron_check_end_to_end() {
    let (f, t, _) = check_setup().await;
    helm_proxy::cron_check(t.state.clone()).await.unwrap();
    let late = events(&t, "cron_late");
    let mut ids: Vec<String> = late.iter().map(|e| e["scheduleId"].as_str().unwrap().to_owned()).collect();
    ids.sort();
    assert_eq!(ids, ["s1", "s3"], "never ran: both enabled jobs are late");
    let mut ran: Vec<String> = f.called("deployment.allByType").into_iter().map(|q| q["id"].clone()).collect();
    ran.sort();
    assert_eq!(ran, ["s1", "s3"]);
    let messages: Vec<&str> = late.iter().map(|e| e["message"].as_str().unwrap()).collect();
    assert!(messages.iter().any(|m| m.ends_with("on web.")) && messages.iter().any(|m| m.ends_with("on stack.")), "{messages:?}");
    let titles: Vec<&str> = late.iter().map(|e| e["title"].as_str().unwrap()).collect();
    assert!(titles.contains(&"Scheduled job stack did not run"), "an unnamed job is labelled with its service");
    let mut kinds: Vec<(String, String)> =
        f.called("schedule.list").into_iter().map(|q| (q["id"].clone(), q["scheduleType"].clone())).collect();
    kinds.sort();
    assert_eq!(kinds, [("a1".to_owned(), "application".to_owned()), ("a2".into(), "application".into()), ("c1".into(), "compose".into())]);
}

#[tokio::test]
async fn cron_check_unnamed_service_uses_the_job_name() {
    let (_f, t, schedules) = check_setup().await;
    schedules.lock().unwrap().insert(
        ("a2".into(), "application".into()),
        (200, json!([{"scheduleId": "s4", "name": "backup-files", "cronExpression": "0 3 * * *"}])),
    );
    helm_proxy::cron_check(t.state.clone()).await.unwrap();
    let late = events(&t, "cron_late");
    let s4 = late.iter().find(|e| e["scheduleId"] == "s4").unwrap();
    assert_eq!(s4["message"], "It was due 420 minutes ago on backup-files.");
}

#[tokio::test]
async fn cron_check_dokploy_down() {
    let (f, t, _) = check_setup().await;
    f.route("project.all", 401, json!({"message": "Unauthorized"}));
    helm_proxy::cron_check(t.state.clone()).await.unwrap();
    assert!(events(&t, "cron_late").is_empty());
    assert!(f.called("schedule.list").is_empty());
}

#[tokio::test]
async fn cron_check_skips_services_without_an_id() {
    let (f, t, _) = check_setup().await;
    f.route("project.all", 200, json!([project(json!([{"name": "no id"}]), json!([]), json!([]), json!({}))]));
    helm_proxy::cron_check(t.state.clone()).await.unwrap();
    assert!(f.called("schedule.list").is_empty());
}

// ---------------------------------------------------------------------------------------------- all_schedules

#[tokio::test]
async fn all_schedules_lists_jobs_with_their_service() {
    let f = Fake::dokploy().await;
    f.route(
        "project.all",
        200,
        json!([project(
            json!([{"applicationId": "a1", "name": "web", "appName": "shop-web"}, {"name": "no-id", "appName": "x"}]),
            json!([{"composeId": "c1", "name": "stack", "appName": "shop-stack"}, {"composeId": "c2", "name": "broken", "appName": "b"}]),
            json!([]),
            json!({})
        )]),
    );
    f.route_json("schedule.list", |r| match r.query["id"].as_str() {
        "a1" => (200, json!([{"scheduleId": "s1", "name": "nightly", "cronExpression": "0 3 * * *"}])),
        "c1" => (200, json!([{"scheduleId": "s3", "name": "purge", "cronExpression": "*/5 * * * *"}, "junk"])),
        _ => (500, json!({"message": "boom"})),
    });
    let t = app(Some(&f), None);
    let out = helm_proxy::all_schedules(&t.state).await;
    assert_eq!(
        Value::Array(out.into_iter().map(Value::Object).collect()),
        json!([
            {"scheduleId": "s1", "name": "nightly", "cronExpression": "0 3 * * *", "serviceKind": "application", "serviceId": "a1", "serviceName": "web", "projectName": "shop"},
            {"scheduleId": "s3", "name": "purge", "cronExpression": "*/5 * * * *", "serviceKind": "compose", "serviceId": "c1", "serviceName": "stack", "projectName": "shop"}])
    );
    let mut asked: Vec<(String, String)> =
        f.called("schedule.list").into_iter().map(|q| (q["id"].clone(), q["scheduleType"].clone())).collect();
    asked.sort();
    assert_eq!(asked, [("a1".to_owned(), "application".to_owned()), ("c1".into(), "compose".into()), ("c2".into(), "compose".into())]);

    // GET /schedules: cached 120 s for every phone, with the same bytes.
    let r = t.get(&t.member, "/schedules").await;
    assert_eq!(r.status, 200);
    assert!(r.text().starts_with(r#"[{"scheduleId": "s1", "name": "nightly""#));
    assert_eq!(t.get(&t.owner, "/schedules").await.body, r.body);
    assert_eq!(f.called("project.all").len(), 2, "once for the direct call, once for the route");
}

#[tokio::test]
async fn all_schedules_no_projects() {
    let f = Fake::dokploy().await;
    f.route("project.all", 200, json!([{"projectId": "p0", "name": "empty"}, project(json!([]), json!([]), json!([]), json!({}))]));
    let t = app(Some(&f), None);
    assert!(helm_proxy::all_schedules(&t.state).await.is_empty());
    f.clear_routes();
    assert!(helm_proxy::all_schedules(&t.state).await.is_empty());
    let none = TestApp::new(helm_proxy::router());
    assert!(helm_proxy::all_schedules(&none.state).await.is_empty());
    assert_eq!(none.get(&none.member, "/schedules").await.json(), json!([]));
}

#[tokio::test]
async fn all_schedules_collects_every_service_schedule() {
    let f = Fake::dokploy().await;
    f.route(
        "project.all",
        200,
        json!([{"name": "shop", "environments": [
            {"applications": [{"applicationId": "a1", "name": "web"}, {"name": "no id"}], "compose": [{"composeId": "c1", "name": "stack"}]},
            {"applications": null, "compose": null}, {}]},
            {"name": "empty"}]),
    );
    f.route_json("schedule.list", |r| {
        if r.query["id"] == "a1" {
            assert_eq!(r.query["scheduleType"], "application");
            (200, json!([{"scheduleId": "s1", "cronExpression": "0 * * * *"}]))
        } else {
            (500, json!({}))
        }
    });
    let t = app(Some(&f), None);
    let out = helm_proxy::all_schedules(&t.state).await;
    assert_eq!(
        Value::Array(out.into_iter().map(Value::Object).collect()),
        json!([{"scheduleId": "s1", "cronExpression": "0 * * * *", "serviceKind": "application", "serviceId": "a1", "serviceName": "web", "projectName": "shop"}])
    );
    assert_eq!(f.called("schedule.list").len(), 2, "services without an id are skipped");
    f.route("project.all", 503, json!({}));
    f.clear_calls();
    assert!(helm_proxy::all_schedules(&t.state).await.is_empty());
    assert!(f.called("schedule.list").is_empty());
}

// ---------------------------------------------------------------------------------------------- backup slots

fn projects_cached(t: &TestApp, status: u16, data: Value) {
    let body = Bytes::from(helm_core::pyjson::to_vec(&data).unwrap());
    t.state.cache.set("proxy:project.all:", Passthrough { status: StatusCode::from_u16(status).unwrap(), body });
}

#[tokio::test]
async fn backup_slots_around_each_backup() {
    let t = TestApp::new(helm_proxy::router());
    projects_cached(
        &t,
        200,
        json!([project(json!([]), json!([]), json!([{"postgresId": "pg1", "backups": [{"backupId": "b1", "schedule": "0 3 * * *", "enabled": true},
                {"backupId": "b2", "schedule": "*/30 4 * * *"}]}]),
            json!({"mysql": [{"mysqlId": "m1", "backups": [{"backupId": "b3", "schedule": "45 23 * * *"}, {"backupId": "b4", "schedule": "* * * * *"},
                {"backupId": "b5", "schedule": "@daily"}, {"backupId": "b6", "schedule": null}, {"backupId": "b8", "schedule": "@reboot",
                "nested": {"backupId": "b9", "schedule": "0 15 * * *"}}]}]})),
            {"projectId": "p2", "environments": [{"compose": [{"composeId": "c9", "backups": [{"backupId": "b7", "schedule": "15 12 * * 1"}]}]}]}]),
    );
    assert_eq!(
        helm_proxy::backup_slots(&t.state).await,
        BTreeSet::from([6, 7, 8, 9, 10, 47, 0, 1, 24, 25]),
        "@daily is midnight; a refused job hides what it holds"
    );
}

#[tokio::test]
async fn backup_slots_no_backups_or_no_dokploy() {
    let t = TestApp::new(helm_proxy::router());
    projects_cached(&t, 200, json!([project(json!([]), json!([]), json!([]), json!({}))]));
    assert!(helm_proxy::backup_slots(&t.state).await.is_empty());
    t.state.cache.clear();
    projects_cached(&t, 503, json!({"error": "Dokploy is not reachable"}));
    assert!(helm_proxy::backup_slots(&t.state).await.is_empty());
    t.state.cache.clear();
    assert!(helm_proxy::backup_slots(&t.state).await.is_empty(), "not configured");
}

// ---------------------------------------------------------------------------------------------- app names

#[tokio::test]
async fn projects_get_their_app_names() {
    let f = Fake::dokploy().await;
    f.route(
        "project.all",
        200,
        json!([project(
            json!([{"applicationId": "a1", "name": "web"}, {"applicationId": "a2", "name": "named", "appName": "already"}]),
            json!([{"composeId": "c1", "name": "stack"}]),
            json!([{"postgresId": "pg1", "name": "db"}]),
            json!({"redis": [{"name": "no-id"}]})
        )]),
    );
    f.route_json("application.one", |r| (200, json!({"applicationId": r.query["applicationId"], "appName": "shop-web-x1"})));
    f.route("compose.one", 200, json!({"composeId": "c1", "appName": "shop-stack-y2"}));
    f.route("postgres.one", 404, json!({"message": "Postgres not found"}));
    let t = app(Some(&f), None);
    let p = helm_proxy::fetch_projects_with_app_names(&t.state).await;
    assert_eq!(p.status, 200);
    let v = p.json().unwrap();
    let env = &v[0]["environments"][0];
    assert_eq!(
        env["applications"].as_array().unwrap().iter().map(|a| a["appName"].clone()).collect::<Vec<_>>(),
        [json!("shop-web-x1"), json!("already")]
    );
    assert_eq!(env["compose"][0]["appName"], "shop-stack-y2");
    assert_eq!(env["postgres"][0]["appName"], Value::Null);
    assert!(env["redis"][0].get("appName").is_none());
    assert_eq!(f.called("application.one"), [std::collections::BTreeMap::from([("applicationId".to_owned(), "a1".to_owned())])]);
    helm_proxy::fetch_projects_with_app_names(&t.state).await;
    assert_eq!(f.called("application.one").len(), 1, "names are cached for a day");
    assert_eq!(f.called("postgres.one").len(), 2, "a failed lookup is asked again");
    assert!(String::from_utf8_lossy(&p.body).starts_with(r#"[{"projectId": "p1", "name": "shop""#), "Python json.dumps bytes");
}

#[tokio::test]
async fn projects_without_environments() {
    let f = Fake::dokploy().await;
    let data = json!([{"projectId": "p0", "name": "empty"}, {"projectId": "p1", "environments": [{"applications": null}]}]);
    f.route("project.all", 200, data.clone());
    let t = app(Some(&f), None);
    let p = helm_proxy::fetch_projects_with_app_names(&t.state).await;
    assert_eq!((p.status.as_u16(), p.json().unwrap()), (200, data));
}

#[tokio::test]
async fn dokploy_errors_pass_through() {
    let f = Fake::dokploy().await;
    f.route_raw("project.all", 401, br#"{"message": "Unauthorized"}"#);
    f.route_raw("docker.getContainers", 500, br#"{"message": "boom"}"#);
    let t = app(Some(&f), None);
    let p = helm_proxy::fetch_projects_with_app_names(&t.state).await;
    assert_eq!((p.status.as_u16(), &p.body[..]), (401, &br#"{"message": "Unauthorized"}"#[..]));
    let c = helm_proxy::containers_with_app_names(&t.state).await.unwrap();
    assert_eq!((c.status.as_u16(), &c.body[..]), (500, &br#"{"message": "boom"}"#[..]));
    assert!(t.runner.calls().is_empty(), "docker is not asked when Dokploy failed");
}

#[tokio::test]
async fn failed_name_lookup_is_retried() {
    let f = Fake::dokploy().await;
    f.route("project.all", 200, json!([project(json!([{"applicationId": "a1", "name": "web"}]), json!([]), json!([]), json!({}))]));
    let n = Arc::new(Mutex::new(0));
    let c = n.clone();
    f.route_json("application.one", move |_| {
        let mut n = c.lock().unwrap();
        *n += 1;
        if *n == 1 { (503, json!({"message": "starting"})) } else { (200, json!({"applicationId": "a1", "appName": "shop-web-x1"})) }
    });
    let t = app(Some(&f), None);
    let first = helm_proxy::fetch_projects_with_app_names(&t.state).await.json().unwrap();
    assert_eq!(first[0]["environments"][0]["applications"][0]["appName"], Value::Null);
    let second = helm_proxy::fetch_projects_with_app_names(&t.state).await.json().unwrap();
    assert_eq!(second[0]["environments"][0]["applications"][0]["appName"], "shop-web-x1");
}

#[tokio::test]
async fn odd_name_lookups_give_null() {
    let f = Fake::dokploy().await;
    f.route(
        "project.all",
        200,
        json!([project(json!([{"applicationId": 7, "name": "web"}, "junk"]), json!({"x": 1}), json!([]), json!({})), "junk"]),
    );
    f.route("application.one", 200, json!(["not an object"]));
    let t = app(Some(&f), None);
    let v = helm_proxy::fetch_projects_with_app_names(&t.state).await.json().unwrap();
    assert_eq!(v[0]["environments"][0]["applications"][0]["appName"], Value::Null);
    assert_eq!(f.called("application.one")[0]["applicationId"], "7");
    f.route_raw("project.all", 200, b"not json");
    let p = helm_proxy::fetch_projects_with_app_names(&t.state).await;
    assert_eq!(&p.body[..], b"not json", "passed as it came");
}

#[tokio::test]
async fn containers_get_their_app_names() {
    const TASK: &str = "q1w2e3r4t5y6u7i8o9p0a1s2d";
    let f = Fake::dokploy().await;
    f.route(
        "docker.getContainers",
        200,
        json!([{"containerId": "1a2b", "name": format!("shop-web-x1.1.{TASK}"), "state": "running", "status": "Up 2 hours", "image": "shop-web-x1:latest"},
            {"containerId": "3c4d", "name": "shop-stack-y2-redis-1", "state": "running", "status": "Up 5 days", "image": "redis:7"},
            {"containerId": "5e6f", "name": "orphan", "state": "exited", "status": "Exited (0)", "image": "busybox"},
            {"containerId": "7g8h", "state": "created"}]),
    );
    let t = app(Some(&f), None);
    let inspect = json!([{"Name": format!("/shop-web-x1.1.{TASK}"), "Config": {"Labels": {"com.docker.swarm.service.name": "shop-web-x1"}}},
        {"Name": "/shop-stack-y2-redis-1", "Config": {"Labels": {"com.docker.compose.project": "shop-stack-y2", "com.docker.compose.service": "redis"}}},
        {"Name": "/orphan", "Config": {"Labels": null}}]);
    t.runner.on(&["docker", "ps", "-aq"], "1a2b\n3c4d\n5e6f\n");
    t.runner.on(&["docker", "inspect"], &inspect.to_string());
    let c = helm_proxy::containers_with_app_names(&t.state).await.unwrap();
    assert_eq!(c.status, 200);
    let rows = c.json().unwrap();
    assert_eq!(
        rows.as_array().unwrap().iter().map(|r| r["appName"].clone()).collect::<Vec<_>>(),
        [json!("shop-web-x1"), json!("shop-stack-y2"), json!(null), json!(null)]
    );
    assert_eq!(rows[0]["status"], "Up 2 hours");
    assert_eq!(t.runner.calls_to(&["docker", "inspect"])[0].argv, ["docker", "inspect", "1a2b", "3c4d", "5e6f"]);
}
