//! Config watchdog (Python test_platform `ConfigWatchdogTest`, `DiffCountsTest`, `WatchdogViewTest`, test_routes
//! `ExtraGetTest.test_member_reads`, `test_watchdog_diff_*`, `PlatformRoutesTest.test_bad_inputs_are_400`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::{OWNER_ONLY, app, events, events_of, put, sql};
use helm_core::testing::TestApp;
use helm_ops::OpsState;
use helm_ops::difflib::diff_counts;
use helm_ops::watchdog;
use pretty_assertions::assert_eq;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex};

const DAEMON: &str = "/etc/docker/daemon.json";
const TRAEFIK: &str = "/etc/dokploy/traefik/traefik.yml";
const DYNAMIC: &str = "/etc/dokploy/traefik/dynamic";

/// The app with `systemctl show docker` answering whatever `started` holds.
fn watch_app() -> (TestApp, Arc<Mutex<String>>) {
    let t = app();
    let started = Arc::new(Mutex::new("Tue 2026-12-01 08:00:00 UTC".to_owned()));
    let s = started.clone();
    t.runner.on_fn(&["systemctl", "show", "docker"], move |_| Ok(common::ok(&format!("{}\n", s.lock().unwrap()))));
    std::fs::create_dir_all(t.host("/etc/docker")).unwrap();
    std::fs::create_dir_all(t.host(DYNAMIC)).unwrap();
    (t, started)
}

fn versions(t: &TestApp, path: Option<&str>) -> Vec<(String, String)> {
    let path = path.map(str::to_owned);
    t.state
        .db
        .with(move |con| {
            let mut out = Vec::new();
            let mut stmt = con.prepare("SELECT path, content, rowid FROM config_versions ORDER BY rowid")?;
            let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
            for row in rows {
                let row = row?;
                if path.as_ref().is_none_or(|p| *p == row.0) {
                    out.push(row);
                }
            }
            Ok(out)
        })
        .unwrap()
}

fn docker_started(t: &TestApp) -> Option<String> {
    t.state.module::<OpsState>().docker_started.lock().unwrap().clone()
}

#[tokio::test]
async fn first_pass_records_without_alerting() {
    let (t, _) = watch_app();
    put(&t, DAEMON, "{\"log-driver\": \"json-file\"}\n");
    put(&t, &format!("{DYNAMIC}/web.yml"), "http:\n  routers: {}\n");
    put(&t, &format!("{DYNAMIC}/notes.txt"), "ignored");
    watchdog::config_pass(t.state.clone()).await.unwrap();
    let paths: Vec<String> = versions(&t, None).into_iter().map(|(p, _)| p).collect();
    assert_eq!(paths, [DAEMON.to_owned(), format!("{DYNAMIC}/web.yml")], "missing traefik.yml and non-yml files are skipped");
    assert!(events(&t.state).is_empty());
    assert_eq!(docker_started(&t).as_deref(), Some("Tue 2026-12-01 08:00:00 UTC"));
    assert!(t.runner.called(&["systemctl", "show", "docker", "-p", "ActiveEnterTimestamp", "--value"]));
}

#[tokio::test]
async fn changes_are_counted_and_flagged() {
    let (t, _) = watch_app();
    let web = format!("{DYNAMIC}/web.yml");
    put(&t, &web, "a\nb\nc\n");
    put(&t, DAEMON, "{}\n");
    watchdog::config_pass(t.state.clone()).await.unwrap();
    watchdog::config_pass(t.state.clone()).await.unwrap();
    assert!(events(&t.state).is_empty(), "unchanged files are not recorded again");
    assert_eq!(versions(&t, None).len(), 2);
    put(&t, &web, "a\nB\nc\nd\ne\n");
    watchdog::config_pass(t.state.clone()).await.unwrap();
    let event = events_of(&t.state, "config_changed").remove(0);
    assert_eq!(
        (&event["title"], &event["message"], &event["messageFr"], &event["path"], &event["critical"]),
        (&json!("web.yml changed"), &json!("+3 \u{2212}1 lines"), &json!("+3 \u{2212}1 lignes"), &json!(web), &json!(false))
    );
    assert_eq!((&event["titleFr"], &event["type"]), (&json!("web.yml modifié"), &json!("system")));
    put(&t, DAEMON, "{\"live-restore\": true}\n");
    watchdog::config_pass(t.state.clone()).await.unwrap();
    assert_eq!(events_of(&t.state, "config_changed")[1]["critical"], json!(true));
}

#[tokio::test]
async fn without_dynamic_folder() {
    let (t, _) = watch_app();
    std::fs::remove_dir(t.host(DYNAMIC)).unwrap();
    put(&t, TRAEFIK, "entryPoints: {}\n");
    watchdog::config_pass(t.state.clone()).await.unwrap();
    let paths: Vec<String> = versions(&t, None).into_iter().map(|(p, _)| p).collect();
    assert_eq!(paths, [TRAEFIK]);
}

#[tokio::test]
async fn dynamic_files_are_sorted_and_windows_line_ends_read_like_python() {
    let (t, _) = watch_app();
    put(&t, &format!("{DYNAMIC}/b.yml"), "x\r\ny\rz");
    put(&t, &format!("{DYNAMIC}/a.yml"), "\u{e9}t\u{e9}");
    std::fs::write(t.host(&format!("{DYNAMIC}/c.yml")), b"ok\xff\n").unwrap();
    watchdog::config_pass(t.state.clone()).await.unwrap();
    assert_eq!(
        versions(&t, None),
        [
            (format!("{DYNAMIC}/a.yml"), "\u{e9}t\u{e9}".to_owned()),
            (format!("{DYNAMIC}/b.yml"), "x\ny\nz".to_owned()),
            (format!("{DYNAMIC}/c.yml"), "ok\u{fffd}\n".to_owned())
        ],
        "universal newlines, invalid bytes replaced"
    );
}

#[tokio::test]
async fn big_files_keep_their_first_characters() {
    let (t, _) = watch_app();
    put(&t, DAEMON, &format!("{}tail", "é".repeat(watchdog::MAX_CHARS)));
    watchdog::config_pass(t.state.clone()).await.unwrap();
    let (_, content) = versions(&t, Some(DAEMON)).remove(0);
    assert_eq!(content.chars().count(), watchdog::MAX_CHARS);
    assert!(!content.contains("tail"));
}

#[tokio::test]
async fn keeps_fifty_versions() {
    let (t, _) = watch_app();
    for i in 0..55 {
        put(&t, DAEMON, &format!("{{\"n\": {i}}}\n"));
        watchdog::config_pass(t.state.clone()).await.unwrap();
    }
    let rows = versions(&t, Some(DAEMON));
    assert_eq!(rows.len(), 50);
    assert_eq!(rows[0].1, "{\"n\": 5}\n");
    assert_eq!(events_of(&t.state, "config_changed").len(), 54);
}

#[tokio::test]
async fn docker_restart_after_a_daemon_edit() {
    let (t, started) = watch_app();
    put(&t, DAEMON, "{}\n");
    watchdog::config_pass(t.state.clone()).await.unwrap();
    put(&t, DAEMON, "{\"default-address-pools\": []}\n");
    *started.lock().unwrap() = "Wed 2026-12-02 09:00:00 UTC".into();
    watchdog::config_pass(t.state.clone()).await.unwrap();
    let event = events_of(&t.state, "docker_restarted").remove(0);
    assert_eq!(event["daemonConfigChanged"], json!(true));
    assert_eq!(event["message"], json!("daemon.json was changed in the 10 minutes before"));
    assert_eq!(event["messageFr"], json!("daemon.json a été modifié dans les 10 minutes précédentes"));
    assert_eq!((&event["title"], &event["titleFr"]), (&json!("Docker restarted"), &json!("Docker a redémarré")));
}

#[tokio::test]
async fn docker_restart_after_an_old_daemon_edit() {
    let (t, started) = watch_app();
    put(&t, DAEMON, "{}\n");
    watchdog::config_pass(t.state.clone()).await.unwrap();
    put(&t, DAEMON, "{\"a\": 1}\n");
    watchdog::config_pass(t.state.clone()).await.unwrap();
    t.clock.advance(601.0);
    *started.lock().unwrap() = "Wed 2026-12-02 09:00:00 UTC".into();
    watchdog::config_pass(t.state.clone()).await.unwrap();
    assert_eq!(events_of(&t.state, "docker_restarted")[0]["daemonConfigChanged"], json!(false), "more than 10 minutes ago");
}

#[tokio::test]
async fn docker_restart_without_edit() {
    let (t, started) = watch_app();
    put(&t, DAEMON, "{}\n");
    watchdog::config_pass(t.state.clone()).await.unwrap();
    *started.lock().unwrap() = "Wed 2026-12-02 09:00:00 UTC".into();
    watchdog::config_pass(t.state.clone()).await.unwrap();
    let event = events_of(&t.state, "docker_restarted").remove(0);
    assert_eq!(event["daemonConfigChanged"], json!(false), "the first recorded version is not an edit");
    assert_eq!(event["messageFr"], json!("Ses réglages n\u{2019}ont pas changé"));
    assert_eq!(event["message"], json!("Its settings did not change"));
}

#[tokio::test]
async fn systemctl_silent_keeps_the_last_start() {
    let (t, started) = watch_app();
    watchdog::config_pass(t.state.clone()).await.unwrap();
    *started.lock().unwrap() = String::new();
    watchdog::config_pass(t.state.clone()).await.unwrap();
    assert_eq!(docker_started(&t).as_deref(), Some("Tue 2026-12-01 08:00:00 UTC"));
    *started.lock().unwrap() = "Tue 2026-12-01 08:00:00 UTC".into();
    watchdog::config_pass(t.state.clone()).await.unwrap();
    assert!(events_of(&t.state, "docker_restarted").is_empty());
}

#[tokio::test]
async fn no_systemctl_at_all() {
    let t = app();
    watchdog::config_pass(t.state.clone()).await.unwrap();
    watchdog::config_pass(t.state.clone()).await.unwrap();
    assert_eq!(docker_started(&t), None);
    assert!(events(&t.state).is_empty());
}

// ------------------------------------------------------------------------------------------------- DiffCountsTest

#[test]
fn counts() {
    assert_eq!(diff_counts(&[], &[]), (0, 0));
    assert_eq!(diff_counts(&["a"], &["a"]), (0, 0));
    assert_eq!(diff_counts(&[], &["a", "b"]), (2, 0));
    assert_eq!(diff_counts(&["a", "b"], &[]), (0, 2));
    assert_eq!(diff_counts(&["a", "b", "c"], &["a", "B", "c", "d"]), (2, 1));
    let old = vec!["x"; 300];
    let mut new = vec!["x"; 299];
    new.push("y");
    assert_eq!(diff_counts(&old, &new), (1, 1), "no junk heuristic on long files");
}

// ----------------------------------------------------------------------------------------------- WatchdogViewTest

fn add_version(t: &TestApp, path: &str, content: &str, at: Option<i64>) -> String {
    let sha = hex::encode(Sha256::digest(content.as_bytes()));
    sql(
        &t.state,
        "INSERT INTO config_versions VALUES(?,?,?,?)",
        vec![json!(path), json!(at.unwrap_or_else(|| t.state.unix())), json!(sha), json!(content)],
    );
    sha
}

fn diff(rows: &[helm_ops::dto::DiffLine]) -> Value {
    serde_json::to_value(rows).unwrap()
}

#[tokio::test]
async fn list() {
    let t = app();
    assert!(watchdog::watchdog_list(&t.state).await.unwrap().is_empty());
    let shas: Vec<String> = (0..25)
        .map(|i| {
            let content: Vec<String> = (0..=i).map(|n| n.to_string()).collect();
            add_version(&t, DAEMON, &content.join("\n"), Some(1000 + i))
        })
        .collect();
    add_version(&t, TRAEFIK, "entryPoints: {}", None);
    let out = watchdog::watchdog_list(&t.state).await.unwrap();
    assert_eq!(out.iter().map(|p| p.path.as_str()).collect::<Vec<_>>(), [DAEMON, TRAEFIK]);
    let changes = &out[0].changes;
    assert_eq!(changes.len(), 20, "the last 21 versions give 20 changes");
    assert_eq!(
        serde_json::to_value(&changes[0]).unwrap(),
        json!({"at": 1024, "sha": &shas[24][..12], "prevSha": &shas[23][..12], "added": 1, "removed": 0})
    );
    assert_eq!(changes.last().unwrap().sha, shas[5][..12]);
    assert!(out[1].changes.is_empty());
}

#[tokio::test]
async fn diff_with_line_numbers() {
    let t = app();
    let a = add_version(&t, "/x.yml", "a\nb\nc", None);
    let b = add_version(&t, "/x.yml", "a\nB\nc\nd", None);
    assert_eq!(
        diff(&watchdog::watchdog_diff(&t.state, "/x.yml", &a[..6], &b).await.unwrap()),
        json!([
            {"type": "hunk", "text": "@@ -1,3 +1,4 @@", "oldLine": null, "newLine": null},
            {"type": "ctx", "text": "a", "oldLine": 1, "newLine": 1},
            {"type": "del", "text": "b", "oldLine": 2, "newLine": null},
            {"type": "add", "text": "B", "oldLine": null, "newLine": 2},
            {"type": "ctx", "text": "c", "oldLine": 3, "newLine": 3},
            {"type": "add", "text": "d", "oldLine": null, "newLine": 4}])
    );
    assert!(watchdog::watchdog_diff(&t.state, "/x.yml", &a, &a).await.unwrap().is_empty());
}

#[tokio::test]
async fn single_line_hunks_and_far_apart_changes() {
    let t = app();
    let a = add_version(&t, "/one", "x", None);
    let b = add_version(&t, "/one", "y", None);
    let rows: Vec<(String, Option<i64>, Option<i64>)> =
        watchdog::watchdog_diff(&t.state, "/one", &a, &b).await.unwrap().into_iter().map(|r| (r.kind, r.old_line, r.new_line)).collect();
    assert_eq!(rows, [("hunk".to_owned(), None, None), ("del".to_owned(), Some(1), None), ("add".to_owned(), None, Some(1))]);
    let old: Vec<String> = (1..=40).map(|i| format!("line {i}")).collect();
    let mut new = old.clone();
    new[1] = "changed 2".into();
    new[34] = "changed 35".into();
    let c = add_version(&t, "/far", &old.join("\n"), None);
    let d = add_version(&t, "/far", &new.join("\n"), None);
    let out = watchdog::watchdog_diff(&t.state, "/far", &c, &d).await.unwrap();
    let hunks: Vec<&str> = out.iter().filter(|r| r.kind == "hunk").map(|r| r.text.as_str()).collect();
    assert_eq!(hunks, ["@@ -1,5 +1,5 @@", "@@ -32,7 +32,7 @@"]);
    assert_eq!(out.iter().find(|r| r.text == "changed 35").unwrap().new_line, Some(35));
}

#[tokio::test]
async fn empty_sides_have_zero_ranges() {
    let t = app();
    let a = add_version(&t, "/e", "", None);
    let b = add_version(&t, "/e", "one\ntwo", None);
    let out = watchdog::watchdog_diff(&t.state, "/e", &a, &b).await.unwrap();
    assert_eq!(out[0].text, "@@ -0,0 +1,2 @@");
    let out = watchdog::watchdog_diff(&t.state, "/e", &b, &a).await.unwrap();
    assert_eq!(out[0].text, "@@ -1,2 +0,0 @@");
    assert_eq!((out[1].kind.as_str(), out[1].old_line), ("del", Some(1)));
}

#[tokio::test]
async fn long_diffs_stop_at_500_lines() {
    let t = app();
    let a = add_version(&t, "/big", "", None);
    let routes: Vec<String> = (0..800).map(|i| format!("route {i}")).collect();
    let b = add_version(&t, "/big", &routes.join("\n"), None);
    let out = watchdog::watchdog_diff(&t.state, "/big", &a, &b).await.unwrap();
    assert_eq!(out.len(), 500);
    assert_eq!(diff(&out[1..2]), json!([{"type": "add", "text": "route 0", "oldLine": null, "newLine": 1}]));
}

#[tokio::test]
async fn bad_and_unknown_versions() {
    let t = app();
    let a = add_version(&t, "/x.yml", "a", None);
    for bad in ["ABCDEF", "12345", "", "abcdeg", &"a".repeat(65), "abc'--", "abcdef\n"] {
        assert_eq!(watchdog::watchdog_diff(&t.state, "/x.yml", bad, &a).await.unwrap_err().to_string(), "Bad version", "{bad:?}");
    }
    assert_eq!(watchdog::watchdog_diff(&t.state, "/x.yml", &a, "zz").await.unwrap_err().to_string(), "Bad version");
    assert_eq!(watchdog::watchdog_diff(&t.state, "/x.yml", &a, "abcdef").await.unwrap_err().to_string(), "Unknown version");
    assert_eq!(watchdog::watchdog_diff(&t.state, "/other.yml", &a, &a).await.unwrap_err().to_string(), "Unknown version");
    assert_eq!(
        watchdog::watchdog_diff(&t.state, "/x.yml", "zzzzzz", "abcdef").await.unwrap_err().to_string(),
        "Bad version",
        "the old version is checked first"
    );
}

// ------------------------------------------------------------------------------------------------ through the API

#[tokio::test]
async fn routes() {
    let t = app();
    let a = add_version(&t, "/etc/x", "a", None);
    let b = add_version(&t, "/etc/x", "b", None);
    let r = t.get(&t.member, "/watchdog").await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json()[0]["path"], json!("/etc/x"));
    assert_eq!(r.json()[0]["changes"][0]["added"], json!(1));
    let path = format!("/watchdog/diff?path=/etc/x&a={}&b={}", &a[..6], &b[..6]);
    let r = t.get(&t.member, &path).await;
    assert_eq!((r.status.as_u16(), r.error()), (403, OWNER_ONLY.to_owned()));
    let r = t.get(&t.owner, &path).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json().as_array().unwrap().len(), 3);
    let r = t.get(&t.owner, "/watchdog/diff?path=/x&a=zz&b=zz").await;
    assert_eq!((r.status.as_u16(), r.error()), (400, "Bad version".to_owned()));
    let r = t.get(&t.owner, "/watchdog/diff").await;
    assert_eq!((r.status.as_u16(), r.error()), (400, "Bad version".to_owned()), "missing versions");
    let r = t.get(&t.owner, &format!("/watchdog/diff?path=/nope&a={a}&b={b}")).await;
    assert_eq!((r.status.as_u16(), r.error()), (400, "Unknown version".to_owned()));
}
