//! Log watch (Python test_platform `LogwatchTest` without its cron cases, which belong to helm-proxy,
//! `PlatformRoutesTest.test_logwatch_and_history`, test_routes `ExtraWriteTest.test_logwatch_settings`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::{app, events, fake_docker, logs_of};
use helm_apps::logwatch::{CRASH_SIGNATURES, LogwatchState, Windows, detections, logwatch_pass, settings};
use helm_core::jsonfile::save_json;
use http::Method;
use pretty_assertions::assert_eq;
use serde_json::{Map, Value, json};
use std::collections::VecDeque;

fn obj(v: Value) -> Map<String, Value> {
    match v {
        Value::Object(m) => m,
        _ => Map::new(),
    }
}

#[tokio::test]
async fn settings_defaults_and_file() {
    let t = app();
    let dir = t.state.config.paths.state.clone();
    assert_eq!((settings(&t.state).burst, settings(&t.state).enabled), (20, true));
    save_json(&dir, "logwatch.json", &json!({"burst": 50})).unwrap();
    assert_eq!((settings(&t.state).burst, settings(&t.state).enabled), (50, true));
    std::fs::write(dir.join("logwatch.json"), "{broken").unwrap();
    assert_eq!((settings(&t.state).burst, settings(&t.state).enabled), (20, true));
    std::fs::write(dir.join("logwatch.json"), "[1]").unwrap();
    assert_eq!((settings(&t.state).burst, settings(&t.state).enabled), (20, true), "Python crashed on a non-object file");
    save_json(&dir, "logwatch.json", &json!({"burst": "x", "enabled": 0})).unwrap();
    assert_eq!((settings(&t.state).burst, settings(&t.state).enabled), (20, true));
}

#[tokio::test]
async fn crash_signatures() {
    let t = app();
    let logs = logs_of(&[
        ("api", "INFO start\nTraceback (most recent call last):\n  File \"app.py\", line 3, in <module>\nValueError: boom\n", ""),
        ("db", &(["Error: connect ECONNREFUSED 10.0.1.5:5432"; 9].join("\n") + "\n"), ""),
    ]);
    fake_docker(&t.runner, &["api", "db"], &logs);
    let before = t.state.now();
    logwatch_pass(&t.state).await.unwrap();
    let crashes = events(&t.state, "log_crash");
    let got: Vec<(&str, &str, &str)> =
        crashes.iter().map(|e| (e["container"].as_str().unwrap(), e["signature"].as_str().unwrap(), e["line"].as_str().unwrap())).collect();
    assert_eq!(got, [("api", "traceback", "Traceback (most recent call last):")]);
    assert_eq!(crashes[0]["title"], "api logged a crash: Python traceback");
    assert_eq!(crashes[0]["titleFr"], "api a journalisé un plantage : traceback Python");
    assert_eq!(
        (&crashes[0]["message"], &crashes[0]["messageFr"]),
        (&json!("Traceback (most recent call last):"), &json!("Traceback (most recent call last):"))
    );
    let keys: Vec<&String> = crashes[0].keys().collect();
    assert_eq!(keys, ["type", "id", "at", "titleFr", "messageFr", "kind", "title", "message", "container", "signature", "line"]);
    let first = &t.runner.calls_to(&["docker", "logs"])[0].argv;
    assert_eq!((first[2].as_str(), first[4].as_str(), first[5].as_str(), first[6].as_str()), ("--since", "--tail", "2000", "api"));
    assert_eq!(first[3], format!("{:.3}", before - 60.0));
    let since_api = LogwatchState::snapshot(&t.state.module::<LogwatchState>()).await.since["api"];
    assert!(since_api >= before);

    t.clock.advance(60.0);
    logs.lock().unwrap().insert("db".into(), (["Error: connect ECONNREFUSED 10.0.1.5:5432"; 10].join("\n") + "\n", String::new()));
    logs.lock().unwrap().insert("api".into(), (String::new(), String::new()));
    logwatch_pass(&t.state).await.unwrap();
    let refused: Vec<(String, String)> = events(&t.state, "log_crash")
        .iter()
        .filter(|e| e["signature"] == "econnrefused")
        .map(|e| (e["container"].as_str().unwrap().to_owned(), e["line"].as_str().unwrap().to_owned()))
        .collect();
    assert_eq!(refused, [("db".to_owned(), "Error: connect ECONNREFUSED 10.0.1.5:5432".to_owned())]);
    let third = &t.runner.calls_to(&["docker", "logs"])[2].argv;
    assert_eq!(
        (third[3].as_str(), third[6].as_str()),
        (format!("{since_api:.3}").as_str(), "api"),
        "the next read starts where the last ended"
    );
}

#[tokio::test]
async fn signatures_alert_once_per_half_hour() {
    let t = app();
    fake_docker(
        &t.runner,
        &["api"],
        &logs_of(&[("api", "panic: runtime error: index out of range\nSegmentation fault\nFATAL: out of memory\n", "")]),
    );
    logwatch_pass(&t.state).await.unwrap();
    logwatch_pass(&t.state).await.unwrap();
    let mut sigs: Vec<String> = events(&t.state, "log_crash").iter().map(|e| e["signature"].as_str().unwrap().to_owned()).collect();
    sigs.sort();
    assert_eq!(sigs, ["fatal", "panic", "segfault"]);
    t.clock.advance(1800.0);
    logwatch_pass(&t.state).await.unwrap();
    assert_eq!(events(&t.state, "log_crash").len(), 6, "again after half an hour");
}

#[test]
fn every_signature() {
    assert!(CRASH_SIGNATURES.iter().all(|s| s.regex().is_some()));
    let hit = |key: &str, text: &str| CRASH_SIGNATURES.iter().find(|s| s.key == key).unwrap().regex().unwrap().is_match(text);
    assert!(hit("unhandled_rejection", "UnhandledPromiseRejectionWarning"));
    assert!(hit("unhandled_rejection", "unhandled   promise rejection"));
    assert!(hit("out_of_memory", "java.lang.OutOfMemoryError: heap"));
    assert!(!hit("panic", "nopanic: no"), "a word boundary is needed");
    assert!(!hit("fatal", "FATALITY"));
    let keys: Vec<&str> = CRASH_SIGNATURES.iter().map(|s| s.key).collect();
    assert_eq!(keys, ["traceback", "panic", "unhandled_rejection", "fatal", "segfault", "out_of_memory", "econnrefused"]);
}

#[tokio::test]
async fn error_burst() {
    let t = app();
    save_json(&t.state.config.paths.state, "logwatch.json", &json!({"burst": 3, "enabled": true})).unwrap();
    let now = t.state.now();
    let mut w = Windows::default();
    w.errors.insert("api".into(), VecDeque::from([(now - 400.0, 50, "ancient error".to_owned()), (now - 100.0, 1, String::new())]));
    t.state.module::<LogwatchState>().replace(w).await;
    fake_docker(&t.runner, &["api"], &logs_of(&[("api", "GET / 200\nerror: db timeout\nException in handler\nok\n", "")]));
    logwatch_pass(&t.state).await.unwrap();
    let burst = events(&t.state, "log_error_burst");
    assert_eq!(burst.len(), 1);
    assert_eq!(
        (&burst[0]["line"], &burst[0]["message"]),
        (&json!("error: db timeout"), &json!("3 errors in 5 minutes. First: error: db timeout"))
    );
    assert_eq!(burst[0]["title"], "api is logging many errors");
    assert_eq!(burst[0]["titleFr"], "api journalise beaucoup d’erreurs");
    assert_eq!(burst[0]["messageFr"], "3 erreurs en 5 minutes. Première : error: db timeout");
    assert_eq!(burst[0]["signature"], "error_burst");
    let snap = t.state.module::<LogwatchState>().snapshot().await;
    assert_eq!(snap.errors["api"].len(), 2, "entries older than 5 minutes are dropped");
}

#[tokio::test]
async fn burst_without_any_kept_line_still_alerts() {
    let t = app();
    save_json(&t.state.config.paths.state, "logwatch.json", &json!({"burst": 3, "enabled": true})).unwrap();
    let now = t.state.now();
    let mut w = Windows::default();
    w.errors.insert("api".into(), VecDeque::from([(now - 10.0, 5, String::new())]));
    t.state.module::<LogwatchState>().replace(w).await;
    fake_docker(&t.runner, &["api"], &logs_of(&[("api", "", "")]));
    logwatch_pass(&t.state).await.unwrap();
    assert_eq!(events(&t.state, "log_error_burst")[0]["message"], "5 errors in 5 minutes. First: ", "Python raised StopIteration here");
}

#[tokio::test]
async fn quiet_logs_do_not_burst() {
    let t = app();
    fake_docker(&t.runner, &["api"], &logs_of(&[("api", "error once\n", "")]));
    logwatch_pass(&t.state).await.unwrap();
    assert!(t.state.events.history().is_empty());
    let snap = t.state.module::<LogwatchState>().snapshot().await;
    let last = snap.errors["api"].back().unwrap();
    assert_eq!((last.1, last.2.as_str()), (1, "error once"));
}

#[tokio::test]
async fn stderr_counts_and_missing_containers_are_quiet() {
    let t = app();
    fake_docker(&t.runner, &["api", "gone"], &logs_of(&[("api", "", "Error: boom\n")]));
    logwatch_pass(&t.state).await.unwrap();
    let snap = t.state.module::<LogwatchState>().snapshot().await;
    assert_eq!(snap.errors["api"].back().unwrap().1, 1, "docker prints the container's stderr on stderr");
    assert_eq!(snap.errors["gone"].back().unwrap().1, 1, "docker's own 'Error response' counts like Python");
}

#[tokio::test]
async fn gone_containers_are_forgotten() {
    let t = app();
    let now = t.state.now();
    let mut w = Windows::default();
    w.since.insert("old".into(), 1.0);
    w.since.insert("api".into(), now - 30.0);
    w.errors.insert("old".into(), VecDeque::from([(now, 1, "x".to_owned())]));
    t.state.module::<LogwatchState>().replace(w).await;
    fake_docker(&t.runner, &["api"], &logs_of(&[("api", "", "")]));
    logwatch_pass(&t.state).await.unwrap();
    let snap = t.state.module::<LogwatchState>().snapshot().await;
    assert!(!snap.since.contains_key("old"));
    assert!(!snap.errors.contains_key("old"));
    assert!(snap.since.contains_key("api"));
    assert_eq!(t.runner.calls_to(&["docker", "logs"])[0].argv[3], format!("{:.3}", now - 30.0));
}

#[tokio::test]
async fn disabled_reads_no_logs() {
    let t = app();
    save_json(&t.state.config.paths.state, "logwatch.json", &json!({"burst": 20, "enabled": false})).unwrap();
    fake_docker(&t.runner, &["api"], &logs_of(&[("api", "FATAL\n", "")]));
    helm_apps::logwatch_pass(t.state.clone()).await.unwrap();
    assert!(!t.runner.called(&["docker"]));
    assert!(t.state.events.history().is_empty());
}

#[tokio::test]
async fn no_docker_is_quiet() {
    let t = app();
    logwatch_pass(&t.state).await.unwrap();
    assert!(t.state.events.history().is_empty());
}

#[tokio::test]
async fn detection_list() {
    let t = app();
    for i in 0..60 {
        t.state.publish("system", obj(json!({"kind": "log_crash", "n": i})), false);
    }
    t.state.publish("system", obj(json!({"kind": "service_down"})), false);
    t.state.publish("system", obj(json!({"kind": "log_error_burst", "n": 99})), false);
    t.state.publish("system", Map::new(), false);
    t.state.publish("system", obj(json!({"kind": "log_crash", "n": 1000})), true);
    let out = detections(&t.state);
    assert_eq!((out.settings.burst, out.settings.enabled), (20, true));
    assert_eq!(out.detections.len(), 50);
    let ns: Vec<&Value> = out.detections.iter().take(3).map(|d| &d["n"]).collect();
    assert_eq!(ns, [&json!(99), &json!(59), &json!(58)], "owners-only events never reach the history");
}

#[tokio::test]
async fn logwatch_route_for_members() {
    let t = app();
    t.state.publish("system", obj(json!({"kind": "log_crash", "container": "api"})), false);
    let r = t.get(&t.member, "/logwatch").await;
    assert_eq!(r.status, 200);
    let body = r.json();
    assert_eq!(body["settings"], json!({"burst": 20, "enabled": true}));
    assert_eq!(body["detections"][0]["container"], "api");
    assert!(r.text().starts_with(r#"{"settings": {"burst": 20, "enabled": true}, "detections": [{"type": "system""#));
}

#[tokio::test]
async fn settings_route() {
    let t = app();
    let r = t.put(&t.owner, "/logwatch/settings", &json!({"burst": 50})).await;
    assert_eq!((r.status.as_u16(), r.text()), (200, r#"{"burst": 50, "enabled": true}"#.to_owned()));
    let r = t.put(&t.owner, "/logwatch/settings", &json!({"enabled": false})).await;
    assert_eq!(r.json(), json!({"burst": 50, "enabled": false}));
    for body in [
        json!({"burst": 2}),
        json!({"burst": 1001}),
        json!({"burst": true}),
        json!({"burst": "20"}),
        json!({"burst": 20.5}),
        json!({"burst": 20.0}),
        json!({"burst": null}),
        json!({"burst": 1e300}),
        json!({"enabled": "no"}),
        json!({"enabled": null}),
        json!({"enabled": 1}),
    ] {
        let r = t.put(&t.owner, "/logwatch/settings", &body).await;
        assert_eq!(
            (r.status.as_u16(), r.json()),
            (400, json!({"error": "Burst must be a number from 3 to 1000, enabled true or false"})),
            "{body}"
        );
    }
    let r = t.request(Method::PUT, "/logwatch/settings").signed(&t.owner).body("{\"burst\": 99999999999999999999}").send().await;
    assert_eq!(r.status, 400, "an integer beyond 64 bits is refused");
    let s = settings(&t.state);
    assert_eq!((s.burst, s.enabled), (50, false));
    let details: Vec<String> = t.audit_rows().into_iter().rev().filter(|r| r.1 == "logwatch_settings").map(|r| r.2).collect();
    assert_eq!(details, ["burst=50 enabled=True", "burst=50 enabled=False"]);
    let r = t.request(Method::PUT, "/logwatch/settings").signed(&t.owner).json(&json!({"burst": 1})).french().send().await;
    assert_eq!(r.error(), "Le seuil doit être un nombre de 3 à 1000, et enabled vrai ou faux");
    let r = t.put(&t.owner, "/logwatch/settings", &json!([1])).await;
    assert_eq!(r.json(), json!({"burst": 50, "enabled": false}), "a non-object body changes nothing but is saved and audited");
    assert_eq!(t.audit_rows().len(), 3);
    let r = t.put(&t.owner, "/logwatch/settings", &json!({"burst": 3, "enabled": true})).await;
    assert_eq!(r.json(), json!({"burst": 3, "enabled": true}));
    let r = t.put(&t.owner, "/logwatch/settings", &json!({"burst": 1000})).await;
    assert_eq!(r.json(), json!({"burst": 1000, "enabled": true}));
}

#[tokio::test]
async fn settings_route_is_owner_only() {
    let t = app();
    let r = t.put(&t.member, "/logwatch/settings", &json!({"burst": 5})).await;
    assert_eq!((r.status.as_u16(), r.error()), (403, "Only the owner phone can do this".to_owned()));
    assert!(t.audit_rows().is_empty());
    assert!(!t.state.config.paths.state.join("logwatch.json").exists());
    let r = t.request(Method::PUT, "/logwatch/settings").signed(&t.member).body("{bad").send().await;
    assert_eq!(r.status, 400, "the body is read before the owner check");
    let r = t.request(Method::POST, "/logwatch/settings").signed(&t.owner).json(&json!({"burst": 5})).send().await;
    assert_eq!((r.status.as_u16(), r.error()), (404, "Not found".to_owned()), "a wrong method is an unknown route");
}

#[tokio::test]
async fn hand_edited_out_of_range_burst_blocks_a_partial_update() {
    let t = app();
    save_json(&t.state.config.paths.state, "logwatch.json", &json!({"burst": 2, "enabled": true})).unwrap();
    let r = t.put(&t.owner, "/logwatch/settings", &json!({"enabled": false})).await;
    assert_eq!(r.status, 400, "the kept burst is validated too, like Python");
    for stored in
        [json!({"burst": "20"}), json!({"burst": true}), json!({"burst": 20.5}), json!({"enabled": "yes"}), json!({"enabled": null})]
    {
        save_json(&t.state.config.paths.state, "logwatch.json", &stored).unwrap();
        let r = t.put(&t.owner, "/logwatch/settings", &json!({})).await;
        assert_eq!(r.status, 400, "a kept value of the wrong type is refused like Python: {stored}");
        let s = settings(&t.state);
        assert_eq!((s.burst, s.enabled), (20, true), "the typed settings read the default for {stored}");
    }
    save_json(&t.state.config.paths.state, "logwatch.json", &json!({"burst": "20"})).unwrap();
    let r = t.put(&t.owner, "/logwatch/settings", &json!({"burst": 7, "enabled": true})).await;
    assert_eq!(r.json(), json!({"burst": 7, "enabled": true}), "a full update replaces a broken file");
    std::fs::write(t.state.config.paths.state.join("logwatch.json"), "[1, 2]").unwrap();
    assert_eq!(t.put(&t.owner, "/logwatch/settings", &json!({"enabled": false})).await.json(), json!({"burst": 20, "enabled": false}));
}
