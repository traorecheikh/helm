//! Containers, samples and history (Python test_platform `ContainerSamplesTest`, `PlatformRoutesTest`, test_threads
//! `ContainersTest`, `WarmerTest`, test_routes `AuthedGetTest`, test_platform `InspectAllTest` through the route).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::{TASK, app, row, samples};
use helm_apps::containers::{build_rows, container_history, memory_history, sample_containers, task_stats};
use pretty_assertions::assert_eq;
use serde_json::{Value, json};
use std::collections::HashMap;

// ------------------------------------------------------------------------------------------- ContainerSamplesTest

#[test]
fn task_stats_keys_by_service() {
    let rows = [row(&format!("shop_web.1.{TASK}"), 1.0, 0), row("plain-redis", 2.0, 0), row(&format!("shop_web.2.{TASK}"), 3.0, 0)];
    let out = task_stats(&rows);
    let mut keys: Vec<_> = out.keys().cloned().collect();
    keys.sort();
    assert_eq!(keys, ["plain-redis", "shop_web"]);
    assert_eq!(out["shop_web"].cpu_percent, 3.0, "the last replica wins");
    assert!(task_stats(&[]).is_empty());
}

#[tokio::test]
async fn sample_groups_replicas_and_forgets_old_rows() {
    let t = app();
    let now = t.state.unix();
    samples(&t.state, &[(now - 49 * 3600, "old", 1.0, 1), (now - 47 * 3600, "recent", 2.0, 2)]);
    let reversed: String = TASK.chars().rev().collect();
    t.state.cache.set(
        "containers",
        vec![
            row(&format!("shop_web.1.{TASK}"), 10.5, 100_000_000),
            row(&format!("shop_web.2.{reversed}"), 4.5, 50_000_000),
            row("redis", 0.2, 8_000_000),
        ],
    );
    sample_containers(&t.state).await.unwrap();
    let rows: HashMap<String, (f64, i64)> = t
        .state
        .db
        .with(|con| {
            let mut s = con.prepare("SELECT name, cpu, mem FROM container_samples")?;
            let r = s.query_map([], |r| Ok((r.get(0)?, (r.get(1)?, r.get(2)?))))?;
            r.collect()
        })
        .unwrap();
    let expected: HashMap<String, (f64, i64)> =
        [("recent".into(), (2.0, 2)), ("shop_web".into(), (15.0, 150_000_000)), ("redis".into(), (0.2, 8_000_000))].into();
    assert_eq!(rows, expected);
    let at: Vec<i64> = t
        .state
        .db
        .with(|con| con.prepare("SELECT at FROM container_samples WHERE name='redis'")?.query_map([], |r| r.get(0))?.collect())
        .unwrap();
    assert_eq!(at, [now]);
}

#[tokio::test]
async fn sample_without_containers() {
    let t = app();
    t.state.cache.set("containers", Vec::<helm_apps::dto::Container>::new());
    sample_containers(&t.state).await.unwrap();
    let n: i64 = t.state.db.with(|con| con.query_row("SELECT count(*) FROM container_samples", [], |r| r.get(0))).unwrap();
    assert_eq!(n, 0);
}

#[tokio::test]
async fn sample_job_reads_docker_when_nothing_is_cached() {
    let t = app();
    t.runner.on(&["docker", "ps", "-aq"], "");
    t.runner.on(&["docker", "stats"], &json!({"Name": "web", "CPUPerc": "1.5%", "MemUsage": "10MB / 1GB"}).to_string());
    helm_apps::sample_containers(t.state.clone()).await.unwrap();
    let rows: Vec<(String, f64, i64)> = t
        .state
        .db
        .with(|con| {
            con.prepare("SELECT name, cpu, mem FROM container_samples")?.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect()
        })
        .unwrap();
    assert_eq!(rows, [("web".to_owned(), 1.5, 10_000_000)]);
}

#[tokio::test]
async fn memory_history_keeps_the_last_24_recent_points() {
    let t = app();
    let now = t.state.unix();
    let mut rows: Vec<(i64, &str, f64, i64)> = (0..30).map(|i| (now - 3600 + i * 60, "web", 1.0, i)).collect();
    rows.extend([(now - 4 * 3600, "web", 1.0, 999), (now - 60, "db", 0.0, 7), (now - 4 * 3600, "gone", 0.0, 1)]);
    samples(&t.state, &rows);
    let out = memory_history(&t.state).await.unwrap();
    assert_eq!(out["web"], (6..30).collect::<Vec<i64>>());
    assert_eq!(out["db"], [7]);
    assert!(!out.contains_key("gone"));
}

#[tokio::test]
async fn container_history_rounds_clamps_and_validates() {
    let t = app();
    let now = t.state.unix();
    samples(
        &t.state,
        &[(now - 30 * 3600, "web", 5.0, 1), (now - 7200, "web", 12.345, 300), (now - 600, "web", 1.04, 310), (now - 600, "db", 1.0, 1)],
    );
    let h = container_history(&t.state, &format!("web.1.{TASK}"), 48).await.unwrap();
    let got: Vec<(i64, f64, i64)> = h.iter().map(|p| (p.t, p.cpu_percent, p.mem_bytes)).collect();
    assert_eq!(got, [(now - 30 * 3600, 5.0, 1), (now - 7200, 12.3, 300), (now - 600, 1.0, 310)]);
    assert_eq!(container_history(&t.state, "web", 3).await.unwrap().len(), 2);
    assert_eq!(container_history(&t.state, "web", 0).await.unwrap().len(), 1, "at least one hour");
    assert_eq!(container_history(&t.state, "web", -5).await.unwrap().len(), 1);
    assert_eq!(container_history(&t.state, "web", 10_000).await.unwrap().len(), 3, "at most 48 hours");
    assert_eq!(container_history(&t.state, "web", i64::MAX).await.unwrap().len(), 3);
    assert_eq!(container_history(&t.state, "web", i64::MIN).await.unwrap().len(), 1);
    assert!(container_history(&t.state, "nothing", 24).await.unwrap().is_empty());
    for bad in ["../etc", "", "-web", &"a".repeat(129), "web;rm"] {
        let e = container_history(&t.state, bad, 24).await.unwrap_err();
        assert_eq!(e.to_string(), "Bad container name", "{bad}");
    }
}

// ------------------------------------------------------------------------------------------------- ContainersTest

#[test]
fn stats_with_dashes_and_garbage() {
    let stats = [
        json!({"Name": "web", "CPUPerc": "12,5%", "MemUsage": "100MiB / 1GiB", "NetIO": "1kB / 2kB"}).to_string(),
        json!({"Name": "starting", "CPUPerc": "--", "MemUsage": "-- / --", "NetIO": "-- / --"}).to_string(),
        json!({"Name": "", "CPUPerc": "1%"}).to_string(),
        "not json".into(),
        json!(["a list"]).to_string(),
        json!({"Name": "nulls", "CPUPerc": null}).to_string(),
    ]
    .join("\n");
    let inspect = vec![json!({"Name": "/web", "Config": {"Image": "web:1", "Labels": {"com.docker.swarm.service.name": "web-svc"}},
                              "State": {"Status": "running", "Health": {"Status": "healthy"}}, "RestartCount": 2})];
    let rows: HashMap<String, helm_apps::dto::Container> =
        build_rows(&stats, &inspect, &HashMap::new()).into_iter().map(|r| (r.name.clone(), r)).collect();
    let mut names: Vec<_> = rows.keys().cloned().collect();
    names.sort();
    assert_eq!(names, ["nulls", "starting", "web"]);
    let web = &rows["web"];
    assert_eq!(
        (web.cpu_percent, web.mem_bytes, web.service.as_str(), web.health.as_deref()),
        (12.5, 100 * (1 << 20), "web-svc", Some("healthy"))
    );
    assert_eq!((web.mem_limit_bytes, web.net_rx_bytes, web.net_tx_bytes, web.restarts), (1 << 30, 1000, 2000, 2));
    assert_eq!((rows["starting"].cpu_percent, rows["starting"].mem_bytes), (0.0, 0));
    assert_eq!(rows["nulls"].cpu_percent, 0.0);
    let nulls = &rows["nulls"];
    assert_eq!((nulls.service.as_str(), nulls.image.as_str(), nulls.state.as_str(), nulls.health.as_ref()), ("nulls", "", "", None));
    assert_eq!((nulls.restarts, nulls.started_at.as_ref(), nulls.app_name.as_ref()), (0, None, None));
}

#[test]
fn no_docker() {
    assert!(build_rows("", &[], &HashMap::new()).is_empty());
}

#[test]
fn labels_services_sorting_and_odd_inspect_documents() {
    let stats = ["small", "big", "mid", "compose"]
        .iter()
        .zip(["1MB / 2MB", "9MB / 9MB", "5MB / 9MB", "5MB / 9MB"])
        .map(|(n, m)| json!({"Name": n, "MemUsage": m}).to_string())
        .collect::<Vec<_>>()
        .join("\n");
    let inspect = vec![
        json!({"Name": "/compose", "Config": {"Labels": {"com.docker.compose.service": "api", "com.docker.compose.project": "shop"}},
               "State": {"StartedAt": "2026-12-01T10:00:00Z", "Health": null}}),
        json!({"Name": "/mid", "Config": null, "State": "odd"}),
        json!({"NoName": true}),
        json!("not an object"),
        json!({"Name": "/small", "Config": {"Labels": {"com.docker.swarm.service.name": "", "com.docker.compose.project": ""}}}),
    ];
    let recent: HashMap<String, Vec<i64>> = [("big".to_owned(), vec![1, 2])].into();
    let rows = build_rows(&stats, &inspect, &recent);
    let order: Vec<&str> = rows.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(order, ["big", "mid", "compose", "small"], "largest memory first, ties keep the docker order");
    let compose = &rows[2];
    assert_eq!(
        (compose.service.as_str(), compose.app_name.as_deref(), compose.started_at.as_deref()),
        ("api", Some("shop"), Some("2026-12-01T10:00:00Z"))
    );
    assert_eq!(rows[0].history, [1, 2]);
    let small = &rows[3];
    assert_eq!((small.service.as_str(), small.app_name.as_deref()), ("small", Some("")), "Python `'' or ''` is ''");
}

#[test]
fn sizes_and_percents() {
    use helm_core::util::{percent, size_bytes};
    assert_eq!(size_bytes("1.5GiB"), (1.5 * f64::from(1u32 << 30)) as i64);
    assert_eq!(size_bytes("2kB"), 2000);
    assert_eq!(size_bytes("12B"), 12);
    assert_eq!(size_bytes("--"), 0);
    assert_eq!(percent(" 3.25% "), 3.25);
    assert_eq!(percent(""), 0.0);
}

// ----------------------------------------------------------------------------------------------------------- routes

fn docker_with_web(t: &helm_core::testing::TestApp) {
    t.runner.on(&["docker", "ps", "-aq"], "c1\n");
    t.runner.on(
        &["docker", "inspect"],
        &json!([{"Name": "/web", "Config": {"Image": "web:1", "Labels": {"com.docker.swarm.service.name": "web-svc"}},
                  "State": {"Status": "running", "Health": {"Status": "healthy"}}, "RestartCount": 2}])
        .to_string(),
    );
    t.runner.on(
        &["docker", "stats"],
        &json!({"Name": "web", "CPUPerc": "12,5%", "MemUsage": "100MiB / 1GiB", "NetIO": "1kB / 2kB"}).to_string(),
    );
}

#[tokio::test]
async fn containers_route_shape_and_cache() {
    let t = app();
    docker_with_web(&t);
    samples(&t.state, &[(t.state.unix() - 60, "web", 1.0, 7)]);
    let r = t.get(&t.member, "/containers").await;
    assert_eq!(r.status, 200);
    assert_eq!(
        r.text(),
        r#"[{"name": "web", "service": "web-svc", "image": "web:1", "state": "running", "health": "healthy", "cpuPercent": 12.5, "memBytes": 104857600, "memLimitBytes": 1073741824, "netRxBytes": 1000, "netTxBytes": 2000, "restarts": 2, "startedAt": null, "appName": "web-svc", "history": [7]}]"#
    );
    assert_eq!(t.get(&t.owner, "/containers").await.json(), r.json());
    assert_eq!(t.runner.calls_to(&["docker", "stats"]).len(), 1, "served from the cache the second time");
    let stats = &t.runner.calls_to(&["docker", "stats"])[0].argv;
    assert_eq!(stats, &["docker", "stats", "--no-stream", "--format", "{{json .}}"]);
    assert_eq!(t.runner.calls_to(&["docker", "inspect"])[0].argv, ["docker", "inspect", "c1"]);
}

#[tokio::test]
async fn containers_route_without_docker_and_with_a_broken_inspect() {
    let t = app();
    let r = t.get(&t.owner, "/containers").await;
    assert_eq!((r.status.as_u16(), r.json()), (200, json!([])));

    let t = app();
    t.runner.on(&["docker", "ps", "-aq"], "c1\n");
    t.runner.on(&["docker", "inspect"], "");
    let r = t.get(&t.owner, "/containers").await;
    assert_eq!(r.status, 400, "docker gone between calls: an error, never a half answer");
    assert!(r.error().starts_with("Expecting value"), "{}", r.error());
    assert!(!t.state.cache.contains("containers"), "errors are not cached");
}

#[tokio::test]
async fn containers_route_needs_a_signature() {
    let t = app();
    let r = t.request(http::Method::GET, "/containers").send().await;
    assert_eq!((r.status.as_u16(), r.error()), (401, "missing signature".to_owned()));
}

#[tokio::test]
async fn container_history_route_parameters() {
    let t = app();
    let bad_int = t.get(&t.owner, "/containers/history?name=web&hours=abc").await;
    assert_eq!((bad_int.status.as_u16(), bad_int.error()), (400, "invalid literal for int() with base 10: 'abc'".to_owned()));
    let r = t.get(&t.owner, "/containers/history?name=..%2Fx").await;
    assert_eq!((r.status.as_u16(), r.error()), (400, "Bad container name".to_owned()));
    let r = t.get(&t.owner, "/containers/history?name=..%2Fx&hours=abc").await;
    assert_eq!(r.error(), "invalid literal for int() with base 10: 'abc'", "hours are read before the name is checked");
    let r = t.get(&t.owner, "/containers/history").await;
    assert_eq!((r.status.as_u16(), r.error()), (400, "Bad container name".to_owned()));
    let r = t.request(http::Method::GET, "/containers/history?name=..%2Fx").french().signed(&t.owner).send().await;
    assert_eq!(r.error(), "Nom de conteneur invalide");
    assert_eq!(t.get(&t.member, "/containers/history?name=web&hours=-100").await.json(), json!([]));
    assert_eq!(t.get(&t.owner, "/containers/history?name=web&hours=99999999").await.json(), json!([]));
    assert_eq!(t.get(&t.owner, "/containers/history?name=web%0A").await.json(), json!([]), "Python's $ accepts one trailing newline");
}

#[tokio::test]
async fn container_history_route_for_a_member() {
    let t = app();
    let now = t.state.unix();
    samples(&t.state, &[(now - 60, "web", 2.25, 1000)]);
    let r = t.get(&t.member, &format!("/containers/history?name=web.1.{TASK}&hours=2")).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.text(), format!(r#"[{{"t": {}, "cpuPercent": 2.2, "memBytes": 1000}}]"#, now - 60));
}

// ------------------------------------------------------------------------------------------------------ jobs, warm

#[tokio::test]
async fn warm_job_fills_the_cache_and_reports_failures() {
    let t = app();
    docker_with_web(&t);
    let warm = helm_apps::jobs().into_iter().find(|j| j.name == "warm_apps").unwrap();
    warm.run_once(&t.state).await.unwrap();
    assert!(t.state.cache.contains("containers"));
    let rows = helm_apps::containers_cached(&t.state).await.unwrap();
    assert_eq!(rows[0].name, "web");

    let broken = app();
    broken.runner.on(&["docker", "ps", "-aq"], "c1\n");
    broken.runner.on(&["docker", "inspect"], "{half");
    assert!(warm.run_once(&broken.state).await.is_err(), "logged by the job runner, the next run tries again");
}

#[test]
fn jobs_keep_the_python_schedules() {
    use helm_core::jobs::Schedule;
    use std::time::Duration;
    let jobs: Vec<(&str, Schedule)> = helm_apps::jobs().into_iter().map(|j| (j.name, j.schedule)).collect();
    let every = |e, d| Schedule::Every { every: Duration::from_secs(e), delay: Duration::from_secs(d) };
    assert_eq!(
        jobs,
        [
            ("sample_containers", every(300, 60)),
            ("secrets_pass", every(1800, 120)),
            ("logwatch_pass", every(60, 45)),
            ("warm_apps", every(8, 0))
        ]
    );
}

#[test]
fn openapi_paths() {
    use utoipa::OpenApi;
    let doc = helm_apps::Doc::openapi();
    let mut paths: Vec<&String> = doc.paths.paths.keys().collect();
    paths.sort();
    assert_eq!(
        paths,
        [
            "/containers",
            "/containers/history",
            "/logs/container/{name}",
            "/logs/deployment",
            "/logwatch",
            "/logwatch/settings",
            "/notes",
            "/secrets/findings"
        ]
    );
    let _: Value = serde_json::to_value(&doc).unwrap();
}
