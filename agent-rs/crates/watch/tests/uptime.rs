//! Python `ServiceStatesTest`, `UptimePassTest`, `UptimeTest`, `IncidentsTest`, `RoutedHosts`, `DockerEventsTest`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::type_complexity)]

mod common;

use common::{DAY, age_notices, app, exec, history_event, kinds, notices, published};
use helm_core::testing::TestApp;
use helm_watch::uptime::{ServiceState, States, record_pass, service_states};
use serde_json::{Value, json};
use std::collections::HashMap;

// ------------------------------------------------------------------ service states

const SERVICE_LS: &str = concat!(
    r#"{"ID": "k1", "Image": "dokploy/dokploy:latest", "Mode": "replicated", "Name": "dokploy", "Ports": "*:3000->3000/tcp", "Replicas": "1/1"}"#,
    "\n",
    r#"{"ID": "k2", "Image": "shop:12", "Mode": "replicated", "Name": "shop-web-x1y2z3", "Ports": "", "Replicas": "1/3"}"#,
    "\n",
    r#"{"ID": "k3", "Image": "worker:1", "Mode": "replicated", "Name": "paused-worker", "Ports": "", "Replicas": "0/0"}"#,
    "\n",
    r#"{"ID": "k4", "Image": "node-agent:1", "Mode": "global", "Name": "monitor", "Ports": "", "Replicas": "2/2"}"#,
    "\n",
    r#"{"ID": "k5", "Image": "redis:7", "Mode": "replicated", "Name": "capped", "Ports": "", "Replicas": "1/1 (max 1 per node)"}"#,
    "\n"
);

fn container(name: &str, status: &str, code: i64, restart: &str, health: Option<&str>, labels: Value) -> Value {
    let mut st = json!({"Status": status, "Running": status == "running", "Restarting": status == "restarting", "ExitCode": code});
    if let Some(h) = health {
        st["Health"] = json!({"Status": h, "FailingStreak": if h == "unhealthy" { 3 } else { 0 }, "Log": []});
    }
    json!({"Id": name.repeat(3), "Name": format!("/{name}"), "State": st, "Config": {"Image": format!("{name}:latest"), "Labels": labels},
           "HostConfig": {"RestartPolicy": {"Name": restart, "MaximumRetryCount": 0}}})
}

fn running(name: &str) -> Value {
    container(name, "running", 0, "unless-stopped", None, Value::Null)
}

fn docker(t: &TestApp, containers: &[Value]) {
    let ids: Vec<String> = (0..containers.len()).map(|i| format!("id{i}")).collect();
    t.runner.on(&["docker", "ps", "-aq"], &ids.join("\n"));
    t.runner.on(&["docker", "inspect"], &serde_json::to_string(containers).unwrap());
}

fn sites(t: &TestApp, hosts: &[&str]) {
    let text: String = hosts.iter().map(|h| format!("rule: Host(`{h}`)\n")).collect();
    t.write(&t.state.config.paths.traefik_dynamic.join("sites.yml"), &text);
}

fn as_map(states: &States) -> HashMap<String, ServiceState> {
    states.iter().cloned().collect()
}

fn c(up: bool, reason: &str) -> ServiceState {
    ServiceState::container(up, reason)
}

#[tokio::test]
async fn swarm_services_containers_and_sites() {
    let (t, probe) = app();
    t.runner.on(&["docker", "service", "ls"], SERVICE_LS);
    docker(
        &t,
        &[
            container(
                "shop-web-x1y2z3.1.abcdefghijklmnopqrstuvwxy",
                "running",
                0,
                "unless-stopped",
                None,
                json!({"com.docker.swarm.service.name": "shop-web-x1y2z3"}),
            ),
            container("migrate", "exited", 0, "no", None, json!({"com.docker.compose.service": "migrate"})),
            container("oneshot", "exited", 0, "", None, Value::Null),
            container("db", "running", 0, "unless-stopped", Some("healthy"), Value::Null),
            container("cache", "running", 0, "unless-stopped", Some("starting"), Value::Null),
            container("api", "running", 0, "unless-stopped", Some("unhealthy"), Value::Null),
            container("cron", "exited", 137, "unless-stopped", None, Value::Null),
            container("loop", "restarting", 1, "always", None, Value::Null),
            container("failed-job", "exited", 2, "no", None, Value::Null),
        ],
    );
    sites(&t, &["b.example.com", "a.example.com"]);
    let states = service_states(&t.state).await.unwrap();
    let s = as_map(&states);
    assert_eq!(s["dokploy"], c(true, "1/1 replicas"));
    assert_eq!(s["shop-web-x1y2z3"], c(false, "1/3 replicas"));
    assert_eq!(s["monitor"], c(true, "2/2 replicas"));
    assert_eq!(s["capped"], c(true, "1/1 replicas"));
    assert!(!s.contains_key("paused-worker"), "scaled to zero on purpose");
    assert!(!s.contains_key("shop-web-x1y2z3.1.abcdefghijklmnopqrstuvwxy"), "tasks count through their service");
    assert!(!s.contains_key("migrate"), "finished one-shot jobs are not outages");
    assert!(!s.contains_key("oneshot"));
    assert_eq!(s["db"], c(true, "running (0)"));
    assert_eq!(s["cache"].state, "up", "still starting is not unhealthy");
    assert_eq!(s["api"], c(false, "unhealthy"));
    assert_eq!(s["cron"], c(false, "exited (137)"));
    assert_eq!(s["loop"], c(false, "restarting (1)"));
    assert_eq!(s["failed-job"], c(false, "exited (2)"));
    assert_eq!(s["a.example.com"], ServiceState::http("a.example.com", "up", "HTTP 200 \u{b7} 12"));
    assert_eq!(s["b.example.com"], ServiceState::http("b.example.com", "down", "HTTP 502 \u{b7} 3"));
    assert_eq!(probe.checked(), vec!["a.example.com", "b.example.com"]);
    // Python dict order: swarm services, containers, then sites in host order.
    let names: Vec<&str> = states.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(names.first(), Some(&"dokploy"));
    assert_eq!(names.last(), Some(&"b.example.com"));
}

#[tokio::test]
async fn nothing_running() {
    let (t, _) = app();
    assert!(service_states(&t.state).await.unwrap().is_empty());
    t.runner.on(&["docker", "service", "ls"], "");
    assert!(service_states(&t.state).await.unwrap().is_empty());
}

#[tokio::test]
async fn on_failure_job_that_succeeded_is_not_down() {
    let (t, _) = app();
    docker(&t, &[container("migrate", "exited", 0, "on-failure", None, Value::Null)]);
    assert!(!as_map(&service_states(&t.state).await.unwrap()).contains_key("migrate"));
}

#[tokio::test]
async fn swarm_listing_that_is_not_json_fails_the_pass() {
    let (t, _) = app();
    t.runner.on(&["docker", "service", "ls"], "not json\n");
    assert_eq!(service_states(&t.state).await.unwrap_err().status().as_u16(), 400);
}

#[tokio::test]
async fn a_container_seen_twice_keeps_its_first_place() {
    let (t, _) = app();
    t.runner.on(&["docker", "service", "ls"], r#"{"Name": "web", "Replicas": "1/1"}"#);
    docker(&t, &[container("web", "exited", 1, "always", None, Value::Null), running("api")]);
    let states = service_states(&t.state).await.unwrap();
    assert_eq!(states.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>(), vec!["web", "api"]);
    assert_eq!(states[0].1, c(false, "exited (1)"), "the later value wins, like a dict update");
}

// ------------------------------------------------------------------ uptime passes

fn up() -> ServiceState {
    c(true, "running (0)")
}

fn http(host: &str, state: &str, reason: &str) -> ServiceState {
    ServiceState::http(host, state, reason)
}

async fn pass(t: &TestApp, states: &[(&str, ServiceState)]) {
    let states: States = states.iter().map(|(n, s)| ((*n).to_owned(), s.clone())).collect();
    record_pass(&t.state, t.state.now(), states).await.unwrap();
}

type ServiceRow = (String, Option<String>, Option<String>, Option<String>, Option<i64>, Option<i64>, Option<i64>);

fn services(t: &TestApp) -> HashMap<String, ServiceRow> {
    t.state
        .db
        .with(|con| {
            let mut s = con.prepare("SELECT name, kind, target, state, latency, cert_expires, checked_at FROM services")?;
            let r = s.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)))?;
            r.collect::<Result<Vec<ServiceRow>, _>>()
        })
        .unwrap()
        .into_iter()
        .map(|r| (r.0.clone(), r))
        .collect()
}

fn incidents(t: &TestApp, name: Option<&str>) -> Vec<(String, i64, Option<i64>, Option<String>)> {
    let name = name.map(str::to_owned);
    t.state
        .db
        .with(move |con| {
            let mut s =
                con.prepare("SELECT service, start, end, reason FROM incidents WHERE ?1 IS NULL OR service=?1 ORDER BY start, rowid")?;
            let r = s.query_map([&name], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?;
            r.collect()
        })
        .unwrap()
}

fn days(t: &TestApp, name: &str) -> Vec<(String, i64, i64)> {
    let name = name.to_owned();
    t.state
        .db
        .with(move |con| {
            let mut s = con.prepare("SELECT day, up, total FROM uptime_days WHERE service=? ORDER BY day")?;
            let r = s.query_map([&name], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
            r.collect()
        })
        .unwrap()
}

fn today(t: &TestApp) -> String {
    helm_watch::pyfmt::utc_day(t.state.unix())
}

#[tokio::test]
async fn days_are_utc_days_like_the_reader() {
    let (t, _) = app();
    // 23:30 UTC on 2 December is already 3 December in Kiritimati (UTC+14): the day is the UTC one.
    t.clock.set(1_796_254_200.0);
    pass(&t, &[("web", up())]).await;
    assert_eq!(days(&t, "web"), vec![("2026-12-02".to_owned(), 1, 1)]);
}

#[tokio::test]
async fn first_pass_records_everything_and_announces_nothing() {
    let (t, probe) = app();
    let now = t.state.unix();
    probe.expiry("shop.example.com", now + 60 * DAY);
    let before = t.state.now();
    pass(
        &t,
        &[
            ("web", up()),
            ("shop.example.com", http("shop.example.com", "up", "HTTP 200 \u{b7} 42")),
            ("api.example.com", http("api.example.com", "down", "HTTP 502 \u{b7} 7")),
            ("dead.example.com", http("dead.example.com", "down", "[Errno 111] Connection refused")),
        ],
    )
    .await;
    let s = services(&t);
    let web = &s["web"];
    assert_eq!((web.1.as_deref(), web.2.as_deref(), web.3.as_deref(), web.4, web.5), (Some("container"), None, Some("up"), None, None));
    assert_eq!((s["shop.example.com"].4, s["shop.example.com"].5), (Some(42), Some(now + 60 * DAY)));
    assert_eq!(s["api.example.com"].4, None, "latency of a failing site means nothing");
    assert_eq!(s["dead.example.com"].4, None);
    assert!((web.6.unwrap() - t.state.unix()).abs() <= 5);
    let mut calls = probe.cert_calls();
    calls.sort();
    assert_eq!(calls, vec!["api.example.com", "dead.example.com", "shop.example.com"]);
    assert_eq!(days(&t, "web"), vec![(today(&t), 1, 1)]);
    assert_eq!(days(&t, "api.example.com"), vec![(today(&t), 0, 1)]);
    let inc: Vec<(String, Option<i64>, Option<String>)> = incidents(&t, None).into_iter().map(|i| (i.0, i.2, i.3)).collect();
    assert_eq!(
        inc,
        vec![
            ("api.example.com".to_owned(), None, Some("HTTP 502 \u{b7} 7".to_owned())),
            ("dead.example.com".to_owned(), None, Some("[Errno 111] Connection refused".to_owned()))
        ]
    );
    assert!(published(&t).is_empty());
    let (started, finished) = helm_watch::monitor_pass(&t.state);
    assert!(before <= started && started <= finished);
}

#[tokio::test]
async fn outage_is_announced_once_and_back_after_two_quiet_minutes() {
    let (t, _) = app();
    let down = c(false, "exited (137)");
    pass(&t, &[("web", up())]).await;
    pass(&t, &[("web", down.clone())]).await;
    assert_eq!(incidents(&t, Some("web")).len(), 1);
    assert_eq!(kinds(&t), vec!["service_down"]);
    let msg = &published(&t)[0];
    assert_eq!(
        (&msg["title"], &msg["message"], &msg["service"], &msg["titleFr"], &msg["messageFr"]),
        (&json!("web is down"), &json!("exited (137)"), &json!("web"), &json!("web est hors service"), &json!("exited (137)"))
    );
    pass(&t, &[("web", down)]).await;
    assert_eq!(incidents(&t, Some("web")).len(), 1);
    assert_eq!(kinds(&t), vec!["service_down"]);
    pass(&t, &[("web", up())]).await;
    assert!(incidents(&t, Some("web"))[0].2.is_some());
    assert_eq!(kinds(&t), vec!["service_down"], "back, but not quiet for 120 s yet");
    age_notices(&t, 300);
    pass(&t, &[("web", up())]).await;
    assert_eq!(kinds(&t), vec!["service_down", "service_up"]);
    let back = &published(&t)[1];
    assert_eq!(
        (&back["title"], &back["message"], &back["titleFr"], &back["messageFr"]),
        (&json!("web is back"), &json!("Running again"), &json!("web est de retour"), &json!("Fonctionne de nouveau"))
    );
    assert!(!back.contains_key("service"));
    pass(&t, &[("web", up())]).await;
    assert_eq!(published(&t).len(), 2);
    let d = days(&t, "web");
    assert_eq!((d[0].1, d[0].2), (4, 6));
}

#[tokio::test]
async fn crash_loop_announces_once() {
    let (t, _) = app();
    let down = c(false, "restarting (1)");
    for s in [up(), down.clone(), up(), down, up()] {
        pass(&t, &[("web", s)]).await;
    }
    assert_eq!(kinds(&t), vec!["service_down"]);
    assert_eq!(incidents(&t, Some("web")).iter().map(|i| i.2.is_some()).collect::<Vec<_>>(), vec![true, true]);
    age_notices(&t, 300);
    pass(&t, &[("web", up())]).await;
    assert_eq!(kinds(&t), vec!["service_down", "service_up"]);
}

#[tokio::test]
async fn http_latency_parsing() {
    let (t, _) = app();
    pass(
        &t,
        &[
            ("a.example.com", http("a.example.com", "up", "HTTP 301 \u{b7} 1234")),
            ("b.example.com", http("b.example.com", "up", "no latency here")),
            ("c.example.com", http("c.example.com", "up", "HTTP 200 \u{b7} soon")),
        ],
    )
    .await;
    let s = services(&t);
    assert_eq!(s["a.example.com"].4, Some(1234));
    assert_eq!(s["b.example.com"].4, None);
    assert_eq!(s["c.example.com"].4, None, "Python's int() would have failed the pass; the latency is just unknown");
}

#[test]
fn latency_of_follows_python() {
    use helm_watch::uptime::latency_of;
    assert_eq!(latency_of("http", "up", "HTTP 200 \u{b7} 12"), Some(12));
    assert_eq!(latency_of("http", "up", "HTTP 200 \u{b7}  12 "), Some(12), "int() strips spaces");
    assert_eq!(latency_of("http", "down", "HTTP 502 \u{b7} 12"), None);
    assert_eq!(latency_of("container", "up", "HTTP 200 \u{b7} 12"), None);
    assert_eq!(latency_of("http", "up", "a \u{b7} 1 \u{b7} 2"), Some(2), "the last separator");
}

#[tokio::test]
async fn certificate_expiring_soon_is_announced_once_a_day() {
    let (t, probe) = app();
    let now = t.state.unix();
    probe.expiry("shop.example.com", now + 5 * DAY + 3600);
    probe.expiry("long.example.com", now + 40 * DAY);
    let s = [
        ("shop.example.com", http("shop.example.com", "up", "HTTP 200 \u{b7} 9")),
        ("long.example.com", http("long.example.com", "up", "HTTP 200 \u{b7} 9")),
    ];
    pass(&t, &s).await;
    assert_eq!(kinds(&t), vec!["cert_expiring"]);
    let note = &published(&t)[0];
    assert_eq!((&note["title"], &note["message"]), (&json!("Certificate for shop.example.com expires soon"), &json!("In 5 days")));
    assert_eq!(note["messageFr"], json!("Dans 5 jours"));
    assert_eq!(note["titleFr"], json!("Le certificat de shop.example.com expire bientôt"));
    pass(&t, &s).await;
    assert_eq!(kinds(&t), vec!["cert_expiring"]);
    let mut calls = probe.cert_calls();
    calls.sort();
    assert_eq!(calls, vec!["long.example.com", "shop.example.com"], "cached for 6 hours");
}

#[tokio::test]
async fn expired_certificate_counts_negative_days() {
    let (t, probe) = app();
    probe.expiry("old.example.com", t.state.unix() - 3600);
    pass(&t, &[("old.example.com", http("old.example.com", "down", "x"))]).await;
    let note = published(&t).into_iter().find(|e| e["kind"] == "cert_expiring").unwrap();
    assert_eq!(note["message"], json!("In -1 days"), "Python floor division");
}

#[tokio::test]
async fn removed_service_is_forgotten() {
    let (t, _) = app();
    let down = c(false, "exited (1)");
    pass(&t, &[("web", up()), ("old", up())]).await;
    pass(&t, &[("web", up()), ("old", down)]).await;
    assert!(notices(&t).contains_key("alert:old:service_down"));
    pass(&t, &[("web", up())]).await;
    assert_eq!(services(&t).keys().cloned().collect::<Vec<_>>(), vec!["web"]);
    assert!(!notices(&t).contains_key("alert:old:service_down"));
    assert_eq!(kinds(&t), vec!["service_down"], "going away is not back");
    assert_eq!(days(&t, "old").len(), 1, "its history stays");
}

#[tokio::test]
async fn removed_service_closes_its_open_incident() {
    let (t, _) = app();
    pass(&t, &[("web", up()), ("old", up())]).await;
    pass(&t, &[("web", up()), ("old", c(false, "exited (1)"))]).await;
    pass(&t, &[("web", up())]).await;
    assert!(incidents(&t, Some("old"))[0].2.is_some());
}

#[tokio::test]
async fn no_back_notice_for_an_outage_never_announced() {
    let (t, _) = app();
    pass(&t, &[("shop.example.com", http("shop.example.com", "down", "HTTP 502 \u{b7} 3"))]).await;
    pass(&t, &[("shop.example.com", http("shop.example.com", "up", "HTTP 200 \u{b7} 30"))]).await;
    age_notices(&t, 300);
    pass(&t, &[("shop.example.com", http("shop.example.com", "up", "HTTP 200 \u{b7} 30"))]).await;
    assert!(kinds(&t).is_empty());
}

#[tokio::test]
async fn armed_alert_from_docker_events_is_refreshed_by_an_outage_seen_from_the_start() {
    let (t, _) = app();
    // A crash already announced by docker events arms the service: a first-seen outage refreshes the alert.
    assert!(t.state.alert_once("web", "container_died").await.unwrap());
    pass(&t, &[("web", c(false, "exited (1)"))]).await;
    assert!(notices(&t).contains_key("alert:web:service_down"));
    assert!(kinds(&t).is_empty(), "no service_down: it was never seen up");
    age_notices(&t, 300);
    pass(&t, &[("web", up())]).await;
    assert_eq!(kinds(&t), vec!["service_up"]);
}

#[tokio::test]
async fn old_days_are_pruned() {
    let (t, _) = app();
    exec(&t, "INSERT INTO uptime_days VALUES('2000-01-01','web',1,1); INSERT INTO uptime_days VALUES(date('now','-10 days'),'web',5,5);");
    pass(&t, &[("web", up())]).await;
    let d = days(&t, "web");
    assert_eq!(d.len(), 2);
    assert!(!d.iter().any(|x| x.0 == "2000-01-01"));
}

#[tokio::test]
async fn full_pass_reads_docker_and_sites() {
    let (t, probe) = app();
    docker(&t, &[running("db")]);
    sites(&t, &["a.example.com"]);
    helm_watch::uptime::uptime_pass(t.state.clone()).await.unwrap();
    let s = services(&t);
    assert_eq!(s["db"].3.as_deref(), Some("up"));
    assert_eq!(s["a.example.com"].4, Some(12));
    assert_eq!(probe.checked(), vec!["a.example.com"]);
}

#[test]
fn monitor_runs_every_minute() {
    let jobs = helm_watch::jobs();
    let job = jobs.iter().find(|j| j.name == "uptime_monitor").unwrap();
    assert_eq!(
        job.schedule,
        helm_core::jobs::Schedule::Every { every: std::time::Duration::from_secs(60), delay: std::time::Duration::from_secs(0) }
    );
    let mail = jobs.iter().find(|j| j.name == "mail_pass").unwrap();
    assert_eq!(
        mail.schedule,
        helm_core::jobs::Schedule::Every { every: std::time::Duration::from_secs(60), delay: std::time::Duration::from_secs(15) }
    );
    assert!(jobs.iter().any(|j| j.name == "docker_events"));
    assert!(jobs.iter().any(|j| j.name == "warm_watch"));
}

// ------------------------------------------------------------------ uptime report

fn seed(t: &TestApp) {
    let mut sql = String::from(
        "INSERT INTO services VALUES('web','container',NULL,'up',NULL,NULL,0);
         INSERT INTO services VALUES('shop.example.com','http','shop.example.com','down',40,1900000000,0);
         INSERT INTO services VALUES('new.example.com','http','new.example.com','up',8,NULL,0);
         INSERT INTO uptime_days VALUES(date('now'), 'web', 60, 60);",
    );
    for (offset, up, total) in [(0, 50, 60), (3, 60, 60), (40, 10, 60)] {
        sql.push_str(&format!("INSERT INTO uptime_days VALUES(date('now', '-{offset} days'), 'shop.example.com', {up}, {total});"));
    }
    for i in 0..25 {
        let end = if i == 24 { "NULL".to_owned() } else { (1010 + i).to_string() };
        sql.push_str(&format!("INSERT INTO incidents VALUES('shop.example.com', {}, {end}, 'HTTP 502 · 3');", 1000 + i));
    }
    exec(t, &sql);
}

#[tokio::test]
async fn uptime_report() {
    let (t, _) = app();
    seed(&t);
    let out = helm_watch::uptime::uptime(&t.state, 7).await.unwrap();
    assert_eq!(out.services.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(), vec!["web", "new.example.com", "shop.example.com"]);
    let shop = &out.services[2];
    assert_eq!(
        (shop.kind.as_deref(), shop.target.as_deref(), shop.current.as_deref(), shop.latency_ms, shop.cert_expires_at),
        (Some("http"), Some("shop.example.com"), Some("down"), Some(40), Some(1_900_000_000))
    );
    assert_eq!(shop.uptime_percent, Some(91.667));
    assert_eq!(shop.days.iter().map(|d| (d.up_percent, d.down_minutes)).collect::<Vec<_>>(), vec![(100.0, 0), (83.33, 10)]);
    assert_eq!(shop.incidents.len(), 20);
    assert_eq!(shop.incidents[0], helm_watch::dto::Outage { start: Some(1024), end: None, reason: Some("HTTP 502 \u{b7} 3".into()) });
    assert_eq!(out.services[0].uptime_percent, Some(100.0));
    let new = &out.services[1];
    assert_eq!((new.uptime_percent, new.days.len(), new.incidents.len()), (None, 0, 0));
    let first = helm_watch::pyfmt::utc_day(t.state.unix() - 40 * DAY);
    assert_eq!(out.since, helm_watch::pyfmt::day_start(&first).unwrap());
    // The JSON is Python's: floats keep their `.0`, nulls stay.
    let body = String::from_utf8(helm_core::pyjson::to_vec(&out).unwrap()).unwrap();
    assert!(body.contains("\"uptimePercent\": 100.0"), "{body}");
    assert!(body.contains("\"uptimePercent\": null"), "{body}");
}

#[tokio::test]
async fn uptime_window_is_clamped() {
    let (t, _) = app();
    seed(&t);
    for (days, n) in [(60, 3), (0, 1), (-5, 1), (10_000, 3)] {
        let out = helm_watch::uptime::uptime(&t.state, days).await.unwrap();
        assert_eq!(out.services[2].days.len(), n, "{days}");
    }
}

#[tokio::test]
async fn uptime_empty() {
    let (t, _) = app();
    let out = helm_watch::uptime::uptime(&t.state, 30).await.unwrap();
    assert!(out.services.is_empty());
    assert_eq!(out.since, t.state.unix());
}

#[tokio::test]
async fn uptime_with_a_day_that_is_not_a_date() {
    let (t, _) = app();
    exec(&t, "INSERT INTO uptime_days VALUES('garbage','web',1,1);");
    let e = helm_watch::uptime::uptime(&t.state, 30).await.unwrap_err();
    assert_eq!(e.to_string(), "Invalid isoformat string: 'garbage'");
}

// ------------------------------------------------------------------ incidents

fn outage(t: &TestApp, service: &str, start: i64, end: Option<i64>) {
    let end = end.map_or("NULL".to_owned(), |e| e.to_string());
    exec(t, &format!("INSERT INTO incidents VALUES('{service}', {start}, {end}, 'HTTP 502 · 3')"));
}

#[tokio::test]
async fn incident_clusters_and_causes() {
    let (t, _) = app();
    let now = t.state.unix();
    let s = now - 2 * DAY;
    history_event(&t, "container_died", s - 30, Some("web"), "", "web crashed");
    outage(&t, "web", s, Some(s + 300));
    history_event(&t, "docker_restarted", s + 7200, None, "", "");
    outage(&t, "db", s + 7260, Some(s + 7320));
    history_event(&t, "build_error", s + 20000, None, "Build failed\nApplication Name: shop-x1y2\nError: exit code 1", "");
    history_event(&t, "config_changed", s + 40000, None, "", "traefik.yml changed");
    history_event(&t, "disk_high", s + 3000, None, "", "");
    history_event(&t, "oom", now - 40 * DAY, Some("web"), "", "");
    outage(&t, "api", s + 50000, Some(s + 50100));
    outage(&t, "mail", s + 50050, Some(s + 50060));
    outage(&t, "open", now - 3600, None);
    let out = helm_watch::incidents::incidents(&t.state, 30).await.unwrap();
    let starts: Vec<i64> = out.iter().map(|i| i.start).collect();
    let mut sorted = starts.clone();
    sorted.sort_by(|a, b| b.cmp(a));
    assert_eq!(starts, sorted);
    let by: HashMap<(Vec<String>, String), &helm_watch::dto::Incident> =
        out.iter().map(|i| ((i.services.clone(), i.cause.clone()), i)).collect();
    let key = |s: &str, c: &str| (vec![s.to_owned()], c.to_owned());
    let mut keys: Vec<_> = by.keys().cloned().collect();
    keys.sort();
    let mut want = vec![
        key("web", "crash"),
        key("db", "docker_restart"),
        key("shop-x1y2", "build_error"),
        key("api", "down"),
        key("mail", "down"),
        key("open", "down"),
    ];
    want.sort();
    assert_eq!(keys, want);
    let web = by[&key("web", "crash")];
    assert_eq!((web.id.as_str(), web.start, web.end, web.duration_sec), (format!("inc-{}", s - 30).as_str(), s - 30, Some(s + 300), 330));
    assert_eq!(web.timeline.iter().map(|x| x.kind.as_str()).collect::<Vec<_>>(), vec!["container_died", "service_down", "service_up"]);
    assert_eq!(
        web.timeline[1],
        helm_watch::dto::IncidentStep {
            at: s,
            kind: "service_down".into(),
            title: "web is down".into(),
            title_fr: "web est hors service".into()
        }
    );
    assert_eq!(web.timeline[2].title, "web is back");
    assert_eq!(web.timeline[0].title, "web crashed");
    assert_eq!(web.timeline[0].title_fr, "fr container_died");
    assert_eq!(by[&key("db", "docker_restart")].timeline[0].kind, "docker_restarted");
    let opened = by[&key("open", "down")];
    assert_eq!(opened.end, None);
    assert!((opened.duration_sec - 3600).abs() <= 5);
    assert_eq!(by[&key("shop-x1y2", "build_error")].timeline.len(), 1);
}

#[tokio::test]
async fn incident_window_and_clamp() {
    let (t, _) = app();
    let now = t.state.unix();
    outage(&t, "web", now - 2 * DAY, Some(now - 2 * DAY + 60));
    outage(&t, "api", now - 100 * DAY, Some(now - 100 * DAY + 60));
    let services = |out: Vec<helm_watch::dto::Incident>| out.into_iter().map(|i| i.services).collect::<Vec<_>>();
    assert!(helm_watch::incidents::incidents(&t.state, 1).await.unwrap().is_empty());
    assert!(helm_watch::incidents::incidents(&t.state, 0).await.unwrap().is_empty());
    assert_eq!(services(helm_watch::incidents::incidents(&t.state, 3).await.unwrap()), vec![vec!["web".to_owned()]]);
    assert_eq!(services(helm_watch::incidents::incidents(&t.state, 1000).await.unwrap()), vec![vec!["web".to_owned()]], "90 days at most");
}

#[tokio::test]
async fn no_incidents() {
    let (t, _) = app();
    assert!(helm_watch::incidents::incidents(&t.state, 30).await.unwrap().is_empty());
}

#[tokio::test]
async fn one_outage_is_one_down_entry() {
    let (t, _) = app();
    pass(&t, &[("web", up())]).await;
    pass(&t, &[("web", c(false, "exited (1)"))]).await;
    assert_eq!(kinds(&t), vec!["service_down"], "the event is in the history too");
    let out = helm_watch::incidents::incidents(&t.state, 1).await.unwrap();
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].timeline.iter().map(|x| x.kind.as_str()).collect::<Vec<_>>(), vec!["service_down"]);
}

#[tokio::test]
async fn ongoing_outage_older_than_window_is_listed() {
    let (t, _) = app();
    outage(&t, "web", t.state.unix() - 3 * DAY, None);
    let out = helm_watch::incidents::incidents(&t.state, 1).await.unwrap();
    assert_eq!(out.into_iter().map(|i| i.services).collect::<Vec<_>>(), vec![vec!["web".to_owned()]]);
}

#[tokio::test]
async fn events_without_a_service_join_any_close_cluster() {
    let (t, _) = app();
    let s = t.state.unix() - DAY;
    outage(&t, "web", s, Some(s + 60));
    outage(&t, "api", s + 30, Some(s + 90));
    history_event(&t, "docker_restarted", s + 100, None, "", "");
    let out = helm_watch::incidents::incidents(&t.state, 30).await.unwrap();
    assert_eq!(out.len(), 2, "two services never share a cluster without a common name");
    let web = out.iter().find(|i| i.services == vec!["web".to_owned()]).unwrap();
    assert_eq!(web.cause, "docker_restart", "the unnamed event joins the first cluster in range");
}

#[test]
fn incident_causes_table() {
    use helm_watch::incidents::cause_of;
    assert_eq!(cause_of("service_down"), Some("down"));
    assert_eq!(cause_of("unhealthy"), Some("down"));
    assert_eq!(cause_of("container_died"), Some("crash"));
    assert_eq!(cause_of("oom"), Some("oom"));
    assert_eq!(cause_of("build_error"), Some("build_error"));
    assert_eq!(cause_of("docker_restarted"), Some("docker_restart"));
    assert_eq!(cause_of("config_changed"), Some("config_change"));
    assert_eq!(cause_of("disk_high"), None);
}

// ------------------------------------------------------------------ routed hosts

#[tokio::test]
async fn routed_hosts_from_files_and_labels() {
    let (t, _) = app();
    let dir = t.state.config.paths.traefik_dynamic.clone();
    t.write(&dir.join("apps.yml"), "http:\n  routers:\n    a:\n      rule: Host(`a.example.com`) || Host(`WWW.a.example.com`)\n");
    t.write(&dir.join("notes.txt"), "rule: Host(`ignored.example.com`)\n");
    std::fs::create_dir_all(dir.join("sub.d")).unwrap();
    std::fs::create_dir_all(dir.join("dir.yml")).unwrap();
    t.runner.on(&["docker", "ps", "-aq"], "a\nb\nc\n");
    t.runner.on(
        &["docker", "inspect"],
        &json!([
            {"Config": {"Labels": {"traefik.http.routers.shop.rule": "Host(`shop.example.com`) && PathPrefix(`/`)",
                                   "traefik.http.routers.shop.entrypoints": "websecure", "Host(`nope.example.com`)": "x"}}},
            {"Config": {"Labels": null}}, {"Config": {}}
        ])
        .to_string(),
    );
    assert_eq!(
        helm_watch::uptime::routed_hosts_fresh(&t.state).await.unwrap(),
        vec!["a.example.com", "shop.example.com", "www.a.example.com"]
    );
}

#[tokio::test]
async fn routed_hosts_without_a_dynamic_folder() {
    let (t, _) = app();
    assert!(helm_watch::routed_hosts(&t.state).await.unwrap().is_empty());
}

#[test]
fn rule_hosts_v2_lists() {
    let hosts = helm_watch::uptime::rule_hosts("Host(`a.example.com`, `B.example.com`) || HostRegexp(`x`) || Host(`bad host`)");
    assert_eq!(hosts.into_iter().collect::<Vec<_>>(), vec!["a.example.com", "b.example.com"]);
}

// ------------------------------------------------------------------ docker events

#[tokio::test]
async fn docker_events_alert_and_survive_odd_events() {
    let (t, _) = app();
    let lines = [
        r#"{"Action": "oom", "Actor": {"Attributes": {"name": "web"}}}"#,
        r#"{"Action": "die", "Actor": {"Attributes": {"name": "api", "exitCode": "1"}}}"#,
        r#"{"Action": "die", "Actor": {"Attributes": {"name": "ok", "exitCode": "0"}}}"#,
        r#"{"Action": "die", "Actor": {"Attributes": {"name": "stopped", "exitCode": "143"}}}"#,
        r#"{"Action": "die", "Actor": {"Attributes": {"name": "nocode"}}}"#,
        r#"{"Action": "health_status: unhealthy", "Actor": {"Attributes": {"com.docker.swarm.service.name": "db", "name": "db.1.x"}}}"#,
        r#"{"Action": "health_status: healthy", "Actor": {"Attributes": {"name": "fine"}}}"#,
        r#"{"Action": "oom", "Actor": {"Attributes": {"name": "web"}}}"#,
        r#"{"Action": "die", "Actor": null}"#,
        r#"{"Action": "die", "Actor": ["x"]}"#,
        r#"{"Action": "die", "Actor": {"Attributes": "x"}}"#,
        r#"{"Action": null}"#,
        "not json",
        r#"["list"]"#,
    ];
    t.runner.on_stream(helm_watch::uptime::DOCKER_EVENTS, &lines);
    assert!(helm_watch::uptime::docker_events_round(&t.state).await.unwrap());
    let mut got: Vec<(String, Option<String>)> = published(&t)
        .iter()
        .map(|d| (d["kind"].as_str().unwrap().to_owned(), d.get("service").and_then(Value::as_str).map(str::to_owned)))
        .collect();
    got.sort();
    assert_eq!(
        got,
        vec![
            ("container_died".to_owned(), Some("api".to_owned())),
            ("oom".to_owned(), Some("web".to_owned())),
            ("unhealthy".to_owned(), Some("db".to_owned()))
        ]
    );
    let died = published(&t).into_iter().find(|e| e["kind"] == "container_died").unwrap();
    assert_eq!(
        (&died["title"], &died["message"], &died["messageFr"]),
        (&json!("api crashed"), &json!("Exit code 1"), &json!("Code de sortie 1"))
    );
    assert!(notices(&t).contains_key("alert:web:oom"));
}

#[tokio::test]
async fn docker_event_without_a_name_is_a_container() {
    let (t, _) = app();
    helm_watch::uptime::docker_event(&t.state, r#"{"Action": "oom", "Actor": {"Attributes": {}}}"#).await.unwrap();
    helm_watch::uptime::docker_event(&t.state, r#"{"Action": "oom", "Actor": {"Attributes": {"name": null}}}"#).await.unwrap();
    let titles: Vec<Value> = published(&t).iter().map(|e| e["title"].clone()).collect();
    assert_eq!(titles, vec![json!("container ran out of memory"), json!("None ran out of memory")]);
}

#[tokio::test]
async fn no_docker_waits() {
    let (t, _) = app();
    assert!(!helm_watch::uptime::docker_events_round(&t.state).await.unwrap());
    // The supervised loop stops with the agent.
    t.state.shutdown.cancel();
    helm_watch::docker_events(t.state.clone()).await.unwrap();
    assert_eq!(t.runner.calls_to(&["docker", "events"]).len(), 2);
}
