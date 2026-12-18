//! The web routes through the real router (front layer, signatures, roles, cache, French): Python test_routes.py
//! (`AuthedGetTest`, `ExtraGetTest` web cases, `/web/host` translations) and test_web_threats.py `Api`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::*;
use http::Method;
use pretty_assertions::assert_eq;
use serde_json::json;

const OWNER_ONLY: &str = "Only the owner phone can do this";

#[tokio::test]
async fn every_route_needs_a_signature() {
    let (t, _) = app();
    for path in ["/security", "/security/live", "/security/log", "/probes", "/web", "/web/host?name=a.com"] {
        let r = t.request(Method::GET, path).send().await;
        assert_eq!(r.status, 401, "{path}");
    }
}

#[tokio::test]
async fn web_sites_by_requests() {
    let (t, _) = app();
    t.write(&t.state.config.paths.traefik_dynamic.join("a.yml"), "rule: Host(`shop.example.com`) || Host(`blog.example.com`)\n");
    write_log(&t, vec![hit().into(), hit().into(), hit().host("blog.example.com").into()]);
    let r = t.get(&t.member, "/web").await;
    assert_eq!(r.status, 200);
    let sites: Vec<(String, i64)> =
        r.json().as_array().unwrap().iter().map(|s| (s["host"].as_str().unwrap().to_owned(), s["requests"].as_i64().unwrap())).collect();
    assert_eq!(sites, [("shop.example.com".to_owned(), 2), ("blog.example.com".to_owned(), 1)]);
    let r = t.get(&t.owner, "/web/host?name=SHOP.example.com").await;
    assert_eq!((r.status.as_u16(), r.json()["requests"].clone()), (200, json!(2)));
    let r = t.get(&t.owner, "/web/host?name=unknown.example.com").await;
    assert_eq!((r.status.as_u16(), r.error()), (404, "Not found".to_owned()));
    assert_eq!(t.get(&t.owner, "/web/host?name=bad%20host").await.status, 400);
    assert_eq!(r.header("cache-control"), Some("no-store"));
}

#[tokio::test]
async fn web_is_cached_for_two_minutes() {
    let (t, _) = app();
    prime_routed(&t, &["a.com", "b.com"]).await;
    write_log(&t, vec![hit().host("a.com").into()]);
    let first = t.get(&t.member, "/web").await.json();
    write_log(&t, vec![hit().host("b.com").into(), hit().host("b.com").into()]);
    assert_eq!(t.get(&t.member, "/web").await.json(), first, "served from the cache");
    assert_eq!(first[0]["host"], json!("a.com"));
    assert_eq!(t.get(&t.member, "/web/host?name=B.COM").await.json()["requests"], json!(0));
}

#[tokio::test]
async fn web_host_names_are_checked() {
    let (t, _) = app();
    prime_routed(&t, &[]).await;
    let long = format!("{}.com", "x".repeat(300));
    for bad in ["", "nope", "a..com", "a.com%2Fx", "-a.com", long.as_str(), "a.com%0A", "%C3%A9t%C3%A9.fr"] {
        let r = t.get(&t.owner, &format!("/web/host?name={bad}")).await;
        assert_eq!((r.status.as_u16(), r.error()), (400, "Bad host name".to_owned()), "{bad}");
    }
    let r = t.get(&t.owner, "/web/host").await;
    assert_eq!((r.status.as_u16(), r.error()), (400, "Bad host name".to_owned()));
    let r = t.request(Method::GET, "/web/host?name=nope").signed(&t.owner).french().send().await;
    assert_eq!((r.status.as_u16(), r.error()), (400, "Nom d\u{2019}h\u{f4}te invalide".to_owned()));
    let r = t.request(Method::GET, "/web/host?name=nope").signed(&t.owner).header("Accept-Language", "en-US").send().await;
    assert_eq!(r.error(), "Bad host name");
    let r = t.get(&t.owner, "/web/host?name=c.com").await;
    assert_eq!((r.status.as_u16(), r.error()), (404, "Not found".to_owned()));
}

#[tokio::test]
async fn probes_days_are_clamped_before_they_become_cache_keys() {
    let (t, _) = app();
    let now = t.state.now();
    let day = |n: f64| iso(now, n * 86400.0)[..10].to_owned();
    let mut sql = String::new();
    for (ago, n) in [(0.0, 1), (2.0, 10), (5.0, 100), (20.0, 1000), (40.0, 10000)] {
        sql.push_str(&format!("INSERT INTO probe_hits VALUES('{}','env','/.env{n}',404,'FR',{n});", day(ago)));
    }
    exec(&t, &sql);
    for (given, total) in
        [("", 111), ("?days=3", 11), ("?days=0", 1), ("?days=-9", 1), ("?days=100000", 1111), ("?days=%2B3", 11), ("?days=+7", 111)]
    {
        let r = t.get(&t.member, &format!("/probes{given}")).await;
        assert_eq!((r.status.as_u16(), r.json()["total"].clone()), (200, json!(total)), "{given}");
    }
    exec(&t, "DELETE FROM probe_hits");
    assert_eq!(t.get(&t.member, "/probes?days=1").await.json()["total"], json!(1), "days=0 and days=-9 share the probes:1 entry");
    for bad in ["abc", "2.5", "1e3"] {
        let r = t.get(&t.owner, &format!("/probes?days={bad}")).await;
        assert_eq!((r.status.as_u16(), r.error()), (400, format!("invalid literal for int() with base 10: '{bad}'")), "{bad}");
    }
}

#[tokio::test]
async fn security_overview_is_cached_and_open_to_members() {
    let (t, _) = app();
    prime_dns(&t, &[]).await;
    t.runner.on(&["ss", "-tulnpH"], "tcp   LISTEN 0      4096         0.0.0.0:22       0.0.0.0:*    users:((\"sshd\",pid=600,fd=3))\n");
    let r = t.get(&t.member, "/security").await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json()["exposure"]["ports"][0]["port"], json!(22));
    assert_eq!(t.get(&t.owner, "/security").await.json(), r.json());
    assert_eq!(t.runner.calls_to(&["ss"]).len(), 1, "served from the cache the second time");
}

#[tokio::test]
async fn live_attackers_are_cached_and_open_to_members() {
    let (t, fake) = app();
    write_log(&t, vec![hit().path("/.env").into()]);
    let r = t.get(&t.member, "/security/live").await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json()[0]["ip"], json!(FR_IP));
    assert_eq!(t.get(&t.owner, "/security/live").await.status, 200);
    assert_eq!(*fake.banned_calls.lock().unwrap(), 1, "served from the cache the second time");
}

#[tokio::test]
async fn live_attackers_report_firewall_trouble() {
    let (t, fake) = app();
    *fake.banned.lock().unwrap() = Err("Command failed: nft: Operation not permitted".into());
    let r = t.get(&t.owner, "/security/live").await;
    assert_eq!((r.status.as_u16(), r.error()), (400, "Command failed: nft: Operation not permitted".to_owned()));
}

#[tokio::test]
async fn security_log_is_owner_only() {
    let (t, _) = app();
    let r = t.get(&t.member, "/security/log").await;
    assert_eq!((r.status.as_u16(), r.error()), (403, OWNER_ONLY.to_owned()));
    let r = t.get(&t.owner, "/security/log").await;
    assert_eq!(r.status, 200);
    assert!(r.json().is_array());
}

#[tokio::test]
async fn security_log_lists_helm_actions() {
    let (t, _) = app();
    let now = t.state.unix();
    exec(&t, &format!("INSERT INTO audit VALUES({now}, 'owner', 'panic_on', '30 min', '81.2.69.16')"));
    let r = t.get(&t.owner, "/security/log").await;
    assert_eq!(
        r.json(),
        json!([{"at": now, "source": "helm", "ip": "81.2.69.16", "country": "", "what": "panic_on 30 min", "count": 1, "by": "owner"}])
    );
}

#[tokio::test]
async fn warm_fills_the_web_and_probe_caches() {
    let (t, _) = app();
    prime_routed(&t, &["a.com"]).await;
    helm_web::warm(t.state.clone()).await.unwrap();
    let today = iso(t.state.now(), 0.0)[..10].to_owned();
    exec(&t, &format!("INSERT INTO probe_hits VALUES('{today}','env','/.env',404,'FR',4)"));
    assert_eq!(t.get(&t.member, "/probes").await.json()["total"], json!(0), "probes:7 was warmed before the hit");
    write_log(&t, vec![hit().host("a.com").into()]);
    assert_eq!(t.get(&t.member, "/web").await.json()[0]["requests"], json!(0), "web was warmed before the request");
}

#[test]
fn jobs_match_python_intervals() {
    use helm_core::jobs::Schedule;
    use std::time::Duration;
    let got: Vec<(&str, Duration, Duration)> = helm_web::jobs()
        .iter()
        .map(|j| match j.schedule {
            Schedule::Every { every, delay } => (j.name, every, delay),
            _ => panic!("{} is not periodic", j.name),
        })
        .collect();
    let s = Duration::from_secs;
    assert_eq!(
        got,
        [("traffic_pass", s(600), s(90)), ("threat_pass", s(60), s(30)), ("judge_pass", s(60), s(40)), ("warm_web", s(8), s(0))]
    );
}
