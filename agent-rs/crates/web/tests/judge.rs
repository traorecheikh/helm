//! Life-ban judge, forged probes and exposure alerts (Python JudgeTest, ForgedProbeTest, ExposureTest).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::*;
use helm_web::attackers::{self, IpTraffic, judge};
use serde_json::{Map, json};

fn row(attacks: i64, agent: &str, country: &str) -> IpTraffic {
    IpTraffic {
        ip: FR_IP.into(),
        hits: 5,
        statuses: Map::new(),
        host: "shop.example.com".into(),
        country: country.into(),
        agent: agent.into(),
        last_seen: 0,
        probes: 0,
        denied: 0,
        top_paths: Vec::new(),
        attacks,
        browser_attacks: 0,
        leaks: 0,
        exposed: 0,
        api: 0,
        assets: 0,
        direct: 0,
    }
}

fn all_404(mut r: IpTraffic, n: i64) -> IpTraffic {
    r.hits = n;
    r.statuses.insert("404".into(), json!(n));
    r
}

#[test]
fn doc_reader_and_api_client_never_life() {
    let mut reader = row(0, "GitHubCopilotRuntime-WebFetch", "FR");
    reader.hits = 400;
    assert!(!judge(&reader, 0, false).life);
    let mut client = row(1, "curl/8.6.0", "FR");
    client.api = 12;
    assert!(!judge(&client, 0, false).life);
    assert!(!judge(&row(1, "Mozilla/5.0", "FR"), 0, false).life);
}

#[test]
fn scanner_gets_life() {
    let v = judge(&all_404(row(3, "curl/8.6.0", "FR"), 30), 0, false);
    assert!(v.life, "{v:?}");
    let mut leak = row(1, "Mozilla/5.0", "FR");
    leak.leaks = 1;
    assert!(judge(&leak, 0, false).life);
}

#[test]
fn senegal_needs_overwhelming_evidence() {
    assert!(!judge(&row(3, "curl/8.6.0", "SN"), 0, false).life);
    assert!(judge(&all_404(row(6, "curl/8.6.0", "SN"), 40), 0, false).life);
}

#[test]
fn owner_never_banned() {
    let mut r = row(6, "Mozilla/5.0", "FR");
    r.leaks = 1;
    assert!(!judge(&r, 0, true).life);
}

const MOBILE: &str = "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 Chrome/131.0 Mobile Safari/537.36";

async fn probe(status: i64, headers: &[(&str, &str)]) -> IpTraffic {
    probe_path("/.env", status, headers).await
}

async fn probe_path(path: &str, status: i64, headers: &[(&str, &str)]) -> IpTraffic {
    let (t, _) = app();
    let mut h = hit().ip("8.8.4.4").path(path).status(status).host("shop.example").set("request_User-Agent", Some(json!(MOBILE)));
    for (k, v) in headers {
        h = h.set(&format!("request_{k}"), Some(json!(v)));
    }
    write_log(&t, vec![h.into()]);
    attackers::access_by_ip_now(&t.state, 15).await.unwrap().into_iter().find(|r| r.ip == "8.8.4.4").unwrap()
}

#[tokio::test]
async fn browser_probe_without_proof_of_intent_is_not_evidence() {
    for headers in
        [&[][..], &[("Referer", "https://evil.example/x")], &[("Sec-Fetch-Mode", "no-cors")], &[("Sec-Fetch-Site", "cross-site")]]
    {
        let r = probe(404, headers).await;
        assert_eq!((r.attacks, r.browser_attacks), (0, 1), "{headers:?}");
    }
}

#[tokio::test]
async fn browser_leak_is_exposure_not_evidence() {
    let r = probe(200, &[]).await;
    assert_eq!((r.attacks, r.leaks, r.exposed), (0, 0, 1));
    assert!(!judge(&r, 3, false).life);
}

#[tokio::test]
async fn only_a_scanner_user_agent_is_evidence() {
    assert_eq!(probe(404, &[("Referer", "https://evil.example/x"), ("User-Agent", "Mozilla/5.0 zgrab/0.x")]).await.attacks, 1);
    for site in ["none", "same-origin"] {
        let r = probe(200, &[("Sec-Fetch-Site", site)]).await;
        assert_eq!((r.attacks, r.browser_attacks), (0, 1), "a browser header is not proof: {site}");
    }
}

#[tokio::test]
async fn cf_country_is_trusted_only_from_cloudflare() {
    let (t, _) = app();
    zones(&t, &["fr", "sn", "br"]);
    write_log(&t, vec![hit().ip(FR_IP).set("request_Cf-Ipcountry", Some(json!("SN"))).into(), hit().ip(CF_EDGE).cf(BR_IP, "SN").into()]);
    let per = attackers::access_by_ip_now(&t.state, 15).await.unwrap();
    let cc = |ip: &str| per.iter().find(|r| r.ip == ip).unwrap().country.clone();
    assert_eq!(cc(FR_IP), "FR", "a direct client cannot claim Senegal's higher bar");
    assert_eq!(cc(BR_IP), "SN");
}

#[tokio::test]
async fn one_exposure_alert_per_site_per_hour_and_no_ip_dedupe() {
    let (t, _) = app();
    let mk = |host: &str, exposed: i64, ip: &str| {
        let mut r = row(0, "Mozilla/5.0", "FR");
        r.host = host.into();
        r.exposed = exposed;
        r.ip = ip.into();
        r
    };
    let known = vec!["a.test".to_owned(), "b.test".to_owned()];
    let rows = [mk("a.test", 2, "8.8.4.4"), mk("a.test", 1, "8.8.8.8"), mk("b.test", 0, "1.1.1.1")];
    attackers::exposure_alerts(&t.state, &rows, &known, 10_000.0);
    attackers::exposure_alerts(&t.state, &rows, &known, 10_100.0);
    let sent = events(&t);
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0]["title"], json!("a.test answered an attack path with 2xx"));
    assert_eq!(sent[0]["message"], json!("3 requests in 5 min: check what the site exposes"));
    assert!(!sent[0].contains_key("ip"));
    attackers::exposure_alerts(&t.state, &rows, &known, 10_000.0 + 3600.0);
    assert_eq!(events(&t).len(), 2, "again after an hour");
}

#[tokio::test]
async fn a_generic_client_is_not_life_ban_evidence() {
    for ua in ["curl/8.5", "python-requests/2.32", "Go-http-client/1.1", ""] {
        assert_eq!(probe(404, &[("User-Agent", ua)]).await.attacks, 0, "{ua}");
    }
}

#[tokio::test]
async fn wordpress_or_php_paths_never_life_evidence_even_from_a_scanner() {
    for path in ["/wp-admin/", "/index.php", "/xmlrpc.php"] {
        let r = probe_path(path, 404, &[("User-Agent", "Mozilla/5.0 zgrab/0.x")]).await;
        assert_eq!((r.attacks, r.browser_attacks), (0, 1), "{path}");
    }
}

#[tokio::test]
async fn exposure_hosts_are_normalised_and_capped() {
    let (t, _) = app();
    let mk = |host: &str| {
        let mut r = row(0, "Mozilla/5.0", "FR");
        r.host = host.into();
        r.exposed = 1;
        r
    };
    let mut rows = vec![mk("A.test:443"), mk("a.test"), mk("made-up.example")];
    rows.extend((0..10).map(|i| mk(&format!("h{i}.test"))));
    let mut known: Vec<String> = (0..10).map(|i| format!("h{i}.test")).collect();
    known.push("a.test".into());
    attackers::exposure_alerts(&t.state, &rows, &known, 10_000.0);
    let sent = events(&t);
    assert_eq!(sent.len(), 5, "at most five exposure alerts per pass");
    assert_eq!(sent[0]["message"], json!("2 requests in 5 min: check what the site exposes"), "A.test:443 and a.test are one site");
}
