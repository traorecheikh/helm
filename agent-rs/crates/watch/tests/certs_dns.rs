//! Python `CertsTest`, `DnsCheckTest`, `DnsQueryTest`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::type_complexity)]

mod common;

use common::{DAY, SERVER_IP, app, b64, cert_pem};
use helm_core::runner::{Output, RunError};
use helm_core::testing::TestApp;
use helm_watch::certs::{certs, dns_check};
use helm_watch::mail::dns_query;
use serde_json::{Value, json};
use std::collections::HashMap;

fn app_with_ip() -> (TestApp, std::sync::Arc<common::FakeProbe>) {
    let t = TestApp::with_config(helm_watch::router(), |c| c.public_ip = SERVER_IP.into());
    let probe = common::FakeProbe::new();
    helm_watch::set_probe(&t.state, probe.clone());
    (t, probe)
}

fn routes(t: &TestApp, hosts: &[&str]) {
    let text: String = hosts.iter().map(|h| format!("rule: Host(`{h}`)\n")).collect();
    t.write(&t.state.config.paths.traefik_dynamic.join("sites.yml"), &text);
}

// ------------------------------------------------------------------ certs

fn acme(t: &TestApp, data: &str) {
    t.write(&t.state.config.paths.acme_json, data);
}

fn entry(pem: &str, main: &str, sans: &[String]) -> Value {
    let mut domain = json!({"main": main});
    if !sans.is_empty() {
        domain["sans"] = json!(sans);
    }
    json!({"domain": domain, "certificate": b64(pem), "key": b64(concat!("-----BEGIN EC ", "PRIVATE KEY-----")), "Store": "default"})
}

#[tokio::test]
async fn certs_read_every_resolver() {
    let (t, _) = app();
    routes(&t, &["shop.example.com", "api2.example.com"]);
    let now = t.state.unix();
    let shop = cert_pem(Some("Let's Encrypt"), Some("R11"), "shop.example.com", now - 30 * DAY, now + 20 * DAY + 3600);
    let api = cert_pem(Some("Let's Encrypt"), Some("R11"), "api.example.com", now - 30 * DAY, now + 50 * DAY + 3600);
    let gone = cert_pem(Some("Let's Encrypt"), Some("R11"), "gone.example.com", now - 92 * DAY, now - 2 * DAY + 3600);
    let legacy = cert_pem(Some("Internal CA"), None, "legacy.example.com", now - 30 * DAY, now + 80 * DAY + 3600);
    let sans: Vec<String> = (0..12).map(|i| format!("s{i}.legacy.example.com")).collect();
    let data = json!({
        "letsencrypt": {"Account": {"Email": "ops@example.com", "KeyType": "4096"},
                        "Certificates": [entry(&shop, "shop.example.com", &["www.shop.example.com".to_owned()]),
                                         entry(&api, "api.example.com", &["api2.example.com".to_owned()]),
                                         entry(&gone, "gone.example.com", &[]),
                                         {"domain": {"main": "bad.example.com"}, "certificate": "!!!not base64!!!"},
                                         {"domain": {"main": "text.example.com"}, "certificate": b64("hello, not a certificate")},
                                         {"domain": {"main": "nocert.example.com"}},
                                         {"domain": {"main": "number.example.com"}, "certificate": 12},
                                         "not an entry"]},
        "internal": {"Account": null, "Certificates": [entry(&legacy, "legacy.example.com", &sans)]},
        "zerossl": {"Account": null, "Certificates": null},
        "garbage": "not a resolver"
    });
    acme(&t, &data.to_string());
    let out = certs(&t.state).await.unwrap();
    assert_eq!(
        out.iter().map(|c| c.domain.as_str()).collect::<Vec<_>>(),
        vec!["gone.example.com", "shop.example.com", "api.example.com", "legacy.example.com"]
    );
    let (gone_row, shop_row, api_row, legacy_row) = (&out[0], &out[1], &out[2], &out[3]);
    assert_eq!((gone_row.days_left, gone_row.renews_in_days, gone_row.routed), (-2, -32, false));
    assert_eq!(
        *shop_row,
        helm_watch::dto::Cert {
            domain: "shop.example.com".into(),
            sans: vec!["www.shop.example.com".into()],
            issuer: "R11".into(),
            not_after: now + 20 * DAY + 3600,
            days_left: 20,
            routed: true,
            auto_renew: true,
            renews_in_days: -10,
        }
    );
    assert!(api_row.routed, "routed through a SAN only");
    assert_eq!((legacy_row.issuer.as_str(), &legacy_row.sans, legacy_row.routed), ("Internal CA", &sans[..10].to_vec(), false));
    let body = String::from_utf8(helm_core::pyjson::to_vec(shop_row).unwrap()).unwrap();
    assert!(
        body.starts_with(r#"{"domain": "shop.example.com", "sans": ["www.shop.example.com"], "issuer": "R11", "notAfter": "#),
        "{body}"
    );
}

#[tokio::test]
async fn certs_with_a_missing_or_unreadable_file() {
    let (t, _) = app();
    assert!(certs(&t.state).await.unwrap().is_empty());
    acme(&t, "");
    assert!(certs(&t.state).await.unwrap().is_empty(), "Traefik creates it empty before the first certificate");
    acme(&t, "{\"letsencrypt\": {");
    assert!(certs(&t.state).await.unwrap().is_empty());
    acme(&t, "[1, 2]");
    assert!(certs(&t.state).await.unwrap().is_empty());
}

#[tokio::test]
async fn certs_none_yet() {
    let (t, _) = app();
    acme(&t, r#"{"letsencrypt": {"Account": {"Email": "ops@example.com"}, "Certificates": null}}"#);
    assert!(certs(&t.state).await.unwrap().is_empty());
}

#[test]
fn lenient_base64_like_python() {
    use helm_watch::certs::b64decode_lenient;
    assert_eq!(b64decode_lenient("aGVs\nbG8="), Some(b"hello".to_vec()), "non-alphabet characters are dropped");
    assert_eq!(b64decode_lenient("aGVsbG8"), None, "padding is checked");
    assert_eq!(b64decode_lenient(""), Some(Vec::new()));
}

// ------------------------------------------------------------------ dns_check

fn dns_table(probe: &common::FakeProbe) {
    probe.dns(&[
        ("ok.example.com", &[SERVER_IP, "198.51.100.3"], &["2001:db8::10"]),
        ("proxied.example.com", &["104.16.132.229", "172.67.1.1"], &["2606:4700::6810:84e5"]),
        ("mismatch.example.com", &["198.51.100.20"], &[]),
        ("v6only.example.com", &[], &["2001:db8::99"]),
        ("mixed.example.com", &["104.16.1.1", "198.51.100.20"], &[]),
    ]);
}

#[tokio::test]
async fn dns_statuses() {
    let (t, probe) = app_with_ip();
    dns_table(&probe);
    routes(
        &t,
        &[
            "ok.example.com",
            "proxied.example.com",
            "mismatch.example.com",
            "missing.example.com",
            "v6only.example.com",
            "mixed.example.com",
        ],
    );
    let out = dns_check(&t.state).await.unwrap();
    let hosts: Vec<&str> = out.iter().map(|r| r.host.as_str()).collect();
    let mut sorted = hosts.clone();
    sorted.sort();
    assert_eq!(hosts, sorted);
    let rows: HashMap<&str, &helm_watch::dto::DnsRow> = out.iter().map(|r| (r.host.as_str(), r)).collect();
    let statuses: HashMap<&str, &str> = rows.iter().map(|(h, r)| (*h, r.status.as_str())).collect();
    assert_eq!(
        statuses,
        HashMap::from([
            ("ok.example.com", "ok"),
            ("proxied.example.com", "proxied"),
            ("mismatch.example.com", "mismatch"),
            ("missing.example.com", "missing"),
            ("v6only.example.com", "missing"),
            ("mixed.example.com", "mismatch")
        ])
    );
    assert_eq!(
        *rows["ok.example.com"],
        helm_watch::dto::DnsRow {
            host: "ok.example.com".into(),
            a: vec!["198.51.100.3".into(), SERVER_IP.into()],
            aaaa: vec!["2001:db8::10".into()],
            status: "ok".into(),
            server_ip: SERVER_IP.into(),
        }
    );
    assert_eq!(rows["v6only.example.com"].aaaa, vec!["2001:db8::99"]);
    assert!(rows["missing.example.com"].a.is_empty());
}

#[tokio::test]
async fn dns_without_sites() {
    let (t, _) = app_with_ip();
    assert!(dns_check(&t.state).await.unwrap().is_empty());
}

#[tokio::test]
async fn dns_malformed_host_is_missing() {
    let (t, probe) = app_with_ip();
    dns_table(&probe);
    routes(&t, &["ok.example.com", "www..example.com"]);
    let out = dns_check(&t.state).await.unwrap();
    let statuses: Vec<(&str, &str)> = out.iter().map(|r| (r.host.as_str(), r.status.as_str())).collect();
    assert_eq!(statuses, vec![("ok.example.com", "ok"), ("www..example.com", "missing")]);
}

#[tokio::test]
async fn dns_server_ip_comes_from_the_default_route() {
    let (t, probe) = app_with_ip();
    probe.dns(&[("ok.example.com", &["8.8.4.4"], &[])]);
    routes(&t, &["ok.example.com"]);
    t.runner.on(&["ip", "route", "get"], "1.1.1.1 via 8.8.4.1 dev eth0 src 8.8.4.4 uid 0\n");
    let out = dns_check(&t.state).await.unwrap();
    assert_eq!((out[0].status.as_str(), out[0].server_ip.as_str()), ("ok", "8.8.4.4"));
}

// ------------------------------------------------------------------ dig / host

/// `dig +short +time=3 +tries=1 <type> <name>` answered from a table keyed `"<type> <name>"`.
fn dig(t: &TestApp, table: &[(&str, &str)]) {
    let table: HashMap<String, String> = table.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect();
    t.runner.on_fn(&["dig"], move |cmd| {
        let n = cmd.argv.len();
        let key = format!("{} {}", cmd.argv[n - 2], cmd.argv[n - 1]);
        Ok(Output { code: Some(0), stdout: table.get(&key).cloned().unwrap_or_default(), stderr: String::new() })
    });
}

#[tokio::test]
async fn dns_query_with_dig() {
    let (t, _) = app();
    dig(
        &t,
        &[
            ("TXT example.com", "\"v=spf1 mx -all\"\n\"google-site-verification=abc\"\n\n"),
            ("TXT 2024._domainkey.example.com", "\"v=DKIM1; k=rsa; p=MIIBIjANBgkqh\" \"kiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA\"\n"),
            ("TXT empty.example.com", "\"\"\n"),
            ("MX example.com", "10 mx1.example.com.\n20 mx2.example.com.\n"),
        ],
    );
    assert_eq!(dns_query(&t.state, "TXT", "example.com").await.unwrap(), vec!["v=spf1 mx -all", "google-site-verification=abc"]);
    assert_eq!(
        dns_query(&t.state, "TXT", "2024._domainkey.example.com").await.unwrap(),
        vec!["v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA"]
    );
    assert_eq!(dns_query(&t.state, "MX", "example.com").await.unwrap(), vec!["10 mx1.example.com.", "20 mx2.example.com."]);
    assert_eq!(dns_query(&t.state, "TXT", "empty.example.com").await.unwrap(), vec!["\"\""]);
    assert!(dns_query(&t.state, "MX", "nxdomain.example.com").await.unwrap().is_empty());
    let call = &t.runner.calls_to(&["dig"])[0];
    assert_eq!(call.argv, vec!["dig", "+short", "+time=3", "+tries=1", "TXT", "example.com"]);
}

#[tokio::test]
async fn dns_query_falls_back_to_host() {
    let (t, _) = app();
    let table: HashMap<String, String> = [
        ("TXT example.com", "example.com descriptive text \"v=spf1 mx -all\"\nexample.com descriptive text \"part one \" \"part two\"\n"),
        ("MX example.com", "example.com mail is handled by 10 mx1.example.com.\nexample.com mail is handled by 20 mx2.example.com.\n"),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_owned(), v.to_owned()))
    .collect();
    t.runner.on_fn(&["host"], move |cmd| {
        let key = format!("{} {}", cmd.argv[2], cmd.argv[3]);
        let out = table.get(&key).cloned().unwrap_or_else(|| format!("Host {} not found: 3(NXDOMAIN)\n", cmd.argv[3]));
        Ok(Output { code: Some(0), stdout: out, stderr: String::new() })
    });
    assert_eq!(dns_query(&t.state, "TXT", "example.com").await.unwrap(), vec!["v=spf1 mx -all", "part one part two"]);
    assert_eq!(dns_query(&t.state, "MX", "example.com").await.unwrap(), vec!["10 mx1.example.com.", "20 mx2.example.com."]);
    assert!(dns_query(&t.state, "TXT", "nope.example.com").await.unwrap().is_empty());
    assert_eq!(t.runner.calls_to(&["host"])[0].argv, vec!["host", "-t", "TXT", "example.com"]);
}

#[tokio::test]
async fn dns_query_without_a_tool() {
    let (t, _) = app();
    let e = dns_query(&t.state, "MX", "example.com").await.unwrap_err();
    assert_eq!((e.status().as_u16(), e.to_string().as_str()), (400, "Install dig or host on the server to check DNS"));
}

#[tokio::test]
async fn dig_failure_is_not_a_record() {
    let (t, _) = app();
    t.runner.on_output(
        &["dig"],
        Output {
            code: Some(9),
            stdout: ";; communications error to 192.0.2.1#53: timed out\n;; no servers could be reached\n".into(),
            stderr: String::new(),
        },
    );
    assert!(dns_query(&t.state, "MX", "example.com").await.unwrap().is_empty());
}

#[tokio::test]
async fn dig_timeout_is_not_a_record() {
    let (t, _) = app();
    t.runner.on_timeout(&["dig"]);
    assert!(dns_query(&t.state, "MX", "example.com").await.unwrap().is_empty());
    t.runner.on_missing(&["dig"]);
    t.runner.on_fn(&["host"], |_| Err(RunError::Timeout("host".into(), 15)));
    assert!(dns_query(&t.state, "MX", "example.com").await.unwrap().is_empty());
}

#[tokio::test]
async fn names_that_read_as_options_are_never_passed() {
    let (t, _) = app();
    dig(&t, &[]);
    for (rtype, name) in [("TXT", "-f/etc/passwd"), ("TXT", "+tcp"), ("-x", "example.com")] {
        assert!(dns_query(&t.state, rtype, name).await.unwrap().is_empty());
    }
    assert!(t.runner.calls().is_empty());
}
