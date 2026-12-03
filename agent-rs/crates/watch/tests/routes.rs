//! Python `ApiTest` (test_uptime_mail.py) and the watch rows of `test_routes.py` (`test_uptime_days`,
//! `test_uptime_days_are_bounded`, `ExtraGetTest`): through the real router, signed.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::type_complexity)]

mod common;

use common::{SERVER_IP, exec};
use helm_core::runner::Output;
use helm_core::testing::TestApp;
use http::Method;
use serde_json::{Value, json};

fn app() -> (TestApp, std::sync::Arc<common::FakeProbe>) {
    let t = TestApp::with_config(helm_watch::router(), |c| c.public_ip = SERVER_IP.into());
    let probe = common::FakeProbe::new();
    helm_watch::set_probe(&t.state, probe.clone());
    (t, probe)
}

#[tokio::test]
async fn uptime_and_incidents() {
    let (t, _) = app();
    let now = t.state.unix();
    exec(
        &t,
        &format!(
            "INSERT INTO services VALUES('shop.example.com','http','shop.example.com','up',12,NULL,{now});
             INSERT INTO uptime_days VALUES(date('now'),'shop.example.com',9,10);
             INSERT INTO incidents VALUES('shop.example.com',{},{},'HTTP 502 · 3');",
            now - 600,
            now - 540
        ),
    );
    let r = t.get(&t.member, "/uptime?days=7").await;
    assert_eq!(r.status, 200);
    let services: Vec<(Value, Value)> =
        r.json()["services"].as_array().unwrap().iter().map(|s| (s["name"].clone(), s["uptimePercent"].clone())).collect();
    assert_eq!(services, vec![(json!("shop.example.com"), json!(90.0))]);
    assert!(r.text().contains("\"uptimePercent\": 90.0"), "{}", r.text());
    let r = t.get(&t.member, "/incidents?days=1").await;
    assert_eq!(r.status, 200);
    let got: Vec<(Value, Value, Value)> =
        r.json().as_array().unwrap().iter().map(|i| (i["services"].clone(), i["cause"].clone(), i["durationSec"].clone())).collect();
    assert_eq!(got, vec![(json!(["shop.example.com"]), json!("down"), json!(60))]);
    let first = &r.json()[0];
    let keys: Vec<&str> = first.as_object().unwrap().keys().map(String::as_str).collect();
    assert_eq!(keys, vec!["id", "start", "end", "durationSec", "services", "cause", "timeline"]);
}

#[tokio::test]
async fn uptime_days_parameter() {
    let (t, _) = app();
    let r = t.get(&t.member, "/uptime").await;
    assert_eq!((r.status.as_u16(), r.json()["services"].clone()), (200, json!([])));
    assert_eq!(t.get(&t.member, "/uptime?days=7").await.status, 200);
    assert_eq!(t.get(&t.member, "/uptime?days=").await.status, 200, "a blank value is the default");
    for bad in ["abc", "1.5", "7%00", "%20"] {
        let r = t.get(&t.owner, &format!("/uptime?days={bad}")).await;
        assert_eq!(r.status, 400, "{bad}");
    }
    assert_eq!(t.get(&t.owner, "/uptime?days=abc").await.error(), "invalid literal for int() with base 10: 'abc'");
    for days in ["-5", "0", "99999999", "99999999999999999999999"] {
        let r = t.get(&t.owner, &format!("/uptime?days={days}")).await;
        assert_eq!((r.status.as_u16(), r.json()["services"].clone()), (200, json!([])), "{days}");
    }
}

#[tokio::test]
async fn incidents_days_parameter() {
    let (t, _) = app();
    let r = t.get(&t.member, "/incidents").await;
    assert_eq!((r.status.as_u16(), r.json()), (200, json!([])));
    assert_eq!(t.get(&t.owner, "/incidents?days=5").await.status, 200);
    let r = t.get(&t.owner, "/incidents?days=x").await;
    assert_eq!((r.status.as_u16(), r.error()), (400, "invalid literal for int() with base 10: 'x'".to_owned()));
    for days in ["-3", "0", "99999999"] {
        assert_eq!(t.get(&t.owner, &format!("/incidents?days={days}")).await.status, 200, "{days}");
    }
}

#[tokio::test]
async fn routes_need_a_signature_and_only_read() {
    let (t, _) = app();
    for path in ["/uptime", "/incidents", "/certs", "/mail/activity", "/mail", "/dns"] {
        let r = t.request(Method::GET, path).send().await;
        assert_eq!(r.status, 401, "{path}");
        let r = t.request(Method::POST, path).signed(&t.owner).json(&json!({})).send().await;
        assert_ne!(r.status, 200, "{path}");
    }
}

#[tokio::test]
async fn mail_dns_and_certs() {
    let (t, probe) = app();
    probe.dns(&[("mail.example.com", &[SERVER_IP], &[]), ("shop.example.com", &[SERVER_IP], &[])]);
    t.write(&t.state.config.paths.traefik_dynamic.join("shop.yml"), "rule: Host(`shop.example.com`)\n");
    t.runner.on_fn(&["dig"], |cmd| {
        let n = cmd.argv.len();
        let out = match format!("{} {}", cmd.argv[n - 2], cmd.argv[n - 1]).as_str() {
            "MX example.com" => "10 mail.example.com.\n",
            "TXT example.com" => "\"v=spf1 mx -all\"\n",
            "TXT _dmarc.example.com" => "\"v=DMARC1; p=reject\"\n",
            "TXT 202404e._domainkey.example.com" => "\"v=DKIM1; p=AAA\"\n",
            _ => "",
        };
        Ok(Output { code: Some(0), stdout: out.into(), stderr: String::new() })
    });
    // Stalwart is not configured: no queue, no domains.
    let r = t.get(&t.member, "/mail").await;
    assert_eq!((r.status.as_u16(), r.json()), (200, json!({"queue": null, "domains": []})));
    let r = t.get(&t.member, "/dns").await;
    assert_eq!(
        (r.status.as_u16(), r.json()),
        (200, json!([{"host": "shop.example.com", "a": [SERVER_IP], "aaaa": [], "status": "ok", "serverIp": SERVER_IP}]))
    );
    let r = t.get(&t.member, "/certs").await;
    assert_eq!((r.status.as_u16(), r.json()), (200, json!([])));
    let r = t.get(&t.member, "/mail/activity").await;
    assert_eq!((r.status.as_u16(), r.json()["logFound"].clone(), r.json()["accepted24h"].clone()), (200, json!(false), json!(0)));
}

#[tokio::test]
async fn cached_reads_are_served_from_the_cache() {
    let (t, probe) = app();
    t.write(&t.state.config.paths.traefik_dynamic.join("a.yml"), "rule: Host(`a.example.com`)\n");
    for path in ["/certs", "/mail", "/dns"] {
        assert_eq!(t.get(&t.member, path).await.status, 200, "{path}");
    }
    let resolved = probe.resolved.lock().unwrap().len();
    let calls = t.runner.calls().len();
    t.write(&t.state.config.paths.traefik_dynamic.join("b.yml"), "rule: Host(`b.example.com`)\n");
    t.state.cache.pop("routed");
    for path in ["/certs", "/mail", "/dns"] {
        assert_eq!(t.get(&t.owner, path).await.status, 200, "{path}");
    }
    assert_eq!(probe.resolved.lock().unwrap().len(), resolved, "dns comes from the cache");
    assert_eq!(t.runner.calls().len(), calls);
    assert_eq!(t.get(&t.owner, "/dns").await.json().as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn activity_and_incidents_are_never_cached() {
    let (t, _) = app();
    assert_eq!(t.get(&t.member, "/incidents").await.json(), json!([]));
    let now = t.state.unix();
    exec(&t, &format!("INSERT INTO incidents VALUES('web',{},NULL,'x')", now - 60));
    assert_eq!(t.get(&t.member, "/incidents").await.json().as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn french_errors() {
    let (t, _) = app();
    let r = t.request(Method::GET, "/uptime?days=abc").signed(&t.owner).french().send().await;
    assert_eq!(r.status, 400);
}

#[tokio::test]
async fn openapi_documents_every_route() {
    let (t, _) = app();
    let doc = serde_json::to_value(&t.openapi).unwrap();
    for path in ["/uptime", "/incidents", "/certs", "/mail/activity", "/mail", "/dns"] {
        assert!(doc["paths"][path]["get"].is_object(), "{path}");
    }
    let uptime = &doc["components"]["schemas"]["UptimeService"]["properties"];
    for key in ["name", "kind", "target", "current", "uptimePercent", "days", "incidents", "latencyMs", "certExpiresAt"] {
        assert!(uptime[key].is_object(), "{key}");
    }
}
