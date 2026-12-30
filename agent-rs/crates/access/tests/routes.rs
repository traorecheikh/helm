//! Signed routes and public hooks of the access module through the real router (Python `test_routes.py` NotifyTest
//! and the access cases of AuthedGetTest / AuthedPostTest / ErrorReplyTest, `test_api.py` DeviceAuditTest,
//! `test_agent.py` capabilities, `test_web_threats.py` Logins and Api).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::*;
use helm_access::pairing::{REQUEST_TTL, fingerprint};
use helm_core::testing::{TestApp, TestResponse};
use http::Method;
use serde_json::{Value, json};

const OWNER_ONLY: &str = "Only the owner phone can do this";

// ------------------------------------------------------------------ /health

#[tokio::test]
async fn health_is_public_and_says_if_claimed() {
    let t = app();
    let r = t.request(Method::GET, "/health").send().await;
    assert_eq!((r.status.as_u16(), r.text()), (200, r#"{"ok": true, "version": "3", "claimed": true}"#.into()));
    assert_eq!(r.header("cache-control"), Some("no-store"));
    sql(&t, "UPDATE devices SET revoked=1 WHERE role='owner'");
    assert_eq!(t.request(Method::GET, "/health").send().await.json()["claimed"], false, "a revoked owner does not count");
    sql(&t, "DELETE FROM devices");
    assert_eq!(t.request(Method::GET, "/health").send().await.json()["claimed"], false);
    let r = t.request(Method::POST, "/health").send().await;
    assert_eq!((r.status.as_u16(), r.error()), (401, "missing signature".into()), "only GET /health is public");
}

#[tokio::test]
async fn health_answers_429_when_the_address_is_out_of_budget() {
    let t = app();
    t.state.rate.drain("ip:127.0.0.1");
    let r = t.request(Method::GET, "/health").send().await;
    assert_eq!((r.status.as_u16(), r.error()), (429, "Too many requests, slow down".into()));
    assert_eq!(r.header("connection"), Some("close"));
}

// ------------------------------------------------------------------ /notify

const SECRET: &str = "hook-secret-for-tests";

fn hook_app(secret: Option<&str>) -> TestApp {
    let secret = secret.map(str::to_owned);
    TestApp::with_config(helm_access::router(), move |c| c.hook_secret = secret)
}

async fn notify(t: &TestApp, body: &[u8], secret: Option<&str>, headers: &[(&str, &str)]) -> TestResponse {
    let mut r = t.request(Method::POST, "/notify").body(body.to_vec());
    if let Some(s) = secret {
        r = r.header("X-Helm-Hook", s);
    }
    for (k, v) in headers {
        r = r.header(k, v);
    }
    r.send().await
}

fn dokploy_events(t: &TestApp) -> Vec<Value> {
    t.state.events.history().iter().filter(|e| e["type"] == "dokploy").map(|e| Value::Object((**e).clone())).collect()
}

#[tokio::test]
async fn notify_refused_without_a_configured_secret() {
    let t = hook_app(None);
    for secret in [Some(""), None] {
        let r = notify(&t, br#"{"title": "x"}"#, secret, &[]).await;
        assert_eq!((r.status.as_u16(), r.json()), (401, json!({"error": "Bad hook secret"})));
    }
    assert!(dokploy_events(&t).is_empty());
}

#[tokio::test]
async fn notify_wrong_secret() {
    let t = hook_app(Some(SECRET));
    let r = notify(&t, br#"{"title": "x"}"#, Some("nope"), &[]).await;
    assert_eq!((r.status.as_u16(), r.json()), (401, json!({"error": "Bad hook secret"})));
    let r = notify(&t, br#"{"title": "x"}"#, None, &[("Accept-Language", "fr")]).await;
    assert_eq!((r.status.as_u16(), r.json()), (401, json!({"error": "Secret du webhook incorrect"})));
    let r = notify(&t, br#"{"title": "x"}"#, Some(&format!("{SECRET}x")), &[]).await;
    assert_eq!(r.status, 401, "a longer secret is not a match");
    assert!(dokploy_events(&t).is_empty());
}

#[tokio::test]
async fn notify_forwarded_requests_are_refused_even_with_the_secret() {
    let t = hook_app(Some(SECRET));
    let r = notify(&t, br#"{"title": "x"}"#, Some(SECRET), &[("X-Forwarded-For", "1.2.3.4")]).await;
    assert_eq!((r.status.as_u16(), r.json()), (403, json!({"error": "Forbidden"})));
    let r = notify(&t, b"{nope", None, &[("X-Forwarded-For", "1.2.3.4")]).await;
    assert_eq!(r.status, 403, "refused before the secret and the body are looked at");
    assert!(dokploy_events(&t).is_empty());
}

#[tokio::test]
async fn notify_public_peer_is_refused() {
    let t = hook_app(Some(SECRET));
    for peer in ["8.8.8.8", "::ffff:8.8.8.8", "2a00:1450::1"] {
        let r = t.request(Method::POST, "/notify").body("{}").header("X-Helm-Hook", SECRET).from(peer).send().await;
        assert_eq!((r.status.as_u16(), r.error()), (403, "Forbidden".into()), "{peer}");
    }
    for peer in ["10.0.0.5", "172.17.0.1", "::1"] {
        let r = t.request(Method::POST, "/notify").body("{}").header("X-Helm-Hook", SECRET).from(peer).send().await;
        assert_eq!(r.status, 200, "{peer}: local callers (Dokploy's container) are fine");
    }
}

#[tokio::test]
async fn notify_good_hook_publishes() {
    let t = hook_app(Some(SECRET));
    for body in [
        json!({"title": "Build error", "message": "app web"}).to_string(),
        json!({"event": "Backup done", "description": "db"}).to_string(),
        String::new(),
        json!({"title": "T".repeat(500), "message": "M".repeat(5000)}).to_string(),
        json!({"title": "", "event": 0, "message": null, "description": ["x"]}).to_string(),
        json!({"title": 12, "message": true}).to_string(),
    ] {
        let r = notify(&t, body.as_bytes(), Some(SECRET), &[]).await;
        assert_eq!((r.status.as_u16(), r.json()), (200, json!({"ok": true})), "{body}");
    }
    let got = dokploy_events(&t);
    let strip = |e: &Value| json!({"kind": e["kind"], "title": e["title"], "message": e["message"]});
    assert_eq!(
        got.iter().take(3).map(strip).collect::<Vec<_>>(),
        vec![
            json!({"kind": "build_error", "title": "Build error", "message": "app web"}),
            json!({"kind": "backup", "title": "Backup done", "message": "db"}),
            json!({"kind": "other", "title": "Dokploy", "message": ""}),
        ]
    );
    assert_eq!((got[3]["title"].as_str().unwrap().len(), got[3]["message"].as_str().unwrap().len()), (200, 1000));
    assert_eq!(strip(&got[4]), json!({"kind": "other", "title": "Dokploy", "message": "['x']"}), "Python truthiness and str()");
    assert_eq!(strip(&got[5]), json!({"kind": "other", "title": "12", "message": "True"}));
    let history = t.state.events.history();
    let keys: Vec<&String> = history[0].keys().collect();
    assert_eq!(keys, ["type", "id", "at", "kind", "title", "message"]);
}

#[tokio::test]
async fn notify_bad_json() {
    let t = hook_app(Some(SECRET));
    assert_eq!(notify(&t, b"{nope", Some(SECRET), &[]).await.status, 400);
    let r = notify(&t, b"[1, 2]", Some(SECRET), &[]).await;
    assert_eq!((r.status.as_u16(), r.error()), (400, "Send a JSON object".into()));
    assert!(dokploy_events(&t).is_empty());
}

#[tokio::test]
async fn get_notify_is_not_the_hook() {
    let t = hook_app(Some(SECRET));
    let r = t.request(Method::GET, "/notify").header("X-Helm-Hook", SECRET).send().await;
    assert_eq!((r.status.as_u16(), r.json()), (401, json!({"error": "missing signature"})));
}

// ------------------------------------------------------------------ /devices

#[tokio::test]
async fn devices_list() {
    let t = app();
    let now = t.state.unix();
    let key = phone("waiting").pubkey_b64();
    t.state
        .db
        .with(|con| {
            con.execute("INSERT INTO pair_requests VALUES('r1',?,'Tab','45.2.2.2',?,'pending',NULL)", rusqlite::params![key, now])?;
            con.execute(
                "INSERT INTO pair_requests VALUES('r2',?,'Old','45.2.2.2',?,'pending',NULL)",
                rusqlite::params![key, now - REQUEST_TTL - 1],
            )?;
            con.execute("INSERT INTO pair_requests VALUES('r3',?,'No','45.2.2.2',?,'denied',NULL)", rusqlite::params![key, now])?;
            con.execute("INSERT INTO devices VALUES('gone','Gone','member','pk-gone',0,0,'1.1.1.1',1)", [])
        })
        .unwrap();
    let r = t.get(&t.owner, "/devices").await;
    assert_eq!(r.status, 200);
    let body = r.json();
    let ids: Vec<&str> = body["devices"].as_array().unwrap().iter().map(|d| d["deviceId"].as_str().unwrap()).collect();
    assert_eq!(ids, ["owner", "member"], "revoked phones are not listed");
    assert!(!r.text().contains("pubkey") && !r.text().contains(&t.owner.pubkey_b64()), "keys never leave the server");
    let owner = &body["devices"][0];
    let keys: Vec<&String> = owner.as_object().unwrap().keys().collect();
    assert_eq!(keys, ["deviceId", "name", "role", "addedAt", "lastSeenAt", "lastIp", "primary"]);
    assert_eq!(owner["lastIp"], "127.0.0.1");
    assert_eq!(
        body["pending"],
        json!([{"requestId": "r1", "deviceName": "Tab", "ip": "45.2.2.2", "requestedAt": now, "fingerprint": fingerprint(&key)}])
    );
    let r = t.get(&t.member, "/devices").await;
    assert_eq!((r.status.as_u16(), r.json()), (403, json!({"error": OWNER_ONLY})));
}

#[tokio::test]
async fn device_actions() {
    let t = app();
    let r = t.post(&t.owner, "/devices/explode", &json!({})).await;
    assert_eq!((r.status.as_u16(), r.json()), (404, json!({"error": "Not found"})));
    let r = t.post(&t.owner, "/devices/", &json!({})).await;
    assert_eq!((r.status.as_u16(), r.error()), (404, "Not found".into()), "the bare prefix is an empty action");
    let r = t.post(&t.member, "/devices/revoke", &json!({"deviceId": "owner"})).await;
    assert_eq!((r.status.as_u16(), r.json()), (403, json!({"error": OWNER_ONLY})));
    let r = t.post(&t.owner, "/devices/approve", &json!({"requestId": "missing"})).await;
    assert_eq!((r.status.as_u16(), r.json()), (404, json!({"error": "That request expired or was already handled"})));
    let r = t.post(&t.owner, "/devices/deny", &json!({})).await;
    assert_eq!(r.status, 404);
    let r = t.post(&t.owner, "/devices/revoke", &json!({"deviceId": "nobody"})).await;
    assert_eq!((r.status.as_u16(), r.json()), (400, json!({"error": "You cannot revoke this phone from itself"})));
    assert_eq!(t.post(&t.owner, "/devices/revoke", &json!({"deviceId": "owner"})).await.status, 400);
    let r = t.request(Method::POST, "/devices/revoke").signed(&t.owner).json(&json!({"deviceId": "owner"})).french().send().await;
    assert_eq!(r.error(), "Vous ne pouvez pas retirer ce téléphone depuis lui-même");
    // The last segment is the action, like Python's rsplit.
    let r = t.post(&t.owner, "/devices/x/revoke", &json!({"deviceId": "member"})).await;
    assert_eq!(r.status, 200);
}

#[tokio::test]
async fn device_action_parsing_order() {
    let t = app();
    let r = t.request(Method::POST, "/devices/revoke").signed(&t.member).body("{bad").send().await;
    assert_eq!(r.status, 400, "the body is parsed before the owner check");
    let r = t.post(&t.member, "/devices/revoke", &json!([1])).await;
    assert_eq!((r.status.as_u16(), r.error()), (400, "Send a JSON object".into()));
    let r = t.request(Method::POST, "/devices/revoke").json(&json!({})).send().await;
    assert_eq!((r.status.as_u16(), r.error()), (401, "missing signature".into()));
    let r = t.get(&t.owner, "/devices/approve").await;
    assert_eq!((r.status.as_u16(), r.error()), (403, OWNER_ONLY.into()), "guarded prefix, unknown method");
    let r = t.put(&t.member, "/devices", &json!({})).await;
    assert_eq!((r.status.as_u16(), r.json()), (403, json!({"error": OWNER_ONLY})));
    let r = t.put(&t.owner, "/devices", &json!({})).await;
    assert_eq!(r.status, 403, "PUT /devices is not a route: the guarded fallback answers");
}

#[tokio::test]
async fn revoke_cuts_the_phone_off() {
    let t = app();
    let mut owners = t.state.events.subscribe(true).unwrap();
    let mut members = t.state.events.subscribe(false).unwrap();
    let r = t.post(&t.owner, "/devices/revoke", &json!({"deviceId": "member"})).await;
    assert_eq!((r.status.as_u16(), r.json()), (200, json!({"ok": true})));
    assert_eq!(t.request(Method::GET, "/health").send().await.status, 200);
    let r = t.get(&t.member, "/capabilities").await;
    assert_eq!((r.status.as_u16(), r.json()), (401, json!({"error": "revoked"})));
    let revoked: Vec<_> = t.audit_rows().into_iter().filter(|r| r.1 == "device_revoked").collect();
    assert_eq!(revoked, [("owner".to_owned(), "device_revoked".to_owned(), "member".to_owned(), "127.0.0.1".to_owned())]);
    let events = drain(&mut owners);
    assert_eq!(events.len(), 1);
    assert_eq!(
        Value::Object((*events[0]).clone())
            .as_object()
            .map(|m| json!({"type": m["type"], "kind": m["kind"], "title": m["title"], "message": m["message"], "titleFr": m["titleFr"], "messageFr": m["messageFr"]}))
            .unwrap(),
        json!({"type": "system", "kind": "device_revoked", "title": "member was removed", "message": "By owner",
               "titleFr": "member a été retiré", "messageFr": "Par owner"})
    );
    assert!(drain(&mut members).is_empty());
    assert!(t.state.events.history().is_empty());
}

#[tokio::test]
async fn deny_and_approve_are_audited_as_security_actions() {
    // Python DeviceAuditTest.
    let t = app();
    let now = t.state.unix();
    for (rid, seed) in [("r1", "p1"), ("r2", "p2")] {
        let key = phone(seed).pubkey_b64();
        t.state
            .db
            .with(|con| {
                con.execute(
                    "INSERT INTO pair_requests(id, name, pubkey, ip, requested_at, status) VALUES(?,?,?,?,?, 'pending')",
                    rusqlite::params![rid, format!("phone-{rid}"), key, "127.0.0.1", now],
                )
            })
            .unwrap();
    }
    assert_eq!(t.post(&t.owner, "/devices/deny", &json!({"requestId": "r1"})).await.status, 200);
    assert_eq!(t.post(&t.owner, "/devices/approve", &json!({"requestId": "r2"})).await.status, 200);
    let actions: Vec<String> = t.audit_rows().into_iter().map(|r| r.1).filter(|a| a.starts_with("device_")).collect();
    assert!(actions.contains(&"device_denied".to_owned()));
    assert!(actions.contains(&"device_approved".to_owned()));
    let added: (String, Option<i64>, Option<String>) = t
        .state
        .db
        .with(|con| {
            con.query_row("SELECT role, last_seen_at, last_ip FROM devices WHERE name='phone-r2'", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
        })
        .unwrap();
    assert_eq!(added, ("member".to_owned(), None, Some("127.0.0.1".to_owned())));
}

// ------------------------------------------------------------------ /audit

#[tokio::test]
async fn audit_rows_newest_first() {
    let t = app();
    t.state
        .db
        .with(|con| {
            let tx = con.transaction()?;
            for i in 0..600 {
                tx.execute("INSERT INTO audit VALUES(?,?,?,?,?)", rusqlite::params![i, "owner", "act", i.to_string(), "127.0.0.1"])?;
            }
            tx.commit()
        })
        .unwrap();
    let r = t.get(&t.owner, "/audit?limit=2").await;
    assert_eq!(r.status, 200);
    let body = r.json();
    assert_eq!(body.as_array().unwrap().iter().map(|r| r["detail"].clone()).collect::<Vec<_>>(), [json!("599"), json!("598")]);
    assert_eq!(body[0], json!({"at": 599, "deviceName": "owner", "action": "act", "detail": "599", "ip": "127.0.0.1"}));
    assert!(r.text().starts_with(r#"[{"at": 599, "deviceName": "owner", "action": "act""#));
    assert_eq!(t.get(&t.owner, "/audit").await.json().as_array().unwrap().len(), 100);
    assert_eq!(t.get(&t.owner, "/audit?limit=100000").await.json().as_array().unwrap().len(), 500);
    assert_eq!(t.get(&t.owner, "/audit?limit=-1").await.json().as_array().unwrap().len(), 1);
    assert_eq!(t.get(&t.owner, "/audit?limit=").await.json().as_array().unwrap().len(), 100, "a blank value is no value");
    let r = t.get(&t.owner, "/audit?limit=abc").await;
    assert_eq!((r.status.as_u16(), r.error()), (400, "invalid literal for int() with base 10: 'abc'".into()));
    let r = t.get(&t.member, "/audit").await;
    assert_eq!((r.status.as_u16(), r.json()), (403, json!({"error": OWNER_ONLY})));
    let r = t.get(&t.member, "/audit?limit=abc").await;
    assert_eq!(r.status, 403, "a member never reaches the query");
}

// ------------------------------------------------------------------ /capabilities

#[tokio::test]
async fn capabilities_with_nothing_configured() {
    let t = app();
    for (who, role) in [(&t.owner, "owner"), (&t.member, "member")] {
        let r = t.get(who, "/capabilities").await;
        assert_eq!(r.status, 200);
        assert_eq!(
            r.text(),
            format!(
                r#"{{"platform": "none", "dokploy": false, "coolify": false, "docker": false, "fail2ban": false, "crowdsec": false, "traefik": false, "stalwart": false, "ssh": false, "version": "3", "role": "{role}"}}"#
            )
        );
    }
    assert_eq!(t.request(Method::GET, "/capabilities").send().await.status, 401);
}

async fn fake_platform(path: &'static str) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let app = axum::Router::new().route(path, axum::routing::get(|| async { "\"v0.1\"" }));
    tokio::spawn(async move { axum::serve(listener, app).await });
    format!("http://127.0.0.1:{port}")
}

#[tokio::test]
async fn capabilities_of_a_full_server() {
    let base = fake_platform("/api/settings.getDokployVersion").await;
    let t = TestApp::with_config(helm_access::router(), |c| {
        c.dokploy_base = format!("{base}/api/");
        c.dokploy_key = Some("key".into());
        c.ssh_allow_countries = vec!["sn".into(), "zz".into()];
        c.stalwart_env = Some(c.root.join("stalwart.env"));
    });
    t.write(&t.root.path().join("stalwart.env"), "STALWART_ADMIN_KEY=x\n");
    t.write(&t.state.config.paths.f2b_db, "");
    t.runner.install("fail2ban-client");
    t.runner.on(&["docker", "ps", "--format"], "nginx:1\ntraefik:v3\n");
    t.runner.on(&["docker", "version"], "27.1.0\n");
    t.runner.on(&["docker", "ps", "-q"], "abc123\n");
    let r = t.get(&t.member, "/capabilities").await;
    assert_eq!(
        r.json(),
        json!({"platform": "dokploy", "dokploy": true, "coolify": false, "docker": true, "fail2ban": true, "crowdsec": true,
               "traefik": true, "stalwart": true, "ssh": true, "version": "3", "role": "member"})
    );
    assert!(t.runner.called(&["docker", "ps", "-q", "--filter", "name=^crowdsec$"]));
}

#[tokio::test]
async fn capabilities_coolify_host_binaries_and_cache() {
    let base = fake_platform("/api/v1/version").await;
    let t = TestApp::with_config(helm_access::router(), |c| {
        c.coolify_base = format!("{base}/api/v1/");
        c.coolify_token = Some("tok".into());
        c.stalwart_env = Some(c.root.join("missing.env"));
    });
    t.write(&t.state.config.paths.cscli_bins[1], "");
    std::fs::create_dir_all(&t.state.config.paths.traefik_dynamic).unwrap();
    let caps = t.get(&t.owner, "/capabilities").await.json();
    assert_eq!((caps["platform"].clone(), caps["coolify"].clone()), (json!("coolify"), json!(true)));
    assert_eq!((caps["crowdsec"].clone(), caps["traefik"].clone(), caps["stalwart"].clone()), (json!(true), json!(true), json!(false)));
    assert_eq!(caps["fail2ban"], false, "the database alone is not enough");
    assert!(!t.runner.called(&["docker", "ps", "-q"]), "a host cscli needs no docker lookup");
    t.runner.clear_calls();
    assert_eq!(t.get(&t.owner, "/capabilities").await.json(), caps);
    assert!(t.runner.calls().is_empty(), "cached 60 s");
}

// ------------------------------------------------------------------ /logins

const JOURNAL_UNIX: &str =
    "1764669600.123456 srv sshd[2201]: Accepted publickey for root from 81.2.69.16 port 51122 ssh2: ED25519 SHA256:abc
1764669700.000001 srv sshd[2202]: Accepted password for deploy from 2a01:cb00::5 port 40000 ssh2
1764669800.5 srv sshd[2203]: Accepted keyboard-interactive/pam for ops from 10.0.0.4 port 1 ssh2
1764669900.0 srv sshd[2204]: Received disconnect from 81.2.69.16 port 51122:11: disconnected by user
1764670000.9 srv sshd[2205]: Accepted publickey for root from 81.2.69.16 port 51200 ssh2: ED25519 SHA256:abc
";

fn zones(t: &TestApp, cc: &str, net: &str) {
    let path = helm_core::geo::zone_path(&t.state.config.paths.state, cc, if net.contains(':') { 6 } else { 4 });
    t.write(&path, &format!("{net}\n"));
    t.state.geo.reload(&t.state.config.paths.state);
}

fn device(t: &TestApp, id: &str, last_ip: Option<&str>, seen: Option<i64>, revoked: i64, name: &str) {
    t.state
        .db
        .with(|con| {
            con.execute(
                "INSERT INTO devices VALUES(?,?,?,?,?,?,?,?)",
                rusqlite::params![id, name, "owner", format!("pub-{id}"), 0, seen, last_ip, revoked],
            )
        })
        .unwrap();
}

#[tokio::test]
async fn ssh_logins_reads_the_journal() {
    let t = app();
    t.runner.on(&["journalctl"], JOURNAL_UNIX);
    let got = helm_access::logins::ssh_logins(&t.state, "-30d").await;
    assert_eq!(got.len(), 4);
    assert_eq!(
        t.runner.calls().last().unwrap().argv,
        ["journalctl", "-u", "ssh", "--since", "-30d", "--no-pager", "-q", "-o", "short-unix", "--grep", "Accepted"]
    );
    helm_access::logins::ssh_logins(&t.state, "@1764669000").await;
    assert_eq!(t.runner.calls().last().unwrap().argv[4], "@1764669000");
    t.runner.on(&["journalctl"], "");
    assert!(helm_access::logins::ssh_logins(&t.state, "-30d").await.is_empty());
    t.runner.on_missing(&["journalctl"]);
    assert!(helm_access::logins::ssh_logins(&t.state, "-30d").await.is_empty(), "no journal, no logins");
}

#[tokio::test]
#[allow(clippy::type_complexity)]
async fn logins_group_ssh_and_add_phones() {
    let t = app();
    sql(&t, "DELETE FROM devices");
    zones(&t, "fr", "81.2.0.0/16");
    t.runner.on(&["journalctl"], JOURNAL_UNIX);
    device(&t, "owner", Some("85.214.1.1"), Some(1764670500), 0, "Pixel 8");
    device(&t, "old", Some("36.1.1.1"), Some(1764670600), 1, "old");
    device(&t, "fresh", None, None, 0, "fresh");
    let rows = helm_access::logins::logins(t.state.clone()).await.unwrap();
    let got: Vec<(String, String, String, i64, Option<i64>, Option<i64>, String)> = rows
        .iter()
        .map(|r| (r.kind.clone(), r.user.clone().unwrap(), r.ip.clone().unwrap(), r.count, r.at, r.first_at, r.country.clone()))
        .collect();
    let row = |k: &str, u: &str, ip: &str, n, at, first, c: &str| {
        (k.to_owned(), u.to_owned(), ip.to_owned(), n, Some(at), Some(first), c.to_owned())
    };
    assert_eq!(
        got,
        [
            row("app", "Pixel 8", "85.214.1.1", 1, 1764670500, 1764670500, ""),
            row("ssh", "root", "81.2.69.16", 2, 1764670000, 1764669600, "FR"),
            row("ssh", "ops", "10.0.0.4", 1, 1764669800, 1764669800, "LAN"),
            row("ssh", "deploy", "2a01:cb00::5", 1, 1764669700, 1764669700, ""),
        ]
    );
    assert_eq!(rows[0].method, "device key");
    let json = serde_json::to_value(&rows[1]).unwrap();
    let keys: Vec<&String> = json.as_object().unwrap().keys().collect();
    assert_eq!(keys, ["at", "kind", "user", "method", "ip", "count", "firstAt", "country"]);
}

#[tokio::test]
async fn logins_with_a_phone_approved_but_never_seen() {
    // Python crashed sorting a NULL last_seen_at (an approved phone has an address but no request yet).
    let t = app();
    sql(&t, "DELETE FROM devices");
    t.runner.on(&["journalctl"], JOURNAL_UNIX);
    device(&t, "new", Some("10.1.1.1"), None, 0, "New phone");
    let rows = helm_access::logins::logins(t.state.clone()).await.unwrap();
    assert_eq!(rows.len(), 4);
    let last = rows.last().unwrap();
    assert_eq!((last.kind.as_str(), last.at, last.country.as_str()), ("app", None, "LAN"));
}

#[tokio::test]
async fn logins_keep_100() {
    let t = app();
    sql(&t, "DELETE FROM devices");
    let journal: String = (0..150)
        .map(|i| format!("{}.0 srv sshd[1]: Accepted publickey for u{i} from 81.2.1.{} port 1 ssh2\n", 1764000000 + i, i % 250))
        .collect();
    t.runner.on(&["journalctl"], &journal);
    let rows = helm_access::logins::logins(t.state.clone()).await.unwrap();
    assert_eq!(rows.len(), 100);
    assert_eq!(rows[0].user.as_deref(), Some("u149"));
}

#[tokio::test]
async fn logins_route_is_owner_only_and_cached() {
    let t = app();
    t.runner.on(&["journalctl"], JOURNAL_UNIX);
    let r = t.get(&t.owner, "/logins").await;
    assert_eq!(r.status, 200);
    let rows = r.json();
    assert!(rows.as_array().unwrap().iter().any(|r| r["kind"] == "ssh" && r["user"] == "root"));
    assert!(rows.as_array().unwrap().iter().any(|r| r["kind"] == "app" && r["user"] == "owner" && r["country"] == "LAN"));
    let r = t.get(&t.member, "/logins").await;
    assert_eq!((r.status.as_u16(), r.json()), (403, json!({"error": OWNER_ONLY})));
    t.runner.clear_calls();
    assert_eq!(t.get(&t.owner, "/logins").await.status, 200);
    assert!(!t.runner.called(&["journalctl"]), "cached 30 s");
}

#[tokio::test]
async fn warm_fills_the_logins_cache() {
    let t = app();
    t.runner.on(&["journalctl"], JOURNAL_UNIX);
    helm_access::warm(t.state.clone()).await.unwrap();
    assert!(t.state.cache.contains("logins"));
}
