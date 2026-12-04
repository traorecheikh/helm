//! `/dokploy/*` and `/coolify/*` through the real router (Python test_api.py `ProxyTest`, test_routes.py
//! `CoolifyRoutesTest` and `ErrorReplyTest.test_raw_proxy_errors_are_passed_untouched`, test_agent.py
//! `test_missing_dokploy_key_is_a_clean_error` and `test_coolify_allow_list`, test_platform.py `CoolifyTest`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::{Fake, app};
use helm_core::testing::TestApp;
use http::Method;
use serde_json::{Value, json};

fn application() -> Value {
    json!({"applicationId": "a1", "name": "web", "appName": "web-x", "env": "DATABASE_URL=postgres://u:p@db/x", "buildArgs": "NPM_TOKEN=abc",
        "buildSecrets": "S=1", "registry": {"registryId": "r1", "username": "me", "password": "hunter2"}, "autoDeploy": true,
        "databasePassword": "", "mounts": [{"mountId": "m1", "content": "ok", "apiKey": "k"}], "previewEnv": null, "replicas": 1})
}

fn destinations() -> Value {
    json!([{"destinationId": "d1", "name": "s3", "provider": "aws", "bucket": "b", "accessKey": "AKIA", "secretAccessKey": "shh"}])
}

/// Python test_api.py `FakeDokploy`: fixed reads, 404 `{"error": "nope"}` for others, `{"ok": true}` for writes.
async fn dokploy_fake() -> Fake {
    let f = Fake::dokploy().await;
    let reads = [
        ("application.one", application()),
        ("postgres.one", json!({"postgresId": "p1", "databasePassword": "pw", "databaseRootPassword": "root"})),
        ("destination.all", destinations()),
        ("notification.all", json!([{"notificationId": "n1", "telegram": {"botToken": "t"}}])),
        ("mysql.one", json!({"mysqlId": "m1", "databasePassword": "pw"})),
        ("settings.getDokployVersion", json!("v0.25")),
    ];
    let reads: std::collections::HashMap<String, Value> = reads.into_iter().map(|(k, v)| (k.to_owned(), v)).collect();
    let all = reads.keys().cloned().collect::<Vec<_>>();
    for name in all.iter().chain(["project.one".to_owned(), "application.redeploy".to_owned()].iter()) {
        let reads = reads.clone();
        f.route_json(name, move |r| {
            if r.method == "POST" {
                return (200, json!({"ok": true}));
            }
            match reads.get(&r.name) {
                Some(v) => (200, v.clone()),
                None => (404, json!({"error": "nope"})),
            }
        });
    }
    for name in ["mongo.stop", "application.update", "application.saveEnvironment", "compose.update"] {
        f.route_json(name, |_| (200, json!({"ok": true})));
    }
    f
}

async fn setup() -> (Fake, TestApp) {
    let f = dokploy_fake().await;
    let t = app(Some(&f), None);
    (f, t)
}

#[tokio::test]
async fn member_never_reads_secrets() {
    let (_f, t) = setup().await;
    let r = t.get(&t.member, "/dokploy/application.one?applicationId=a1").await;
    assert_eq!(r.status, 200);
    let body = r.json();
    for key in ["env", "buildArgs", "buildSecrets"] {
        assert_eq!(body[key], "", "{key}");
    }
    assert_eq!(body["registry"], json!({"registryId": "r1", "username": "me", "password": ""}));
    assert_eq!(body["mounts"][0], json!({"mountId": "m1", "content": "ok", "apiKey": ""}));
    assert_eq!(
        (&body["name"], &body["appName"], &body["autoDeploy"], &body["replicas"], &body["previewEnv"]),
        (&json!("web"), &json!("web-x"), &json!(true), &json!(1), &json!(null))
    );
    assert!(!r.text().contains("hunter2"));
    assert!(r.text().starts_with(r#"{"applicationId": "a1", "name": "web""#), "Python json.dumps bytes, key order kept");
}

#[tokio::test]
async fn owner_reads_everything_it_can_edit() {
    let (f, t) = setup().await;
    t.get(&t.member, "/dokploy/application.one?applicationId=a1").await; // a cached member answer must not leak into the owner's
    let body = t.get(&t.owner, "/dokploy/application.one?applicationId=a1").await.json();
    assert_eq!(body["env"], application()["env"]);
    assert_eq!(body["registry"]["password"], "hunter2");
    let body = t.get(&t.member, "/dokploy/application.one?applicationId=a1").await.json();
    assert_eq!(body["env"], "", "and the owner's answer does not leak into the member's");
    assert_eq!(f.called("application.one").len(), 1, "one Dokploy read for the three phones (cached 8 s)");
    assert_eq!(f.calls()[0].raw_query, "applicationId=a1");
    assert_eq!(f.calls()[0].headers.get("x-api-key").unwrap(), "test");
    assert!(t.state.cache.contains("proxy:application.one:applicationId=a1"));
}

#[tokio::test]
async fn database_passwords() {
    let (_f, t) = setup().await;
    let member = t.get(&t.member, "/dokploy/postgres.one?postgresId=p1").await.json();
    assert_eq!((&member["databasePassword"], &member["databaseRootPassword"]), (&json!(""), &json!("")));
    let owner = t.get(&t.owner, "/dokploy/postgres.one?postgresId=p1").await.json();
    assert_eq!(owner["databasePassword"], "pw");
}

#[tokio::test]
async fn storage_keys_are_never_sent() {
    let (_f, t) = setup().await;
    for d in [&t.owner, &t.member] {
        let r = t.get(d, "/dokploy/destination.all").await;
        assert_eq!(r.status, 200);
        assert_eq!(
            r.json(),
            json!([{"destinationId": "d1", "name": "s3", "provider": "aws", "bucket": "b", "accessKey": "", "secretAccessKey": ""}])
        );
    }
}

#[tokio::test]
async fn notification_settings_are_owner_only() {
    let (f, t) = setup().await;
    let r = t.get(&t.member, "/dokploy/notification.all").await;
    assert_eq!((r.status.as_u16(), r.error()), (403, "Only the owner phone can do this".to_owned()));
    assert!(f.calls().is_empty());
    let r = t.get(&t.owner, "/dokploy/notification.all").await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json()[0]["telegram"]["botToken"], "t");
}

#[tokio::test]
async fn every_database_kind_the_app_shows() {
    let (_f, t) = setup().await;
    let r = t.get(&t.member, "/dokploy/mysql.one?mysqlId=m1").await;
    assert_eq!((r.status.as_u16(), r.json()["databasePassword"].clone()), (200, json!("")));
    assert_eq!(t.post(&t.member, "/dokploy/mongo.stop", &json!({"mongoId": "x"})).await.status, 200);
    assert_eq!(t.post(&t.member, "/dokploy/mongo.saveEnvironment", &json!({"mongoId": "x", "env": "A=1"})).await.status, 403);
}

#[tokio::test]
async fn deletes_are_the_owners_call() {
    let (f, t) = setup().await;
    for (procedure, body) in [
        ("application.delete", json!({"applicationId": "a1"})),
        ("compose.delete", json!({"composeId": "c1", "deleteVolumes": false})),
        ("postgres.remove", json!({"postgresId": "p1"})),
        ("project.remove", json!({"projectId": "p1"})),
    ] {
        let r = t.post(&t.member, &format!("/dokploy/{procedure}"), &body).await;
        assert_eq!(r.status.as_u16(), 403, "member {procedure}");
        let before = f.calls().len();
        let r = t.post(&t.owner, &format!("/dokploy/{procedure}"), &body).await;
        // Passed through to Dokploy (the fake answers its own status): never the proxy's own 403.
        assert_ne!(r.status.as_u16(), 403, "owner {procedure}");
        assert_eq!(f.calls().len(), before + 1, "owner {procedure} reaches Dokploy");
    }
    assert_eq!(f.calls().len(), 4);
    // Nothing but the id rides along with a delete.
    for (procedure, body) in [
        ("application.delete", json!({"applicationId": "a1", "env": "X"})),
        ("postgres.remove", json!({"postgresId": "p1", "env": "X"})),
        ("redis.remove", json!({"redisId": "r1", "env": "X"})),
    ] {
        let r = t.post(&t.owner, &format!("/dokploy/{procedure}"), &body).await;
        assert_eq!((r.status.as_u16(), r.error()), (403, "These fields cannot be changed from the app: env".to_owned()), "{procedure}");
    }
    assert_eq!(f.calls().len(), 4);
}

#[tokio::test]
async fn unknown_procedures_are_refused() {
    let (f, t) = setup().await;
    for (method, procedure) in [
        (Method::GET, "user.all"),
        (Method::POST, "user.remove"),
        (Method::POST, "server.remove"),
        (Method::GET, "application.redeploy"),
        (Method::POST, "application.one"),
        (Method::GET, ""),
        (Method::POST, ""),
        (Method::GET, "application.one%2F..%2Fuser.all"),
        (Method::PUT, "user.remove"),
        (Method::GET, "project.all/x"),
    ] {
        let r = t.request(method.clone(), &format!("/dokploy/{procedure}")).signed(&t.owner).json(&json!({})).send().await;
        assert_eq!(
            (r.status.as_u16(), r.error()),
            (403, "This Dokploy action is not allowed from the app".to_owned()),
            "{method} {procedure}"
        );
    }
    assert!(f.calls().is_empty());
    let r = t.request(Method::GET, "/dokploy/user.all").signed(&t.owner).french().send().await;
    assert_eq!(r.error(), "Cette action Dokploy n’est pas autorisée depuis l’app");
    assert!(t.audit_rows().is_empty());
}

#[tokio::test]
async fn unsigned_requests_never_reach_dokploy() {
    let (f, t) = setup().await;
    assert_eq!(t.request(Method::GET, "/dokploy/project.all").send().await.status, 401);
    assert_eq!(t.request(Method::POST, "/dokploy/application.redeploy").body("{}").send().await.status, 401);
    assert_eq!(t.request(Method::GET, "/coolify/applications").send().await.status, 401);
    assert!(f.calls().is_empty());
}

#[tokio::test]
async fn field_allowlist_and_object_bodies() {
    let (f, t) = setup().await;
    let r = t
        .post(&t.owner, "/dokploy/application.update", &json!({"applicationId": "a1", "branch": "main", "env": "X=1", "buildType": "x"}))
        .await;
    assert_eq!((r.status.as_u16(), r.error()), (403, "These fields cannot be changed from the app: buildType, env".to_owned()));
    let r = t.request(Method::POST, "/dokploy/application.update").signed(&t.owner).json(&json!({"composeId": "c"})).french().send().await;
    assert_eq!(r.error(), "Ces champs ne peuvent pas être modifiés depuis l’app : composeId");
    let r = t.post(&t.owner, "/dokploy/application.redeploy", &json!([1, 2])).await;
    assert_eq!((r.status.as_u16(), r.error()), (400, "Send a JSON object".to_owned()));
    let r = t.request(Method::POST, "/dokploy/application.redeploy").signed(&t.owner).body("{nope").send().await;
    assert_eq!(r.status, 400);
    assert_eq!(r.error(), "Invalid JSON body: key must be a string at line 1 column 2");
    assert!(f.calls().is_empty());
    assert!(t.audit_rows().is_empty(), "refused writes are not audited");
    let r = t.post(&t.owner, "/dokploy/application.update", &json!({"applicationId": "a1", "branch": "main"})).await;
    assert_eq!(r.status, 200);
    assert_eq!(f.calls()[0].body, br#"{"applicationId": "a1", "branch": "main"}"#.to_vec(), "the body is sent as it came");
    assert_eq!(t.post(&t.owner, "/dokploy/compose.update", &json!({"composeId": "c1", "branch": "dev"})).await.status, 200);
    assert_eq!(t.post(&t.member, "/dokploy/compose.update", &json!({"composeId": "c1"})).await.status, 403, "owner only");
}

#[tokio::test]
async fn member_write_order_owner_check_before_the_body() {
    let (f, t) = setup().await;
    let r = t.request(Method::POST, "/dokploy/application.saveEnvironment").signed(&t.member).body("{nope").send().await;
    assert_eq!((r.status.as_u16(), r.error()), (403, "Only the owner phone can do this".to_owned()));
    assert!(f.calls().is_empty());
}

#[tokio::test]
async fn an_empty_body_is_an_empty_object() {
    let (f, t) = setup().await;
    let r = t.request(Method::POST, "/dokploy/application.redeploy").signed(&t.member).send().await;
    assert_eq!((r.status.as_u16(), r.json()), (200, json!({"ok": true})));
    assert_eq!(f.calls()[0].method, "POST");
    assert_eq!(t.audit_rows(), [("member".into(), "dokploy.application.redeploy".into(), "".into(), "127.0.0.1".into())]);
}

#[tokio::test]
async fn audit_keeps_ids_not_values() {
    let (_f, t) = setup().await;
    t.post(&t.owner, "/dokploy/application.saveEnvironment", &json!({"applicationId": "a1", "env": "SECRET=topsecret", "buildArgs": "X"}))
        .await;
    let rows = t.audit_rows();
    assert_eq!((rows[0].1.as_str(), rows[0].2.as_str()), ("dokploy.application.saveEnvironment", "applicationId=a1"));
}

#[tokio::test]
async fn writes_drop_every_cached_read() {
    let (f, t) = setup().await;
    t.get(&t.owner, "/dokploy/application.one?applicationId=a1").await;
    t.state.cache.set("proxy:other:", 1u8);
    t.state.cache.set("coolify:x:", 1u8);
    t.post(&t.owner, "/dokploy/application.redeploy", &json!({"applicationId": "a1"})).await;
    assert!(!t.state.cache.contains("proxy:application.one:applicationId=a1") && !t.state.cache.contains("proxy:other:"));
    assert!(t.state.cache.contains("coolify:x:"));
    t.get(&t.owner, "/dokploy/application.one?applicationId=a1").await;
    assert_eq!(f.called("application.one").len(), 2);
}

#[tokio::test]
async fn put_gets_the_field_check_and_the_audit() {
    // Python bug: PUT reached Dokploy without the field allowlist and without an audit row.
    let (f, t) = setup().await;
    let r = t.put(&t.owner, "/dokploy/application.update", &json!({"applicationId": "a1", "env": "X=1"})).await;
    assert_eq!((r.status.as_u16(), r.error()), (403, "These fields cannot be changed from the app: env".to_owned()));
    assert!(f.calls().is_empty());
    assert_eq!(t.put(&t.member, "/dokploy/application.update", &json!({"applicationId": "a1"})).await.status, 403);
    t.put(&t.owner, "/dokploy/application.update", &json!({"applicationId": "a1"})).await;
    assert_eq!(t.audit_rows()[0].1, "dokploy.application.update");
    assert_eq!(f.calls()[0].method, "PUT");
    assert!(f.calls()[0].body.is_empty(), "like Python, only POST carries a body");
}

#[tokio::test]
async fn errors_are_not_cached_and_pass_untouched() {
    let (f, t) = setup().await;
    let r = t.get(&t.owner, "/dokploy/project.one?projectId=x").await;
    assert_eq!((r.status.as_u16(), r.text()), (404, r#"{"error":"nope"}"#.to_owned()));
    assert!(!t.state.cache.contains("proxy:project.one:projectId=x"));
    let r = t.request(Method::GET, "/dokploy/project.one?projectId=x").signed(&t.member).french().send().await;
    assert_eq!(r.text(), r#"{"error":"nope"}"#, "never translated, never redacted");
    assert_eq!(f.called("project.one").len(), 2);
}

#[tokio::test]
async fn missing_dokploy_key_is_a_clean_error() {
    let t = TestApp::new(helm_proxy::router());
    let r = t.get(&t.owner, "/dokploy/project.all").await;
    assert_eq!((r.status.as_u16(), r.json()), (503, json!({"error": "Dokploy is not configured"})));
    assert_eq!(r.text(), r#"{"error": "Dokploy is not configured"}"#);
    let r = t.post(&t.owner, "/dokploy/application.redeploy", &json!({"applicationId": "a1"})).await;
    assert_eq!(r.status, 503);
}

#[tokio::test]
async fn unreachable_dokploy() {
    let t = TestApp::with_config(helm_proxy::router(), |c| c.dokploy_key = Some("k".into()));
    let r = t.get(&t.owner, "/dokploy/project.all").await;
    assert_eq!((r.status.as_u16(), r.error()), (503, "Dokploy is not reachable".to_owned()));
    assert!(!t.state.cache.contains("proxy:project.all:"));
}

#[tokio::test]
async fn refused_first_address_falls_back_for_reads_and_writes() {
    // A swarm task address that refuses the connection (nothing listens on its port 3000 here): the request never
    // reached Dokploy, so the next address is safe even for a deploy.
    let (f, t) = setup().await;
    t.state.net.set_dokploy_ips(vec!["127.0.0.1".into()]);
    assert_eq!(t.get(&t.owner, "/dokploy/settings.getDokployVersion").await.json(), json!("v0.25"));
    assert_eq!(t.post(&t.owner, "/dokploy/application.redeploy", &json!({"applicationId": "a1"})).await.json(), json!({"ok": true}));
    assert_eq!(f.called("application.redeploy").len(), 1);
}

#[tokio::test]
async fn project_all_and_containers_get_app_names() {
    let f = Fake::dokploy().await;
    f.route("project.all", 200, json!([common::project(json!([{"applicationId": "a1", "name": "web"}]), json!([]), json!([]), json!({}))]));
    f.route("application.one", 200, json!({"applicationId": "a1", "appName": "shop-web-x1", "env": "SECRET=1"}));
    f.route("docker.getContainers", 200, json!([{"containerId": "1", "name": "shop-web-x1.1.q1w2e3r4t5y6u7i8o9p0a1s2d"}]));
    let t = app(Some(&f), None);
    let r = t.get(&t.member, "/dokploy/project.all").await;
    assert_eq!(r.json()[0]["environments"][0]["applications"][0]["appName"], "shop-web-x1");
    assert!(t.state.cache.contains("proxy:project.all:"), "the warm job's key");
    t.runner.on(&["docker", "ps", "-aq"], "1\n");
    t.runner.on(
        &["docker", "inspect"],
        r#"[{"Name": "/shop-web-x1.1.q1w2e3r4t5y6u7i8o9p0a1s2d", "Config": {"Labels": {"com.docker.swarm.service.name": "shop-web-x1"}}}]"#,
    );
    let r = t.get(&t.member, "/dokploy/docker.getContainers").await;
    assert_eq!(r.json()[0]["appName"], "shop-web-x1");
    t.runner.on(&["docker", "inspect"], "not json");
    let r = t.get(&t.member, "/dokploy/docker.getContainers?fresh=1").await;
    assert_eq!(r.status, 400, "Python: a ValueError from docker inspect");
    assert!(!t.state.cache.contains("proxy:docker.getContainers:fresh=1"));
    warm_job(&t).await;
    assert_eq!(f.called("project.all").len(), 1, "the warm job finds the key fresh");
}

async fn warm_job(t: &TestApp) {
    helm_proxy::warm(t.state.clone()).await.unwrap();
}

#[tokio::test]
async fn jobs_are_registered() {
    let names: Vec<&str> = helm_proxy::jobs().iter().map(|j| j.name).collect();
    assert_eq!(names, ["env_pass", "cron_check", "warm_proxy"]);
}

// ------------------------------------------------------------------------------------------------ Coolify

async fn coolify_setup() -> (Fake, TestApp) {
    let c = Fake::coolify().await;
    c.require_token("good-token");
    let t = app(None, Some(&c));
    (c, t)
}

#[tokio::test]
async fn coolify_reads_are_cached_and_redacted_for_members() {
    let (c, t) = coolify_setup().await;
    let app_ = json!({"uuid": "a1", "name": "web", "password": "hunter2", "nested": {"apiKey": "k"}});
    c.route("applications/a1", 200, app_.clone());
    let r = t.get(&t.member, "/coolify/applications/a1").await;
    assert_eq!((r.status.as_u16(), r.json()), (200, json!({"uuid": "a1", "name": "web", "password": "", "nested": {"apiKey": ""}})));
    assert_eq!(t.get(&t.owner, "/coolify/applications/a1").await.json(), app_);
    let calls = c.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(
        (calls[0].method.as_str(), calls[0].name.as_str(), calls[0].raw_query.as_str(), calls[0].body.len()),
        ("GET", "applications/a1", "", 0)
    );
    assert_eq!(calls[0].headers.get("authorization").unwrap(), "Bearer good-token");
    assert_eq!(calls[0].headers.get("accept").unwrap(), "application/json");
}

#[tokio::test]
async fn coolify_errors_are_not_cached() {
    let (c, t) = coolify_setup().await;
    c.route_raw("servers", 500, br#"{"error": "down"}"#);
    let r = t.get(&t.owner, "/coolify/servers?x=1").await;
    assert_eq!((r.status.as_u16(), r.json()), (500, json!({"error": "down"})));
    assert_eq!(t.get(&t.owner, "/coolify/servers?x=1").await.status, 500);
    assert_eq!(c.calls().len(), 2);
}

#[tokio::test]
async fn coolify_raw_errors_are_passed_untouched() {
    let (c, t) = coolify_setup().await;
    c.route_raw("applications", 502, br#"{"error": "Not found"}"#);
    let r = t.request(Method::GET, "/coolify/applications").signed(&t.owner).french().send().await;
    assert_eq!((r.status.as_u16(), r.json()), (502, json!({"error": "Not found"})));
}

#[tokio::test]
async fn coolify_actions_are_audited_and_clear_the_cache() {
    let (c, t) = coolify_setup().await;
    for name in ["applications", "applications/a1/restart", "deploy"] {
        c.route_raw(name, 200, br#"{"ok": true}"#);
    }
    t.get(&t.owner, "/coolify/applications").await;
    t.state.cache.set("coolify:applications:", 7u8); // and every other coolify key, the 60 s lists too
    let r = t.request(Method::POST, "/coolify/applications/a1/restart?force=1").signed(&t.member).body("{\"x\": 1}").send().await;
    assert_eq!((r.status.as_u16(), r.json()), (200, json!({"ok": true})));
    assert!(!t.state.cache.contains("coolify:applications:"));
    let r = t.request(Method::GET, "/coolify/deploy?uuid=a1").signed(&t.owner).body("ignored").send().await;
    assert_eq!((r.status.as_u16(), r.json()), (200, json!({"ok": true})));
    let mut audit = t.audit_rows();
    audit.reverse();
    assert_eq!(
        audit.iter().map(|r| (r.0.as_str(), r.1.as_str(), r.2.as_str())).collect::<Vec<_>>(),
        [("member", "coolify.applications/a1/restart", "force=1"), ("owner", "coolify.deploy", "uuid=a1")]
    );
    let calls = c.calls();
    assert_eq!(
        calls.iter().map(|r| (r.method.as_str(), r.name.as_str())).collect::<Vec<_>>(),
        [("GET", "applications"), ("POST", "applications/a1/restart"), ("GET", "deploy")]
    );
    assert_eq!(calls[1].body, b"{\"x\": 1}".to_vec(), "POST sends the body untouched");
    assert!(calls[2].body.is_empty(), "GET sends none");
    assert_eq!(calls[2].raw_query, "uuid=a1");
    let long = "x".repeat(300);
    t.get(&t.owner, &format!("/coolify/deploy?u={long}")).await;
    assert_eq!(t.audit_rows()[0].2.chars().count(), 200);
}

#[tokio::test]
async fn coolify_refused() {
    let (c, t) = coolify_setup().await;
    for (method, path) in [
        (Method::GET, "/coolify/projects/p1/envs"),
        (Method::GET, "/coolify/applications/a1/envs"),
        (Method::POST, "/coolify/applications"),
        (Method::GET, "/coolify/../devices"),
        (Method::PUT, "/coolify/deploy"),
        (Method::GET, "/coolify/security/keys"),
        (Method::GET, "/coolify/teams"),
        (Method::GET, "/coolify/private-keys"),
        (Method::GET, "/coolify/cloud-tokens"),
        (Method::GET, "/coolify/applications/abc%2F..%2Fsecurity"),
        (Method::GET, "/coolify/disable"),
        (Method::GET, "/coolify/"),
        (Method::POST, "/coolify/applications/a1/logs"),
    ] {
        let r = t.request(method.clone(), path).signed(&t.owner).send().await;
        assert_eq!((r.status.as_u16(), r.error()), (403, "This Coolify action is not allowed from the app".to_owned()), "{method} {path}");
    }
    assert!(c.calls().is_empty());
    assert!(t.audit_rows().is_empty());
    let r = t.request(Method::GET, "/coolify/teams").signed(&t.owner).french().send().await;
    assert_eq!(r.error(), "Cette action Coolify n’est pas autorisée depuis l’app");
}

#[tokio::test]
async fn coolify_not_configured() {
    let t = TestApp::new(helm_proxy::router());
    let r = t.get(&t.owner, "/coolify/applications").await;
    assert_eq!((r.status.as_u16(), r.text()), (503, r#"{"error": "Coolify is not configured"}"#.to_owned()));
    let r = t.post(&t.member, "/coolify/applications/abc/restart", &json!({})).await;
    assert_eq!((r.status.as_u16(), r.json()), (503, json!({"error": "Coolify is not configured"})));
    assert!(!t.state.cache.contains("coolify:applications:"));
}

#[tokio::test]
async fn coolify_client_errors() {
    let (c, t) = coolify_setup().await;
    let r = t.get(&t.owner, "/coolify/applications/missing").await;
    assert_eq!((r.status.as_u16(), r.json()), (404, json!({"message": "No procedure found on path \"applications/missing\""})));
    c.require_token("other");
    let r = t.get(&t.owner, "/coolify/applications").await;
    assert_eq!((r.status.as_u16(), r.text()), (401, r#"{"message":"Unauthenticated."}"#.to_owned()));
    let closed = TestApp::with_config(helm_proxy::router(), |cfg| {
        cfg.coolify_token = Some("t".into());
    });
    let r = closed.get(&closed.owner, "/coolify/applications").await;
    assert_eq!((r.status.as_u16(), r.text()), (503, r#"{"error": "Coolify is not reachable"}"#.to_owned()));
}

#[tokio::test]
async fn coolify_reads_with_a_query_and_project_resources() {
    let (c, t) = coolify_setup().await;
    c.route("projects/p1/production", 200, json!({"uuid": "e1"}));
    assert_eq!(t.get(&t.member, "/coolify/projects/p1/production?a=b").await.json(), json!({"uuid": "e1"}));
    assert!(t.state.cache.contains("coolify:projects/p1/production:a=b"));
    assert_eq!(c.calls()[0].raw_query, "a=b");
}

#[test]
fn schedules_schema_keeps_every_dokploy_field() {
    use utoipa::OpenApi;
    let doc = serde_json::to_value(helm_proxy::Doc::openapi()).unwrap();
    let schedule = &doc["components"]["schemas"]["Schedule"];
    assert!(schedule["additionalProperties"].is_object() || schedule["additionalProperties"] == json!(true), "{schedule}");
    for field in ["scheduleId", "cronExpression", "deployments", "serviceKind", "serviceId", "serviceName", "projectName"] {
        assert!(schedule["properties"][field].is_object(), "{field}: {schedule}");
    }
    let required: Vec<&str> = schedule["required"].as_array().unwrap().iter().filter_map(Value::as_str).collect();
    assert_eq!(required, ["serviceKind", "serviceId", "serviceName", "projectName"]);
}
