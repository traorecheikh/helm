//! Secrets in logs (Python test_platform `SecretsTest`, test_routes `ExtraGetTest.test_secret_findings` and the
//! owner-only checks).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::{TASK, app, events, fake_docker, logs_of};
use helm_apps::secrets::{SECRET_PATTERNS, secret_findings, secrets_pass, values};
use helm_apps::{docker_logs, running_names};
use pretty_assertions::assert_eq;
use serde_json::json;
use std::collections::HashMap;

async fn findings(t: &helm_core::testing::TestApp) -> HashMap<(String, String), helm_apps::dto::SecretFinding> {
    let rows = secret_findings(&t.state).await.unwrap();
    rows.into_iter().map(|f| ((f.container.clone(), f.pattern.clone()), f)).collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn running_names_and_logs() {
    let t = app();
    let long = "x".repeat(200);
    let names = [format!("shop_web.1.{TASK}"), "redis".into(), "-bad".into(), long];
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    fake_docker(&t.runner, &names, &logs_of(&[("redis", "ready\n", "warning: overcommit\n")]));
    assert_eq!(running_names(&t.state).await, [format!("shop_web.1.{TASK}"), "redis".into()]);
    assert_eq!(docker_logs(&t.state, "redis", &["--tail", "5"]).await, "ready\nwarning: overcommit\n", "stderr is part of the logs");
    assert!(docker_logs(&t.state, "gone", &[]).await.contains("No such container: gone"));
    assert_eq!(t.runner.calls_to(&["docker", "logs"])[0].argv, ["docker", "logs", "--tail", "5", "redis"]);
    assert_eq!(t.runner.calls_to(&["docker", "ps"])[0].argv, ["docker", "ps", "--format", "{{.Names}}"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn no_docker() {
    let t = app();
    assert!(running_names(&t.state).await.is_empty());
    assert_eq!(docker_logs(&t.state, "web", &[]).await, "");
    secrets_pass(&t.state).await.unwrap();
    assert!(secret_findings(&t.state).await.unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn finds_and_counts_secrets() {
    let t = app();
    // Fake secrets are split with concat! so the publish script's scan for real ones passes.
    let private_key = concat!("-----BEGIN RSA ", "PRIVATE KEY-----\nMIIEow...\n-----END RSA ", "PRIVATE KEY-----");
    let gh = concat!("ghp_", "abcdefghijklmnopqrstuvwxyz0123");
    let worker = format!(
        "{private_key}\nAuthorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl\ngh: {gh} slack xoxb-1234567890-abcdef\n"
    );
    let logs = logs_of(&[
        (
            "api",
            concat!("boot with AKIA", "IOSFODNN7EXAMPLE\nconfig: {\"password\": \"hunter2hunter2\"}\nretry token=abcd1234efgh\n"),
            "stripe: sk_live_51Habcdefghijk\n",
        ),
        ("worker", &worker, ""),
        (
            "quiet",
            "password=******** secret: ${SECRET_KEY} api_key=<your-key-here> token: undefined password: redacted-in-logs\nPASSWORD = short\n",
            "",
        ),
    ]);
    fake_docker(&t.runner, &["api", "worker", "quiet"], &logs);
    secrets_pass(&t.state).await.unwrap();
    let found = findings(&t).await;
    let mut keys: Vec<(String, String)> = found.keys().cloned().collect();
    keys.sort();
    let expected: Vec<(String, String)> = [
        ("api", "aws_key"),
        ("api", "generic_secret"),
        ("api", "stripe_live"),
        ("worker", "github_token"),
        ("worker", "jwt"),
        ("worker", "private_key"),
        ("worker", "slack_token"),
    ]
    .iter()
    .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
    .collect();
    assert_eq!(keys, expected);
    let generic = &found[&("api".into(), "generic_secret".into())];
    assert_eq!(generic.count, Some(2));
    assert_eq!(generic.sample.as_deref(), Some("••••r2"), "a 14-character password shows 2 characters, not 6");
    assert_eq!(found[&("api".into(), "aws_key".into())].sample.as_deref(), Some("AKIA…LE"));
    let leaks = events(&t.state, "secret_leak");
    assert_eq!(leaks.len(), 7);
    let mut pairs: Vec<(String, String)> =
        leaks.iter().map(|e| (e["container"].as_str().unwrap().to_owned(), e["pattern"].as_str().unwrap().to_owned())).collect();
    pairs.sort();
    assert_eq!(pairs, expected);
    let stripe = leaks.iter().find(|e| e["pattern"] == "stripe_live").unwrap();
    assert_eq!(
        (&stripe["title"], &stripe["titleFr"]),
        (&json!("Stripe live key in api logs"), &json!("Clé Stripe live dans les logs de api"))
    );
    assert_eq!(stripe["message"], "A secret is printed in the logs. Rotate it, then stop logging it.");
    assert_eq!(stripe["messageFr"], "Un secret apparaît dans les logs. Changez-le, puis arrêtez de le journaliser.");
    assert_eq!(stripe["type"], "system");
    let keys: Vec<&String> = stripe.keys().collect();
    assert_eq!(keys, ["type", "id", "at", "titleFr", "messageFr", "kind", "title", "message", "container", "pattern"]);
    assert_eq!(t.runner.calls_to(&["docker", "logs"])[0].argv, ["docker", "logs", "--tail", "2000", "--since", "30m", "api"]);

    let first = found[&("api".into(), "aws_key".into())].first_seen;
    t.clock.advance(60.0);
    secrets_pass(&t.state).await.unwrap();
    let again = findings(&t).await;
    let aws = &again[&("api".into(), "aws_key".into())];
    assert_eq!(aws.count, Some(2), "counts add up between passes");
    assert_eq!(aws.first_seen, first);
    assert_eq!(aws.last_seen, Some(t.state.unix()));
    assert_eq!(events(&t.state, "secret_leak").len(), 7, "one alert a day per container and pattern");
    t.clock.advance(86400.0);
    secrets_pass(&t.state).await.unwrap();
    assert_eq!(events(&t.state, "secret_leak").len(), 14, "the next day alerts again");
}

#[tokio::test(flavor = "multi_thread")]
async fn first_sample_stays() {
    let t = app();
    let logs = logs_of(&[("api", "password=firstsecret1\n", "")]);
    fake_docker(&t.runner, &["api"], &logs);
    secrets_pass(&t.state).await.unwrap();
    logs.lock().unwrap().insert("api".into(), ("password=othersecret99\n".into(), String::new()));
    secrets_pass(&t.state).await.unwrap();
    let f = &findings(&t).await[&("api".into(), "generic_secret".into())];
    assert_eq!((f.sample.as_deref(), f.count), (Some("••••t1"), Some(2)));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_slow_container_does_not_stop_the_scan() {
    let t = app();
    fake_docker(&t.runner, &["slow", "api"], &logs_of(&[("api", concat!("AKIA", "IOSFODNN7EXAMPLE\n"), "")]));
    t.runner.on_timeout(&["docker", "logs", "--tail", "2000", "--since", "30m", "slow"]);
    secrets_pass(&t.state).await.unwrap();
    let keys: Vec<(String, String)> = findings(&t).await.into_keys().collect();
    assert_eq!(keys, [("api".to_owned(), "aws_key".to_owned())]);
}

#[tokio::test(flavor = "multi_thread")]
async fn old_findings_are_forgotten() {
    let t = app();
    let now = t.state.unix();
    t.state
        .db
        .with(move |con| {
            con.execute("INSERT INTO secret_findings VALUES('old','jwt','eyJh…aa',?,?,1)", [now - 40 * 86400, now - 31 * 86400])?;
            con.execute("INSERT INTO secret_findings VALUES('kept','jwt','eyJh…bb',?,?,1)", [now - 40 * 86400, now - 29 * 86400])
        })
        .unwrap();
    secrets_pass(&t.state).await.unwrap();
    let keys: Vec<(String, String)> = findings(&t).await.into_keys().collect();
    assert_eq!(keys, [("kept".to_owned(), "jwt".to_owned())]);
}

#[tokio::test(flavor = "multi_thread")]
async fn findings_newest_first_and_capped() {
    let t = app();
    t.state
        .db
        .with(|con| {
            for i in 0..205 {
                con.execute(
                    "INSERT INTO secret_findings VALUES(?,?,?,?,?,?)",
                    rusqlite::params![format!("c{i}"), "jwt", "eyJh…xx", i, i, 1],
                )?;
            }
            Ok(())
        })
        .unwrap();
    let rows = secret_findings(&t.state).await.unwrap();
    assert_eq!(rows.len(), 200);
    assert_eq!(rows[0].container, "c204");
    assert_eq!(rows[199].container, "c5");
    let r = t.get(&t.owner, "/secrets/findings").await;
    assert_eq!(r.status, 200);
    assert_eq!(
        r.json()[0],
        json!({"container": "c204", "pattern": "jwt", "sample": "eyJh…xx", "firstSeen": 204, "lastSeen": 204, "count": 1})
    );
    assert!(
        r.text().starts_with(r#"[{"container": "c204", "pattern": "jwt", "sample": "eyJh\u2026xx", "firstSeen": 204"#),
        "Python json.dumps bytes (ensure_ascii): {}",
        r.text()
    );
}

#[tokio::test]
async fn findings_are_owner_only() {
    let t = app();
    let r = t.get(&t.member, "/secrets/findings").await;
    assert_eq!((r.status.as_u16(), r.error()), (403, "Only the owner phone can do this".to_owned()));
    let r = t.get(&t.owner, "/secrets/findings").await;
    assert_eq!((r.status.as_u16(), r.json()), (200, json!([])));
}

#[test]
fn patterns_compile_and_placeholders_are_skipped() {
    assert!(SECRET_PATTERNS.iter().all(|p| p.regex().is_some()));
    let generic = SECRET_PATTERNS.iter().find(|p| p.key == "generic_secret").unwrap();
    assert_eq!(values(generic, "Token: \"abcdefgh\" api-key=12345678; Secret='s3cr3tvalue'"), ["abcdefgh", "12345678", "s3cr3tvalue"]);
    for placeholder in [
        "********",
        "xxxxxxxx",
        "XXXXyyyy",
        "•secret12",
        "<redacted>",
        "[hidden12]",
        "{{secret}}",
        "$SECRET_X",
        "%PASS_WD%",
        "NULL",
        "none",
        "True",
        "False",
        "undefined",
        "REDACTED1",
        "hidden-value",
        "masked-value",
    ] {
        assert_eq!(values(generic, &format!("password={placeholder}")), Vec::<String>::new(), "{placeholder}");
    }
    assert_eq!(values(generic, "password=nullable1"), ["nullable1"], "null$ needs the end of the value");
    let aws = SECRET_PATTERNS.iter().find(|p| p.key == "aws_key").unwrap();
    assert_eq!(
        values(aws, concat!("AKIA", "IOSFODNN7EXAMPLE and AKIA", "0000000000000000")),
        [concat!("AKIA", "IOSFODNN7EXAMPLE"), concat!("AKIA", "0000000000000000")]
    );
    let github = SECRET_PATTERNS.iter().find(|p| p.key == "github_token").unwrap();
    assert_eq!(values(github, "github_pat_11ABCDEFG0123456789_abcdef"), ["github_pat_11ABCDEFG0123456789_abcdef"]);
    let keys: Vec<&str> = SECRET_PATTERNS.iter().map(|p| p.key).collect();
    assert_eq!(keys, ["aws_key", "private_key", "stripe_live", "github_token", "slack_token", "jwt", "generic_secret"]);
}
