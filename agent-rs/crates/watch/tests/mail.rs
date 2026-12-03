//! Python `MailDomainTest`, `MailQueueTest`, `MailHealthTest`, `MailFieldKindTest`, `MailPassTest`,
//! `MailActivityTest`, `MailAlertsTest`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::type_complexity)]

mod common;

use axum::body::Bytes;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use common::{DAY, SERVER_IP, kinds, published};
use helm_core::jsonfile::{load_json, save_json};
use helm_core::runner::Output;
use helm_core::testing::TestApp;
use helm_watch::mail::{
    MailRow, mail_activity, mail_alerts, mail_domain, mail_events, mail_field, mail_health, mail_kind, mail_pass, mail_queue,
};
use http::{HeaderMap, StatusCode};
use serde_json::{Map, Value, json};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

const ZONE: &str = "example.com. IN MX 10 mail.example.com.
example.com. IN TXT \"v=spf1 mx ra=postmaster -all\"
_dmarc.example.com. IN TXT \"v=DMARC1; p=reject; rua=mailto:postmaster@example.com\"
202404e._domainkey.example.com. IN TXT \"v=DKIM1; k=ed25519; h=sha256; p=MCowBQYDK2VwAyEA\"
202404r._domainkey.example.com. IN TXT \"v=DKIM1; k=rsa; h=sha256; p=MIIBIjANBgkqhkiG9w0\"
";

// ------------------------------------------------------------------ a fake Stalwart (JMAP)

/// (status, body): a JSON body is wrapped in `methodResponses`, raw bytes are sent as is, None is `unknownMethod`.
#[derive(Clone)]
enum Answer {
    Json(u16, Value),
    Raw(u16, Vec<u8>),
}

#[derive(Default)]
struct JmapInner {
    routes: Mutex<HashMap<String, Answer>>,
    calls: Mutex<Vec<(Option<String>, String, Value, Value)>>,
}

#[derive(Clone)]
struct Jmap {
    url: String,
    inner: Arc<JmapInner>,
}

async fn jmap(State(inner): State<Arc<JmapInner>>, headers: HeaderMap, body: Bytes) -> Response {
    let body: Value = serde_json::from_slice(&body).unwrap();
    let call = &body["methodCalls"][0];
    let (method, args, tag) = (call[0].as_str().unwrap().to_owned(), call[1].clone(), call[2].clone());
    let auth = headers.get("authorization").and_then(|v| v.to_str().ok()).map(str::to_owned);
    inner.calls.lock().unwrap().push((auth, method.clone(), args, body["using"].clone()));
    let answer = inner.routes.lock().unwrap().get(&method).cloned();
    let (status, raw) = match answer {
        Some(Answer::Raw(s, b)) => (s, b),
        Some(Answer::Json(s, v)) => (s, serde_json::to_vec(&json!({"methodResponses": [[method, v, tag]], "sessionState": "1"})).unwrap()),
        None => (
            200,
            serde_json::to_vec(&json!({"methodResponses": [["error", {"type": "unknownMethod"}, tag]], "sessionState": "1"})).unwrap(),
        ),
    };
    let mut r = (StatusCode::from_u16(status).unwrap(), raw).into_response();
    r.headers_mut().insert("content-type", "application/json".parse().unwrap());
    r
}

impl Jmap {
    async fn start() -> Self {
        let inner = Arc::new(JmapInner::default());
        let app = axum::Router::new().fallback(jmap).with_state(inner.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Self { url: format!("http://{addr}/jmap/"), inner }
    }

    fn route(&self, method: &str, status: u16, v: Value) {
        self.inner.routes.lock().unwrap().insert(method.into(), Answer::Json(status, v));
    }

    fn raw(&self, method: &str, status: u16, b: &[u8]) {
        self.inner.routes.lock().unwrap().insert(method.into(), Answer::Raw(status, b.to_vec()));
    }

    fn reset(&self) {
        self.inner.routes.lock().unwrap().clear();
        self.inner.calls.lock().unwrap().clear();
    }

    fn calls(&self) -> Vec<(Option<String>, String, Value, Value)> {
        self.inner.calls.lock().unwrap().clone()
    }
}

/// An app talking to a fake Stalwart with admin key `s3cr3t-admin` (`env`: the content of `stalwart.env`).
async fn stalwart(env: Option<&str>) -> (TestApp, Jmap, Arc<common::FakeProbe>) {
    let j = Jmap::start().await;
    let dir = tempfile::tempdir().unwrap().keep();
    let path = dir.join("stalwart.env");
    if let Some(text) = env {
        std::fs::write(&path, text).unwrap();
    }
    let url = j.url.clone();
    let t = TestApp::with_config(helm_watch::router(), move |c| {
        c.stalwart_url = url;
        c.stalwart_env = env.map(|_| path);
        c.public_ip = SERVER_IP.into();
    });
    let probe = common::FakeProbe::new();
    helm_watch::set_probe(&t.state, probe.clone());
    (t, j, probe)
}

const ENV: &str = "STALWART_HOSTNAME=mail.example.com\nSTALWART_ADMIN_KEY=\"s3cr3t-admin\"\n";

// ------------------------------------------------------------------ mail domains

/// dig answers from a table keyed (type, name); every query is recorded in order.
fn records(t: &TestApp, table: &[((&str, &str), &[&str])]) {
    let table: HashMap<(String, String), Vec<String>> =
        table.iter().map(|((ty, n), v)| (((*ty).to_owned(), (*n).to_owned()), v.iter().map(|s| format!("\"{s}\"")).collect())).collect();
    t.runner.on_fn(&["dig"], move |cmd| {
        let n = cmd.argv.len();
        let key = (cmd.argv[n - 2].clone(), cmd.argv[n - 1].clone());
        let lines = table.get(&key).cloned().unwrap_or_default();
        Ok(Output { code: Some(0), stdout: lines.iter().map(|l| format!("{l}\n")).collect(), stderr: String::new() })
    });
}

fn queries(t: &TestApp) -> Vec<(String, String)> {
    t.runner.calls_to(&["dig"]).into_iter().map(|c| (c.argv[4].clone(), c.argv[5].clone())).collect()
}

fn domain_app() -> (TestApp, Arc<common::FakeProbe>) {
    let (t, probe) = common::app();
    probe.dns(&[("mail.example.com", &[SERVER_IP], &[]), ("mx.other.net", &["198.51.100.1"], &[])]);
    (t, probe)
}

fn value(v: &impl serde::Serialize) -> Value {
    serde_json::to_value(v).unwrap()
}

#[tokio::test]
async fn healthy_domain() {
    let (t, _) = domain_app();
    records(
        &t,
        &[
            (("MX", "example.com"), &["10 mail.example.com."]),
            (("TXT", "example.com"), &["google-site-verification=abc", "v=spf1 mx -all"]),
            (("TXT", "_dmarc.example.com"), &["v=DMARC1; p=quarantine; rua=mailto:dmarc@example.com"]),
            (("TXT", "202404e._domainkey.example.com"), &["v=DKIM1; k=ed25519; h=sha256; p=MCowBQYDK2VwAyEA"]),
        ],
    );
    let out = mail_domain(&t.state, "example.com", ZONE, SERVER_IP).await.unwrap();
    assert_eq!(value(&out.mx), json!({"ok": true, "value": "10 mail.example.com."}));
    assert_eq!(value(&out.spf), json!({"ok": true, "value": "v=spf1 mx -all"}));
    assert_eq!(
        value(&out.dmarc),
        json!({"ok": true, "value": "v=DMARC1; p=quarantine; rua=mailto:dmarc@example.com", "policy": "quarantine"})
    );
    assert_eq!(value(&out.dkim), json!({"ok": true, "value": "202404e", "selectors": ["202404e", "202404r"]}));
    assert!(queries(&t).contains(&("TXT".into(), "202404r._domainkey.example.com".into())));
    let body = String::from_utf8(helm_core::pyjson::to_vec(&out).unwrap()).unwrap();
    assert!(body.starts_with(r#"{"name": "example.com", "mx": {"ok": true, "value": "10 mail.example.com."}, "spf""#), "{body}");
}

#[tokio::test]
async fn nothing_published() {
    let (t, _) = domain_app();
    records(&t, &[]);
    let out = mail_domain(&t.state, "bare.org", "", SERVER_IP).await.unwrap();
    assert_eq!(out.name, "bare.org");
    assert!(!out.mx.ok);
    assert_eq!(out.mx.value, None);
    assert!(out.mx.fix.as_deref().unwrap().contains(SERVER_IP));
    assert_eq!(out.mx.fix_fr.as_deref(), Some("Faites pointer l’enregistrement MX de bare.org vers un hôte qui résout vers 203.0.113.10."));
    assert_eq!(out.spf.fix.as_deref(), Some("Add a TXT record on bare.org: v=spf1 ip4:203.0.113.10 -all"));
    assert_eq!(
        (out.dmarc.policy.as_deref(), out.dmarc.fix.as_deref()),
        (None, Some("Add a TXT record on _dmarc.bare.org: v=DMARC1; p=quarantine"))
    );
    assert!(out.dmarc.fix_fr.as_deref().unwrap().starts_with("Ajoutez"));
    assert!(out.dkim.fix.as_deref().unwrap().starts_with("Stalwart has no DKIM key for bare.org"));
    assert!(out.dkim.selectors.is_empty());
    assert_eq!(
        queries(&t),
        vec![("MX".into(), "bare.org".into()), ("TXT".into(), "bare.org".into()), ("TXT".into(), "_dmarc.bare.org".into())]
    );
    let v = value(&out.dmarc);
    assert_eq!(v["policy"], Value::Null, "the policy is always there, null without a record");
}

#[tokio::test]
async fn spf_variants() {
    let (t, _) = domain_app();
    let cases = [
        ("v=spf1 ip4:203.0.113.0/24 -all", true),
        ("v=spf1 ip4:198.51.100.7 -all", false),
        ("v=spf1 +a -all", true),
        ("v=spf1 include:_spf.google.com ~all", true),
        ("v=spf1 -mx -all", false),
        ("v=spf1 a:other.example.net -all", false),
        ("v=spf1 ip4:not-an-ip ip4:203.0.113.10 -all", true),
        ("V=SPF1 ip4:203.0.113.10/32 ~all", true),
        ("v=spf1", false),
    ];
    let table: Vec<(String, String)> = cases.iter().enumerate().map(|(i, (r, _))| (format!("d{i}.example"), (*r).to_owned())).collect();
    let entries: Vec<((&str, &str), Vec<&str>)> =
        table.iter().map(|(d, r)| (("TXT", d.as_str()), vec!["some=thing", r.as_str()])).collect();
    let borrowed: Vec<((&str, &str), &[&str])> = entries.iter().map(|(k, v)| (*k, v.as_slice())).collect();
    records(&t, &borrowed);
    for (i, (record, ok)) in cases.iter().enumerate() {
        let out = mail_domain(&t.state, &format!("d{i}.example"), "", SERVER_IP).await.unwrap();
        assert_eq!((out.spf.ok, out.spf.value.as_deref()), (*ok, Some(*record)), "{record}");
    }
}

#[tokio::test]
async fn spf_with_unknown_server_ip() {
    let (t, _) = domain_app();
    records(&t, &[(("TXT", "x.example"), &["v=spf1 ip4:203.0.113.10 -all"])]);
    assert!(!mail_domain(&t.state, "x.example", "", "").await.unwrap().spf.ok);
}

#[tokio::test]
async fn weak_dmarc_and_misplaced_mx() {
    let (t, _) = domain_app();
    t.runner.on_fn(&["dig"], |cmd| {
        let n = cmd.argv.len();
        let out = match (cmd.argv[n - 2].as_str(), cmd.argv[n - 1].as_str()) {
            ("MX", "example.com") => "10 mx.other.net.\n0 .\n",
            ("TXT", "_dmarc.example.com") => "\"v=DMARC1; p=none; sp=reject\"\n",
            _ => "",
        };
        Ok(Output { code: Some(0), stdout: out.into(), stderr: String::new() })
    });
    let out = mail_domain(&t.state, "example.com", "", SERVER_IP).await.unwrap();
    assert_eq!((out.mx.ok, out.mx.value.as_deref()), (false, Some("10 mx.other.net., 0 .")));
    assert_eq!((out.dmarc.ok, out.dmarc.policy.as_deref()), (false, Some("none")));
    assert!(out.dmarc.fix.as_deref().unwrap().starts_with("The policy is none"));
    assert!(out.dmarc.fix_fr.as_deref().unwrap().starts_with("La politique est none"));
}

#[tokio::test]
async fn dkim_keys_not_published() {
    let (t, _) = domain_app();
    let zone: String = (0..6).map(|i| format!("s{i}._domainkey.example.com. IN TXT \"v=DKIM1; p=AAAA\"\n")).collect();
    records(&t, &[(("TXT", "s1._domainkey.example.com"), &["v=DKIM1; k=rsa"])]);
    let out = mail_domain(&t.state, "example.com", &zone, SERVER_IP).await.unwrap();
    assert_eq!(out.dkim.selectors, vec!["s0", "s1", "s2", "s3"]);
    assert!(!out.dkim.ok);
    assert_eq!(out.dkim.fix.as_deref(), Some("Publish the DKIM TXT records of example.com shown in Stalwart's DNS zone file."));
    assert!(!queries(&t).contains(&("TXT".into(), "s4._domainkey.example.com".into())));
}

#[tokio::test]
async fn mail_domain_without_dig_or_host_is_a_400() {
    let (t, _) = domain_app();
    let e = mail_domain(&t.state, "example.com", "", SERVER_IP).await.unwrap_err();
    assert_eq!(e.to_string(), "Install dig or host on the server to check DNS");
}

// ------------------------------------------------------------------ Stalwart queue

#[tokio::test]
async fn queue_counts_deferred() {
    let (t, j, _) = stalwart(Some(ENV)).await;
    j.route("x:QueuedMessage/query", 200, json!({"ids": ["q1", "q2", "q3"], "total": 250, "position": 0}));
    j.route(
        "x:QueuedMessage/get",
        200,
        json!({"list": [
            {"id": "q1", "recipients": {"bob@gmail.com": {"retryCount": 2, "nextRetry": "2026-12-02T10:00:00Z"}, "bad": "x"}},
            {"id": "q2", "recipients": {"a@x.org": {"retryCount": 0}, "b@x.org": {}}},
            {"id": "q3", "recipients": null}]}),
    );
    let q = mail_queue(&t.state).await.unwrap();
    assert_eq!(value(&q), json!({"size": 250, "deferred": 1, "sampled": 3}));
    let calls = j.calls();
    let (auth, method, args, using) = &calls[0];
    assert_eq!(
        (auth.as_deref(), method.as_str(), args),
        (Some("Bearer s3cr3t-admin"), "x:QueuedMessage/query", &json!({"accountId": "c", "calculateTotal": true, "limit": 200}))
    );
    assert!(using.as_array().unwrap().contains(&json!("urn:stalwart:jmap")));
    assert_eq!(calls[1].2["ids"], json!(["q1", "q2", "q3"]));
    assert_eq!(calls[1].2["properties"], json!(["recipients", "nextRetry"]));
}

#[tokio::test]
async fn queue_empty() {
    let (t, j, _) = stalwart(Some(ENV)).await;
    j.route("x:QueuedMessage/query", 200, json!({"ids": [], "total": 0}));
    assert_eq!(value(&mail_queue(&t.state).await.unwrap()), json!({"size": 0, "deferred": 0, "sampled": 0}));
    assert_eq!(j.calls().len(), 1);
}

#[tokio::test]
async fn queue_total_missing() {
    let (t, j, _) = stalwart(Some(ENV)).await;
    j.route("x:QueuedMessage/query", 200, json!({"ids": ["q1"]}));
    j.route("x:QueuedMessage/get", 200, json!({}));
    assert_eq!(value(&mail_queue(&t.state).await.unwrap()), json!({"size": 1, "deferred": 0, "sampled": 1}));
}

#[tokio::test]
async fn queue_failures_give_none() {
    let (t, j, _) = stalwart(Some(ENV)).await;
    let cases: Vec<(&str, Box<dyn Fn(&Jmap)>)> = vec![
        ("method error", Box::new(|_| {})),
        ("server error", Box::new(|j| j.raw("x:QueuedMessage/query", 500, b"Internal Server Error"))),
        ("not json", Box::new(|j| j.raw("x:QueuedMessage/query", 200, b"<html>proxy</html>"))),
        (
            "odd shape",
            Box::new(|j| {
                j.route("x:QueuedMessage/query", 200, json!({"ids": ["q1"]}));
                j.route("x:QueuedMessage/get", 200, json!({"list": ["q1"]}));
            }),
        ),
        (
            "recipients not a map",
            Box::new(|j| {
                j.route("x:QueuedMessage/query", 200, json!({"ids": ["q1"]}));
                j.route("x:QueuedMessage/get", 200, json!({"list": [{"recipients": ["a"]}]}));
            }),
        ),
        ("ids not a list", Box::new(|j| j.route("x:QueuedMessage/query", 200, json!({"ids": "q1"})))),
    ];
    for (label, setup) in cases {
        j.reset();
        setup(&j);
        assert!(mail_queue(&t.state).await.is_none(), "{label}");
    }
}

#[tokio::test]
async fn queue_not_configured() {
    let (t, j, _) = stalwart(None).await;
    assert!(mail_queue(&t.state).await.is_none());
    let (t2, _, _) = stalwart(Some("STALWART_HOSTNAME=mail.example.com\n")).await;
    assert!(mail_queue(&t2.state).await.is_none());
    assert!(j.calls().is_empty());
}

// ------------------------------------------------------------------ mail health

#[tokio::test]
async fn health_domains_and_queue() {
    let (t, j, probe) = stalwart(Some(ENV)).await;
    probe.dns(&[("mail.example.com", &[SERVER_IP], &[])]);
    records(&t, &[]);
    let mut domains = vec![
        json!({"id": "a", "name": "example.com", "dnsZoneFile": ZONE}),
        json!({"id": "b", "name": "bad_domain"}),
        json!({"id": "c", "name": "nozone.org", "dnsZoneFile": null}),
        json!({"id": "d"}),
    ];
    domains.extend((0..30).map(|i| json!({"id": format!("x{i}"), "name": format!("d{i}.example")})));
    j.route("x:Domain/get", 200, json!({"list": domains, "notFound": []}));
    j.route("x:QueuedMessage/query", 200, json!({"ids": [], "total": 0}));
    let out = mail_health(&t.state).await.unwrap();
    assert_eq!(value(&out.queue), json!({"size": 0, "deferred": 0, "sampled": 0}));
    let names: Vec<&str> = out.domains.iter().map(|d| d.name.as_str()).collect();
    assert_eq!(names.len(), 18, "the first 20 entries, minus the two without a usable name");
    assert_eq!(&names[..2], &["example.com", "nozone.org"]);
    assert_eq!(out.domains[0].dkim.selectors, vec!["202404e", "202404r"], "the zone file is read");
    assert!(out.domains[1].dkim.selectors.is_empty());
    assert_eq!(j.calls()[0].2, json!({"accountId": "c", "ids": null}));
}

#[tokio::test]
async fn health_with_stalwart_down() {
    let (t, j, _) = stalwart(Some(ENV)).await;
    j.raw("x:Domain/get", 502, b"Bad Gateway");
    assert_eq!(value(&mail_health(&t.state).await.unwrap()), json!({"queue": null, "domains": []}));
}

#[tokio::test]
async fn health_not_configured() {
    let (t, j, _) = stalwart(None).await;
    assert_eq!(value(&mail_health(&t.state).await.unwrap()), json!({"queue": null, "domains": []}));
    assert!(j.calls().is_empty());
}

// ------------------------------------------------------------------ the Stalwart log

fn stamp(at: i64) -> String {
    chrono::DateTime::from_timestamp(at, 0).unwrap().format("%Y-%m-%dT%H:%M:%S").to_string()
}

fn line(at: i64, desc: &str, event: &str, rest: &str) -> String {
    format!("{}Z INFO {desc} ({event}) {rest}\n", stamp(at))
}

fn inbound_session(at: i64, ip: &str, port: u16, sender: &str) -> Vec<String> {
    let ctx = format!("listenerId = \"smtp\", localPort = 25, remoteIp = {ip}, remotePort = {port}");
    vec![
        line(at, "SMTP connection started", "smtp.connection-start", &ctx),
        line(at + 1, "SMTP EHLO command", "smtp.ehlo", &format!("{ctx}, domain = \"mail.sender.org\"")),
        line(at + 2, "SMTP MAIL FROM command", "smtp.mail-from", &format!("{ctx}, from = \"{sender}\"")),
        line(
            at + 3,
            "Message queued for delivery",
            "queue.message-queued",
            &format!("{ctx}, queueId = 123, from = \"{sender}\", to = [\"bob@example.com\"], size = 2048"),
        ),
    ]
}

#[test]
fn fields() {
    let rest = r#"listenerId = "smtp", localPort = 25, remoteIp = 198.51.100.7, remotePort = 40122, from = "a b@x.org", to = ["c@y.org", "d@z.org"]"#;
    assert_eq!(mail_field(rest, "localPort"), "25");
    assert_eq!(mail_field(rest, "remoteIp"), "198.51.100.7");
    assert_eq!(mail_field(rest, "from"), "a b@x.org");
    assert_eq!(mail_field(rest, "to"), "[\"c@y.org");
    assert_eq!(mail_field(rest, "listenerId"), "smtp");
    assert_eq!(mail_field(rest, "reason"), "");
    assert_eq!(mail_field("mailfrom = x@y.org", "from"), "", "whole keys only");
}

#[test]
fn kinds_of_events() {
    let (inbound, submission) = ("localPort = 25, remoteIp = 1.2.3.4", "localPort = 587, remoteIp = 1.2.3.4");
    let cases = [
        ("queue.message-queued", inbound, Some("accepted")),
        ("queue.message-queued", submission, None),
        ("smtp.ehlo", inbound, Some("attempt")),
        ("smtp.ehlo", submission, None),
        ("smtp.mailbox-does-not-exist", inbound, Some("rejected")),
        ("smtp.relay-not-allowed", inbound, Some("rejected")),
        ("smtp.too-many-recipients", inbound, Some("rejected")),
        ("smtp.rate-limit-exceeded", inbound, Some("rejected")),
        ("smtp.spf-reject", inbound, Some("rejected")),
        ("smtp.invalid-ehlo", inbound, Some("rejected")),
        ("smtp.dmarc-fail", inbound, Some("rejected")),
        ("smtp.relay-not-allowed", submission, None),
        ("delivery.failed", "", Some("outbound_failed")),
        ("delivery.attempt-failed", "", Some("outbound_failed")),
        ("delivery.delivered", "", Some("delivered")),
        ("delivery.attempt-start", "", None),
        ("security.authentication-ban", "", Some("auth_ban")),
        ("security.scan-ban", "", Some("auth_ban")),
        ("security.abuse-ban", "", None),
        ("auth.failed", submission, Some("auth_failed")),
        ("auth.too-many-attempts", "", Some("auth_failed")),
        ("auth.success", submission, None),
        ("smtp.connection-start", inbound, None),
    ];
    for (event, rest, kind) in cases {
        assert_eq!(mail_kind(event, rest), kind, "{event} {rest}");
    }
}

struct Log {
    t: TestApp,
    path: std::path::PathBuf,
    now: i64,
}

impl Log {
    fn new() -> Self {
        let (t, _) = common::app();
        let path = t.state.config.paths.stalwart_log.clone();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let now = t.state.unix();
        Self { t, path, now }
    }

    fn append(&self, lines: &[String]) {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new().create(true).append(true).open(&self.path).unwrap();
        f.write_all(lines.concat().as_bytes()).unwrap();
    }

    fn rows(&self) -> Vec<MailRow> {
        mail_events(&self.t.state).rows()
    }

    fn kinds_seen(&self) -> Vec<String> {
        self.rows().into_iter().map(|r| r.1).collect()
    }

    async fn pass(&self) {
        mail_pass(self.t.state.clone()).await.unwrap();
    }

    fn pos(&self) -> Map<String, Value> {
        load_json(&self.t.state.config.paths.state, "mail_pos.json", Map::new())
    }

    fn saved_events(&self) -> Vec<Value> {
        load_json(&self.t.state.config.paths.state, "mail_events.json", Vec::new())
    }

    fn extend(&self, rows: impl IntoIterator<Item = (i64, &'static str, &'static str, String, String, &'static str)>) {
        mail_events(&self.t.state)
            .extend(rows.into_iter().map(|(at, k, e, ip, d, det)| MailRow(at, k.into(), e.into(), ip, d, det.into())));
    }
}

fn ino(path: &std::path::Path) -> u64 {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path).unwrap().ino()
}

fn row(at: i64, kind: &str, event: &str, ip: &str, domain: &str, detail: &str) -> MailRow {
    MailRow(at, kind.into(), event.into(), ip.into(), domain.into(), detail.into())
}

#[tokio::test]
async fn parses_a_realistic_log() {
    let l = Log::new();
    let t = l.now - 600;
    let mut lines = inbound_session(t, "198.51.100.7", 40122, "alice@Sender.org");
    lines.extend([
        line(
            t + 10,
            "Mailbox does not exist",
            "smtp.mailbox-does-not-exist",
            "localPort = 25, remoteIp = 203.0.113.9, remotePort = 5555, to = \"nobody@example.com\"",
        ),
        line(
            t + 11,
            "Relay not allowed",
            "smtp.relay-not-allowed",
            "localPort = 25, remoteIp = 203.0.113.9, remotePort = 5556, domain = \"spam.example\", details = \"Relaying is not allowed\"",
        ),
        line(t + 20, "Delivery failed", "delivery.failed", "queueId = 77, to = [\"carol@gmail.com\"], reason = \"Connection refused\""),
        line(t + 21, "Message delivered", "delivery.delivered", "queueId = 78, to = [\"dave@gmail.com\"]"),
        line(
            t + 30,
            "Authentication failed",
            "auth.failed",
            "listenerId = \"submission\", localPort = 587, remoteIp = 192.0.2.66, remotePort = 1000",
        ),
        line(t + 31, "IP banned", "security.authentication-ban", "remoteIp = 192.0.2.66, remotePort = 1001"),
        line(t + 32, "Authentication successful", "auth.success", "localPort = 587, remoteIp = 192.0.2.10, remotePort = 1002"),
        "garbage line that is not from stalwart\n".into(),
        format!("{}Z INFO no event id here\n", stamp(t + 40)),
    ]);
    l.append(&lines);
    l.pass().await;
    assert_eq!(
        l.kinds_seen(),
        vec!["attempt", "accepted", "rejected", "rejected", "outbound_failed", "delivered", "auth_failed", "auth_ban"]
    );
    let ev = l.rows();
    assert_eq!(ev[1], row(t + 3, "accepted", "queue.message-queued", "198.51.100.7", "sender.org", ""));
    assert_eq!(ev[0].4, "mail.sender.org", "EHLO before MAIL FROM: the EHLO domain");
    assert_eq!(ev[2].4, "example.com", "falls back to the recipient domain");
    assert_eq!((ev[3].4.as_str(), ev[3].5.as_str()), ("spam.example", "Relaying is not allowed"));
    assert_eq!((ev[4].4.as_str(), ev[4].5.as_str()), ("gmail.com", "Connection refused"));
    let pos = l.pos();
    let size = std::fs::metadata(&l.path).unwrap().len();
    assert_eq!((&pos["inode"], &pos["offset"], &pos["lastInboundAt"]), (&json!(ino(&l.path)), &json!(size), &json!(t + 3)));
    assert_eq!(pos["senders"], json!({"198.51.100.7:40122": "sender.org"}));
    assert_eq!(l.saved_events().len(), 8);
    assert_eq!(l.saved_events()[1], json!([t + 3, "accepted", "queue.message-queued", "198.51.100.7", "sender.org", ""]));
}

#[tokio::test]
async fn reads_only_new_complete_lines() {
    let l = Log::new();
    let t = l.now - 600;
    l.append(&inbound_session(t, "198.51.100.7", 1, "alice@Sender.org"));
    l.pass().await;
    assert_eq!(l.kinds_seen(), vec!["attempt", "accepted"]);
    let partial =
        line(t + 50, "SMTP EHLO command", "smtp.ehlo", "localPort = 25, remoteIp = 198.51.100.8, remotePort = 2, domain = \"x.org\"");
    l.append(&[partial[..40].to_owned()]);
    l.pass().await;
    assert_eq!(l.kinds_seen(), vec!["attempt", "accepted"], "Stalwart is mid-write");
    l.append(&[partial[40..].to_owned()]);
    l.pass().await;
    assert_eq!(l.kinds_seen(), vec!["attempt", "accepted", "attempt"]);
    l.pass().await;
    assert_eq!(l.rows().len(), 3);
}

#[tokio::test]
async fn rotation_and_truncation_restart_from_the_top() {
    let l = Log::new();
    let t = l.now - 600;
    l.append(&inbound_session(t, "198.51.100.7", 1, "alice@Sender.org"));
    l.pass().await;
    let rotated = l.path.with_extension("new");
    std::fs::write(&rotated, &inbound_session(t + 100, "198.51.100.9", 2, "alice@Sender.org")[1]).unwrap();
    std::fs::rename(&rotated, &l.path).unwrap();
    l.pass().await;
    assert_eq!(l.kinds_seen(), vec!["attempt", "accepted", "attempt"]);
    let inode = ino(&l.path);
    // copytruncate: same inode, smaller file.
    std::fs::OpenOptions::new().write(true).truncate(true).open(&l.path).unwrap();
    l.append(&[line(t + 200, "EHLO", "smtp.ehlo", "localPort = 25, remoteIp = 9.9.9.9, remotePort = 3")]);
    assert_eq!(ino(&l.path), inode);
    l.pass().await;
    assert_eq!(l.kinds_seen(), vec!["attempt", "accepted", "attempt", "attempt"]);
    assert_eq!(l.rows().last().unwrap().3, "9.9.9.9");
}

#[tokio::test]
async fn restores_events_after_a_restart() {
    let l = Log::new();
    let dir = l.t.state.config.paths.state.clone();
    save_json(
        &dir,
        "mail_events.json",
        &json!([
            [l.now - 2 * DAY, "accepted", "queue.message-queued", "1.1.1.1", "old.org", ""],
            [l.now - 3600, "rejected", "smtp.relay-not-allowed", "2.2.2.2", "spam.example", ""],
            ["broken"]
        ]),
    )
    .unwrap();
    save_json(&dir, "mail_pos.json", &json!({"inode": 0, "offset": 0, "lastInboundAt": l.now - 2 * DAY, "senders": {}})).unwrap();
    l.append(&[line(l.now - 60, "SMTP EHLO command", "smtp.ehlo", "localPort = 25, remoteIp = 4.4.4.4, remotePort = 1")]);
    l.pass().await;
    let got: Vec<(String, String)> = l.rows().into_iter().map(|e| (e.1, e.3)).collect();
    assert_eq!(got, vec![("rejected".to_owned(), "2.2.2.2".to_owned()), ("attempt".to_owned(), "4.4.4.4".to_owned())]);
    assert_eq!(l.pos()["lastInboundAt"], json!(l.now - 2 * DAY));
    assert_eq!(l.saved_events().len(), 2);
}

#[tokio::test]
async fn first_read_skips_lines_older_than_a_day() {
    let l = Log::new();
    l.append(&[
        line(l.now - 2 * DAY, "SMTP EHLO command", "smtp.ehlo", "localPort = 25, remoteIp = 3.3.3.3, remotePort = 1"),
        line(l.now - 60, "SMTP EHLO command", "smtp.ehlo", "localPort = 25, remoteIp = 4.4.4.4, remotePort = 1"),
    ]);
    l.pass().await;
    assert_eq!(l.rows().into_iter().map(|e| e.3).collect::<Vec<_>>(), vec!["4.4.4.4"]);
}

#[tokio::test]
async fn only_the_last_16_mb_are_read() {
    use std::io::{Seek, SeekFrom, Write};
    let l = Log::new();
    let mut f = std::fs::File::create(&l.path).unwrap();
    f.write_all(line(l.now - 60, "SMTP EHLO command", "smtp.ehlo", "localPort = 25, remoteIp = 5.5.5.5, remotePort = 1").as_bytes())
        .unwrap();
    f.seek(SeekFrom::Start(17 << 20)).unwrap();
    f.write_all(
        format!("\n{}", line(l.now - 30, "SMTP EHLO command", "smtp.ehlo", "localPort = 25, remoteIp = 6.6.6.6, remotePort = 1"))
            .as_bytes(),
    )
    .unwrap();
    drop(f);
    l.pass().await;
    assert_eq!(l.rows().into_iter().map(|e| e.3).collect::<Vec<_>>(), vec!["6.6.6.6"]);
}

#[tokio::test]
async fn no_log() {
    let l = Log::new();
    l.pass().await;
    assert!(!l.t.state.config.paths.state.join("mail_pos.json").exists());
    assert!(l.rows().is_empty());
}

#[tokio::test]
async fn a_month_the_calendar_lacks_is_skipped() {
    let l = Log::new();
    l.append(&[
        "2026-13-02T10:00:00Z INFO EHLO (smtp.ehlo) localPort = 25, remoteIp = 7.7.7.7, remotePort = 1\n".into(),
        line(l.now - 60, "SMTP EHLO command", "smtp.ehlo", "localPort = 25, remoteIp = 8.8.8.8, remotePort = 1"),
    ]);
    l.pass().await;
    assert_eq!(l.rows().into_iter().map(|e| e.3).collect::<Vec<_>>(), vec!["8.8.8.8"]);
}

#[tokio::test]
async fn senders_are_capped_at_500() {
    let l = Log::new();
    let lines: Vec<String> = (0..510)
        .map(|i| {
            line(
                l.now - 60,
                "MAIL FROM",
                "smtp.mail-from",
                &format!("localPort = 25, remoteIp = 10.0.{}.{}, remotePort = 1, from = \"a@d{i}.org\"", i / 256, i % 256),
            )
        })
        .collect();
    l.append(&lines);
    l.pass().await;
    let senders = l.pos()["senders"].as_object().unwrap().clone();
    assert_eq!(senders.len(), 500);
    assert_eq!(senders.values().next(), Some(&json!("d10.org")), "the oldest are dropped");
    assert_eq!(l.pos()["lastInboundAt"], Value::Null);
}

#[tokio::test]
async fn reject_flood_alerts() {
    let l = Log::new();
    let lines: Vec<String> = (0..10)
        .map(|i| {
            line(
                l.now - 60 + i,
                "Relay not allowed",
                "smtp.relay-not-allowed",
                &format!("localPort = 25, remoteIp = 203.0.113.{i}, remotePort = 1, domain = \"spam.example\""),
            )
        })
        .collect();
    l.append(&lines);
    l.pass().await;
    assert_eq!(kinds(&l.t), vec!["mail_rejects"]);
}

#[tokio::test]
async fn activity_summary() {
    let l = Log::new();
    let n = l.now;
    let mut rows = vec![(n - 50, "accepted", "queue.message-queued", "198.51.100.7".to_owned(), "sender.org".to_owned(), "")];
    rows.extend(
        (0..3).map(|i| (n - 40 + i, "rejected", "smtp.relay-not-allowed", "203.0.113.9".to_owned(), "spam.example".to_owned(), "")),
    );
    rows.extend(
        (0..17).map(|i| {
            (n - 30 + i, "rejected", "smtp.mailbox-does-not-exist", format!("203.0.113.{}", 20 + i), "example.com".to_owned(), "")
        }),
    );
    rows.extend([
        (n - 20, "attempt", "smtp.ehlo", "198.51.100.7".to_owned(), "x".to_owned(), ""),
        (n - 10, "outbound_failed", "delivery.failed", String::new(), "gmail.com".to_owned(), "Connection refused"),
        (n - 9, "auth_ban", "security.authentication-ban", "192.0.2.66".to_owned(), String::new(), ""),
        (n - 8, "auth_failed", "auth.failed", "192.0.2.66".to_owned(), String::new(), ""),
        (n - 7, "delivered", "delivery.delivered", String::new(), "gmail.com".to_owned(), ""),
    ]);
    l.extend(rows);
    save_json(&l.t.state.config.paths.state, "mail_pos.json", &json!({"lastInboundAt": n - 50})).unwrap();
    std::fs::write(&l.path, "").unwrap();
    let out = mail_activity(&l.t.state).await.unwrap();
    let v = value(&out);
    let summary: Map<String, Value> = [
        "logFound",
        "lastInboundAt",
        "accepted24h",
        "rejected24h",
        "attempts24h",
        "delivered24h",
        "outboundFailed24h",
        "authBans24h",
        "authFailures24h",
    ]
    .iter()
    .map(|k| ((*k).to_owned(), v[*k].clone()))
    .collect();
    assert_eq!(
        Value::Object(summary),
        json!({"logFound": true, "lastInboundAt": n - 50, "accepted24h": 1, "rejected24h": 20, "attempts24h": 1, "delivered24h": 1,
               "outboundFailed24h": 1, "authBans24h": 1, "authFailures24h": 1})
    );
    assert_eq!(
        v["topRejections"][0],
        json!({"event": "smtp.relay-not-allowed", "domain": "spam.example", "ip": "203.0.113.9", "count": 3})
    );
    assert_eq!(out.top_rejections.len(), 8);
    assert_eq!(out.recent_rejections.len(), 15);
    assert_eq!(out.recent_rejections[0].at, n - 30 + 16, "newest first");
    assert_eq!(
        out.recent_failures.iter().map(|r| r.event.as_str()).collect::<Vec<_>>(),
        vec!["security.authentication-ban", "delivery.failed"]
    );
    assert_eq!(
        v["recentFailures"][1],
        json!({"at": n - 10, "event": "delivery.failed", "ip": "", "domain": "gmail.com", "detail": "Connection refused"})
    );
}

#[tokio::test]
async fn activity_nothing_yet() {
    let l = Log::new();
    let out = mail_activity(&l.t.state).await.unwrap();
    assert_eq!((out.log_found, out.last_inbound_at, out.accepted_24h), (false, None, 0));
    assert!(out.top_rejections.is_empty() && out.recent_failures.is_empty());
    assert_eq!(value(&out)["lastInboundAt"], Value::Null);
}

// ------------------------------------------------------------------ alerts

impl Log {
    fn attempts(&self, n: i64, ago: i64) {
        let now = self.now;
        self.extend((0..n).map(move |i| (now - ago - i, "attempt", "smtp.ehlo", format!("198.51.100.{i}"), "x.org".to_owned(), "")));
    }
}

#[tokio::test]
async fn silent_inbound() {
    let l = Log::new();
    l.attempts(3, 60);
    mail_alerts(&l.t.state).await.unwrap();
    assert_eq!(kinds(&l.t), vec!["mail_silent"]);
    let note = &published(&l.t)[0];
    assert!(note["message"].as_str().unwrap().contains("3 senders connected"));
    assert_eq!(note["titleFr"], json!("Aucun mail entrant accepté depuis 6 heures"));
    mail_alerts(&l.t.state).await.unwrap();
    assert_eq!(published(&l.t).len(), 1, "every 6 hours at most");
}

#[tokio::test]
async fn silent_needs_three_recent_attempts() {
    let l = Log::new();
    l.attempts(2, 60);
    l.attempts(5, 7 * 3600);
    mail_alerts(&l.t.state).await.unwrap();
    assert!(published(&l.t).is_empty());
}

#[tokio::test]
async fn recent_mail_means_not_silent() {
    let l = Log::new();
    l.attempts(5, 60);
    l.extend([(l.now - 3600, "accepted", "queue.message-queued", "1.2.3.4".to_owned(), "x.org".to_owned(), "")]);
    mail_alerts(&l.t.state).await.unwrap();
    assert!(published(&l.t).is_empty());
}

#[tokio::test]
async fn only_old_mail_is_silent() {
    let l = Log::new();
    l.extend([(l.now - 7 * 3600, "accepted", "queue.message-queued", "1.2.3.4".to_owned(), "x.org".to_owned(), "")]);
    l.attempts(4, 60);
    mail_alerts(&l.t.state).await.unwrap();
    assert_eq!(kinds(&l.t), vec!["mail_silent"]);
}

#[tokio::test]
async fn reject_flood_names_the_top_source() {
    let l = Log::new();
    let now = l.now;
    l.extend((0..7).map(move |i| (now - 100 - i, "rejected", "smtp.relay-not-allowed", "203.0.113.9".to_owned(), String::new(), "")));
    l.extend(
        (0..3).map(move |i| {
            (now - 50 - i, "rejected", "smtp.mailbox-does-not-exist", "198.51.100.1".to_owned(), "spam.example".to_owned(), "")
        }),
    );
    l.extend(
        (0..20).map(move |i| (now - 1000 - i, "rejected", "smtp.relay-not-allowed", "192.0.2.1".to_owned(), "old.example".to_owned(), "")),
    );
    mail_alerts(&l.t.state).await.unwrap();
    assert_eq!(kinds(&l.t), vec!["mail_rejects"]);
    let note = &published(&l.t)[0];
    assert_eq!(
        (&note["title"], &note["message"], &note["messageFr"], &note["titleFr"]),
        (
            &json!("10 inbound mails rejected in 15 min"),
            &json!("Mostly from 203.0.113.9"),
            &json!("Surtout depuis 203.0.113.9"),
            &json!("10 mails entrants rejetés en 15 min")
        )
    );
    mail_alerts(&l.t.state).await.unwrap();
    assert_eq!(published(&l.t).len(), 1);
}

#[tokio::test]
async fn few_rejects_are_normal() {
    let l = Log::new();
    let now = l.now;
    l.extend((0..9).map(move |i| (now - 10 - i, "rejected", "smtp.relay-not-allowed", "203.0.113.9".to_owned(), String::new(), "")));
    mail_alerts(&l.t.state).await.unwrap();
    assert!(published(&l.t).is_empty());
}
