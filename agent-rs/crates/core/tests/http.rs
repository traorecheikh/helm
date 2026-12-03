//! The HTTP shell through a real router: signatures, budgets, slots, body rules, error mapping, French, fallback.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use axum::routing::{get, post};
use base64::Engine;
use helm_core::auth::{B64, signing_message};
use helm_core::clients::Passthrough;
use helm_core::prelude::*;
use helm_core::testing::{TestApp, TestDevice, nonce};
use http::{Method, StatusCode};
use p256::ecdsa::Signature;
use p256::ecdsa::signature::Signer;

async fn whoami(device: Device, q: PyQuery) -> ApiResult<Reply<Value>> {
    let days = q.int_or("days", 7)?;
    Ok(Reply(json!({"id": device.id(), "ip": device.ip, "days": days})))
}

async fn owner_post(device: Device, JsonObject(data): JsonObject) -> ApiResult<Reply<Value>> {
    device.require_owner()?;
    Ok(Reply(json!({"ok": true, "got": data})))
}

async fn lenient(_device: Device, LenientJson(data): LenientJson) -> ApiResult<Reply<Value>> {
    Ok(Reply(json!({"keys": data.len()})))
}

async fn owner_get(OwnerDevice(_d): OwnerDevice) -> ApiResult<Reply<Value>> {
    Ok(Reply(json!({"ok": true})))
}

async fn boom(_d: Device) -> ApiResult<Reply<Value>> {
    panic!("handler bug");
}

async fn fail(_d: Device) -> ApiResult<Reply<Value>> {
    Err(ApiError::bad("Busy, try again"))
}

async fn internal(_d: Device) -> ApiResult<Reply<Value>> {
    Err(ApiError::internal("secret detail"))
}

async fn error_200(_d: Device) -> ApiResult<Reply<Value>> {
    Ok(Reply(json!({"error": "Busy, try again", "n": 1})))
}

async fn raw(_d: Device) -> Passthrough {
    Passthrough { status: StatusCode::BAD_GATEWAY, body: bytes::Bytes::from_static(br#"{"error": "Busy, try again"}"#) }
}

async fn revoked_text(_d: Device) -> ApiResult<Reply<Value>> {
    Err(ApiError::Unauthorized("revoked".into()))
}

async fn public() -> Reply<Value> {
    Reply(json!({"ok": true, "text": "é"}))
}

fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .route("/t/whoami", get(whoami))
        .route("/t/owner", post(owner_post).put(owner_post))
        .route("/t/lenient", post(lenient))
        .route("/t/ownerget", get(owner_get))
        .route("/t/boom", get(boom))
        .route("/t/fail", get(fail))
        .route("/t/internal", get(internal))
        .route("/t/error200", get(error_200))
        .route("/t/raw", get(raw))
        .route("/t/revoked", get(revoked_text))
        .route("/health", get(public))
}

fn app() -> TestApp {
    TestApp::new(routes())
}

/// Builds a request with explicit signature headers.
fn with_headers<'a>(t: &'a TestApp, method: Method, target: &str, headers: &[(&str, String)]) -> helm_core::testing::TestRequest<'a> {
    let mut r = t.request(method, target);
    for (k, v) in headers {
        r = r.header(k, v);
    }
    r
}

fn sig_headers(d: &TestDevice, method: &str, target: &str, body: &[u8], stamp: i64, nonce: &str) -> Vec<(&'static str, String)> {
    let s = stamp.to_string();
    let sig = d.sign(&signing_message(method, target, &s, nonce, body));
    vec![("X-Helm-Device", d.id.clone()), ("X-Helm-Time", s), ("X-Helm-Nonce", nonce.to_owned()), ("X-Helm-Signature", sig)]
}

// ---------------------------------------------------------------- signatures

#[tokio::test]
async fn valid_signature_reaches_the_handler_and_updates_the_device() {
    let t = app();
    let r = t.get(&t.owner, "/t/whoami?days=9").await;
    assert_eq!(r.status, 200, "{}", r.text());
    assert_eq!(r.json(), json!({"id": "owner", "ip": "127.0.0.1", "days": 9}));
    assert_eq!(r.header("cache-control"), Some("no-store"));
    assert_eq!(r.header("content-type"), Some("application/json"));
    let (seen, ip): (i64, String) = t
        .state
        .db
        .with(|c| c.query_row("SELECT last_seen_at, last_ip FROM devices WHERE id='owner'", [], |r| Ok((r.get(0)?, r.get(1)?))))
        .unwrap();
    assert_eq!(seen, t.state.unix());
    assert_eq!(ip, "127.0.0.1");
    let n: i64 = t.state.db.with(|c| c.query_row("SELECT count(*) FROM device_ips WHERE device_id='owner'", [], |r| r.get(0))).unwrap();
    assert_eq!(n, 1);
}

#[tokio::test]
async fn query_errors_use_python_int_message() {
    let t = app();
    let r = t.get(&t.owner, "/t/whoami?days=abc").await;
    assert_eq!(r.status, 400);
    assert_eq!(r.error(), "invalid literal for int() with base 10: 'abc'");
    assert_eq!(r.header("connection"), Some("close"));
}

#[tokio::test]
async fn missing_or_malformed_headers() {
    let t = app();
    let now = t.state.unix();
    let good = sig_headers(&t.owner, "GET", "/t/whoami", b"", now, &nonce());
    let cases: Vec<Vec<(&str, String)>> = vec![
        vec![],
        good.iter().filter(|(k, _)| *k != "X-Helm-Device").cloned().collect(),
        good.iter().map(|(k, v)| if *k == "X-Helm-Time" { (*k, format!("-{v}")) } else { (*k, v.clone()) }).collect(),
        good.iter().map(|(k, v)| if *k == "X-Helm-Nonce" { (*k, v.to_uppercase()) } else { (*k, v.clone()) }).collect(),
        good.iter().map(|(k, v)| if *k == "X-Helm-Nonce" { (*k, v[..31].to_owned()) } else { (*k, v.clone()) }).collect(),
        good.iter().filter(|(k, _)| *k != "X-Helm-Signature").cloned().collect(),
    ];
    for h in cases {
        let r = with_headers(&t, Method::GET, "/t/whoami", &h).send().await;
        assert_eq!((r.status, r.error()), (StatusCode::UNAUTHORIZED, "missing signature".to_owned()), "{h:?}");
    }
    let rows = t.audit_rows();
    assert_eq!(rows[0], ("-".into(), "auth_failed".into(), "missing signature".into(), "127.0.0.1".into()));
}

#[tokio::test]
async fn clock_skew() {
    let t = app();
    for off in [-61, 61] {
        let h = sig_headers(&t.owner, "GET", "/t/whoami", b"", t.state.unix() + off, &nonce());
        let r = with_headers(&t, Method::GET, "/t/whoami", &h).send().await;
        assert_eq!(r.error(), "clock skew, check the phone's time");
    }
    let h = sig_headers(&t.owner, "GET", "/t/whoami", b"", t.state.unix() - 59, &nonce());
    assert_eq!(with_headers(&t, Method::GET, "/t/whoami", &h).send().await.status, 200);
    let h = sig_headers(&t.owner, "GET", "/t/whoami", b"", 99_999_999_999_999_999, &nonce());
    let mut h2 = h.clone();
    h2[1].1 = "999999999999999999999999999999999999999".into();
    assert_eq!(with_headers(&t, Method::GET, "/t/whoami", &h2).send().await.error(), "clock skew, check the phone's time");
}

#[tokio::test]
async fn unknown_and_revoked_devices() {
    let t = app();
    let stranger = TestDevice::new("stranger", "x");
    let r = t.get(&stranger, "/t/whoami").await;
    assert_eq!((r.status.as_u16(), r.error()), (401, "unknown device".to_owned()));
    t.state.db.with(|c| c.execute("UPDATE devices SET revoked=1 WHERE id='member'", [])).unwrap();
    let r = t.request(Method::GET, "/t/whoami").signed(&t.member).french().send().await;
    assert_eq!((r.status.as_u16(), r.error()), (401, "revoked".to_owned()), "never translated");
    // Someone else using the revoked phone's id (another key) only learns that the signature is wrong.
    let mut impostor = TestDevice::new("impostor", "member");
    impostor.id = "member".into();
    let r = t.get(&impostor, "/t/whoami").await;
    assert_eq!((r.status.as_u16(), r.error()), (401, "bad signature".to_owned()));
}

#[tokio::test]
async fn bad_signatures() {
    let t = app();
    let now = t.state.unix();
    // Signed by another key.
    let other = TestDevice::new("other", "x");
    let mut h = sig_headers(&other, "GET", "/t/whoami", b"", now, &nonce());
    h[0].1 = "owner".into();
    assert_eq!(with_headers(&t, Method::GET, "/t/whoami", &h).send().await.error(), "bad signature");
    // Signed over another path, method or body.
    let h = sig_headers(&t.owner, "GET", "/t/whoami?days=1", b"", now, &nonce());
    assert_eq!(with_headers(&t, Method::GET, "/t/whoami?days=2", &h).send().await.error(), "bad signature");
    let h = sig_headers(&t.owner, "POST", "/t/owner", b"{}", now, &nonce());
    assert_eq!(with_headers(&t, Method::POST, "/t/owner", &h).body(b"{\"a\": 1}".to_vec()).send().await.error(), "bad signature");
    // Not base64, not DER.
    for bad in ["@@@", "AAAA", ""] {
        let mut h = sig_headers(&t.owner, "GET", "/t/whoami", b"", now, &nonce());
        h[3].1 = bad.into();
        let want = if bad.is_empty() { "missing signature" } else { "bad signature" };
        assert_eq!(with_headers(&t, Method::GET, "/t/whoami", &h).send().await.error(), want);
    }
}

#[tokio::test]
async fn raw_signatures_are_refused_and_high_s_is_accepted() {
    let t = app();
    let now = t.state.unix().to_string();
    let n = nonce();
    let msg = signing_message("GET", "/t/whoami", &now, &n, b"");
    let raw = t.owner.sign_raw(&msg);
    let h =
        vec![("X-Helm-Device", "owner".to_owned()), ("X-Helm-Time", now.clone()), ("X-Helm-Nonce", n.clone()), ("X-Helm-Signature", raw)];
    assert_eq!(with_headers(&t, Method::GET, "/t/whoami", &h).send().await.error(), "bad signature");

    let n = nonce();
    let msg = signing_message("GET", "/t/whoami", &now, &n, b"");
    let sig: Signature = t.owner.key.sign(&msg);
    let (r, s) = sig.split_scalars();
    let high = Signature::from_scalars(r, -s).unwrap();
    assert_ne!(high, sig);
    let h = vec![
        ("X-Helm-Device", "owner".to_owned()),
        ("X-Helm-Time", now),
        ("X-Helm-Nonce", n),
        ("X-Helm-Signature", B64.encode(high.to_der().as_bytes())),
    ];
    assert_eq!(with_headers(&t, Method::GET, "/t/whoami", &h).send().await.status, 200);
}

#[tokio::test]
async fn replayed_nonce_is_refused() {
    let t = app();
    let h = sig_headers(&t.owner, "GET", "/t/whoami", b"", t.state.unix(), &nonce());
    assert_eq!(with_headers(&t, Method::GET, "/t/whoami", &h).send().await.status, 200);
    let r = with_headers(&t, Method::GET, "/t/whoami", &h).send().await;
    assert_eq!((r.status.as_u16(), r.error()), (401, "replayed request".to_owned()));
}

#[tokio::test]
async fn failed_signatures_are_audited_at_most_20_a_minute() {
    let t = app();
    for _ in 0..25 {
        assert_eq!(t.request(Method::GET, "/t/whoami").send().await.status, 401);
    }
    assert_eq!(t.audit_rows().len(), 20);
}

#[tokio::test]
async fn new_public_address_runs_the_firewall_hook() {
    let t = app();
    let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let h2 = hits.clone();
    let _ = t.state.hooks.firewall_refresh.set(std::sync::Arc::new(move |_s| {
        h2.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Box::pin(async {})
    }));
    t.state.net.set_proxy_ips(["172.18.0.5".to_owned()]);
    let r = t.request(Method::GET, "/t/whoami").signed(&t.owner).from("172.18.0.5").header("X-Real-Ip", "81.2.69.160").send().await;
    assert_eq!(r.json()["ip"], "81.2.69.160");
    let r = t.request(Method::GET, "/t/whoami").signed(&t.owner).from("172.18.0.5").header("X-Real-Ip", "81.2.69.160").send().await;
    assert_eq!(r.status, 200);
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1, "only a new address");
}

// ---------------------------------------------------------------- client ip

#[tokio::test]
async fn forwarded_headers_count_only_from_loopback_or_the_proxy() {
    let t = app();
    let r = t.request(Method::GET, "/t/whoami").signed(&t.owner).from("81.2.69.1").header("X-Real-Ip", "1.1.1.1").send().await;
    assert_eq!(r.json()["ip"], "81.2.69.1", "a stranger cannot pick its address");
    let r = t
        .request(Method::GET, "/t/whoami")
        .signed(&t.owner)
        .header("X-Real-Ip", "81.2.69.7")
        .header("Cf-Connecting-Ip", "9.9.9.9")
        .send()
        .await;
    assert_eq!(r.json()["ip"], "81.2.69.7", "Cf-Connecting-Ip only from a Cloudflare edge");
    let r = t
        .request(Method::GET, "/t/whoami")
        .signed(&t.owner)
        .header("X-Real-Ip", "173.245.48.9")
        .header("Cf-Connecting-Ip", "9.9.9.9")
        .send()
        .await;
    assert_eq!(r.json()["ip"], "9.9.9.9");
    let r = t.request(Method::GET, "/t/whoami").signed(&t.owner).header("X-Real-Ip", "garbage").send().await;
    assert_eq!(r.json()["ip"], "127.0.0.1");
    let r = t.request(Method::GET, "/t/whoami").signed(&t.owner).from("::ffff:81.2.69.3").send().await;
    assert_eq!(r.json()["ip"], "81.2.69.3", "mapped addresses are unmapped");
}

// ---------------------------------------------------------------- budgets and slots

#[tokio::test]
async fn address_and_device_budgets() {
    let t = app();
    t.state.rate.drain("ip:127.0.0.1");
    let r = t.get(&t.owner, "/t/whoami").await;
    assert_eq!((r.status.as_u16(), r.error()), (429, "Too many requests, slow down".to_owned()));
    let r = t.request(Method::GET, "/health").french().send().await;
    assert_eq!(r.error(), "Trop de requêtes, ralentissez");
    t.state.rate.clear();
    t.state.rate.drain("dev:owner");
    assert_eq!(t.get(&t.owner, "/t/whoami").await.status, 429);
    assert_eq!(t.get(&t.member, "/t/whoami").await.status, 200);
}

#[tokio::test]
async fn busy_agent_answers_503_without_a_body() {
    let t = app();
    let all = t.state.slots.clone().acquire_many_owned(helm_core::state::MAX_SLOTS as u32).await.unwrap();
    let r = t.request(Method::GET, "/health").send().await;
    assert_eq!(r.status, 503);
    assert!(r.body.is_empty());
    assert_eq!(r.header("connection"), Some("close"));
    drop(all);
    assert_eq!(t.request(Method::GET, "/health").send().await.status, 200);
    assert_eq!(t.state.slots.available_permits(), helm_core::state::MAX_SLOTS, "slots come back after the body");
}

// ---------------------------------------------------------------- bodies and methods

#[tokio::test]
async fn body_rules() {
    let t = app();
    let r = t.request(Method::POST, "/t/owner").header("Transfer-Encoding", "chunked").body(b"{}".to_vec()).send().await;
    assert_eq!((r.status.as_u16(), r.error()), (400, "Chunked bodies are not accepted".to_owned()));
    let r = t.request(Method::POST, "/t/owner").header("Content-Length", "300000").send().await;
    assert_eq!(r.error(), "Body too large");
    let mut req = t.request(Method::POST, "/t/owner").body(b"{}".to_vec()).build();
    req.headers_mut().insert("content-length", "x1".parse().unwrap());
    assert_eq!(t.send(req).await.error(), "Bad Content-Length");
    let mut req = t.request(Method::POST, "/t/owner").body(b"{}".to_vec()).build();
    req.headers_mut().insert("content-length", "10".parse().unwrap());
    assert_eq!(t.send(req).await.error(), "The request body was cut short");
}

#[tokio::test]
async fn unsupported_methods() {
    let t = app();
    for m in [Method::DELETE, Method::HEAD, Method::PATCH, Method::OPTIONS] {
        let r = t.request(m.clone(), "/health").send().await;
        assert_eq!(r.status, 501, "{m}");
    }
    let r = t.request(Method::DELETE, "/t/whoami").send().await;
    assert_eq!(r.error(), "Unsupported method ('DELETE')");
}

#[tokio::test]
async fn json_body_order_401_then_400_then_403() {
    let t = app();
    assert_eq!(t.request(Method::POST, "/t/owner").body(b"{bad".to_vec()).send().await.status, 401);
    let r = t.request(Method::POST, "/t/owner").signed(&t.member).body(b"{bad".to_vec()).send().await;
    assert_eq!(r.status, 400);
    let r = t.request(Method::POST, "/t/owner").signed(&t.member).body(b"[1]".to_vec()).send().await;
    assert_eq!((r.status.as_u16(), r.error()), (400, "Send a JSON object".to_owned()));
    let r = t.post(&t.member, "/t/owner", &json!({"a": 1})).await;
    assert_eq!((r.status.as_u16(), r.error()), (403, "Only the owner phone can do this".to_owned()));
    let r = t.post(&t.owner, "/t/owner", &json!({"a": 1})).await;
    assert_eq!(r.json(), json!({"ok": true, "got": {"a": 1}}));
    let r = t.request(Method::POST, "/t/owner").signed(&t.owner).send().await;
    assert_eq!(r.json()["got"], json!({}), "an empty body is {{}}");
    let r = t.request(Method::POST, "/t/lenient").signed(&t.owner).body(b"[1, 2]".to_vec()).send().await;
    assert_eq!(r.json(), json!({"keys": 0}), "extra_routes: not an object counts as {{}}");
    assert_eq!(t.get(&t.member, "/t/ownerget").await.status, 403);
    assert_eq!(t.get(&t.owner, "/t/ownerget").await.status, 200);
}

// ---------------------------------------------------------------- errors, French, fallback

#[tokio::test]
async fn errors_map_to_python_codes_and_bytes() {
    let t = app();
    let r = t.get(&t.owner, "/t/fail").await;
    assert_eq!(r.status, 400);
    assert_eq!(r.text(), r#"{"error": "Busy, try again"}"#);
    let r = t.request(Method::GET, "/t/fail").signed(&t.owner).french().send().await;
    assert_eq!(r.error(), "Occupé, réessayez");
    assert_eq!(r.text(), r#"{"error": "Occup\u00e9, r\u00e9essayez"}"#, "ensure_ascii like Python");
    let r = t.get(&t.owner, "/t/internal").await;
    assert_eq!((r.status.as_u16(), r.error()), (500, "The agent hit an internal error, it was logged".to_owned()));
    let r = t.get(&t.owner, "/t/boom").await;
    assert_eq!((r.status.as_u16(), r.error()), (500, "The agent hit an internal error, it was logged".to_owned()));
    assert_eq!(t.state.slots.available_permits(), helm_core::state::MAX_SLOTS, "a panic frees its slot");
    let r = t.request(Method::GET, "/t/error200").signed(&t.owner).french().send().await;
    assert_eq!(r.json(), json!({"error": "Occupé, réessayez", "n": 1}));
    let r = t.request(Method::GET, "/t/raw").signed(&t.owner).french().send().await;
    assert_eq!((r.status.as_u16(), r.error()), (502, "Busy, try again".to_owned()), "passthrough is never translated");
    let r = t.request(Method::GET, "/t/revoked").signed(&t.owner).french().send().await;
    assert_eq!(r.error(), "revoked");
    let r = t.request(Method::GET, "/health").send().await;
    assert_eq!(r.text(), r#"{"ok": true, "text": "\u00e9"}"#);
}

#[tokio::test]
async fn unknown_routes_after_authentication() {
    let t = app();
    assert_eq!(t.request(Method::GET, "/nope").send().await.status, 401, "verify first");
    let r = t.get(&t.member, "/nope").await;
    assert_eq!((r.status.as_u16(), r.error()), (404, "Not found".to_owned()));
    for path in ["/devices/x", "/audit2", "/shield/zzz", "/geo/x", "/security/x", "/logins/x", "/db/x/y/z"] {
        let r = t.get(&t.owner, path).await;
        assert_eq!((r.status.as_u16(), r.error()), (403, "Only the owner phone can do this".to_owned()), "{path}");
    }
    let r = t.request(Method::POST, "/nope").signed(&t.owner).body(b"[1]".to_vec()).send().await;
    assert_eq!((r.status.as_u16(), r.error()), (400, "Send a JSON object".to_owned()));
    let r = t.request(Method::PUT, "/nope").signed(&t.owner).body(b"[1]".to_vec()).send().await;
    assert_eq!(r.status, 404, "PUT accepts any JSON");
    let r = t.request(Method::PUT, "/nope").signed(&t.owner).body(b"nope".to_vec()).send().await;
    assert_eq!(r.status, 400);
    // A known path with another method: same fallback.
    let r = t.request(Method::POST, "/health").send().await;
    assert_eq!(r.status, 401);
    let r = t.post(&t.owner, "/t/whoami", &json!({})).await;
    assert_eq!(r.status, 404);
}

// ---------------------------------------------------------------- database compatibility

fn copy_fixture(name: &str) -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    std::fs::create_dir_all(&state).unwrap();
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(name);
    std::fs::copy(src, state.join("helm.db")).unwrap();
    (dir, state)
}

#[test]
fn opens_a_database_made_by_the_python_agent() {
    let (_d, state) = copy_fixture("python-init-db.sqlite3");
    let db = helm_core::db::Db::open(&state).unwrap();
    let (name, role): (String, String) =
        db.with(|c| c.query_row("SELECT name, role FROM devices WHERE id='abc'", [], |r| Ok((r.get(0)?, r.get(1)?)))).unwrap();
    assert_eq!((name.as_str(), role.as_str()), ("Pixel", "owner"));
    let rows = db.with(|c| helm_core::db::query_json(c, "SELECT * FROM audit", [])).unwrap();
    assert_eq!(rows[0]["detail"], "fingerprint X");
    // The schema the Rust agent creates is the same as the Python one.
    let fresh = tempfile::tempdir().unwrap();
    let rust = helm_core::db::Db::open(fresh.path()).unwrap();
    let schema = |db: &helm_core::db::Db| -> Vec<(String, String)> {
        db.with(|c| {
            let mut s = c.prepare("SELECT name, sql FROM sqlite_master WHERE sql IS NOT NULL ORDER BY name")?;
            let rows = s.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
            rows.collect()
        })
        .unwrap()
    };
    assert_eq!(schema(&db), schema(&rust));
}

#[test]
fn migrates_services_without_checked_at() {
    let (_d, state) = copy_fixture("python-old-services.sqlite3");
    let db = helm_core::db::Db::open(&state).unwrap();
    let cols: Vec<String> = db
        .with(|c| {
            let mut s = c.prepare("PRAGMA table_info(services)")?;
            let rows = s.query_map([], |r| r.get::<_, String>(1))?;
            rows.collect()
        })
        .unwrap();
    assert!(cols.contains(&"checked_at".to_owned()));
    let state_name: String = db.with(|c| c.query_row("SELECT state FROM services WHERE name='web'", [], |r| r.get(0))).unwrap();
    assert_eq!(state_name, "up");
}
