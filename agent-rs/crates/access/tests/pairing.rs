//! Pairing: claiming an empty server with the code, asking the owner for access, approving, removing and coming
//! back (Python `test_pairing.py` ClaimTest, RequestTest, HousekeepingTest; `test_edges.py` ClaimRaceTest).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use common::*;
use helm_access::pairing::{CODE_ALPHABET, CODE_LOCKOUT, CODE_TTL, GLOBAL_CODE_FAILURES, MAX_CODE_FAILURES, PairState, REQUEST_TTL};
use helm_core::testing::TestApp;
use http::Method;
use serde_json::json;
use std::os::unix::fs::PermissionsExt;
use std::time::{Duration, SystemTime};

fn code_file(t: &TestApp) -> std::path::PathBuf {
    t.state.config.paths.code_file.clone()
}

fn age_code_file(t: &TestApp, seconds: f64) {
    let past = SystemTime::now() - Duration::from_secs_f64(seconds);
    std::fs::File::options().write(true).open(code_file(t)).unwrap().set_modified(past).unwrap();
}

async fn claimed(t: &TestApp) -> bool {
    helm_access::is_claimed(&t.state).await.unwrap()
}

// ------------------------------------------------------------------ claim

#[tokio::test]
async fn claim_makes_the_first_owner_and_burns_the_code() {
    let t = fresh();
    let key = phone("k1");
    let r = claim(&t, None, &key, "45.1.1.1", "  ").await;
    assert_eq!(r.status, 200, "{}", r.text());
    assert_eq!(r.json()["role"], "owner");
    let id = r.json()["deviceId"].as_str().unwrap().to_owned();
    assert_eq!(id.len(), 24);
    assert!(id.chars().all(|c| c.is_ascii_hexdigit()));
    assert!(!code_file(&t).exists());
    assert!(claimed(&t).await);
    let owner = as_id(&key, &id);
    let r = t.get(&owner, "/devices").await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json()["devices"][0]["name"], "Phone", "a blank name gets a default");
    assert_eq!(r.json()["devices"][0]["role"], "owner");
    t.state.rate.clear();
    let r = claim(&t, None, &phone("k2"), "45.1.1.1", "x").await;
    assert_eq!(
        (r.status.as_u16(), r.error()),
        (409, "This server already has an owner. Ask them to approve this phone.".into()),
        "only one owner by code"
    );
    let fr = t.request(Method::POST, "/pair/claim").json(&json!({})).french().send().await;
    assert_eq!(fr.error(), "Ce serveur a déjà un propriétaire. Demandez-lui d’approuver ce téléphone.");
    let rows = t.audit_rows();
    assert_eq!(rows.last().map(|r| (r.0.as_str(), r.1.as_str(), r.3.as_str())), Some(("Phone", "claimed", "45.1.1.1")));
    assert!(rows.last().unwrap().2.starts_with("fingerprint "));
}

#[tokio::test]
async fn code_is_case_and_space_tolerant() {
    let t = fresh();
    let c = format!("  {} ", code(&t).to_lowercase());
    assert_eq!(claim(&t, Some(&c), &phone("k"), "45.1.1.1", "Pixel").await.status, 200);
}

#[tokio::test]
async fn wrong_codes_lock_out_that_address_only() {
    let t = fresh();
    for i in 1..=MAX_CODE_FAILURES {
        let r = claim(&t, Some("WRONG"), &phone("k"), "45.6.6.6", "x").await;
        assert_eq!((r.status.as_u16(), r.error()), (401, "Wrong pairing code".into()));
        assert_eq!(t.audit_rows()[0].1, "claim_failed");
        assert_eq!(t.audit_rows()[0].2, format!("attempt {i}"));
        t.state.rate.clear();
    }
    let r = claim(&t, None, &phone("k"), "45.6.6.6", "x").await;
    assert_eq!(r.status, 429, "even the right code waits after five wrong ones");
    assert_eq!(r.error(), "Too many wrong codes from this address, wait 15 minutes");
    assert!(!claimed(&t).await);
    let r = claim(&t, None, &phone("k"), "45.7.7.7", "x").await;
    assert_eq!(r.status, 200, "the owner on another address is not locked out by an attacker");
    assert!(t.state.module::<PairState>().failing_addresses().is_empty(), "a claim forgets every streak");
}

#[tokio::test]
async fn lockout_ends() {
    let t = fresh();
    let pair = t.state.module::<PairState>();
    pair.set_failures("45.6.6.6", MAX_CODE_FAILURES, t.state.now() - CODE_LOCKOUT - 1.0);
    assert!(!pair.claim_locked("45.6.6.6", t.state.now()));
    let r = claim(&t, Some("WRONG"), &phone("k"), "45.6.6.6", "x").await;
    assert_eq!(r.status, 401);
    assert_eq!(pair.failures_of("45.6.6.6").unwrap().0, 1, "an old streak starts over");
    helm_access::code_pass(t.state.clone()).await.unwrap();
}

#[tokio::test]
async fn code_pass_forgets_expired_lockouts() {
    let t = fresh();
    let pair = t.state.module::<PairState>();
    let now = t.state.now();
    pair.set_failures("45.1.1.1", 5, now - CODE_LOCKOUT - 1.0);
    pair.set_failures("45.1.1.2", 5, now);
    helm_access::code_pass(t.state.clone()).await.unwrap();
    assert_eq!(pair.failing_addresses(), ["45.1.1.2"]);
}

#[tokio::test]
async fn code_changes_after_many_wrong_codes_from_everywhere() {
    let t = fresh();
    let first = code(&t);
    for i in 0..GLOBAL_CODE_FAILURES {
        let r = claim(&t, Some("WRONG"), &phone("k"), &format!("45.8.{}.{}", i / 200, i % 200), "x").await;
        assert_eq!(r.status, 401);
        t.state.rate.clear();
    }
    assert_ne!(code(&t), first);
    assert!(actions(&t).contains(&"code_rotated".to_owned()));
    let rotated = t.audit_rows().into_iter().find(|r| r.1 == "code_rotated").unwrap();
    assert_eq!(rotated.2, "too many wrong codes");
    assert_eq!(t.state.module::<PairState>().global_failures(), 0, "a new code starts a new count");
    assert_eq!(claim(&t, Some(&first), &phone("k"), "45.9.0.1", "x").await.status, 401, "the old code is dead");
}

#[tokio::test]
async fn expired_code_is_replaced_on_disk_before_anyone_reads_it() {
    let t = fresh();
    let old = code(&t);
    age_code_file(&t, CODE_TTL + 5.0);
    helm_access::code_pass(t.state.clone()).await.unwrap();
    let fresh_code = std::fs::read_to_string(code_file(&t)).unwrap().trim().to_owned();
    assert_ne!(fresh_code, old);
    assert_eq!(fresh_code.len(), 10);
    assert_eq!(std::fs::metadata(code_file(&t)).unwrap().permissions().mode() & 0o777, 0o600);
    assert!(std::fs::read_to_string(code_file(&t)).unwrap().ends_with('\n'));
    assert_eq!(claim(&t, Some(&fresh_code), &phone("k"), "45.1.1.1", "x").await.status, 200, "what `cat pair-code` shows works");
}

#[tokio::test]
async fn a_young_code_is_kept() {
    let t = fresh();
    let c = code(&t);
    age_code_file(&t, CODE_TTL - 60.0);
    helm_access::code_pass(t.state.clone()).await.unwrap();
    assert_eq!(code(&t), c);
}

#[tokio::test]
async fn code_file_goes_away_once_claimed() {
    let t = fresh();
    claim_owner(&t).await;
    helm_access::pairing::rotate_code(&t.state).unwrap();
    helm_access::code_pass(t.state.clone()).await.unwrap();
    assert!(!code_file(&t).exists());
    helm_access::code_pass(t.state.clone()).await.unwrap();
}

#[tokio::test]
async fn missing_code_file_is_created() {
    let t = fresh();
    assert!(!code_file(&t).exists());
    let c = code(&t);
    assert_eq!(c.len(), 10);
    assert!(c.chars().all(|ch| CODE_ALPHABET.contains(ch)));
    assert_eq!(code(&t), c, "read back, not rotated again");
}

#[tokio::test]
async fn an_empty_or_broken_code_file_never_matches_an_empty_code() {
    // Python read whatever the file held: an empty file made the empty code claim the server.
    let t = fresh();
    code(&t);
    std::fs::write(code_file(&t), "\n").unwrap();
    let r = claim(&t, Some(""), &phone("k"), "45.1.1.1", "x").await;
    assert_eq!(r.status, 401);
    let c = code(&t);
    assert_eq!(c.len(), 10, "the broken file was replaced");
    std::fs::write(code_file(&t), "lowercase!\n").unwrap();
    assert_ne!(code(&t), "lowercase!");
}

#[tokio::test]
async fn bad_keys_and_bodies() {
    let t = fresh();
    let c = code(&t);
    let ed25519 = "MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=";
    let cases = [
        (json!({"code": c, "publicKey": "not base64!"}), "Only base64 data is allowed"),
        (json!({"code": c, "publicKey": STANDARD.encode(b"junk")}), ""),
        (json!({"code": c, "publicKey": ed25519}), "Only P-256 device keys are accepted"),
        (json!({"code": c}), ""),
        (json!({"code": c, "publicKey": 5}), ""),
        (json!([1, 2]), "Send a JSON object"),
        (json!("x"), "Send a JSON object"),
    ];
    for (body, msg) in cases {
        t.state.rate.clear();
        let r = public(&t, Method::POST, "/pair/claim", Some(&body), "45.1.1.1").await;
        assert_eq!(r.status, 400, "{body}");
        if !msg.is_empty() {
            assert_eq!(r.error(), msg, "{body}");
        }
    }
    t.state.rate.clear();
    let r = t.request(Method::POST, "/pair/claim").body("{nope").header("X-Real-Ip", "45.1.1.1").send().await;
    assert_eq!(r.status, 400);
    assert!(!claimed(&t).await);
    assert_eq!(code(&t), c, "a right code with a bad key is not burned");
    let fr = t
        .request(Method::POST, "/pair/claim")
        .json(&json!({"code": c, "publicKey": ed25519}))
        .header("X-Real-Ip", "45.1.1.2")
        .french()
        .send()
        .await;
    assert_eq!(fr.error(), "Seules les clés d’appareil P-256 sont acceptées");
}

#[tokio::test]
async fn bad_json_is_refused_even_when_claimed() {
    let t = fresh();
    claim_owner(&t).await;
    let r = public(&t, Method::POST, "/pair/claim", Some(&json!([1])), "45.1.1.1").await;
    assert_eq!((r.status.as_u16(), r.error()), (400, "Send a JSON object".into()), "the body is read before the owner check");
}

#[tokio::test]
async fn revoked_owner_key_can_claim_again() {
    let t = fresh();
    let key = phone("k");
    assert_eq!(claim(&t, None, &key, "45.1.1.1", "x").await.status, 200);
    sql(&t, "UPDATE devices SET revoked=1");
    helm_access::pairing::rotate_code(&t.state).unwrap();
    t.state.rate.clear();
    let r = claim(&t, None, &key, "45.1.1.1", "x").await;
    assert_eq!(r.status, 200, "{}", r.text());
    let again = as_id(&key, r.json()["deviceId"].as_str().unwrap());
    assert_eq!(t.get(&again, "/devices").await.status, 200);
    let n: i64 = t.state.db.with(|con| con.query_row("SELECT count(*) FROM devices", [], |r| r.get(0))).unwrap();
    assert_eq!(n, 1, "the revoked row with the same key was replaced");
}

#[tokio::test]
async fn claim_rate_limit() {
    let t = fresh();
    let mut statuses = Vec::new();
    for _ in 0..8 {
        statuses.push(claim(&t, Some("WRONG"), &phone("k"), "45.9.9.9", "x").await.status.as_u16());
    }
    assert!(statuses.contains(&429));
    let r = claim(&t, Some("WRONG"), &phone("k"), "45.9.9.9", "x").await;
    assert_eq!(r.error(), "Too many pairing attempts, wait a minute");
}

#[tokio::test]
async fn posts_from_every_address_share_a_budget() {
    let t = fresh();
    let mut statuses = Vec::new();
    for i in 0..5 {
        statuses.push(claim(&t, Some("WRONG"), &phone("k"), &format!("45.9.9.{i}"), "x").await.status.as_u16());
    }
    assert_eq!(statuses, [401, 401, 401, 429, 429], "pair:all allows 3 POSTs a minute");
}

#[tokio::test]
async fn claim_when_the_code_file_is_already_gone() {
    // Python ClaimRaceTest: the file vanishing under the claim is not an error.
    let t = fresh();
    let c = code(&t);
    helm_access::pairing::remove_code_file(&t.state).unwrap();
    helm_access::pairing::remove_code_file(&t.state).unwrap();
    std::fs::write(code_file(&t), format!("{c}\n")).unwrap();
    let r = claim(&t, Some(&c), &phone("k"), "45.1.1.1", "x").await;
    assert_eq!((r.status.as_u16(), r.json()["role"].clone()), (200, json!("owner")));
}

#[tokio::test]
async fn racing_claims_make_one_owner() {
    let t = fresh();
    let c = code(&t);
    let (a, b) = (phone("a"), phone("b"));
    let (ra, rb) = tokio::join!(claim(&t, Some(&c), &a, "45.1.1.1", "a"), claim(&t, Some(&c), &b, "45.1.1.2", "b"));
    let mut got = [ra.status.as_u16(), rb.status.as_u16()];
    got.sort_unstable();
    assert_eq!(got, [200, 409]);
    let owners: i64 = t.state.db.with(|con| con.query_row("SELECT count(*) FROM devices WHERE role='owner'", [], |r| r.get(0))).unwrap();
    assert_eq!(owners, 1);
}

// ------------------------------------------------------------------ requests

async fn decide(t: &TestApp, owner: &helm_core::testing::TestDevice, action: &str, request_id: &str) -> helm_core::testing::TestResponse {
    t.post(owner, &format!("/devices/{action}"), &json!({"requestId": request_id})).await
}

#[tokio::test]
async fn request_approve_and_use() {
    let t = fresh();
    let owner = claim_owner(&t).await;
    let mut owners = t.state.events.subscribe(true).unwrap();
    let mut members = t.state.events.subscribe(false).unwrap();
    let key = phone("work");
    let r = ask(&t, &key, "45.2.2.2", "Work phone").await;
    assert_eq!(r.status, 200, "{}", r.text());
    let fp = r.json()["fingerprint"].as_str().unwrap().to_owned();
    let rid = r.json()["requestId"].as_str().unwrap().to_owned();
    assert_eq!(rid.len(), 32);
    assert!(regex::Regex::new(r"^[0-9A-F]{5}-[0-9A-F]{5}$").unwrap().is_match(&fp));
    let events = drain(&mut owners);
    assert_eq!(events.len(), 1);
    let e = &events[0];
    assert_eq!((e["type"].as_str(), e["kind"].as_str()), (Some("system"), Some("pair_request")));
    assert_eq!(e["title"], "Work phone asks for root access");
    assert_eq!(e["message"], format!("Code {fp} · from 45.2.2.2. Approve only if this is your phone."));
    assert_eq!(e["titleFr"], "Work phone demande un accès root");
    assert_eq!(e["messageFr"], format!("Code {fp} · depuis 45.2.2.2. N’approuvez que si c’est votre téléphone."));
    let keys: Vec<&String> = e.keys().collect();
    assert_eq!(keys, ["type", "id", "at", "titleFr", "messageFr", "kind", "title", "message"]);
    assert!(drain(&mut members).is_empty(), "only owners hear of it");
    assert!(t.state.events.history().is_empty(), "owners-only events stay out of the history");
    assert_eq!(t.audit_rows()[0], ("Work phone".into(), "pair_requested".into(), format!("fingerprint {fp}"), "45.2.2.2".into()));

    let s = status(&t, &rid).await;
    assert_eq!((s.status.as_u16(), s.text()), (200, r#"{"status": "pending"}"#.into()));
    let d = decide(&t, &owner, "approve", &rid).await;
    assert_eq!((d.status.as_u16(), d.json()), (200, json!({"ok": true})));
    assert_eq!(t.audit_rows()[0].1, "device_approved");
    assert_eq!(t.audit_rows()[0].2, format!("Work phone {fp}"));
    let s = status(&t, &rid).await.json();
    assert_eq!(s["status"], "approved");
    let member = as_id(&key, s["deviceId"].as_str().unwrap());
    assert_eq!(t.get(&member, "/capabilities").await.status, 200);
    let r = t.get(&member, "/devices").await;
    assert_eq!((r.status.as_u16(), r.error()), (403, "Only the owner phone can do this".into()), "a new phone is a member");
    let list = t.get(&owner, "/devices").await.json();
    let row = list["devices"].as_array().unwrap().iter().find(|d| d["deviceId"] == member.id.as_str()).unwrap().clone();
    assert_eq!((row["role"].clone(), row["name"].clone()), (json!("member"), json!("Work phone")));
}

#[tokio::test]
async fn deny() {
    let t = fresh();
    let owner = claim_owner(&t).await;
    let rid = ask(&t, &phone("w"), "45.2.2.2", "W").await.json()["requestId"].as_str().unwrap().to_owned();
    assert_eq!(decide(&t, &owner, "deny", &rid).await.status, 200);
    assert_eq!(status(&t, &rid).await.json(), json!({"status": "denied"}));
    let r = decide(&t, &owner, "approve", &rid).await;
    assert_eq!(
        (r.status.as_u16(), r.error()),
        (404, "That request expired or was already handled".into()),
        "a denied request stays denied"
    );
    assert_eq!(t.audit_rows()[0].1, "device_denied");
}

#[tokio::test]
async fn old_requests_expire_everywhere() {
    let t = fresh();
    let owner = claim_owner(&t).await;
    let rid = ask(&t, &phone("w"), "45.2.2.2", "W").await.json()["requestId"].as_str().unwrap().to_owned();
    sql(&t, &format!("UPDATE pair_requests SET requested_at={}", t.state.unix() - REQUEST_TTL - 1));
    assert_eq!(status(&t, &rid).await.json(), json!({"status": "expired"}), "a phone waiting on an old request is told");
    assert_eq!(decide(&t, &owner, "approve", &rid).await.status, 404, "an old request can no longer be approved");
    assert!(t.get(&owner, "/devices").await.json()["pending"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn at_most_three_waiting_and_no_duplicates() {
    let t = fresh();
    claim_owner(&t).await;
    let key = phone("dup");
    assert_eq!(ask(&t, &key, "45.2.2.1", "a").await.status, 200);
    t.state.rate.clear();
    let r = ask(&t, &key, "45.2.2.1", "a").await;
    assert_eq!((r.status.as_u16(), r.error()), (409, "This phone is already waiting for approval".into()), "the same phone asking twice");
    for i in 0..2 {
        t.state.rate.clear();
        assert_eq!(ask(&t, &phone(&format!("p{i}")), &format!("45.2.3.{i}"), "p").await.status, 200);
    }
    t.state.rate.clear();
    let r = ask(&t, &phone("p9"), "45.2.4.4", "p").await;
    assert_eq!((r.status.as_u16(), r.error()), (429, "Too many phones waiting for approval".into()));
}

#[tokio::test]
async fn paired_phone_cannot_ask_again_but_a_removed_one_can() {
    let t = fresh();
    let owner = claim_owner(&t).await;
    let key = phone("back");
    let rid = ask(&t, &key, "45.2.2.2", "b").await.json()["requestId"].as_str().unwrap().to_owned();
    decide(&t, &owner, "approve", &rid).await;
    t.state.rate.clear();
    let r = ask(&t, &key, "45.2.2.2", "b").await;
    assert_eq!((r.status.as_u16(), r.error()), (409, "This phone is already paired".into()));
    let device_id = status(&t, &rid).await.json()["deviceId"].as_str().unwrap().to_owned();
    assert_eq!(t.post(&owner, "/devices/revoke", &json!({"deviceId": device_id})).await.status, 200);
    let gone = t.get(&as_id(&key, &device_id), "/capabilities").await;
    assert_eq!((gone.status.as_u16(), gone.error()), (401, "revoked".into()));
    t.state.rate.clear();
    let r = ask(&t, &key, "45.2.2.2", "b").await;
    assert_eq!(r.status, 200, "a removed phone asks again with the same key");
    let rid = r.json()["requestId"].as_str().unwrap().to_owned();
    let d = decide(&t, &owner, "approve", &rid).await;
    assert_eq!(d.status, 200, "{}", d.text());
    let new_id = status(&t, &rid).await.json()["deviceId"].as_str().unwrap().to_owned();
    assert_ne!(new_id, device_id);
    assert_eq!(t.get(&as_id(&key, &new_id), "/capabilities").await.status, 200);
}

#[tokio::test]
async fn owner_cannot_remove_itself() {
    let t = fresh();
    let owner = claim_owner(&t).await;
    let r = t.post(&owner, "/devices/revoke", &json!({"deviceId": owner.id})).await;
    assert_eq!((r.status.as_u16(), r.error()), (400, "You cannot revoke this phone from itself".into()));
    assert!(claimed(&t).await);
}

#[tokio::test]
async fn request_before_any_owner() {
    let t = fresh();
    let r = ask(&t, &phone("x"), "45.2.2.2", "x").await;
    assert_eq!((r.status.as_u16(), r.error()), (409, "No owner yet. Use the pairing code from the server.".into()));
    t.state.rate.clear();
    let r = public(&t, Method::POST, "/pair/request", Some(&json!([1])), "45.2.2.2").await;
    assert_eq!(r.status, 409, "the owner check comes before the body");
}

#[tokio::test]
async fn request_bodies_and_keys() {
    let t = fresh();
    claim_owner(&t).await;
    let r = public(&t, Method::POST, "/pair/request", Some(&json!("x")), "45.2.2.2").await;
    assert_eq!((r.status.as_u16(), r.error()), (400, "Send a JSON object".into()));
    t.state.rate.clear();
    let r = public(&t, Method::POST, "/pair/request", Some(&json!({"publicKey": "abc"})), "45.2.2.2").await;
    assert_eq!((r.status.as_u16(), r.error()), (400, "Incorrect padding".into()));
    t.state.rate.clear();
    let r = public(&t, Method::POST, "/pair/request", None, "45.2.2.2").await;
    assert_eq!(r.status, 400, "an empty body is {{}}: no key");
    let n: i64 = t.state.db.with(|con| con.query_row("SELECT count(*) FROM pair_requests", [], |r| r.get(0))).unwrap();
    assert_eq!(n, 0);
}

#[tokio::test]
async fn status_has_its_own_budget() {
    let t = fresh();
    claim_owner(&t).await;
    let rid = ask(&t, &phone("w"), "45.2.2.2", "W").await.json()["requestId"].as_str().unwrap().to_owned();
    for _ in 0..20 {
        assert_eq!(status(&t, &rid).await.status, 200, "a phone polling every 2 s is not rate limited");
    }
    let r = status(&t, "nope").await;
    assert_eq!((r.status.as_u16(), r.error()), (404, "Unknown request".into()));
    let r = public(&t, Method::GET, "/pair/status", None, "45.2.2.2").await;
    assert_eq!(r.status, 404, "no id");
    for _ in 0..18 {
        status(&t, &rid).await;
    }
    let r = status(&t, &rid).await;
    assert_eq!((r.status.as_u16(), r.error()), (429, "Too many pairing attempts, wait a minute".into()));
}

#[tokio::test]
async fn pairing_status_rate_limit_in_french() {
    let t = fresh();
    t.state.rate.drain("pairstatus:127.0.0.1");
    let r = t.request(Method::GET, "/pair/status?requestId=x").french().send().await;
    assert_eq!((r.status.as_u16(), r.error()), (429, "Trop de tentatives d’appairage, attendez une minute".into()));
}

#[tokio::test]
async fn unknown_pairing_paths() {
    let t = fresh();
    for (method, path) in [
        (Method::GET, "/pair/whatever"),
        (Method::GET, "/pair/"),
        (Method::GET, "/pair/claim"),
        (Method::POST, "/pair/status"),
        (Method::PUT, "/pair/claim"),
        (Method::GET, "/pair/request"),
    ] {
        t.state.rate.clear();
        let r = t.request(method.clone(), path).send().await;
        assert_eq!((r.status.as_u16(), r.error()), (404, "Not found".into()), "{method} {path}");
    }
    // Only POST draws on the shared budget.
    t.state.rate.clear();
    for _ in 0..6 {
        assert_eq!(t.request(Method::GET, "/pair/claim").send().await.status, 404);
    }
    assert_eq!(t.request(Method::GET, "/pair/claim").send().await.status, 429, "6 a minute per address");
}

// ------------------------------------------------------------------ housekeeping

#[tokio::test]
async fn old_rows_and_entries_go_away() {
    let t = fresh();
    let now = t.state.unix();
    let old = now - (helm_core::db::AUDIT_KEEP_DAYS + 1) * 86400;
    sql(
        &t,
        &format!(
            "INSERT INTO audit VALUES({old}, '-', 'old', '', '');
             INSERT INTO audit VALUES({now}, '-', 'new', '', '');
             INSERT INTO pair_requests VALUES('r1','k','n','ip',{}, 'denied', NULL);
             INSERT INTO pair_requests VALUES('r2','k','n','ip',{}, 'pending', NULL);",
            now - 8 * 86400,
            now - REQUEST_TTL - 5
        ),
    );
    t.state.cache.set_at("stale", 1u8, t.state.now() - 7200.0);
    t.state.cache.set("fresh", 1u8);
    assert!(t.state.nonces.use_once("n", t.state.now() - 121.0));
    assert_eq!(t.state.nonces.len(), 1);
    helm_access::housekeeping(t.state.clone()).await.unwrap();
    assert_eq!(actions(&t), ["new"]);
    let left: Vec<(String, String)> = t
        .state
        .db
        .with(|con| {
            let mut s = con.prepare("SELECT id, status FROM pair_requests")?;
            s.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect()
        })
        .unwrap();
    assert_eq!(left, [("r2".to_owned(), "expired".to_owned())]);
    assert!(!t.state.cache.contains("stale"));
    assert!(t.state.cache.contains("fresh"));
    assert!(t.state.nonces.is_empty());
}

#[tokio::test]
async fn audit_keeps_the_newest_rows() {
    let t = fresh();
    let now = t.state.unix();
    t.state
        .db
        .with(|con| {
            let tx = con.transaction()?;
            for i in 0..(helm_access::AUDIT_MAX_ROWS + 3) {
                tx.execute("INSERT INTO audit VALUES(?, '-', 'a', ?, '')", rusqlite::params![now - 1000 + i % 1000, i])?;
            }
            tx.commit()
        })
        .unwrap();
    helm_access::housekeeping(t.state.clone()).await.unwrap();
    let n: i64 = t.state.db.with(|con| con.query_row("SELECT count(*) FROM audit", [], |r| r.get(0))).unwrap();
    assert_eq!(n, helm_access::AUDIT_MAX_ROWS);
}
