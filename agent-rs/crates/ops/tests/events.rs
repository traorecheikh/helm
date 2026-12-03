//! The live event stream and the history (Python test_routes `StreamEventsTest`,
//! `AuthedGetTest.test_events_history*`) and the outbox pass (test_updates_vulns `OutboxPassTest`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::{app, events, revoke, stream, wait_for};
use helm_core::prelude::*;
use helm_ops::OpsState;
use pretty_assertions::assert_eq;
use std::time::Duration;

// ---------------------------------------------------------------------------------------------- /events/history

#[tokio::test]
async fn history_is_newest_first_and_bounded() {
    let t = app();
    for i in 0..400 {
        t.state.publish("t", json!({"n": i}).as_object().unwrap().clone(), false);
    }
    let r = t.get(&t.member, "/events/history?limit=2").await;
    assert_eq!(r.status, 200);
    let ns: Vec<Value> = r.json().as_array().unwrap().iter().map(|e| e["n"].clone()).collect();
    assert_eq!(ns, [json!(399), json!(398)]);
    assert_eq!(r.json()[0]["type"], json!("t"));
    assert_eq!(t.get(&t.owner, "/events/history").await.json().as_array().unwrap().len(), 100);
    assert_eq!(t.get(&t.owner, "/events/history?limit=100000").await.json().as_array().unwrap().len(), 300);
    let r = t.get(&t.owner, "/events/history?limit=abc").await;
    assert_eq!((r.status.as_u16(), r.error()), (400, "invalid literal for int() with base 10: 'abc'".to_owned()));
}

#[tokio::test]
async fn history_with_a_non_positive_limit() {
    let t = app();
    for i in 0..50 {
        t.state.publish("t", json!({"n": i}).as_object().unwrap().clone(), false);
    }
    for limit in ["0", "-5"] {
        let r = t.get(&t.owner, &format!("/events/history?limit={limit}")).await;
        assert_eq!(r.status, 200, "{limit}");
        assert_eq!(r.json().as_array().unwrap().len(), 1, "{limit}: at least one");
    }
    let r = t.get(&t.owner, "/events/history").await;
    assert_eq!(r.json().as_array().unwrap().len(), 50, "fewer than asked");
}

#[tokio::test]
async fn owners_only_events_never_enter_the_history() {
    let t = app();
    t.state.publish("system", json!({"kind": "pair_request"}).as_object().unwrap().clone(), true);
    assert_eq!(t.get(&t.owner, "/events/history").await.json(), json!([]));
}

// ------------------------------------------------------------------------------------------------------- /events

#[tokio::test]
async fn events_arrive_and_owner_only_events_stay_with_owners() {
    let t = app();
    let mut owner = stream(&t, &t.owner, "/events").await;
    let mut member = stream(&t, &t.member, "/events").await;
    assert_eq!((owner.status.as_u16(), owner.headers.get("content-type").unwrap().to_str().unwrap()), (200, "text/event-stream"));
    assert_eq!(owner.headers.get("cache-control").unwrap(), "no-store");
    assert_eq!(owner.headers.get("x-accel-buffering").unwrap(), "no");
    assert!(wait_for(|| t.state.events.subscriber_count() == 2, 5).await);
    t.state.publish("system", json!({"kind": "pair_request", "title": "secret"}).as_object().unwrap().clone(), true);
    t.state.publish("dokploy", json!({"kind": "deploy", "title": "hello"}).as_object().unwrap().clone(), false);
    assert_eq!(owner.event().await.unwrap().1["title"], json!("secret"));
    assert_eq!(owner.event().await.unwrap().1["title"], json!("hello"));
    let (name, data) = member.event().await.unwrap();
    assert_eq!((name.as_str(), &data["title"], &data["kind"]), ("dokploy", &json!("hello"), &json!("deploy")));
    assert!(data.get("type").is_none());
    assert!(data.get("id").is_some() && data.get("at").is_some());
    owner.close();
    member.close();
    assert!(wait_for(|| t.state.events.subscriber_count() == 0, 5).await, "every stream ended");
}

#[tokio::test]
async fn keepalive_and_a_client_that_leaves() {
    let t = app();
    t.state.module::<OpsState>().set_keepalive(Duration::from_millis(100));
    let mut s = stream(&t, &t.owner, "/events").await;
    assert_eq!(s.block().await.unwrap(), ": keepalive\n\n");
    s.close();
    assert!(wait_for(|| t.state.events.subscriber_count() == 0, 5).await, "a dead client's queue is dropped");
}

#[tokio::test]
async fn the_keepalive_period_is_25_seconds() {
    let ops = OpsState::default();
    assert_eq!(ops.keepalive(), Duration::from_secs(25));
}

#[tokio::test]
async fn revoked_phone_is_cut_off() {
    let t = app();
    t.state.module::<OpsState>().set_keepalive(Duration::from_millis(100));
    let mut s = stream(&t, &t.member, "/events").await;
    assert!(wait_for(|| t.state.events.subscriber_count() == 1, 5).await);
    revoke(&t.state, "member");
    // The keepalive wait ends, the next check sees the revoke and the stream ends.
    let mut ended = false;
    for _ in 0..50 {
        match s.block().await {
            None => {
                ended = true;
                break;
            }
            Some(b) => assert_eq!(b, ": keepalive\n\n"),
        }
    }
    assert!(ended);
    assert!(wait_for(|| t.state.events.subscriber_count() == 0, 5).await);
    t.state.publish("dokploy", json!({"kind": "deploy", "title": "after"}).as_object().unwrap().clone(), false);
    assert!(s.event().await.is_none(), "the stream ends without the later event");
}

#[tokio::test]
async fn revoked_phone_gets_no_event_after_the_revoke() {
    let t = app();
    let mut s = stream(&t, &t.member, "/events").await;
    assert!(wait_for(|| t.state.events.subscriber_count() == 1, 5).await);
    revoke(&t.state, "member");
    t.state.publish("system", json!({"kind": "device_revoked", "title": "sent after the revoke"}).as_object().unwrap().clone(), false);
    assert!(s.event().await.is_none());
    assert!(wait_for(|| t.state.events.subscriber_count() == 0, 5).await);
}

#[tokio::test]
async fn at_most_twenty_live_connections() {
    let t = app();
    let held: Vec<_> = (0..20).map(|_| t.state.events.subscribe(false).unwrap()).collect();
    let r = t.get(&t.owner, "/events").await;
    assert_eq!((r.status.as_u16(), r.error()), (503, "Too many live connections".to_owned()));
    let r = t.request(http::Method::GET, "/events").signed(&t.owner).french().send().await;
    assert_eq!((r.status.as_u16(), r.error()), (503, "Trop de connexions en direct".to_owned()));
    assert_eq!(t.state.events.subscriber_count(), 20);
    drop(held);
    assert_eq!(t.state.events.subscriber_count(), 0);
}

#[tokio::test]
async fn the_stream_ends_when_the_agent_stops() {
    let t = app();
    let mut s = stream(&t, &t.owner, "/events").await;
    assert!(wait_for(|| t.state.events.subscriber_count() == 1, 5).await);
    t.state.shutdown.cancel();
    assert!(s.event().await.is_none());
    assert!(wait_for(|| t.state.events.subscriber_count() == 0, 5).await);
}

#[tokio::test]
async fn events_need_a_signature() {
    let t = app();
    let r = t.request(http::Method::GET, "/events").send().await;
    assert_eq!(r.status, 401);
    assert_eq!(t.state.events.subscriber_count(), 0);
}

// ------------------------------------------------------------------------------------------------- OutboxPassTest

fn outbox_line(t: &helm_core::testing::TestApp, event: &Map<String, Value>) {
    use std::io::Write;
    let path = t.state.config.paths.state_file("outbox.jsonl");
    let mut f = std::fs::OpenOptions::new().append(true).create(true).open(path).unwrap();
    writeln!(f, "{}", Value::Object(event.clone())).unwrap();
}

fn outbox_path(t: &helm_core::testing::TestApp) -> std::path::PathBuf {
    t.state.config.paths.state_file("outbox.jsonl")
}

#[tokio::test]
async fn no_outbox_is_a_no_op() {
    let t = app();
    helm_ops::outbox_pass(t.state.clone()).await.unwrap();
    assert!(events(&t.state).is_empty());
    assert!(!outbox_path(&t).with_extension("jsonl.read").exists());
}

#[tokio::test]
async fn outbox_events_are_published_in_order_and_corrupt_lines_skipped() {
    let t = app();
    outbox_line(&t, &ev("reboot_skipped", "a", "first", "a", "premier", json!({})));
    {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new().append(true).open(outbox_path(&t)).unwrap();
        f.write_all(b"{\"kind\": \"half-writ\n[1, 2]\n\"text\"\n\n").unwrap();
    }
    outbox_line(&t, &ev("reboot_failed", "b", "second", "b", "second", json!({})));
    helm_ops::outbox_pass(t.state.clone()).await.unwrap();
    let got: Vec<(Value, Value, Value)> =
        events(&t.state).iter().map(|e| (e["type"].clone(), e["kind"].clone(), e["message"].clone())).collect();
    assert_eq!(
        got,
        [(json!("system"), json!("reboot_skipped"), json!("first")), (json!("system"), json!("reboot_failed"), json!("second"))]
    );
    assert!(!outbox_path(&t).exists());
    assert!(!t.state.config.paths.state_file("outbox.jsonl.read").exists());
    helm_ops::outbox_pass(t.state.clone()).await.unwrap();
    assert_eq!(events(&t.state).len(), 2, "events are delivered once");
}

#[tokio::test]
async fn outbox_events_left_by_an_interrupted_pass_are_not_lost() {
    let t = app();
    std::fs::write(
        t.state.config.paths.state_file("outbox.jsonl.read"),
        format!("{}\n", Value::Object(ev("reboot_failed", "Reboot failed", "left over", "x", "x", json!({})))),
    )
    .unwrap();
    outbox_line(&t, &ev("reboot_skipped", "Reboot moved", "new one", "x", "x", json!({})));
    helm_ops::outbox_pass(t.state.clone()).await.unwrap();
    assert_eq!(events(&t.state).len(), 1, "the new queue waits for the next pass");
    helm_ops::outbox_pass(t.state.clone()).await.unwrap();
    let mut messages: Vec<String> = events(&t.state).iter().map(|e| e["message"].as_str().unwrap().to_owned()).collect();
    messages.sort();
    assert_eq!(messages, ["left over", "new one"]);
}

#[tokio::test]
async fn outbox_with_invalid_utf8_is_still_delivered() {
    let t = app();
    let mut bytes = b"{\"kind\": \"x\", \"message\": \"ok\"}\n".to_vec();
    bytes.extend_from_slice(b"\xff\xfe\n");
    std::fs::write(outbox_path(&t), bytes).unwrap();
    helm_ops::outbox_pass(t.state.clone()).await.unwrap();
    assert_eq!(events(&t.state).len(), 1);
    assert!(!t.state.config.paths.state_file("outbox.jsonl.read").exists(), "not stuck on the bad bytes");
}
