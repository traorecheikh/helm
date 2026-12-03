//! Notes (Python test_platform `NotesTest`, `PlatformRoutesTest.test_notes`, test_routes `ExtraWriteTest`,
//! `ExtraGetTest.test_member_reads`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::app;
use helm_apps::notes::{notes_list, notes_set};
use http::Method;
use pretty_assertions::assert_eq;
use serde_json::json;

#[tokio::test]
async fn set_replace_and_clear() {
    let t = app();
    assert!(notes_list(&t.state).await.unwrap().is_empty());
    t.clock.set(1000.0);
    notes_set(&t.state, "a1", "  Restart after 2am only  ", "Pixel 8").await.unwrap();
    t.clock.set(2000.0);
    notes_set(&t.state, "c1", "Uses the old DB", "owner").await.unwrap();
    let all = notes_list(&t.state).await.unwrap();
    assert_eq!(
        serde_json::to_value(&all).unwrap(),
        json!([{"serviceId": "c1", "text": "Uses the old DB", "author": "owner", "at": 2000},
               {"serviceId": "a1", "text": "Restart after 2am only", "author": "Pixel 8", "at": 1000}])
    );
    notes_set(&t.state, "a1", &"x".repeat(500), "owner").await.unwrap();
    let a1 = notes_list(&t.state).await.unwrap().into_iter().find(|n| n.service_id == "a1").unwrap();
    assert_eq!(a1.text.unwrap(), "x".repeat(500));
    notes_set(&t.state, "a1", "   \n ", "owner").await.unwrap();
    let ids: Vec<String> = notes_list(&t.state).await.unwrap().into_iter().map(|n| n.service_id).collect();
    assert_eq!(ids, ["c1"]);
    notes_set(&t.state, "never-set", "", "owner").await.unwrap();
    assert_eq!(notes_list(&t.state).await.unwrap().len(), 1);
    notes_set(&t.state, "u1", &"é".repeat(500), "owner").await.unwrap();
    assert_eq!(notes_list(&t.state).await.unwrap().len(), 2, "500 characters, not bytes");
}

#[tokio::test]
async fn refused() {
    let t = app();
    let e = notes_set(&t.state, "a1", &"x".repeat(501), "owner").await.unwrap_err();
    assert_eq!(e.to_string(), "Notes are limited to 500 characters");
    for bad in ["", "a/b", "a b", &"x".repeat(129)] {
        let e = notes_set(&t.state, bad, "hello", "owner").await.unwrap_err();
        assert_eq!(e.to_string(), "Bad service id", "{bad}");
    }
    assert!(notes_list(&t.state).await.unwrap().is_empty());
}

#[tokio::test]
async fn notes_routes() {
    let t = app();
    let r = t.post(&t.member, "/notes", &json!({"serviceId": "a1", "text": "hi"})).await;
    assert_eq!((r.status.as_u16(), r.error()), (403, "Only the owner phone can do this".to_owned()));
    let r = t.post(&t.owner, "/notes", &json!({"serviceId": "a1", "text": "x".repeat(501)})).await;
    assert_eq!((r.status.as_u16(), r.json()), (400, json!({"error": "Notes are limited to 500 characters"})));
    let r = t.post(&t.owner, "/notes", &json!({"serviceId": "a1", "text": " Restart after 2am "})).await;
    assert_eq!((r.status.as_u16(), r.text()), (200, r#"{"ok": true}"#.to_owned()));
    let r = t.get(&t.member, "/notes").await;
    assert_eq!(r.status, 200);
    let notes = r.json();
    assert_eq!(
        (&notes[0]["serviceId"], &notes[0]["text"], &notes[0]["author"]),
        (&json!("a1"), &json!("Restart after 2am"), &json!("owner"))
    );
    assert_eq!(notes[0]["at"], json!(t.state.unix()));
    assert_eq!(notes.as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn notes_route_edges() {
    let t = app();
    let r = t.post(&t.owner, "/notes", &json!({"serviceId": "app-1", "text": " Restart on Mondays "})).await;
    assert_eq!(r.json(), json!({"ok": true}));
    let notes = t.get(&t.member, "/notes").await.json();
    assert_eq!((&notes[0]["serviceId"], &notes[0]["text"]), (&json!("app-1"), &json!("Restart on Mondays")));
    assert_eq!(t.post(&t.owner, "/notes", &json!({"serviceId": "app-1", "text": ""})).await.json(), json!({"ok": true}));
    assert_eq!(t.get(&t.owner, "/notes").await.json(), json!([]));
    let r = t.post(&t.owner, "/notes", &json!({"serviceId": "a/../b", "text": "x"})).await;
    assert_eq!((r.status.as_u16(), r.json()), (400, json!({"error": "Bad service id"})));
    let r = t.post(&t.owner, "/notes", &json!([1, 2])).await;
    assert_eq!((r.status.as_u16(), r.json()), (400, json!({"error": "Bad service id"})), "a non-object body counts as empty");
    let r = t.request(Method::POST, "/notes").signed(&t.owner).body("{bad").send().await;
    assert_eq!(r.status, 400);
    let r = t.request(Method::POST, "/notes").signed(&t.member).body("{bad").send().await;
    assert_eq!(r.status, 400, "the body is read before the owner check, like Python");
    let r = t.post(&t.owner, "/notes", &json!({"serviceId": null, "text": "x"})).await;
    assert_eq!(r.json(), json!({"error": "Bad service id"}), "null is not the service id 'None'");
    let r = t.request(Method::POST, "/notes").signed(&t.owner).json(&json!({"serviceId": "a/b"})).french().send().await;
    assert_eq!(r.error(), "Identifiant de service invalide");
    assert_eq!(t.post(&t.owner, "/notes", &json!({"serviceId": 42, "text": 7})).await.json(), json!({"ok": true}));
    let notes = t.get(&t.owner, "/notes").await.json();
    assert_eq!((&notes[0]["serviceId"], &notes[0]["text"]), (&json!("42"), &json!("7")), "Python str() of numbers");
}

#[tokio::test]
async fn notes_writes_are_audited_and_owner_only() {
    let t = app();
    assert_eq!(t.post(&t.member, "/notes", &json!({"serviceId": "a", "text": "x"})).await.status, 403);
    assert!(t.audit_rows().is_empty());
    assert!(notes_list(&t.state).await.unwrap().is_empty(), "a member write changes nothing");
    assert_eq!(t.post(&t.owner, "/notes", &json!({"serviceId": "a", "text": "x"})).await.status, 200);
    assert_eq!(t.audit_rows(), [("owner".to_owned(), "note_set".to_owned(), "a".to_owned(), "127.0.0.1".to_owned())]);
    assert_eq!(t.post(&t.owner, "/notes", &json!({"serviceId": "bad id", "text": "x"})).await.status, 400);
    assert_eq!(t.audit_rows().len(), 1, "a refused write is not audited");
}
