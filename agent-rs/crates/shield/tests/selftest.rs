//! CLI `helm-agent selftest` (Python `test_routes.py` EntryPointsTest selftest cases).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::*;
use helm_core::geo::zone_path;
use helm_core::testing::TestApp;
use helm_shield::selftest::selftest;

fn selftest_app(rc: i32) -> (TestApp, std::sync::Arc<std::sync::Mutex<Ruleset>>) {
    let t = app();
    let nft = fake_nft(&t);
    nft.lock().unwrap().check = (rc, "checked".into());
    (t, nft)
}

#[tokio::test]
async fn selftest_passes() {
    let (t, nft) = selftest_app(0);
    let (code, out) = selftest(&t.state).await;
    assert_eq!(code, 0, "{out:?}");
    assert_eq!(out.iter().map(|l| l.split(' ').next().unwrap()).collect::<Vec<_>>(), ["PASS", "PASS"]);
    assert!(out[0].starts_with("PASS geo, every continent blocked: nft -c rc=0 checked; "), "{}", out[0]);
    assert!(out[0].ends_with("allow before drop: True; port 25 accepted first: True"), "{}", out[0]);
    assert!(nft.lock().unwrap().tables.is_empty(), "only checked, never loaded");
    assert_eq!(t.runner.calls_to(&["nft", "-c", "-f", "-"]).len(), 2);
    assert_eq!(helm_shield::selftest_cli(&t.state).await, 0);
}

#[tokio::test]
async fn selftest_checks_the_lockdown_rules() {
    let (t, _) = selftest_app(0);
    let (_, out) = selftest(&t.state).await;
    assert!(out[1].starts_with("PASS panic: nft -c rc=0"), "{}", out[1]);
    assert!(out[1].contains("2 Cloudflare ranges, missing from allow sets: none"), "{}", out[1]);
    assert!(out[1].contains("port 25 accepted first: True"), "the lockdown does not need SMTP");
}

#[tokio::test]
async fn selftest_reports_a_builder_that_refuses() {
    let (t, _) = selftest_app(0);
    for cc in ["fr", "us"] {
        std::fs::remove_file(zone_path(&t.state.config.paths.state, cc, 4)).unwrap();
    }
    let (code, out) = selftest(&t.state).await;
    assert_eq!(code, 1);
    assert_eq!(
        out[0],
        "FAIL geo, every continent blocked: The country IP lists are not downloaded yet, nothing was blocked. Try again in a few minutes."
    );
    assert!(out[1].starts_with("PASS panic"));
}

#[tokio::test]
async fn selftest_fails_when_nft_refuses_the_rules() {
    let (t, _) = selftest_app(1);
    let (code, out) = selftest(&t.state).await;
    assert_eq!(code, 1);
    assert!(out[0].starts_with("FAIL geo, every continent blocked: nft -c rc=1 checked"), "{}", out[0]);
    assert_eq!(helm_shield::selftest_cli(&t.state).await, 1);
}

#[tokio::test]
async fn selftest_fails_without_nft() {
    let t = app();
    t.runner.on_missing(&["nft"]);
    let (code, out) = selftest(&t.state).await;
    assert_eq!(code, 1);
    assert_eq!(out.len(), 2);
    assert!(out.iter().all(|l| l.starts_with("FAIL ")), "{out:?}");
    assert!(out[0].contains("No such file or directory"), "{}", out[0]);
}
