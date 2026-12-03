//! Regression: on a host without a CA store (no `ca-certificates` package) the HTTP client could not be built, so
//! `AppState::new` failed and the agent did not start at all. It now falls back to the bundled Mozilla roots.
//!
//! The situation is produced in a child process (this test binary re-run with `SSL_CERT_FILE` / `SSL_CERT_DIR`
//! pointing nowhere), because changing the environment of the test process itself would need `unsafe`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::process::Command;

#[test]
fn the_agent_starts_without_a_system_ca_store() {
    let out = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "child_without_ca_store", "--ignored", "--nocapture"])
        .env("SSL_CERT_FILE", "/nonexistent/ca.pem")
        .env("SSL_CERT_DIR", "/nonexistent")
        .output()
        .unwrap();
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(out.status.success(), "{text}");
    assert!(text.contains("1 passed"), "{text}");
}

#[test]
#[ignore = "run by the_agent_starts_without_a_system_ca_store with no CA store"]
fn child_without_ca_store() {
    // The situation is real: without a CA store reqwest's default client cannot be built.
    assert!(reqwest::Client::builder().build().is_err(), "the environment still has a CA store");
    let dir = tempfile::tempdir().unwrap();
    let state = helm_core::state::AppState::new(helm_core::config::Config::for_root(dir.path()));
    assert!(state.is_ok(), "{:?}", state.err());
    assert!(helm_core::state::bundled_roots_client().is_ok());
}
