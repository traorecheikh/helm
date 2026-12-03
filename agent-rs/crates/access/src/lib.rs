//! Access: health, pairing, devices, logins, audit log, capabilities and the Dokploy webhook.
//!
//! Python sources: `route()` (`/health`, `/notify`), `Handler.notify`, `Handler.pairing`, `Handler.manage_devices`,
//! `is_claimed`, `current_code`, `rotate_code`, `code_pass`, `claim_locked`, `claim_failed`, `parse_pubkey`,
//! `pair_body`, `expire_requests`, `fingerprint`, `devices`, `ssh_logins`, `logins`, `login_watcher`, `capabilities`,
//! `dokploy_kind`, `housekeeping`, CLI `reset`. See OWNERSHIP.md.

pub mod caps;
pub mod dto;
pub mod handlers;
pub mod logins;
pub mod pairing;

use axum::routing::{any, get, post};
use helm_core::db::AUDIT_KEEP_DAYS;
use helm_core::prelude::*;
use pairing::{PairState, claimed, current_code, expire_requests, remove_code_file, rotate_code};
use utoipa::OpenApi;

/// Audit rows kept at most (Python literal in `housekeeping`).
pub const AUDIT_MAX_ROWS: i64 = 100_000;
/// Cache entries older than this are dropped by housekeeping (seconds).
pub const CACHE_MAX_AGE: f64 = 3600.0;

/// OpenAPI paths of this module.
#[derive(OpenApi)]
#[openapi(paths(
    handlers::health,
    handlers::notify,
    handlers::pair_claim,
    handlers::pair_request,
    handlers::pair_status,
    handlers::capabilities,
    handlers::devices,
    handlers::device_action,
    handlers::logins,
    handlers::audit
))]
pub struct Doc;

/// The routes of this module.
pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::with_openapi(Doc::openapi())
        .route("/health", get(handlers::health))
        .route("/notify", post(handlers::notify))
        .route("/pair/", any(handlers::pairing))
        .route("/pair/{*rest}", any(handlers::pairing))
        .route("/capabilities", get(handlers::capabilities))
        .route("/devices", get(handlers::devices))
        // Python took the last segment of anything under /devices/: the bare prefix is the empty action.
        .route("/devices/", post(handlers::device_action))
        .route("/devices/{*rest}", post(handlers::device_action))
        .route("/logins", get(handlers::logins))
        .route("/audit", get(handlers::audit))
}

/// Background passes of this module.
pub fn jobs() -> Vec<Job> {
    vec![
        // Python serve(): every(30, 0, code_pass): rotate the pairing code while unclaimed.
        Job::every("code_pass", 30, 0, code_pass),
        // Python serve(): every(3600, 60, housekeeping): old audit rows, pairing requests, cache entries, nonces.
        Job::every("housekeeping", 3600, 60, housekeeping),
        // Python serve(): supervised(login_watcher): publishes `system/new_login_place` for new SSH countries.
        Job::supervised("login_watcher", 30, logins::login_watcher),
        // Python warmer(): keeps `logins` (30 s) warm, every 8 s.
        Job::every("warm_access", 8, 0, warm),
    ]
}

/// Python `warmer()` entry of this module: `cached("logins", 30, logins)`.
pub async fn warm(s: AppState) -> ApiResult<()> {
    let state = s.clone();
    s.cached("logins", 30.0, move || logins::logins(state)).await.map(|_| ())
}

/// Python `code_pass()`: while nobody owns the server the code on disk stays valid (`cat pair-code` never shows an
/// expired code) and old wrong-code streaks are forgotten; once claimed the code file goes away.
pub async fn code_pass(s: AppState) -> ApiResult<()> {
    if is_claimed(&s).await? {
        remove_code_file(&s)?;
        return Ok(());
    }
    current_code(&s)?;
    s.module::<PairState>().forget_old(s.now());
    Ok(())
}

/// Python `housekeeping()`: audit rows older than 180 days or beyond the newest 100000, expired pairing requests,
/// cache entries older than an hour and expired nonces go away.
pub async fn housekeeping(s: AppState) -> ApiResult<()> {
    let now = s.unix();
    s.db.call(move |con| {
        con.execute("DELETE FROM audit WHERE at < ?", [now - AUDIT_KEEP_DAYS * 86400])?;
        con.execute("DELETE FROM audit WHERE rowid NOT IN (SELECT rowid FROM audit ORDER BY at DESC LIMIT ?)", [AUDIT_MAX_ROWS])?;
        expire_requests(con, now)
    })
    .await?;
    s.cache.purge_older_than(CACHE_MAX_AGE);
    s.nonces.purge(s.now());
    Ok(())
}

/// Python `login_watcher()` (see [`logins::login_watcher`]).
pub async fn login_watcher(s: AppState) -> ApiResult<()> {
    logins::login_watcher(s).await
}

/// Python `is_claimed()`: an owner device exists (not revoked).
pub async fn is_claimed(s: &AppState) -> ApiResult<bool> {
    s.db.call(|con| claimed(con)).await
}

/// CLI `helm-agent reset`: forget every phone and pairing request, new pairing code (Python `reset()`). Returns the
/// line to print.
pub fn reset_cli(s: &AppState) -> ApiResult<String> {
    let now = s.unix();
    s.db.with(|con| {
        let tx = con.transaction()?;
        tx.execute("UPDATE devices SET revoked=1", [])?;
        tx.execute("UPDATE pair_requests SET status='expired' WHERE status='pending'", [])?;
        tx.execute("INSERT INTO audit VALUES(?,?,?,?,?)", rusqlite::params![now, "root", "reset", "all phones removed", "local"])?;
        tx.commit()
    })?;
    rotate_code(s)?;
    let code = current_code(s)?;
    Ok(format!("All phones removed. New pairing code: {code}"))
}

/// Before serving (Python `serve()`: `if not is_claimed(): current_code()`): an unclaimed agent has a pairing code
/// on disk (`CODE_FILE`, 0600) for the installer to print.
pub async fn startup(s: &AppState) -> ApiResult<()> {
    if !is_claimed(s).await? {
        current_code(s)?;
    }
    Ok(())
}
