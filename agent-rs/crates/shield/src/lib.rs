//! Shield: bans (fail2ban, Helm's nft ban table, CrowdSec, Stalwart), allow list, geo blocking, panic lockdown,
//! perimeter controls (low trust, origin lock), SSH lock and the agent port firewall.
//!
//! Python sources: `f2b_*`, `stalwart_bans`, `nft_*`, `ban_table_rules`, `ban_element`, `manual_bans`, `ban`,
//! `unban`, `allow`, `add_ignoreip`, `ban_state`, `ban_protected`, `firewall_has`, `firewall_banned`, `shield`,
//! `ip_detail`, `trusted`, `firewall_refresh`, `panic_*`, `geo_*`, `blocked_codes`, `countries_meta`,
//! `perimeter_*`, `crowdsec_*`, `cscli_cmd`, `ssh_lock*`, `gwbridge_ips`, `bridge_ips`, `agent_firewall_pass`,
//! `agent_port_state`, `ban_watcher`, `ban_reconcile`, `panic_watcher`, `geo_watcher`, `emit`, `selftest`. See
//! OWNERSHIP.md.
//!
//! Every nft rule set Helm owns is written by this crate under one async lock (Python `firewall_lock`, an `RLock`:
//! here the functions that already hold it have a `_locked` twin instead of re-entering it).

#![forbid(unsafe_code)]

pub mod agentfw;
pub mod alerts;
pub mod bans;
pub mod crowdsec;
pub mod dto;
pub mod handlers;
pub mod lockdown;
pub mod nft;
pub mod region;
pub mod selftest;
pub mod summary;
pub mod util;

use axum::routing::{get, post};
use helm_core::prelude::*;
use helm_core::state::Hook;
use std::sync::{Mutex, RwLock};
use utoipa::OpenApi;

/// In-memory state of this module (one per `AppState`).
#[derive(Default)]
pub struct ShieldState {
    /// Python `firewall_lock`: one writer of Helm's nft tables at a time.
    pub firewall: tokio::sync::Mutex<()>,
    /// Python `alerted` / `alert_minute` (see [`alerts::emit`]).
    pub alerts: Mutex<alerts::Alerts>,
    /// The last `cscli` argv found ([`crowdsec::cscli_resolve`]), read by the synchronous [`cscli_cmd`].
    pub cscli: RwLock<Option<Vec<String>>>,
}

/// OpenAPI paths of this module.
#[derive(OpenApi)]
#[openapi(paths(
    handlers::shield,
    handlers::ip_detail,
    handlers::panic_get,
    handlers::panic_post,
    handlers::geo,
    handlers::unban,
    handlers::allow,
    handlers::ban,
    handlers::lowtrust,
    handlers::originlock,
    handlers::geo_block
))]
pub struct Doc;

/// The routes of this module.
pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::with_openapi(Doc::openapi())
        .route("/shield", get(handlers::shield))
        .route("/shield/ip/", get(handlers::ip_detail))
        .route("/shield/ip/{*rest}", get(handlers::ip_detail))
        .route("/shield/panic", get(handlers::panic_get).merge(post(handlers::panic_post)))
        .route("/geo", get(handlers::geo))
        .route("/shield/unban", post(handlers::unban))
        .route("/shield/allow", post(handlers::allow))
        .route("/shield/ban", post(handlers::ban))
        .route("/geo/lowtrust", post(handlers::lowtrust))
        .route("/shield/originlock", post(handlers::originlock))
        .route("/geo/block", post(handlers::geo_block))
}

/// Background passes of this module.
pub fn jobs() -> Vec<Job> {
    vec![
        // Python serve(): agent_firewall_pass() at start, then every(60, 0, agent_firewall_pass).
        Job::every("agent_firewall_pass", 60, 0, agent_firewall_pass),
        // Python serve(): ban_reconcile() once at start.
        Job::once("ban_reconcile", 0, ban_reconcile),
        // Python serve(): supervise(ban_watcher) (15 s loop: new bans become `ban` events).
        Job::supervised("ban_watcher", 30, ban_watcher),
        // Python serve(): supervise(panic_watcher) (15 s loop: ends an expired lockdown).
        Job::supervised("panic_watcher", 30, panic_watcher),
        // Python serve(): supervise(geo_watcher) (600 s loop: zone refresh daily or when not loaded).
        Job::supervised("geo_watcher", 30, geo_watcher),
        // Python warmer(): keeps `shield` (10 s) and `geo` (30 s) warm, every 8 s.
        Job::every("warm_shield", 8, 0, warm),
    ]
}

/// Python `agent_firewall_pass()`: discovers the Traefik and Dokploy addresses (`state.net`) and keeps the
/// `inet helm-agent` table that limits port 9311.
pub async fn agent_firewall_pass(s: AppState) -> ApiResult<()> {
    agentfw::agent_firewall_pass(&s).await
}

/// Python `ban_reconcile()` (at start; Python logged `ban reconcile: <e>`).
pub async fn ban_reconcile(s: AppState) -> ApiResult<()> {
    bans::ban_reconcile(&s).await.map_err(|e| ApiError::internal(format!("ban reconcile: {e}")))
}

/// Python `ban_watcher()`.
pub async fn ban_watcher(s: AppState) -> ApiResult<()> {
    alerts::ban_watcher(s).await
}

/// Python `panic_watcher()`.
pub async fn panic_watcher(s: AppState) -> ApiResult<()> {
    lockdown::panic_watcher(s).await
}

/// Python `geo_watcher()`.
pub async fn geo_watcher(s: AppState) -> ApiResult<()> {
    region::geo_watcher(s).await
}

/// Python `warmer()`'s shield entries: `cached("shield", 10, shield)` and `cached("geo", 30, geo_overview)`, each
/// failure logged (`warm <key>: <e>`) without stopping the other. Also refreshes the `cscli` lookup that the
/// synchronous [`cscli_cmd`] reads.
pub async fn warm(s: AppState) -> ApiResult<()> {
    if let Err(e) = summary::shield_cached(&s).await {
        tracing::warn!("warm shield: {e}");
    }
    if let Err(e) = region::geo_overview_cached(&s).await {
        tracing::warn!("warm geo: {e}");
    }
    crowdsec::cscli_resolve(&s).await;
    Ok(())
}

/// Python `firewall_refresh()`: every Helm rule set that keeps phones reachable learns the current phone addresses.
pub async fn firewall_refresh(s: AppState) -> ApiResult<()> {
    region::firewall_refresh(&s).await
}

/// Before serving (Python `serve()`): `agent_firewall_pass()` once, errors logged (`agent firewall: <e>`), never
/// fatal. The job list runs it again every 60 s.
pub async fn startup(s: &AppState) -> ApiResult<()> {
    agentfw::agent_firewall_pass(s).await
}

/// CLI `helm-agent selftest` (Python `selftest()`): builds the geo (every continent) and panic rule sets, checks them
/// with `nft -c -f -` (stdin = rules, 120 s), checks Cloudflare ranges are allowed, allow rules come before drops and
/// SMTP stays open for geo; prints `PASS|FAIL <label>: ...` lines; returns 1 on any failure, else 0.
pub async fn selftest_cli(s: &AppState) -> i32 {
    let (code, lines) = selftest::selftest(s).await;
    let mut out = std::io::stdout();
    for line in lines {
        let _ = std::io::Write::write_all(&mut out, format!("{line}\n").as_bytes());
    }
    let _ = std::io::Write::flush(&mut out);
    code
}

/// The hook the agent binary registers in `state.hooks.firewall_refresh`.
pub fn firewall_refresh_hook() -> Hook {
    std::sync::Arc::new(|s: AppState| {
        Box::pin(async move {
            if let Err(e) = firewall_refresh(s).await {
                tracing::warn!("firewall refresh: {e}");
            }
        })
    })
}

// ---------------------------------------------------------------- read side used by web and access

/// Python `geo_applied()`. Used by web (`/security`).
pub async fn geo_applied(s: &AppState) -> ApiResult<dto::GeoApplied> {
    Ok(region::geo_applied(s).await)
}

/// Python `perimeter_state(name)` (`lowtrust`, `originlock`). Used by web.
pub async fn perimeter_state(s: &AppState, name: &str) -> ApiResult<dto::PerimeterState> {
    nft::perimeter_state(s, name).await
}

/// Python `panic_state()`. Used by web.
pub async fn panic_state(s: &AppState) -> ApiResult<dto::PanicState> {
    Ok(lockdown::panic_state(s).await)
}

/// Python `f2b_bans(limit, ip, active)`. Used by web (`/security/log`).
pub async fn f2b_bans(s: &AppState, limit: Option<usize>, ip: Option<&str>, active: bool) -> ApiResult<Vec<dto::Ban>> {
    bans::f2b_bans(s, limit, ip, active).await
}

/// Python `f2b_jails()`. Used by web.
pub async fn f2b_jails(s: &AppState) -> ApiResult<Vec<dto::F2bJail>> {
    bans::f2b_jails(s).await
}

/// Python `crowdsec_state()`. Used by web.
pub async fn crowdsec_state(s: &AppState) -> ApiResult<dto::CrowdsecState> {
    crowdsec::crowdsec_state(s).await
}

/// Python `firewall_banned()`: addresses in Helm's and fail2ban's ban sets. Used by web (`/security/live`).
pub async fn firewall_banned(s: &AppState) -> ApiResult<std::collections::BTreeSet<String>> {
    nft::firewall_banned(s).await
}

/// Python `agent_port_state()` `{allowed, active}`. Used by web.
pub async fn agent_port_state(s: &AppState) -> ApiResult<dto::AgentPort> {
    Ok(agentfw::agent_port_state(s).await)
}

/// Python `nft_elements("helm-ssh", "allow4")`: entries in the SSH lock set, None when it is not loaded. Used by web.
pub async fn ssh_lock_entries(s: &AppState) -> ApiResult<Option<i64>> {
    Ok(nft::nft_elements(s, "helm-ssh", "allow4").await)
}

/// Python `crowdsec_decisions(ip=None)` (cscli JSON, opaque). Used by web (`/security/live`).
pub async fn crowdsec_decisions(s: &AppState, ip: Option<&str>) -> ApiResult<Vec<Value>> {
    crowdsec::crowdsec_decisions(s, ip).await
}

/// Python `cscli_json("alerts", "list", "--since", since, "-l", limit) or []` (opaque). Used by web.
pub async fn crowdsec_alerts(s: &AppState, since: &str, limit: u32) -> ApiResult<Vec<Value>> {
    crowdsec::crowdsec_alerts(s, since, limit).await
}

/// Python `cscli_cmd()`: the cscli argv prefix when CrowdSec is installed (host binary, or the container found by
/// the last lookup: the warmer refreshes it every 8 s, the ban watcher every 15 s).
pub fn cscli_cmd(s: &AppState) -> Option<Vec<String>> {
    crowdsec::cscli_cmd(s)
}

/// Python `emit(batch)`: ban and threat alerts, rate limited (used by web's threat pass).
pub fn emit(s: &AppState, batch: Vec<alerts::Alert>) {
    alerts::emit(s, batch);
}
