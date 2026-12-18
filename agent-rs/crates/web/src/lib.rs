//! Web: security overview, live attackers, security log, probes, traffic and threat passes, per-site statistics.
//!
//! Python sources: `security`, `exposure`, `unproxied_hosts`, `access_by_ip`, `live_attackers`, `web_rejections`,
//! `security_log`, `SECURITY_ACTIONS`, `SUSPECT_PATH`, `SCANNER`, `probe_*`, `probes`, `count_real`,
//! `traffic_pass`, `threat_pass`, `new_site`, `aggregate_web`, `web_stats`, `DOMAIN`, the `quiet_profile` inputs
//! (traffic slots) and `real_recent`. Access log primitives are `helm_core::accesslog`. See OWNERSHIP.md.

pub mod attackers;
pub mod dto;
pub mod handlers;
pub mod logline;
pub mod patterns;
pub mod probes;
pub mod security;
pub mod shield_io;
pub mod sites;
pub mod traffic;

use axum::routing::get;
use helm_core::prelude::*;
use utoipa::OpenApi;

pub use shield_io::{RealShield, ShieldReads, set_shield};

/// OpenAPI paths of this module.
#[derive(OpenApi)]
#[openapi(paths(handlers::security, handlers::live, handlers::security_log, handlers::probes, handlers::web, handlers::web_host))]
pub struct Doc;

/// The routes of this module.
pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::with_openapi(Doc::openapi())
        .route("/security", get(handlers::security))
        .route("/security/live", get(handlers::live))
        .route("/security/log", get(handlers::security_log))
        .route("/probes", get(handlers::probes))
        .route("/web", get(handlers::web))
        .route("/web/host", get(handlers::web_host))
}

/// Background passes of this module.
pub fn jobs() -> Vec<Job> {
    vec![
        // Python serve(): every(600, 90, traffic_pass): traffic slots (reboot quiet slot) and probe hits.
        Job::every("traffic_pass", 600, 90, traffic_pass),
        // Python serve(): every(60, 30, threat_pass): alerts on attacks in progress.
        Job::every("threat_pass", 60, 30, threat_pass),
        Job::every("judge_pass", 60, 40, judge_pass),
        // Python warmer(): keeps `web` (120 s) and `probes:7` (300 s) warm, every 8 s.
        Job::every("warm_web", 8, 0, warm),
    ]
}

/// Python `traffic_pass()`: see [`traffic::traffic_pass`].
pub async fn traffic_pass(s: AppState) -> ApiResult<()> {
    traffic::traffic_pass(s).await
}

/// Python `threat_pass()`: see [`attackers::threat_pass`].
pub async fn threat_pass(s: AppState) -> ApiResult<()> {
    attackers::threat_pass(s).await
}

/// Life bans: see [`attackers::judge_pass`].
pub async fn judge_pass(s: AppState) -> ApiResult<()> {
    attackers::judge_pass(s).await
}

/// Python `warmer()`'s web keys: `cached("web", 120, web_stats)` and `cached("probes:7", 300, probes(7))`. A failure
/// is logged (`warm <key>: <e>`) and does not stop the other key.
pub async fn warm(s: AppState) -> ApiResult<()> {
    if let Err(e) = sites::web_cached(&s).await {
        tracing::warn!("warm web: {e}");
    }
    let st = s.clone();
    if let Err(e) = s.cached("probes:7", 300.0, move || async move { probes::probes(&st, 7).await }).await {
        tracing::warn!("warm probes:7: {e}");
    }
    Ok(())
}

/// Traffic per half-hour slot over the learning window, for the reboot planner (Python `quiet_profile` inputs read
/// from `traffic_slots`). Used by maint: `(real_by_slot, all_by_slot, days_learned)`.
pub async fn traffic_by_slot(s: &AppState) -> ApiResult<(Vec<i64>, Vec<i64>, i64)> {
    traffic::traffic_by_slot(s).await
}

/// Python `real_recent(minutes)`: real visitors in the last minutes (the reboot planner's traffic spike check). Used
/// by maint.
pub async fn real_recent(s: &AppState, minutes: i64) -> ApiResult<i64> {
    traffic::real_recent(s, minutes).await
}
