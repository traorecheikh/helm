//! Maint: system updates, reboot planning (`reboot-if-safe`), Trivy vulnerability scans and automatic fixes.
//!
//! Python sources: `apt_pending`, `rb_load`/`rb_save`, `quiet_profile`, `next_slot`, `real_recent`, `deadline`,
//! `reboot_final`, `reboot_reason`, `reboot_status`, `updates_center`, `host_command`, `updates_job`,
//! `updates_install`, `vuln_fix_host`, `reboot_schedule`, `reboot_cancel`, `set_auto_reboot`, `schedule_timer`,
//! `stop_timer`, `reboot_busy`, `reboot_plan_pass`, `reboot_if_safe`, `reboot_followup`, `unattended_status`,
//! `needrestart_status`, `trivy_run`, `scan_findings`, `running_containers`, `svc_key`, `service_owners`,
//! `owner_of`, `audit_start`, `audit_pass`, `audit_run`, `critical_keys`, `autofix_*`, `vuln_redeploy`, `redeploy`.
//! See OWNERSHIP.md.
//!
//! Layout: [`apt`] (updates), [`quiet`] (the quiet half hour), [`store`] (`reboot.json`, `autofix.json`),
//! [`reboot`] (timer, planner, `reboot-if-safe`, follow-up), [`vulns`] (Trivy, owners, autofix), [`visitors`]
//! (`real_recent`), [`seams`] (in-memory state and the parts tests replace).

pub mod dto;
pub mod handlers;
pub mod seams;

pub(crate) mod apt;
pub(crate) mod quiet;
pub(crate) mod reboot;
pub(crate) mod store;
pub(crate) mod util;
pub(crate) mod visitors;
pub(crate) mod vulns;

#[cfg(test)]
mod tests;

use axum::routing::{get, post, put};
use helm_core::prelude::*;
use utoipa::OpenApi;

pub use seams::{Platform, RealPlatform, Seams, record_monitor_pass, set_monitor_source, set_seams};
pub use vulns::{Owners, service_owners};

/// OpenAPI paths of this module.
#[derive(OpenApi)]
#[openapi(paths(
    handlers::updates,
    handlers::updates_install,
    handlers::updates_settings,
    handlers::reboot_schedule,
    handlers::reboot_cancel,
    handlers::vulns,
    handlers::vulns_run,
    handlers::vulns_redeploy,
    handlers::vulns_fix_host,
    handlers::vulns_autofix
))]
pub struct Doc;

/// The routes of this module.
pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::with_openapi(Doc::openapi())
        .route("/updates", get(handlers::updates))
        .route("/updates/install", post(handlers::updates_install))
        .route("/updates/settings", put(handlers::updates_settings))
        .route("/reboot/schedule", post(handlers::reboot_schedule))
        .route("/reboot/cancel", post(handlers::reboot_cancel))
        .route("/vulns", get(handlers::vulns))
        .route("/vulns/run", post(handlers::vulns_run))
        .route("/vulns/redeploy", post(handlers::vulns_redeploy))
        .route("/vulns/fix-host", post(handlers::vulns_fix_host))
        .route("/vulns/autofix", put(handlers::vulns_autofix))
}

/// Background passes of this module.
pub fn jobs() -> Vec<Job> {
    vec![
        // Python serve(): threading.Thread(target=reboot_followup) at start: reports the result of the reboot that
        // just happened (`reboot_done` / `reboot_failed` event, history, `last`).
        Job::once("reboot_followup", 0, reboot_followup),
        // Python serve(): every(300, 20, reboot_plan_pass): plans the automatic reboot in the quiet slot.
        Job::every("reboot_plan_pass", 300, 20, reboot_plan_pass),
        // Python serve(): every(600, 300, audit_pass): daily Trivy scan in the quiet window (or after 48 h).
        Job::every("audit_pass", 600, 300, audit_pass),
        // Python warmer(): keeps `updates_center` (600 s) warm, every 8 s.
        Job::every("warm_maint", 8, 0, warm),
    ]
}

/// Python `reboot_followup()`: once at start, reports the reboot that just happened.
pub async fn reboot_followup(s: AppState) -> ApiResult<()> {
    reboot::reboot_followup(&s).await
}

/// Before serving (Python `serve()`: `clear_stale_updates_flag()`): removes UPDATES_FLAG unless the apt unit
/// (`helm-apt.service`) is active.
pub async fn startup(s: &AppState) -> ApiResult<()> {
    apt::clear_stale_updates_flag(s).await;
    Ok(())
}

/// Python `reboot_plan_pass()` (every 300 s).
pub async fn reboot_plan_pass(s: AppState) -> ApiResult<()> {
    reboot::reboot_plan_pass(&s).await
}

/// Python `audit_pass()` (every 600 s).
pub async fn audit_pass(s: AppState) -> ApiResult<()> {
    vulns::audit_pass(&s).await
}

/// Warms `updates_center` (Python `warmer()`: `cached("updates_center", 600, updates_center)` every 8 s).
pub async fn warm(s: AppState) -> ApiResult<()> {
    apt::center_cached(&s).await.map(|_| ())
}

/// CLI `helm-agent reboot-if-safe` (Python `reboot_if_safe()`, run by the systemd timer): reboots when no deploy,
/// apt or real traffic is in progress, else reschedules or skips. Always exits 0 (Python never failed the unit: a
/// failed transient unit would block the next `systemd-run` with the same name).
pub async fn reboot_if_safe(s: &AppState) -> i32 {
    reboot::reboot_if_safe(s).await
}
