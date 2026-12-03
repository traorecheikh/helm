//! Proxy: Dokploy and Coolify passthrough, scheduled jobs, environment history and the cron check.
//!
//! Python sources: `authed` `/dokploy/` and `/coolify/` branches, `PROXY_GET`, `PROXY_POST`, `PROXY_OWNER`,
//! `PROXY_FIELDS`, `SECRET_FIELD`, `ALWAYS_SECRET`, `COOLIFY_READ`, `COOLIFY_ACTION`, `redact`, `proxy_view`,
//! `audit_detail`, `projects_with_app_names`, `containers_with_app_names`, `ONE_ENDPOINT`, `all_schedules`,
//! `backup_slots`, `env_pass`, `env_target`, `env_history`, `env_diff`, `parse_env`, `mask`, `cron_parse`,
//! `cron_prev`, `cron_check`, `cron_late`, `CRON_MACROS`, `CRON_NAMES`. The HTTP clients themselves are
//! `helm_core::clients`. See OWNERSHIP.md.

pub mod cron;
pub mod dto;
pub mod env;
pub mod handlers;
pub mod names;
pub mod rules;

use axum::routing::{any, get};
use helm_core::prelude::*;
use utoipa::OpenApi;

pub use cron::{BadCron, Cron, all_schedules, backup_slots, cron_check, cron_late, cron_parse, cron_prev};
pub use env::{env_diff, env_history, env_pass, env_target, mask, parse_env};
pub use names::{containers_with_app_names, fetch_projects_with_app_names, projects_with_app_names};
pub use rules::{audit_detail, proxy_view, redact};

/// OpenAPI paths of this module.
#[derive(OpenApi)]
#[openapi(paths(
    handlers::dokploy,
    handlers::dokploy_get,
    handlers::dokploy_put,
    handlers::coolify,
    handlers::schedules,
    handlers::env_history,
    handlers::env_diff
))]
pub struct Doc;

/// The routes of this module. The prefix routes are mounted twice (bare prefix and `{*rest}`) and read the raw
/// remainder with [`Rest`], like Python's `path.split("/", 2)[2]`.
pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::with_openapi(Doc::openapi())
        .route("/dokploy/", any(handlers::dokploy))
        .route("/dokploy/{*rest}", any(handlers::dokploy))
        .route("/coolify/", any(handlers::coolify))
        .route("/coolify/{*rest}", any(handlers::coolify))
        .route("/schedules", get(handlers::schedules))
        .route("/env/history", get(handlers::env_history))
        .route("/env/diff", get(handlers::env_diff))
}

/// Background passes of this module.
pub fn jobs() -> Vec<Job> {
    vec![
        // Python serve(): every(900, 30, env_pass): environment versions of every service.
        Job::every("env_pass", 900, 30, env_pass),
        // Python logwatch_pass(): cron_check() at most every 300 s (missed scheduled jobs).
        Job::every("cron_check", 300, 45, cron_check),
        // Python warmer(): keeps `proxy:project.all:` (10 s) warm, every 8 s.
        Job::every("warm_proxy", 8, 0, warm),
    ]
}

/// Warms this module's cached reads (Python `warmer()`: `cached("proxy:project.all:", 10, projects_with_app_names)`).
pub async fn warm(s: AppState) -> ApiResult<()> {
    projects_with_app_names(&s).await;
    Ok(())
}
