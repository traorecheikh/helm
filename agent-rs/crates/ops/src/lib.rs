//! Ops: host statistics and sampler, the live event stream, the config watchdog, Docker disk cleanup, the
//! read-only Postgres browser, the notification outbox and the background warmers of host data.
//!
//! Python sources: `meminfo`, `net_bytes`, `sample_history`, `disk_full_in_days`, `sampler`, `stats`,
//! `top_consumers`, `host`, `stream_events`, `history`, `config_pass`, `diff_counts`, `watchdog_list`,
//! `watchdog_diff`, `networks`, `CLEAN_ITEMS`, `disk_preview`, `disk_clean`, `postgres_container`, `psql`,
//! `query_rows`, `old_psql_rows`, `db_info`, `db_query`, `READ_ONLY_SQL`, `UNSAFE_SQL`, `outbox_pass`. See
//! OWNERSHIP.md.

pub mod difflib;
pub mod disk;
pub mod dto;
pub mod events;
pub mod handlers;
pub mod host;
pub mod networks;
pub mod outbox;
pub mod pg;
pub mod py;
pub mod state;
pub mod watchdog;

use axum::routing::{get, post};
use helm_core::prelude::*;
use utoipa::OpenApi;

pub use state::OpsState;

/// OpenAPI paths of this module.
#[derive(OpenApi)]
#[openapi(paths(
    handlers::stats,
    handlers::host,
    handlers::events_history,
    handlers::events,
    handlers::watchdog,
    handlers::watchdog_diff,
    handlers::disk_preview,
    handlers::disk_clean,
    handlers::db_info,
    handlers::db_query
))]
pub struct Doc;

/// The routes of this module. `/db/` and `/db/{*rest}` answer GET (info of the first segment) and POST (only
/// `.../query`; any other POST there is the guarded fallback's 403).
pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::with_openapi(Doc::openapi())
        .route("/stats", get(handlers::stats))
        .route("/host", get(handlers::host))
        .route("/events/history", get(handlers::events_history))
        .route("/events", get(handlers::events))
        .route("/watchdog", get(handlers::watchdog))
        .route("/watchdog/diff", get(handlers::watchdog_diff))
        .route("/disk/preview", get(handlers::disk_preview))
        .route("/disk/clean", post(handlers::disk_clean))
        .route("/db/", get(handlers::db_info).post(handlers::db_query))
        .route("/db/{*rest}", get(handlers::db_info).post(handlers::db_query))
}

/// Background passes of this module.
pub fn jobs() -> Vec<Job> {
    vec![
        // Python serve(): supervise(sampler): CPU and network every 5 s, memory/disk points every 15 min
        // (mem.json/disk.json loaded at start).
        Job::supervised("sampler", 30, sampler),
        // Python serve(): every(60, 5, config_pass): snapshots watched config files into config_versions.
        Job::every("config_pass", 60, 5, config_pass),
        // Python serve(): every(30, 10, outbox_pass): publishes the events queued in STATE/outbox.jsonl by other
        // processes (reboot-if-safe, helm-hook), renaming it to outbox.jsonl.read first.
        Job::every("outbox_pass", 30, 10, outbox_pass),
        // Python warmer(): keeps `host` (30 s) and `networks` (60 s) warm, every 8 s.
        Job::every("warm_ops", 8, 0, warm),
    ]
}

/// Before serving (Python `serve()`): loads `STATE/mem.json` and `STATE/disk.json` into the in-memory histories
/// (events.json is loaded by core's `Events::load_history`).
pub async fn startup(s: &AppState) -> ApiResult<()> {
    host::load_histories(s);
    Ok(())
}

/// Python `sampler()`: runs until the agent stops; a failure (unreadable `/proc`) ends the run and the supervisor
/// restarts it after 30 s.
pub async fn sampler(s: AppState) -> ApiResult<()> {
    host::sampler(s).await
}

/// Python `config_pass()`.
pub async fn config_pass(s: AppState) -> ApiResult<()> {
    watchdog::config_pass(s).await
}

/// Python `outbox_pass()`.
pub async fn outbox_pass(s: AppState) -> ApiResult<()> {
    outbox::outbox_pass(s).await
}

/// `GET /host`'s value (cached 30 s under `host`).
pub async fn host_cached(s: &AppState) -> ApiResult<dto::Host> {
    let st = s.clone();
    s.cached("host", 30.0, move || host::host(st)).await
}

/// Warms `host` and `networks` (Python `warmer()` entries); one failing entry does not stop the other.
pub async fn warm(s: AppState) -> ApiResult<()> {
    if let Err(e) = host_cached(&s).await {
        tracing::warn!("warm host: {e}");
    }
    if let Err(e) = networks::networks_cached(&s).await {
        tracing::warn!("warm networks: {e}");
    }
    Ok(())
}
