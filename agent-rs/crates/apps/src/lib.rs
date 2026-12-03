//! Apps: containers, container logs, deployment logs, container history, notes, log watch, secret scan.
//!
//! Python sources: `containers`, `task_stats`, `memory_history`, `sample_containers`, `container_history`,
//! `Handler.stream_container`, `Handler.stream_deployment`, `notes_list`, `notes_set`, `logwatch_settings`,
//! `logwatch_pass` (its `cron_check` part is helm-proxy's), `logwatch_detections`, `running_names`, `docker_logs`,
//! `secrets_pass`, `secret_findings`, `secret_sample`, `INFRA_CONTAINER`, `CONTAINER_NAME`, `SERVICE_ID`. See
//! OWNERSHIP.md.

pub mod containers;
pub mod dto;
pub mod handlers;
pub mod logs;
pub mod logwatch;
pub mod notes;
pub mod secrets;
pub mod util;

use axum::routing::{get, post, put};
use helm_core::prelude::*;
use utoipa::OpenApi;

pub use containers::{containers_cached, memory_history, task_stats};
pub use util::{container_name_ok, docker_logs, is_infra_container, mask, running_names, secret_sample, service_id_ok};

/// OpenAPI paths of this module.
#[derive(OpenApi)]
#[openapi(paths(
    handlers::containers,
    handlers::container_logs,
    handlers::deployment_logs,
    handlers::container_history,
    handlers::notes,
    handlers::notes_set,
    handlers::logwatch,
    handlers::logwatch_settings,
    handlers::secret_findings
))]
pub struct Doc;

/// The routes of this module.
pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::with_openapi(Doc::openapi())
        .route("/containers", get(handlers::containers))
        .route("/logs/container/", get(handlers::container_logs))
        .route("/logs/container/{*rest}", get(handlers::container_logs))
        .route("/logs/deployment", get(handlers::deployment_logs))
        .route("/containers/history", get(handlers::container_history))
        .route("/notes", get(handlers::notes).merge(post(handlers::notes_set)))
        .route("/logwatch", get(handlers::logwatch))
        .route("/logwatch/settings", put(handlers::logwatch_settings))
        .route("/secrets/findings", get(handlers::secret_findings))
}

/// Background passes of this module.
pub fn jobs() -> Vec<Job> {
    vec![
        // Python serve(): every(300, 60, sample_containers).
        Job::every("sample_containers", 300, 60, sample_containers),
        // Python serve(): every(1800, 120, secrets_pass).
        Job::every("secrets_pass", 1800, 120, secrets_pass),
        // Python serve(): every(60, 45, logwatch_pass) (its cron_check part belongs to helm-proxy).
        Job::every("logwatch_pass", 60, 45, logwatch_pass),
        // Python warmer(): keeps `containers` (10 s) warm, every 8 s.
        Job::every("warm_apps", 8, 0, warm),
    ]
}

/// Python `sample_containers()`.
pub async fn sample_containers(s: AppState) -> ApiResult<()> {
    containers::sample_containers(&s).await
}

/// Python `secrets_pass()`.
pub async fn secrets_pass(s: AppState) -> ApiResult<()> {
    secrets::secrets_pass(&s).await
}

/// Python `logwatch_pass()` without `cron_check`.
pub async fn logwatch_pass(s: AppState) -> ApiResult<()> {
    logwatch::logwatch_pass(&s).await
}

/// Python `warmer()` entry `("containers", 10, containers)`: a failure is logged by the job runner and the next run
/// tries again.
pub async fn warm(s: AppState) -> ApiResult<()> {
    containers_cached(&s).await.map(|_| ())
}
