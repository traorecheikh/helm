//! Watch: uptime monitoring, incidents, certificates, DNS, mail health and activity, Docker events.
//!
//! Python sources: `service_states`, `http_check`, `http_status`, `cert_expiry`, `uptime_pass`, `uptime_monitor`,
//! `uptime`, `docker_events`, `rule_hosts`, `routed_hosts`, `resolve`, `incidents`, `INCIDENT_CAUSES`, `certs`,
//! `dns_check`, `dns_query`, `mail_queue`, `mail_domain`, `mail_field`, `mail_kind`, `mail_pass`, `mail_activity`,
//! `mail_alerts`, `mail_health`. See OWNERSHIP.md.

pub mod certs;
pub mod dto;
pub mod handlers;
pub mod incidents;
pub mod mail;
pub mod probe;
pub mod pyfmt;
pub mod uptime;

use axum::routing::get;
use helm_core::prelude::*;
use utoipa::OpenApi;

pub use certs::dns_cached;
pub use probe::{Family, Probe, ProbeOptions, RealProbe, set_probe};
pub use uptime::{monitor_pass, routed_hosts};

/// OpenAPI paths of this module.
#[derive(OpenApi)]
#[openapi(paths(handlers::uptime, handlers::incidents, handlers::certs, handlers::mail_activity, handlers::mail, handlers::dns))]
pub struct Doc;

/// The routes of this module.
pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::with_openapi(Doc::openapi())
        .route("/uptime", get(handlers::uptime))
        .route("/incidents", get(handlers::incidents))
        .route("/certs", get(handlers::certs))
        .route("/mail/activity", get(handlers::mail_activity))
        .route("/mail", get(handlers::mail))
        .route("/dns", get(handlers::dns))
}

/// Background passes of this module.
pub fn jobs() -> Vec<Job> {
    vec![
        // Python serve(): supervise(uptime_monitor) = every(60, 0, uptime_pass).
        Job::every("uptime_monitor", 60, 0, uptime::uptime_pass),
        // Python serve(): supervise(docker_events): `docker events` stream (restarted 5 s after it ends, 300 s
        // when docker cannot be started).
        Job::supervised("docker_events", 30, uptime::docker_events),
        // Python serve(): every(60, 15, mail_pass).
        Job::every("mail_pass", 60, 15, mail::mail_pass),
        // Python warmer(): keeps `certs` (3600 s), `mail` (300 s), `dns` (300 s) warm, every 8 s.
        Job::every("warm_watch", 8, 0, warm),
    ]
}

/// Python `uptime_monitor()`: one uptime pass (the job repeats it every 60 s).
pub async fn uptime_monitor(s: AppState) -> ApiResult<()> {
    uptime::uptime_pass(s).await
}

/// Python `docker_events()`.
pub async fn docker_events(s: AppState) -> ApiResult<()> {
    uptime::docker_events(s).await
}

/// Python `mail_pass()`.
pub async fn mail_pass(s: AppState) -> ApiResult<()> {
    mail::mail_pass(s).await
}

/// Python `warmer()` for this module's keys: each failure is logged, the others still run.
pub async fn warm(s: AppState) -> ApiResult<()> {
    if let Err(e) = certs::certs_cached(&s).await {
        tracing::warn!("warm certs: {e}");
    }
    if let Err(e) = mail::mail_cached(&s).await {
        tracing::warn!("warm mail: {e}");
    }
    if let Err(e) = certs::dns_cached(&s).await {
        tracing::warn!("warm dns: {e}");
    }
    Ok(())
}

/// Python `http_status(host)` (used by maint's deploy verification): the status of `GET https://<host>/`, 0 when
/// unreachable.
pub async fn http_status(s: &AppState, host: &str) -> u16 {
    probe::probe(s).http_status(host).await
}
