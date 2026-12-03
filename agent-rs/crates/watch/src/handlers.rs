//! Route handlers of the watch module. Every route is a signed read open to members.

use crate::dto;
use helm_core::prelude::*;

/// `GET /uptime?days=60` (clamped 1..90). Python: `uptime(days)`. 400 `invalid literal for int() with base 10: '<x>'`
/// when `days` is not an integer.
#[utoipa::path(get, path = "/uptime", tag = "watch", security(("helm" = [])), params(dto::DaysQuery),
    responses((status = 200, body = dto::Uptime), (status = 400, body = ErrorBody), (status = 401, body = ErrorBody)))]
pub async fn uptime(State(s): State<AppState>, _d: Device, q: PyQuery) -> ApiResult<Reply<dto::Uptime>> {
    let days = q.int_or("days", 60)?;
    Ok(Reply(crate::uptime::uptime(&s, days).await?))
}

/// `GET /incidents?days=30` (clamped 1..90). Python: `incidents(days)`. 400
/// `invalid literal for int() with base 10: '<x>'` when `days` is not an integer.
#[utoipa::path(get, path = "/incidents", tag = "watch", security(("helm" = [])), params(dto::DaysQuery),
    responses((status = 200, body = Vec<dto::Incident>), (status = 400, body = ErrorBody), (status = 401, body = ErrorBody)))]
pub async fn incidents(State(s): State<AppState>, _d: Device, q: PyQuery) -> ApiResult<Reply<Vec<dto::Incident>>> {
    let days = q.int_or("days", 30)?;
    Ok(Reply(crate::incidents::incidents(&s, days).await?))
}

/// `GET /certs` (cached 3600 s under `certs`). Python: `certs()` (Traefik `acme.json`; missing or broken: `[]`).
#[utoipa::path(get, path = "/certs", tag = "watch", security(("helm" = [])),
    responses((status = 200, body = Vec<dto::Cert>), (status = 400, body = ErrorBody), (status = 401, body = ErrorBody)))]
pub async fn certs(State(s): State<AppState>, _d: Device) -> ApiResult<Reply<Vec<dto::Cert>>> {
    Ok(Reply(crate::certs::certs_cached(&s).await?))
}

/// `GET /mail/activity`. Python: `mail_activity()` (Stalwart log, events of the last 24 h).
#[utoipa::path(get, path = "/mail/activity", tag = "watch", security(("helm" = [])),
    responses((status = 200, body = dto::MailActivity), (status = 401, body = ErrorBody)))]
pub async fn mail_activity(State(s): State<AppState>, _d: Device) -> ApiResult<Reply<dto::MailActivity>> {
    Ok(Reply(crate::mail::mail_activity(&s).await?))
}

/// `GET /mail` (cached 300 s under `mail`). Python: `mail_health()`. 400
/// `Install dig or host on the server to check DNS` when a domain must be checked and neither tool exists.
#[utoipa::path(get, path = "/mail", tag = "watch", security(("helm" = [])),
    responses((status = 200, body = dto::MailHealth), (status = 400, body = ErrorBody), (status = 401, body = ErrorBody)))]
pub async fn mail(State(s): State<AppState>, _d: Device) -> ApiResult<Reply<dto::MailHealth>> {
    Ok(Reply(crate::mail::mail_cached(&s).await?))
}

/// `GET /dns` (cached 300 s under `dns`). Python: `dns_check()`.
#[utoipa::path(get, path = "/dns", tag = "watch", security(("helm" = [])),
    responses((status = 200, body = Vec<dto::DnsRow>), (status = 400, body = ErrorBody), (status = 401, body = ErrorBody)))]
pub async fn dns(State(s): State<AppState>, _d: Device) -> ApiResult<Reply<Vec<dto::DnsRow>>> {
    Ok(Reply(crate::certs::dns_cached(&s).await?))
}
