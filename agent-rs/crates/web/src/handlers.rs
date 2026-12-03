//! Route handlers of the web module.

use crate::dto;
use helm_core::prelude::*;
use std::sync::Arc;

/// `GET /security` (cached 15 s under `security`). Python: `security()`. Each section that cannot be read carries
/// its own `error` (geo, lowTrust, originLock, agentPort, fail2ban, crowdsec, exposure); `accessLog` is the access
/// log in use.
#[utoipa::path(get, path = "/security", tag = "web", security(("helm" = [])),
    responses((status = 200, body = dto::Security), (status = 401, body = ErrorBody)))]
pub async fn security(State(s): State<AppState>, _d: Device) -> ApiResult<Reply<dto::Security>> {
    let st = s.clone();
    let out = s.cached("security", 15.0, move || async move { crate::security::security(&st).await }).await?;
    Ok(Reply(out))
}

/// `GET /security/live` (cached 10 s under `live`). Python: `live_attackers()`. Addresses of the last 15 minutes
/// that were flagged by fail2ban or CrowdSec, probed attack paths, were refused 5 times, got 10 404s or made 300
/// requests; most recent first, at most 50. 400 `Command failed: nft: ...` when the ban sets cannot be read.
#[utoipa::path(get, path = "/security/live", tag = "web", security(("helm" = [])),
    responses((status = 200, body = Vec<dto::Attacker>), (status = 400, body = ErrorBody), (status = 401, body = ErrorBody)))]
pub async fn live(State(s): State<AppState>, _d: Device) -> ApiResult<Reply<Vec<dto::Attacker>>> {
    let st = s.clone();
    let out = s.cached("live", 10.0, move || async move { crate::attackers::live_attackers(&st).await }).await?;
    Ok(Reply(out))
}

/// `GET /security/log` (owner, cached 30 s under `security_log`). Python: `security_log()`. fail2ban bans, CrowdSec
/// alerts, Helm's security actions and web refusals of the last hour, newest first, at most 200. 403
/// `Only the owner phone can do this`.
#[utoipa::path(get, path = "/security/log", tag = "web", security(("helm" = [])),
    responses((status = 200, body = Vec<dto::SecurityEvent>), (status = 401, body = ErrorBody), (status = 403, body = ErrorBody)))]
pub async fn security_log(State(s): State<AppState>, OwnerDevice(_d): OwnerDevice) -> ApiResult<Reply<Vec<dto::SecurityEvent>>> {
    let st = s.clone();
    let out = s.cached("security_log", 30.0, move || async move { crate::security::security_log(&st).await }).await?;
    Ok(Reply(out))
}

/// The day count of `GET /probes` (default 7, clamped 1..30 before it becomes a cache key).
pub fn probe_days(q: &PyQuery) -> ApiResult<i64> {
    q.clamped("days", 7, 1, 30)
}

/// `GET /probes?days=7` (cached 300 s under `probes:<days>`). Python: `probes(days)`. 400
/// `invalid literal for int() with base 10: '<days>'`.
#[utoipa::path(get, path = "/probes", tag = "web", security(("helm" = [])), params(dto::ProbesQuery),
    responses((status = 200, body = dto::Probes), (status = 400, body = ErrorBody), (status = 401, body = ErrorBody)))]
pub async fn probes(State(s): State<AppState>, _d: Device, q: PyQuery) -> ApiResult<Reply<dto::Probes>> {
    let days = probe_days(&q)?;
    let st = s.clone();
    let out = s.cached(&format!("probes:{days}"), 300.0, move || async move { crate::probes::probes(&st, days).await }).await?;
    Ok(Reply(out))
}

/// `GET /web` (cached 120 s under `web`, sorted by requests). Python: `web_stats()`.
#[utoipa::path(get, path = "/web", tag = "web", security(("helm" = [])),
    responses((status = 200, body = Vec<dto::Site>), (status = 401, body = ErrorBody)))]
pub async fn web(State(s): State<AppState>, _d: Device) -> ApiResult<Reply<Vec<dto::Site>>> {
    let sites: Arc<Vec<dto::Site>> = crate::sites::web_cached(&s).await?;
    let mut out: Vec<dto::Site> = sites.as_ref().clone();
    out.sort_by_key(|site| std::cmp::Reverse(site.requests));
    Ok(Reply(out))
}

/// `GET /web/host?name=`. 400 `Bad host name` (not a DOMAIN), 404 `Not found` (no traffic).
#[utoipa::path(get, path = "/web/host", tag = "web", security(("helm" = [])), params(dto::HostQuery),
    responses((status = 200, body = dto::Site), (status = 400, body = ErrorBody), (status = 401, body = ErrorBody),
              (status = 404, body = ErrorBody)))]
pub async fn web_host(State(s): State<AppState>, _d: Device, q: PyQuery) -> ApiResult<Reply<dto::Site>> {
    let host = q.str_or("name", "").to_lowercase();
    if !crate::patterns::is_domain(&host) {
        return Err(ApiError::bad("Bad host name"));
    }
    let sites = crate::sites::web_cached(&s).await?;
    sites.iter().find(|site| site.host == host).cloned().map(Reply).ok_or_else(ApiError::not_found)
}
