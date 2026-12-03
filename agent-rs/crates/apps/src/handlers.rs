//! Route handlers of the apps module (Python function named in each doc). Extractor order is the order of failures:
//! signature (401/429), body (400), owner (403), query values (400).

use crate::util::{py_bool, py_str};
use crate::{containers as ctr, dto, logs, logwatch as lw, notes as nt, secrets as sec};
use axum::response::Response;
use helm_core::prelude::*;

/// `GET /containers` (any phone, cached 10 s under `containers`). Python: `containers()`. 400 with a JSON parse
/// message when `docker inspect` answers garbage (docker gone between two calls).
#[utoipa::path(get, path = "/containers", tag = "apps", security(("helm" = [])),
    responses((status = 200, body = Vec<dto::Container>), (status = 400, body = ErrorBody), (status = 401, body = ErrorBody),
              (status = 429, body = ErrorBody)))]
pub async fn containers(State(s): State<AppState>, _d: Device) -> ApiResult<Reply<Vec<dto::Container>>> {
    Ok(Reply(ctr::containers_cached(&s).await?))
}

/// `GET /logs/container/{name}?tail=200` (SSE). Python: `Handler.stream_container`. The name is the last path
/// segment; 400 `invalid literal for int() with base 10: '<tail>'` (checked first), then 400 `Bad container name`;
/// members get 403 `Only the owner phone can read this container's logs` for infrastructure containers
/// (`^(dokploy|coolify|stalwart|crowdsec|traefik|helm)`, case-insensitive, checked on the `docker inspect` name).
/// Runs `docker logs -f --timestamps --tail <1..2000> <name>` (stderr merged); frames `event: line`
/// `{"t": "<first 19 chars of the stamp>Z", "line": "..."}`; checks the device on the first line and every 200 lines.
#[utoipa::path(get, path = "/logs/container/{name}", tag = "apps", security(("helm" = [])),
    params(("name" = String, Path, description = "Container name"), dto::TailQuery),
    responses((status = 200, content_type = "text/event-stream", body = String), (status = 400, body = ErrorBody),
              (status = 401, body = ErrorBody), (status = 403, body = ErrorBody)))]
pub async fn container_logs(State(s): State<AppState>, device: Device, rest: Rest, q: PyQuery) -> Response {
    let name = rest.last_segment().to_owned();
    logs::respond(
        async move {
            let tail = q.int_or("tail", 200)?;
            logs::stream_container(s, device, &name, tail).await
        }
        .await,
    )
}

/// `GET /logs/deployment?path=` (SSE). Python: `Handler.stream_deployment`. The real path (symlinks and `..`
/// resolved) must be a regular file under the deploy logs folder (`$HELM_ROOT/etc/dokploy/logs/`), else 400
/// `Unknown deployment log`. Follows the file: frames `event: line` `{"t": "<now UTC>Z", "line": "..."}`; after 120 s
/// without a new line (or a revocation), `event: end` `{}`.
#[utoipa::path(get, path = "/logs/deployment", tag = "apps", security(("helm" = [])), params(dto::DeploymentLogQuery),
    responses((status = 200, content_type = "text/event-stream", body = String), (status = 400, body = ErrorBody),
              (status = 401, body = ErrorBody)))]
pub async fn deployment_logs(State(s): State<AppState>, device: Device, q: PyQuery) -> Response {
    let path = q.str_or("path", "").to_owned();
    logs::respond(logs::stream_deployment(s, device, path).await)
}

/// `GET /containers/history?name=&hours=24`. Python: `container_history`. 400 `invalid literal for int() with base
/// 10: '<hours>'` (checked first), then 400 `Bad container name`. Hours are clamped to 1..48.
#[utoipa::path(get, path = "/containers/history", tag = "apps", security(("helm" = [])), params(dto::HistoryQuery),
    responses((status = 200, body = Vec<dto::ContainerPoint>), (status = 400, body = ErrorBody), (status = 401, body = ErrorBody)))]
pub async fn container_history(State(s): State<AppState>, _d: Device, q: PyQuery) -> ApiResult<Reply<Vec<dto::ContainerPoint>>> {
    let hours = q.int_or("hours", 24)?;
    Ok(Reply(ctr::container_history(&s, q.str_or("name", ""), hours).await?))
}

/// `GET /notes`. Python: `notes_list`.
#[utoipa::path(get, path = "/notes", tag = "apps", security(("helm" = [])),
    responses((status = 200, body = Vec<dto::Note>), (status = 401, body = ErrorBody)))]
pub async fn notes(State(s): State<AppState>, _d: Device) -> ApiResult<Reply<Vec<dto::Note>>> {
    Ok(Reply(nt::notes_list(&s).await?))
}

/// `POST /notes` (owner). Python: `notes_set`; 400 `Bad service id`, `Notes are limited to 500 characters`; audits
/// `note_set` with the service id.
#[utoipa::path(post, path = "/notes", tag = "apps", security(("helm" = [])), request_body = dto::NoteBody,
    responses((status = 200, body = OkReply), (status = 400, body = ErrorBody), (status = 401, body = ErrorBody),
              (status = 403, body = ErrorBody)))]
pub async fn notes_set(State(s): State<AppState>, device: Device, LenientJson(b): LenientJson) -> ApiResult<Reply<OkReply>> {
    device.require_owner()?;
    let service_id = b.get("serviceId").map(py_str).unwrap_or_default();
    let text = b.get("text").map(py_str).unwrap_or_default();
    nt::notes_set(&s, &service_id, &text, device.name()).await?;
    s.audit(device.name(), "note_set", &service_id, &device.ip).await?;
    Ok(Reply(OkReply::YES))
}

/// `GET /logwatch`. Python: `logwatch_detections`.
#[utoipa::path(get, path = "/logwatch", tag = "apps", security(("helm" = [])),
    responses((status = 200, body = dto::Logwatch), (status = 401, body = ErrorBody)))]
pub async fn logwatch(State(s): State<AppState>, _d: Device) -> ApiResult<Reply<dto::Logwatch>> {
    Ok(Reply(lw::detections(&s)))
}

/// `PUT /logwatch/settings` (owner). Python: `extra_routes`; 400 `Burst must be a number from 3 to 1000, enabled
/// true or false`; saves `logwatch.json`, audits `logwatch_settings` `burst=<n> enabled=<True|False>`.
#[utoipa::path(put, path = "/logwatch/settings", tag = "apps", security(("helm" = [])), request_body = dto::LogwatchSettingsBody,
    responses((status = 200, body = dto::LogwatchSettings), (status = 400, body = ErrorBody), (status = 401, body = ErrorBody),
              (status = 403, body = ErrorBody)))]
pub async fn logwatch_settings(
    State(s): State<AppState>,
    device: Device,
    LenientJson(b): LenientJson,
) -> ApiResult<Reply<dto::LogwatchSettings>> {
    device.require_owner()?;
    let new = lw::validate(&b, &lw::raw_settings(&s))?;
    lw::save(&s, &new)?;
    s.audit(device.name(), "logwatch_settings", format!("burst={} enabled={}", new.burst, py_bool(new.enabled)), &device.ip).await?;
    Ok(Reply(lw::settings(&s)))
}

/// `GET /secrets/findings` (owner). Python: `secret_findings`.
#[utoipa::path(get, path = "/secrets/findings", tag = "apps", security(("helm" = [])),
    responses((status = 200, body = Vec<dto::SecretFinding>), (status = 401, body = ErrorBody), (status = 403, body = ErrorBody)))]
pub async fn secret_findings(State(s): State<AppState>, OwnerDevice(_d): OwnerDevice) -> ApiResult<Reply<Vec<dto::SecretFinding>>> {
    Ok(Reply(sec::secret_findings(&s).await?))
}
