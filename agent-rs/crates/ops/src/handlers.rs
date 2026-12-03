//! Route handlers of the ops module.

use crate::{disk, dto, events, host, pg, py, watchdog};
use axum::response::Response;
use helm_core::events::EventDoc;
use helm_core::prelude::*;

/// `GET /stats` (any phone, never cached). Python: `stats()`.
#[utoipa::path(get, path = "/stats", tag = "ops", security(("helm" = [])),
    responses((status = 200, body = dto::Stats), (status = 401, body = ErrorBody)))]
pub async fn stats(State(s): State<AppState>, _d: Device) -> ApiResult<Reply<dto::Stats>> {
    Ok(Reply(host::stats(&s).await?))
}

/// `GET /host` (cached 30 s under `host`). Python: `host()`.
#[utoipa::path(get, path = "/host", tag = "ops", security(("helm" = [])),
    responses((status = 200, body = dto::Host), (status = 400, body = ErrorBody), (status = 401, body = ErrorBody)))]
pub async fn host(State(s): State<AppState>, _d: Device) -> ApiResult<Reply<dto::Host>> {
    Ok(Reply(crate::host_cached(&s).await?))
}

/// `GET /events/history?limit=100`: the last `limit` (1..300) events of the ring buffer (300), newest first.
/// `owners_only` events never enter the history (Python `publish`), so every phone sees the same list.
#[utoipa::path(get, path = "/events/history", tag = "ops", security(("helm" = [])), params(dto::HistoryQuery),
    responses((status = 200, body = Vec<EventDoc>), (status = 400, body = ErrorBody), (status = 401, body = ErrorBody)))]
pub async fn events_history(State(s): State<AppState>, _d: Device, q: PyQuery) -> ApiResult<Reply<Vec<Value>>> {
    let limit = q.clamped("limit", 100, 1, 300)?;
    Ok(Reply(events::history(&s, limit)))
}

/// `GET /events`: Server-Sent Events. 503 `Too many live connections` past 20 subscribers. Each event is
/// `event: <type>\ndata: <json without "type">\n\n`; `: keepalive\n\n` after 25 s idle; the stream ends when the
/// phone is revoked or the agent stops. Owner-only events reach owner phones only.
#[utoipa::path(get, path = "/events", tag = "ops", security(("helm" = [])),
    responses((status = 200, content_type = "text/event-stream", body = String), (status = 401, body = ErrorBody),
              (status = 503, body = ErrorBody)))]
pub async fn events(State(s): State<AppState>, d: Device) -> ApiResult<Response> {
    events::stream(s, &d)
}

/// `GET /watchdog`: watched config files and their changes. Python: `watchdog_list()`.
#[utoipa::path(get, path = "/watchdog", tag = "ops", security(("helm" = [])),
    responses((status = 200, body = Vec<dto::WatchedFile>), (status = 401, body = ErrorBody)))]
pub async fn watchdog(State(s): State<AppState>, _d: Device) -> ApiResult<Reply<Vec<dto::WatchedFile>>> {
    Ok(Reply(watchdog::watchdog_list(&s).await?))
}

/// `GET /watchdog/diff?path=&a=&b=` (owner). 400 `Bad version`, `Unknown version`.
#[utoipa::path(get, path = "/watchdog/diff", tag = "ops", security(("helm" = [])), params(dto::DiffQuery),
    responses((status = 200, body = Vec<dto::DiffLine>), (status = 400, body = ErrorBody), (status = 401, body = ErrorBody),
              (status = 403, body = ErrorBody)))]
pub async fn watchdog_diff(State(s): State<AppState>, OwnerDevice(_d): OwnerDevice, q: PyQuery) -> ApiResult<Reply<Vec<dto::DiffLine>>> {
    Ok(Reply(watchdog::watchdog_diff(&s, q.str_or("path", ""), q.str_or("a", ""), q.str_or("b", "")).await?))
}

/// `GET /disk/preview` (cached 60 s under `disk_preview`). Python: `disk_preview()`.
#[utoipa::path(get, path = "/disk/preview", tag = "ops", security(("helm" = [])),
    responses((status = 200, body = dto::DiskPreview), (status = 400, body = ErrorBody), (status = 401, body = ErrorBody)))]
pub async fn disk_preview(State(s): State<AppState>, _d: Device) -> ApiResult<Reply<dto::DiskPreview>> {
    let st = s.clone();
    Ok(Reply(s.cached("disk_preview", 60.0, move || disk::disk_preview(st)).await?))
}

/// `POST /disk/clean` (owner). 400 `Choose what to clean`, `Busy, try again`. Publishes `cleanup_done`, drops the
/// `dockerdf` and `disk_preview` caches, audits `disk_clean` with the comma-joined items.
#[utoipa::path(post, path = "/disk/clean", tag = "ops", security(("helm" = [])), request_body = dto::CleanBody,
    responses((status = 200, body = dto::Cleaned), (status = 400, body = ErrorBody), (status = 401, body = ErrorBody),
              (status = 403, body = ErrorBody)))]
pub async fn disk_clean(State(s): State<AppState>, device: Device, LenientJson(b): LenientJson) -> ApiResult<Reply<dto::Cleaned>> {
    device.require_owner()?;
    let items = disk::clean_choice(b.get("items"))?;
    let freed = disk::disk_clean(&s, &items).await?;
    // Python audits the list as sent (duplicates included); it is known to hold strings only by now.
    let sent: Vec<String> = b.get("items").and_then(Value::as_array).into_iter().flatten().map(py::py_str).collect();
    s.audit(device.name(), "disk_clean", sent.join(","), &device.ip).await?;
    Ok(Reply(dto::Cleaned { freed_bytes: freed }))
}

/// `GET /db/{container}[/...]?database=` (owner; the container is the first segment). 400 `Bad container name`,
/// `That container is not a Postgres database`, `The platform's own database holds its secrets and is not available
/// from the app`, `Unknown database`.
#[utoipa::path(get, path = "/db/{container}", tag = "ops", security(("helm" = [])),
    params(("container" = String, Path, description = "Postgres container name"), dto::DbQuery),
    responses((status = 200, body = dto::DbInfo), (status = 400, body = ErrorBody), (status = 401, body = ErrorBody),
              (status = 403, body = ErrorBody)))]
pub async fn db_info(
    State(s): State<AppState>,
    OwnerDevice(_d): OwnerDevice,
    Rest(rest): Rest,
    q: PyQuery,
) -> ApiResult<Reply<dto::DbInfo>> {
    let container = Rest(rest).first_segment().to_owned();
    Ok(Reply(pg::db_info(&s, &container, q.get("database")).await?))
}

/// `POST /db/{container}/query` (owner; any other POST under `/db/` is 403 `Only the owner phone can do this`, the
/// guarded-prefix answer of the fallback). 400 `Write one query, under 4000 characters`, `Only one read-only query:
/// SELECT, WITH, SHOW, EXPLAIN, TABLE or VALUES`, `This function reads server files, ends sessions or changes
/// settings: it is not available from the app`, plus the `GET /db` errors. Audits `sql_query` with the SQL (200
/// chars).
#[utoipa::path(post, path = "/db/{container}/query", tag = "ops", security(("helm" = [])),
    params(("container" = String, Path, description = "Postgres container name")), request_body = dto::SqlBody,
    responses((status = 200, body = dto::SqlResult), (status = 400, body = ErrorBody), (status = 401, body = ErrorBody),
              (status = 403, body = ErrorBody)))]
pub async fn db_query(
    State(s): State<AppState>,
    device: Device,
    Rest(rest): Rest,
    JsonObject(b): JsonObject,
) -> ApiResult<Reply<dto::SqlResult>> {
    device.require_owner()?;
    if !format!("/db/{rest}").ends_with("/query") {
        return Err(ApiError::owner_only());
    }
    let container = Rest(rest).first_segment().to_owned();
    let sql = b.get("sql").map_or_else(String::new, py::py_str);
    let database = match b.get("database") {
        Some(Value::String(d)) if !d.is_empty() => Some(d.clone()),
        // Python compares the value with the names: a number or a list never matches (`Unknown database`). A NUL
        // cannot be in a Postgres name.
        Some(v) if helm_core::py::truthy(v) => Some("\0".to_owned()),
        _ => None,
    };
    let result = pg::db_query(&s, &container, &sql, database.as_deref()).await?;
    s.audit(device.name(), "sql_query", helm_core::py::truncate_chars(&sql, 200), &device.ip).await?;
    Ok(Reply(result))
}
