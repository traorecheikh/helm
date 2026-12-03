//! Route handlers of the proxy module.

use crate::names::{self, containers_with_app_names, fetch_projects_with_app_names};
use crate::rules::{PROXY_GET, PROXY_OWNER, PROXY_POST, audit_detail, coolify_action, coolify_read, extra_fields, proxy_view};
use crate::{cron, dto, env};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use helm_core::clients::{self, Passthrough};
use helm_core::extract::parse_json_body;
use helm_core::prelude::*;
use helm_core::py::truncate_chars;
use http::Method;

/// TTL of a cached platform read.
const READ_TTL: f64 = 8.0;

fn respond(result: ApiResult<Passthrough>) -> Response {
    match result {
        Ok(p) => p.into_response(),
        Err(e) => e.into_response(),
    }
}

/// `GET|POST|PUT /dokploy/{procedure}`: Dokploy tRPC passthrough. Python: `authed` `/dokploy/` branch.
///
/// * procedure (everything after `/dokploy/`, not percent-decoded) not in `PROXY_GET` (GET) or `PROXY_POST` (POST,
///   PUT): 403 `This Dokploy action is not allowed from the app`; in `PROXY_OWNER` for a member: 403 `Only the owner
///   phone can do this`.
/// * POST and PUT: body must be a JSON object (400 `Send a JSON object`, or the JSON error); fields outside
///   `PROXY_FIELDS[procedure]`: 403 `These fields cannot be changed from the app: <sorted, comma separated>`;
///   audited `dokploy.<procedure>` with the `<key>Id=<value>` pairs of the body (never the values sent); every
///   `proxy:*` cache key is dropped after the call. (Python skipped the field check and the audit for PUT.)
/// * GET: cached 8 s under `proxy:<procedure>:<raw query>` (`project.all` and `docker.getContainers` get each
///   service's `appName`); an answer with a status >= 400 is not kept; members (and everyone for `destination.all`)
///   get secret fields blanked (`""` for strings, `null` otherwise).
/// * Dokploy's status and body are returned as they are (never translated). 503 `Dokploy is not configured`, 503
///   `Dokploy is not reachable`, 504 `Dokploy did not answer in time. Check the result before trying again.` (a POST
///   that may have reached Dokploy is never sent twice).
#[utoipa::path(post, path = "/dokploy/{procedure}", tag = "proxy", security(("helm" = [])),
    params(("procedure" = String, Path, description = "Dokploy tRPC procedure, e.g. application.redeploy")),
    request_body(content = Object, description = "Dokploy input object"),
    responses((status = 200, body = serde_json::Value, description = "Dokploy's answer, passed through"), (status = 400, body = ErrorBody),
              (status = 401, body = ErrorBody), (status = 403, body = ErrorBody), (status = 503, body = ErrorBody),
              (status = 504, body = ErrorBody), (status = "default", body = serde_json::Value, description = "Dokploy's own error status and body, passed through")))]
pub async fn dokploy(
    State(s): State<AppState>,
    device: Device,
    method: Method,
    q: PyQuery,
    Rest(procedure): Rest,
    RawBody(body): RawBody,
) -> Response {
    respond(dokploy_call(&s, &device, &method, &q.raw, procedure, body).await)
}

async fn dokploy_call(
    s: &AppState,
    device: &Device,
    method: &Method,
    query: &str,
    procedure: String,
    body: Bytes,
) -> ApiResult<Passthrough> {
    let read = *method == Method::GET;
    let allowed = if read { &*PROXY_GET } else { &*PROXY_POST };
    if !allowed.contains(&procedure) {
        return Err(ApiError::Forbidden("This Dokploy action is not allowed from the app".into()));
    }
    if PROXY_OWNER.contains(&procedure) {
        device.require_owner()?;
    }
    if !read {
        let Value::Object(data) = parse_json_body(&body)? else { return Err(ApiError::bad("Send a JSON object")) };
        let extra = extra_fields(&procedure, &data);
        if !extra.is_empty() {
            let names: Vec<String> = extra.into_iter().collect();
            return Err(ApiError::Forbidden(format!("These fields cannot be changed from the app: {}", names.join(", "))));
        }
        s.audit(device.name(), &format!("dokploy.{procedure}"), audit_detail(&body), &device.ip).await?;
        let answer = clients::dokploy(s, method, &procedure, query, body).await;
        s.cache.pop_prefix("proxy:");
        return Ok(answer);
    }
    let key = format!("proxy:{procedure}:{query}");
    let (st, name, q) = (s.clone(), procedure.clone(), query.to_owned());
    let answer = s
        .cached(&key, READ_TTL, move || async move {
            match name.as_str() {
                "project.all" => Ok(fetch_projects_with_app_names(&st).await),
                "docker.getContainers" => containers_with_app_names(&st).await,
                _ => Ok(names::dokploy_get(&st, &name, &q).await),
            }
        })
        .await?;
    if answer.status.as_u16() >= 400 {
        s.cache.pop(&key);
    }
    Ok(proxy_view(&procedure, device.is_owner(), answer))
}

/// Same handler, documented for GET.
#[utoipa::path(get, path = "/dokploy/{procedure}", tag = "proxy", security(("helm" = [])),
    params(("procedure" = String, Path, description = "Dokploy tRPC procedure, e.g. project.all")),
    responses((status = 200, body = serde_json::Value, description = "Dokploy's answer, passed through (secrets blanked for members)"),
              (status = 401, body = ErrorBody), (status = 403, body = ErrorBody), (status = 503, body = ErrorBody),
              (status = "default", body = serde_json::Value, description = "Dokploy's own error status and body, passed through")))]
pub async fn dokploy_get(state: State<AppState>, d: Device, m: Method, q: PyQuery, r: Rest, b: RawBody) -> Response {
    dokploy(state, d, m, q, r, b).await
}

/// Same handler, documented for PUT: the same allowlist, field check and audit as POST (the body is checked but not
/// forwarded; Dokploy's PUT procedures take their input in the query).
#[utoipa::path(put, path = "/dokploy/{procedure}", tag = "proxy", security(("helm" = [])),
    params(("procedure" = String, Path, description = "Dokploy tRPC procedure")),
    request_body(content = Object, description = "Dokploy input object"),
    responses((status = 200, body = serde_json::Value, description = "Dokploy's answer, passed through"), (status = 400, body = ErrorBody),
              (status = 401, body = ErrorBody), (status = 403, body = ErrorBody), (status = 503, body = ErrorBody),
              (status = 504, body = ErrorBody), (status = "default", body = serde_json::Value, description = "Dokploy's own error status and body, passed through")))]
pub async fn dokploy_put(state: State<AppState>, d: Device, m: Method, q: PyQuery, r: Rest, b: RawBody) -> Response {
    dokploy(state, d, m, q, r, b).await
}

/// `GET|POST /coolify/{path}`: Coolify API passthrough. Python: `authed` `/coolify/` branch. Actions (GET or POST
/// matching `COOLIFY_ACTION`: `deploy`, `(applications|services|databases)/<id>/(start|stop|restart)`,
/// `deployments/<id>/cancel`) are audited `coolify.<path>` with the query (200 chars) and drop every `coolify:*`
/// cache key; reads (GET matching `COOLIFY_READ`: lists and items of projects, applications, services, databases,
/// servers, deployments and resources, server resources and domains, logs; never environment variables) are cached
/// 8 s under `coolify:<path>:<query>` (an answer >= 400 is not kept) and redacted for members like Dokploy;
/// anything else (and PUT): 403 `This Coolify action is not allowed from the app`. Coolify's status and body are
/// returned untouched; 503 `Coolify is not configured`, 503 `Coolify is not reachable`.
#[utoipa::path(method(get, post), path = "/coolify/{path}", tag = "proxy", security(("helm" = [])),
    params(("path" = String, Path, description = "Coolify API path, e.g. applications or deploy")),
    responses((status = 200, body = serde_json::Value, description = "Coolify's answer, passed through"), (status = 401, body = ErrorBody),
              (status = 403, body = ErrorBody), (status = 503, body = ErrorBody),
              (status = "default", body = serde_json::Value, description = "Coolify's own error status and body, passed through")))]
pub async fn coolify(
    State(s): State<AppState>,
    device: Device,
    method: Method,
    q: PyQuery,
    Rest(sub): Rest,
    RawBody(body): RawBody,
) -> Response {
    respond(coolify_call(&s, &device, &method, &q.raw, sub, body).await)
}

async fn coolify_call(s: &AppState, device: &Device, method: &Method, query: &str, sub: String, body: Bytes) -> ApiResult<Passthrough> {
    let action = (*method == Method::GET || *method == Method::POST) && coolify_action(&sub);
    if !action && !(*method == Method::GET && coolify_read(&sub)) {
        return Err(ApiError::Forbidden("This Coolify action is not allowed from the app".into()));
    }
    if action {
        s.audit(device.name(), &format!("coolify.{sub}"), truncate_chars(query, 200), &device.ip).await?;
        let answer = clients::coolify(s, method, &sub, query, body).await;
        s.cache.pop_prefix("coolify:");
        return Ok(answer);
    }
    let key = format!("coolify:{sub}:{query}");
    let (st, path, q) = (s.clone(), sub.clone(), query.to_owned());
    let answer =
        s.cached(&key, READ_TTL, move || async move { Ok(clients::coolify(&st, &Method::GET, &path, &q, Bytes::new()).await) }).await?;
    if answer.status.as_u16() >= 400 {
        s.cache.pop(&key);
    }
    Ok(proxy_view(&sub, device.is_owner(), answer))
}

/// `GET /schedules` (cached 120 s under `schedules`). Python: `all_schedules`: the `schedule.list` items of every
/// application and compose service, each with `serviceKind`, `serviceId`, `serviceName` and `projectName`; empty
/// when Dokploy fails.
#[utoipa::path(get, path = "/schedules", tag = "proxy", security(("helm" = [])),
    responses((status = 200, body = Vec<dto::Schedule>), (status = 401, body = ErrorBody)))]
pub async fn schedules(State(s): State<AppState>, _d: Device) -> ApiResult<Reply<Vec<Map<String, Value>>>> {
    let st = s.clone();
    Ok(Reply(s.cached("schedules", 120.0, move || async move { Ok(cron::all_schedules(&st).await) }).await?))
}

/// `GET /env/history?kind=&id=` (owner). Python: `env_history`: changes between the last 51 recorded versions,
/// newest first. 400 `Unknown service kind` (not `application` or `compose`), `Bad service id`.
#[utoipa::path(get, path = "/env/history", tag = "proxy", security(("helm" = [])), params(dto::EnvHistoryQuery),
    responses((status = 200, body = Vec<dto::EnvChange>), (status = 400, body = ErrorBody), (status = 401, body = ErrorBody),
              (status = 403, body = ErrorBody)))]
pub async fn env_history(State(s): State<AppState>, OwnerDevice(_d): OwnerDevice, q: PyQuery) -> ApiResult<Reply<Vec<dto::EnvChange>>> {
    Ok(Reply(env::env_history(&s, q.str_or("kind", ""), q.str_or("id", "")).await?))
}

/// `GET /env/diff?kind=&id=&a=&b=&reveal=` (owner). Python: `env_diff`: every key of versions `a` and `b`, values
/// masked (`••••` plus the last two characters of values of 6 characters or more) unless `reveal=1`, which is
/// audited `env_reveal` `<kind>:<id>`. 400 `Unknown service kind`, `Bad service id`, `Bad version` (not 6..64
/// lowercase hex), `Unknown version`.
#[utoipa::path(get, path = "/env/diff", tag = "proxy", security(("helm" = [])), params(dto::EnvDiffQuery),
    responses((status = 200, body = Vec<dto::EnvDiffRow>), (status = 400, body = ErrorBody), (status = 401, body = ErrorBody),
              (status = 403, body = ErrorBody)))]
pub async fn env_diff(State(s): State<AppState>, OwnerDevice(d): OwnerDevice, q: PyQuery) -> ApiResult<Reply<Vec<dto::EnvDiffRow>>> {
    let reveal = q.get("reveal") == Some("1");
    let (kind, id) = (q.str_or("kind", ""), q.str_or("id", ""));
    let result = env::env_diff(&s, kind, id, q.str_or("a", ""), q.str_or("b", ""), reveal).await?;
    if reveal {
        s.audit(d.name(), "env_reveal", format!("{kind}:{id}"), &d.ip).await?;
    }
    Ok(Reply(result))
}
