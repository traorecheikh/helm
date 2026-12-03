//! Dokploy answers enriched with Docker app names (Python `projects_with_app_names`, `containers_with_app_names`,
//! `ONE_ENDPOINT`).

use crate::rules::{py_str, urlencode};
use bytes::Bytes;
use helm_core::clients::{Passthrough, dokploy};
use helm_core::prelude::*;
use helm_core::py::truthy;
use http::{Method, StatusCode};
use std::collections::HashMap;

/// Python `ONE_ENDPOINT`: `(environment field, procedure, id field)` of the services whose app name can be looked up.
pub const ONE_ENDPOINT: [(&str, &str, &str); 4] = [
    ("applications", "application.one", "applicationId"),
    ("compose", "compose.one", "composeId"),
    ("postgres", "postgres.one", "postgresId"),
    ("redis", "redis.one", "redisId"),
];

/// Cache key of the enriched project list (Python `"proxy:project.all:"`, 10 s).
pub const PROJECTS_KEY: &str = "proxy:project.all:";
/// TTL of [`PROJECTS_KEY`].
pub const PROJECTS_TTL: f64 = 10.0;
/// TTL of one `appname:<id>` lookup (a day).
pub const APP_NAME_TTL: f64 = 86400.0;

/// A GET to Dokploy without a body.
pub async fn dokploy_get(state: &AppState, procedure: &str, query: &str) -> Passthrough {
    dokploy(state, &Method::GET, procedure, query, Bytes::new()).await
}

fn json_bytes(status: StatusCode, value: &Value, fallback: Passthrough) -> Passthrough {
    match helm_core::pyjson::to_vec(value) {
        Ok(bytes) => Passthrough { status, body: Bytes::from(bytes) },
        Err(_) => fallback,
    }
}

async fn lookup_app_name(state: AppState, procedure: &'static str, id_field: &'static str, sid: Value) -> Value {
    let answer = dokploy_get(&state, procedure, &urlencode(&[(id_field, py_str(&sid))])).await;
    if answer.status != StatusCode::OK {
        return Value::Null;
    }
    // Python crashed (500) on a body that was not a JSON object; the name is simply unknown here.
    match answer.json() {
        Some(Value::Object(map)) => map.get("appName").cloned().unwrap_or(Value::Null),
        _ => Value::Null,
    }
}

/// Python `projects_with_app_names()` (not cached): `project.all` where every application, compose, postgres and
/// redis service without an `appName` gets one from `<kind>.one` (cached a day under `appname:<id>`; a failed lookup
/// gives `null` and is asked again next time). Dokploy errors pass through.
pub async fn fetch_projects_with_app_names(state: &AppState) -> Passthrough {
    let answer = dokploy_get(state, "project.all", "").await;
    if answer.status != StatusCode::OK {
        return answer;
    }
    let Some(Value::Array(mut projects)) = answer.json() else { return answer };
    for project in projects.iter_mut() {
        let Some(envs) = project.get_mut("environments").and_then(Value::as_array_mut) else { continue };
        for env in envs.iter_mut() {
            for (field, procedure, id_field) in ONE_ENDPOINT {
                let Some(services) = env.get_mut(field).and_then(Value::as_array_mut) else { continue };
                for svc in services.iter_mut() {
                    let Value::Object(svc) = svc else { continue };
                    if svc.get("appName").is_some_and(truthy) {
                        continue;
                    }
                    let Some(sid) = svc.get(id_field).filter(|v| truthy(v)).cloned() else { continue };
                    let key = format!("appname:{}", py_str(&sid));
                    let st = state.clone();
                    let name = state
                        .cached(&key, APP_NAME_TTL, move || async move { Ok(lookup_app_name(st, procedure, id_field, sid).await) })
                        .await
                        .unwrap_or(Value::Null);
                    if name.is_null() {
                        state.cache.pop(&key); // Dokploy was down: ask again next time
                    }
                    svc.insert("appName".into(), name);
                }
            }
        }
    }
    json_bytes(StatusCode::OK, &Value::Array(projects), answer)
}

/// [`fetch_projects_with_app_names`] through the cache key `proxy:project.all:` (10 s), as Python
/// `cached("proxy:project.all:", 10, projects_with_app_names)`. Used by the passes here and by maint and ops.
pub async fn projects_with_app_names(state: &AppState) -> Passthrough {
    let st = state.clone();
    match state.cached(PROJECTS_KEY, PROJECTS_TTL, move || async move { Ok(fetch_projects_with_app_names(&st).await) }).await {
        Ok(p) => p,
        Err(e) => {
            // Unreachable (the computation never fails); answered like any agent error.
            tracing::warn!("projects_with_app_names: {e}");
            Passthrough {
                status: StatusCode::INTERNAL_SERVER_ERROR,
                body: Bytes::from(format!("{{\"error\": \"{}\"}}", helm_core::error::INTERNAL_MESSAGE)),
            }
        }
    }
}

/// Python `containers_with_app_names()`: `docker.getContainers` rows with the swarm service (or compose project) of
/// each container as `appName` (`null` when unknown). Dokploy errors pass through.
pub async fn containers_with_app_names(state: &AppState) -> ApiResult<Passthrough> {
    let answer = dokploy_get(state, "docker.getContainers", "").await;
    if answer.status != StatusCode::OK {
        return Ok(answer);
    }
    let mut owners: HashMap<String, Value> = HashMap::new();
    for c in helm_core::util::inspect_all(state).await? {
        let Some(name) = c.get("Name").and_then(Value::as_str) else { continue };
        let labels = c.pointer("/Config/Labels").and_then(Value::as_object);
        let label = |k: &str| labels.and_then(|l| l.get(k)).cloned().unwrap_or(Value::Null);
        let swarm = label("com.docker.swarm.service.name");
        let owner = if truthy(&swarm) { swarm } else { label("com.docker.compose.project") };
        owners.insert(name.trim_start_matches('/').to_owned(), owner);
    }
    let mut rows = match serde_json::from_slice::<Value>(&answer.body) {
        Ok(Value::Array(rows)) => rows,
        Ok(_) => return Ok(answer),
        Err(e) => return Err(ApiError::bad(helm_core::extract::json_error_message(&e))),
    };
    for row in rows.iter_mut() {
        let Value::Object(row) = row else { continue };
        let owner = row.get("name").and_then(Value::as_str).and_then(|n| owners.get(n)).cloned().unwrap_or(Value::Null);
        row.insert("appName".into(), owner);
    }
    Ok(json_bytes(StatusCode::OK, &Value::Array(rows), answer))
}
