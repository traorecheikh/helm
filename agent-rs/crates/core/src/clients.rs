//! HTTP clients for the platforms the agent fronts (Python `dokploy()`, `coolify()`, `stalwart_call()`).
//!
//! * Dokploy: `x-api-key: $HELM_DOKPLOY_KEY`; tries every Dokploy swarm task address (`http://<ip>:3000/api/`) then
//!   `HELM_DOKPLOY_BASE` (default `http://127.0.0.1:3000/api/`). GET: 5 s per address, 60 s for the last one.
//!   POST: 60 s, and a POST that may have reached Dokploy is never sent again: `504 Dokploy did not answer in time.
//!   Check the result before trying again.` Not configured: `503 Dokploy is not configured`; nothing answered:
//!   `503 Dokploy is not reachable`. Any HTTP status from Dokploy is passed through with its body.
//! * Coolify: `Authorization: Bearer $HELM_COOLIFY_TOKEN`, base `HELM_COOLIFY_BASE` (default
//!   `http://127.0.0.1:8000/api/v1/`), 30 s; `503 Coolify is not configured` / `503 Coolify is not reachable`.
//! * Stalwart JMAP admin: key from `$HELM_STALWART_ENV` (`STALWART_ADMIN_KEY=`), `HELM_STALWART_URL` (default
//!   `http://127.0.0.1:18080/jmap/`), 10 s.
//!
//! Bodies are only sent with POST (Python `data=body if method == "POST" else None`). Redirects are not followed.

use crate::error::{ApiError, RawReply};
use crate::state::AppState;
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use http::{HeaderValue, Method, StatusCode, header};
use serde_json::{Map, Value, json};
use std::time::Duration;

/// Largest platform answer kept in memory.
pub const MAX_ANSWER: usize = 64 << 20;

/// A platform answer passed to the phone untouched (status and bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Passthrough {
    /// Status from the platform (or the agent's own 503/504).
    pub status: StatusCode,
    /// Body bytes as received.
    pub body: Bytes,
}

impl Passthrough {
    fn own(status: StatusCode, message: &str) -> Self {
        // Python wrote these literally: b'{"error": "..."}'.
        Self { status, body: Bytes::from(format!("{{\"error\": \"{message}\"}}")) }
    }

    /// The body as JSON (None when it is not JSON).
    pub fn json(&self) -> Option<Value> {
        serde_json::from_slice(&self.body).ok()
    }

    /// True for 2xx.
    pub fn ok(&self) -> bool {
        self.status.is_success()
    }
}

impl IntoResponse for Passthrough {
    fn into_response(self) -> Response {
        let mut r = (self.status, self.body).into_response();
        r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
        r.extensions_mut().insert(RawReply);
        r
    }
}

/// Python `never_sent(error)`: the request surely did not reach the server (refused, DNS failure, unreachable).
pub fn never_sent(e: &reqwest::Error) -> bool {
    e.is_connect() && !e.is_timeout()
}

async fn read_capped(mut resp: reqwest::Response) -> Result<Bytes, reqwest::Error> {
    let mut out = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        if out.len() + chunk.len() > MAX_ANSWER {
            break;
        }
        out.extend_from_slice(&chunk);
    }
    Ok(Bytes::from(out))
}

fn with_query(base: &str, path: &str, query: &str) -> String {
    if query.is_empty() { format!("{base}{path}") } else { format!("{base}{path}?{query}") }
}

/// Python `dokploy(method, procedure, query, body)`.
pub async fn dokploy(state: &AppState, method: &Method, procedure: &str, query: &str, body: Bytes) -> Passthrough {
    let Some(key) = state.config.dokploy_key.clone().filter(|k| !k.is_empty()) else {
        return Passthrough::own(StatusCode::SERVICE_UNAVAILABLE, "Dokploy is not configured");
    };
    let mut bases: Vec<String> = state.net.dokploy_ips().iter().map(|ip| format!("http://{ip}:3000/api/")).collect();
    bases.push(state.config.dokploy_base.clone());
    let post = *method == Method::POST;
    let count = bases.len();
    for (i, base) in bases.iter().enumerate() {
        let last = i + 1 == count;
        let timeout = Duration::from_secs(if last || post { 60 } else { 5 });
        let mut req = state
            .http
            .request(method.clone(), with_query(base, procedure, query))
            .timeout(timeout)
            .header("x-api-key", key.as_str())
            .header(header::CONTENT_TYPE, "application/json");
        if post {
            req = req.body(body.clone());
        }
        match req.send().await {
            Ok(resp) => {
                let status = resp.status();
                return match read_capped(resp).await {
                    Ok(bytes) => Passthrough { status, body: bytes },
                    Err(_) if post => Passthrough::own(
                        StatusCode::GATEWAY_TIMEOUT,
                        "Dokploy did not answer in time. Check the result before trying again.",
                    ),
                    Err(_) if last => Passthrough::own(StatusCode::SERVICE_UNAVAILABLE, "Dokploy is not reachable"),
                    Err(_) => continue,
                };
            }
            Err(e) => {
                if post && !never_sent(&e) {
                    // A deploy or a restart may already be running: sending it again would run it twice.
                    return Passthrough::own(
                        StatusCode::GATEWAY_TIMEOUT,
                        "Dokploy did not answer in time. Check the result before trying again.",
                    );
                }
                if last {
                    return Passthrough::own(StatusCode::SERVICE_UNAVAILABLE, "Dokploy is not reachable");
                }
            }
        }
    }
    Passthrough::own(StatusCode::SERVICE_UNAVAILABLE, "Dokploy is not reachable")
}

/// Python `coolify(method, path, query, body)`.
pub async fn coolify(state: &AppState, method: &Method, path: &str, query: &str, body: Bytes) -> Passthrough {
    let Some(token) = state.config.coolify_token.clone().filter(|k| !k.is_empty()) else {
        return Passthrough::own(StatusCode::SERVICE_UNAVAILABLE, "Coolify is not configured");
    };
    let mut req = state
        .http
        .request(method.clone(), with_query(&state.config.coolify_base, path, query))
        .timeout(Duration::from_secs(30))
        .bearer_auth(token)
        .header(header::ACCEPT, "application/json")
        .header(header::CONTENT_TYPE, "application/json");
    if *method == Method::POST {
        req = req.body(body);
    }
    match req.send().await {
        Ok(resp) => {
            let status = resp.status();
            match read_capped(resp).await {
                Ok(bytes) => Passthrough { status, body: bytes },
                Err(_) => Passthrough::own(StatusCode::SERVICE_UNAVAILABLE, "Coolify is not reachable"),
            }
        }
        Err(_) => Passthrough::own(StatusCode::SERVICE_UNAVAILABLE, "Coolify is not reachable"),
    }
}

/// The Stalwart admin key from `$HELM_STALWART_ENV`.
pub fn stalwart_key(state: &AppState) -> Option<String> {
    let path = state.config.stalwart_env.as_ref()?;
    let text = std::fs::read_to_string(path).ok()?;
    let re = regex::Regex::new(r#"(?m)^\w*STALWART_ADMIN_KEY="?([^"\n]+)"#).ok()?;
    re.captures(&text).and_then(|c| c.get(1)).map(|m| m.as_str().to_owned())
}

/// Python `stalwart_call(method, args)`: one JMAP method call, returns `methodResponses[0][1]`.
pub async fn stalwart_call(state: &AppState, method: &str, args: Map<String, Value>) -> Result<Value, ApiError> {
    let key = stalwart_key(state).ok_or_else(|| ApiError::Unavailable("Stalwart is not configured".into()))?;
    let mut call = Map::new();
    call.insert("accountId".into(), json!("c"));
    call.extend(args);
    let body = json!({"using": ["urn:ietf:params:jmap:core", "urn:stalwart:jmap"], "methodCalls": [[method, call, "0"]]});
    let resp = state
        .http
        .post(&state.config.stalwart_url)
        .timeout(Duration::from_secs(10))
        .bearer_auth(key)
        .header(header::CONTENT_TYPE, "application/json")
        .body(crate::pyjson::to_vec(&body)?)
        .send()
        .await
        .map_err(|e| ApiError::Unavailable(format!("Stalwart: {e}")))?;
    let bytes = read_capped(resp).await.map_err(|e| ApiError::Unavailable(format!("Stalwart: {e}")))?;
    let v: Value = serde_json::from_slice(&bytes).map_err(|e| ApiError::Unavailable(format!("Stalwart: {e}")))?;
    v.pointer("/methodResponses/0/1").cloned().ok_or_else(|| ApiError::Unavailable("Stalwart: no method response".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn own_errors_are_python_bytes() {
        let p = Passthrough::own(StatusCode::SERVICE_UNAVAILABLE, "Dokploy is not configured");
        assert_eq!(&p.body[..], br#"{"error": "Dokploy is not configured"}"#);
        assert_eq!(p.json().unwrap()["error"], "Dokploy is not configured");
    }

    #[test]
    fn urls() {
        assert_eq!(with_query("http://x/api/", "project.all", ""), "http://x/api/project.all");
        assert_eq!(with_query("http://x/api/", "a.b", "id=1"), "http://x/api/a.b?id=1");
    }
}
