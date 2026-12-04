//! The HTTP shell around the module routers: Python `Handler.handle_one_request`, `route` (front part), `reply`,
//! `read_body`, `client_ip` and the authed fallback, in this order:
//!
//! 1. slots: 64 requests at once, the 65th gets `503` with an empty body and `Connection: close`; a slot is held
//!    until the response body (SSE streams included) is finished.
//! 2. methods: only GET, POST and PUT (anything else, HEAD included: `501 Unsupported method ('X')`).
//! 3. body (Python `read_body`, 400 each): `Chunked bodies are not accepted`, `Bad Content-Length`, `Body too large`
//!    (> 262144 bytes), `The request body came too slowly` (15 s), `The request body was cut short`.
//! 4. `ip:<client ip>` budget, 600/min: `429 Too many requests, slow down`.
//! 5. the router; unknown paths and methods go to [`fallback`] (verify, JSON check, then 403 or 404).
//! 6. reply: `Cache-Control: no-store`, `Connection: close` when the status is >= 400, French error messages when
//!    `Accept-Language` starts with `fr` (never for `revoked`, never for raw passthrough replies).
//!
//! A panic in a handler becomes `500 {"error": "The agent hit an internal error, it was logged"}`.

use crate::auth::device_from_parts;
use crate::error::{ApiError, ErrorMessage, RawReply, SLOW_DOWN};
use crate::extract::{ClientIp, Peer, RawBody, parse_json_body, peer_of};
use crate::ratelimit::IP_PER_MINUTE;
use crate::state::AppState;
use axum::Router;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use http::{HeaderValue, Method, StatusCode, header};
use http_body::{Body as HttpBody, Frame, SizeHint};
use http_body_util::BodyExt;
use serde_json::Value;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::sync::OwnedSemaphorePermit;
use utoipa::openapi::OpenApi;
use utoipa_axum::router::OpenApiRouter;

/// Python `read_body` limit.
pub const MAX_BODY: u64 = 262_144;
/// Python `BODY_DEADLINE`.
pub const BODY_DEADLINE: Duration = Duration::from_secs(15);
/// Python `Handler.timeout` (socket timeout): headers must arrive within it.
pub const HEADER_TIMEOUT: Duration = Duration::from_secs(30);
/// Guarded prefixes: unknown routes under them answer 403 (owner only) instead of 404.
pub const GUARDED: &[&str] = &["/devices", "/audit", "/shield", "/geo", "/security", "/logins", "/db/"];

/// Python `Handler.client_ip()`: headers count only when the peer is loopback or the local reverse proxy;
/// `Cf-Connecting-Ip` only when `X-Real-Ip` is a Cloudflare address.
pub fn client_ip(state: &AppState, peer: std::net::IpAddr, headers: &http::HeaderMap) -> String {
    let peer = crate::net::unmap(peer);
    let peer_s = peer.to_string();
    if !(state.net.is_proxy(&peer_s) || peer.is_loopback()) {
        return peer_s;
    }
    let get = |name: &str| headers.get(name).and_then(|v| v.to_str().ok()).unwrap_or("");
    let Some(forwarded) = crate::net::ip_or_none(get("x-real-ip")) else { return peer_s };
    let edge = crate::net::ip_or_none(get("cf-connecting-ip"));
    match edge {
        Some(edge) if crate::net::in_networks(&forwarded, &cloudflare(state)) => edge,
        _ => forwarded,
    }
}

/// Python `cf_networks()` (cached 600 s under `cf_networks`).
pub fn cloudflare(state: &AppState) -> Vec<ipnet::IpNet> {
    if let Some(v) = state.cache.get::<Vec<ipnet::IpNet>>("cf_networks")
        && state.cache.contains("cf_networks")
    {
        return v;
    }
    let nets = crate::net::cloudflare_networks(&state.config.paths.perimeter);
    state.cache.set("cf_networks", nets.clone());
    nets
}

fn plain(status: StatusCode, message: &str) -> Response {
    let mut r = ApiError::Status(status, message.to_owned()).into_response();
    r.extensions_mut().insert(ErrorMessage(message.to_owned()));
    r
}

async fn read_body(req: Request) -> Result<(http::request::Parts, Bytes), Response> {
    let (parts, body) = req.into_parts();
    if parts.headers.contains_key(header::TRANSFER_ENCODING) {
        return Err(ApiError::bad("Chunked bodies are not accepted").into_response());
    }
    let raw = parts.headers.get(header::CONTENT_LENGTH).map(|v| String::from_utf8_lossy(v.as_bytes()).trim().to_owned());
    let length: u64 = match raw.as_deref() {
        None | Some("") => 0,
        Some(text) if crate::py::is_ascii_digits(text) => text.parse().unwrap_or(u64::MAX),
        Some(_) => return Err(ApiError::bad("Bad Content-Length").into_response()),
    };
    if length > MAX_BODY {
        return Err(ApiError::bad("Body too large").into_response());
    }
    if length == 0 {
        return Ok((parts, Bytes::new()));
    }
    let limited = http_body_util::Limited::new(body, MAX_BODY as usize);
    match tokio::time::timeout(BODY_DEADLINE, limited.collect()).await {
        Err(_) => Err(ApiError::bad("The request body came too slowly").into_response()),
        Ok(Err(_)) => Err(ApiError::bad("The request body was cut short").into_response()),
        Ok(Ok(collected)) => {
            let bytes = collected.to_bytes();
            if (bytes.len() as u64) < length {
                return Err(ApiError::bad("The request body was cut short").into_response());
            }
            Ok((parts, bytes))
        }
    }
}

/// The front layer (installed by [`build`]).
pub async fn front(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let Ok(permit) = state.slots.clone().try_acquire_owned() else {
        let mut r = StatusCode::SERVICE_UNAVAILABLE.into_response();
        r.headers_mut().insert(header::CONNECTION, HeaderValue::from_static("close"));
        r.headers_mut().insert(header::CONTENT_LENGTH, HeaderValue::from_static("0"));
        return r;
    };
    let french = crate::i18n::wants_french(req.headers().get(header::ACCEPT_LANGUAGE).and_then(|v| v.to_str().ok()));
    let response = route_front(&state, req, next).await;
    let response = finish_reply(response, french).await;
    response.map(|body| Body::new(PermitBody { inner: body, _permit: permit }))
}

async fn route_front(state: &AppState, req: Request, next: Next) -> Response {
    let method = req.method().clone();
    if !(method == Method::GET || method == Method::POST || method == Method::PUT) {
        return plain(StatusCode::NOT_IMPLEMENTED, &format!("Unsupported method ('{method}')"));
    }
    let (mut parts, bytes) = match read_body(req).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let peer = peer_of(&parts);
    let ip = client_ip(state, peer.ip(), &parts.headers);
    if !state.rate.check(&format!("ip:{ip}"), IP_PER_MINUTE) {
        return ApiError::TooMany(SLOW_DOWN.into()).into_response();
    }
    if let Some(response) = state.hooks.web_shell.get().and_then(|shell| shell(&parts)) {
        return response;
    }
    parts.extensions.insert(peer);
    parts.extensions.insert(ClientIp(ip));
    parts.extensions.insert(RawBody(bytes.clone()));
    next.run(Request::from_parts(parts, Body::from(bytes))).await
}

/// Python `reply()` headers and the French translation.
pub async fn finish_reply(mut response: Response, french: bool) -> Response {
    let status = response.status();
    let raw = response.extensions().get::<RawReply>().is_some();
    if french && !raw {
        response = translate(response).await;
    }
    let headers = response.headers_mut();
    if status.as_u16() >= 400 {
        headers.insert(header::CONNECTION, HeaderValue::from_static("close"));
    }
    headers.entry(header::CACHE_CONTROL).or_insert(HeaderValue::from_static("no-store"));
    response
}

const TRANSLATE_MAX: usize = 4 << 20;

async fn translate(response: Response) -> Response {
    if let Some(ErrorMessage(message)) = response.extensions().get::<ErrorMessage>().cloned() {
        if message == "revoked" {
            return response;
        }
        let (mut parts, _) = response.into_parts();
        let body = crate::pyjson::to_vec(&serde_json::json!({"error": crate::i18n::to_french(&message)})).unwrap_or_default();
        parts.headers.remove(header::CONTENT_LENGTH);
        return Response::from_parts(parts, Body::from(body));
    }
    let is_json = response.headers().get(header::CONTENT_TYPE).is_some_and(|v| v.as_bytes().starts_with(b"application/json"));
    let small = response.body().size_hint().upper().is_some_and(|n| n as usize <= TRANSLATE_MAX);
    if !is_json || !small {
        return response;
    }
    // A 2xx dict that carries an "error" key is translated too (Python translated any dict with "error").
    let (mut parts, body) = response.into_parts();
    let Ok(collected) = body.collect().await else { return ApiError::internal("reply body failed").into_response() };
    let bytes = collected.to_bytes();
    if let Ok(Value::Object(mut map)) = serde_json::from_slice::<Value>(&bytes)
        && let Some(Value::String(msg)) = map.get("error")
        && msg != "revoked"
    {
        let fr = crate::i18n::to_french(msg);
        map.insert("error".into(), Value::String(fr));
        let body = crate::pyjson::to_vec(&map).unwrap_or_default();
        parts.headers.remove(header::CONTENT_LENGTH);
        return Response::from_parts(parts, Body::from(body));
    }
    Response::from_parts(parts, Body::from(bytes))
}

/// The body wrapper that keeps a slot until the body is done.
struct PermitBody {
    inner: Body,
    _permit: OwnedSemaphorePermit,
}

impl HttpBody for PermitBody {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        Pin::new(&mut self.inner).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// Unknown paths and methods, after authentication (end of Python `authed`): the body must be JSON for POST and PUT
/// (400), an object for POST (400 `Send a JSON object`), then 403 `Only the owner phone can do this` under the
/// guarded prefixes, else 404 `Not found`.
pub async fn fallback(State(state): State<AppState>, req: Request) -> Response {
    let (mut parts, _) = req.into_parts();
    match fallback_inner(&state, &mut parts).await {
        Ok(r) | Err(r) => r,
    }
}

async fn fallback_inner(state: &AppState, parts: &mut http::request::Parts) -> Result<Response, Response> {
    device_from_parts(parts, state).await.map_err(IntoResponse::into_response)?;
    let path =
        parts.extensions.get::<axum::extract::OriginalUri>().map(|o| o.0.path().to_owned()).unwrap_or_else(|| parts.uri.path().to_owned());
    if parts.method != Method::GET {
        let body = parts.extensions.get::<RawBody>().cloned().unwrap_or_default();
        let value = parse_json_body(&body.0).map_err(IntoResponse::into_response)?;
        if parts.method == Method::POST && !value.is_object() {
            return Err(ApiError::bad("Send a JSON object").into_response());
        }
    }
    if GUARDED.iter().any(|g| path.starts_with(g)) {
        return Err(ApiError::owner_only().into_response());
    }
    Err(ApiError::not_found().into_response())
}

/// Assembles the module routers into the served app and the OpenAPI document.
pub fn build(state: AppState, routes: OpenApiRouter<AppState>) -> (Router, OpenApi) {
    let (router, mut api) = routes.split_for_parts();
    crate::openapi::finish(&mut api);
    let catch = tower_http::catch_panic::CatchPanicLayer::custom(|_panic: Box<dyn std::any::Any + Send + 'static>| {
        tracing::error!(target: "helm::internal", "handler panicked");
        ApiError::internal("handler panicked").into_response()
    });
    let router = router
        .fallback(fallback)
        .method_not_allowed_fallback(fallback)
        .layer(catch)
        .layer(axum::middleware::from_fn_with_state(state.clone(), front))
        // 5xx answers are mostly expected (503: a panel not configured, a stream cap reached); real faults log at
        // ERROR where they happen (`ApiError::internal`, the panic catcher above).
        .layer(
            tower_http::trace::TraceLayer::new_for_http()
                .on_failure(tower_http::trace::DefaultOnFailure::new().level(tracing::Level::WARN)),
        )
        .with_state(state);
    (router, api)
}

/// Open connections at most (idle keep-alive ones included). Past it a new connection is closed at once: the agent
/// keeps its file descriptors and memory whatever a client does.
pub const MAX_CONNECTIONS: usize = 512;
/// Open connections from one address at most. Loopback and the local reverse proxy are exempt (every phone behind
/// the proxy shares its address).
pub const MAX_CONNECTIONS_PER_IP: usize = 32;

/// Counts open connections per peer address.
#[derive(Debug, Default)]
pub struct ConnTable {
    open: std::sync::Mutex<std::collections::HashMap<std::net::IpAddr, usize>>,
}

/// One accepted connection's place; released when dropped.
#[derive(Debug)]
pub struct ConnPermit {
    table: std::sync::Arc<ConnTable>,
    ip: std::net::IpAddr,
    _global: OwnedSemaphorePermit,
}

impl Drop for ConnPermit {
    fn drop(&mut self) {
        if let Ok(mut open) = self.table.open.lock()
            && let Some(n) = open.get_mut(&self.ip)
        {
            *n = n.saturating_sub(1);
            if *n == 0 {
                open.remove(&self.ip);
            }
        }
    }
}

impl ConnTable {
    /// A place for a new connection from `ip`, or `None` when the agent or this address is at its limit.
    pub fn admit(
        self: &std::sync::Arc<Self>,
        global: &std::sync::Arc<tokio::sync::Semaphore>,
        ip: std::net::IpAddr,
        exempt: bool,
    ) -> Option<ConnPermit> {
        let permit = std::sync::Arc::clone(global).try_acquire_owned().ok()?;
        let ip = crate::net::unmap(ip);
        let mut open = self.open.lock().ok()?;
        let n = open.entry(ip).or_insert(0);
        if !exempt && *n >= MAX_CONNECTIONS_PER_IP {
            return None;
        }
        *n += 1;
        drop(open);
        Some(ConnPermit { table: std::sync::Arc::clone(self), ip, _global: permit })
    }
}

/// Serves `router` on `listener` until `state.shutdown` is cancelled, then waits up to 10 s for open requests.
/// Connections are capped ([`MAX_CONNECTIONS`], [`MAX_CONNECTIONS_PER_IP`]); headers must arrive within
/// [`HEADER_TIMEOUT`], which also closes an idle keep-alive connection (hyper starts that timer as soon as it waits
/// for the next request).
pub async fn serve(listener: tokio::net::TcpListener, router: Router, state: &AppState) -> std::io::Result<()> {
    use hyper_util::rt::{TokioIo, TokioTimer};
    use hyper_util::service::TowerToHyperService;
    let shutdown = state.shutdown.clone();
    let graceful = hyper_util::server::graceful::GracefulShutdown::new();
    let global = std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS));
    let table = std::sync::Arc::new(ConnTable::default());
    loop {
        let (stream, remote) = tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok(x) => x,
                Err(e) => {
                    // EMFILE and friends: back off instead of spinning.
                    tracing::warn!("accept: {e}");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            },
            () = shutdown.cancelled() => break,
        };
        let peer_ip = crate::net::unmap(remote.ip());
        let exempt = peer_ip.is_loopback() || state.net.is_proxy(&peer_ip.to_string());
        let Some(permit) = table.admit(&global, peer_ip, exempt) else {
            tracing::debug!("connection from {remote} refused: too many open connections");
            drop(stream);
            continue;
        };
        let _ = stream.set_nodelay(true);
        let svc = router.clone().layer(axum::Extension(axum::extract::ConnectInfo::<SocketAddr>(remote)));
        let svc = TowerToHyperService::new(svc);
        let mut builder = hyper::server::conn::http1::Builder::new();
        builder.timer(TokioTimer::new()).header_read_timeout(HEADER_TIMEOUT).title_case_headers(true).keep_alive(true);
        let conn = builder.serve_connection(TokioIo::new(stream), svc);
        let conn = graceful.watch(conn);
        tokio::spawn(async move {
            let _permit = permit;
            if let Err(e) = conn.await {
                tracing::debug!("connection {remote}: {e}");
            }
        });
    }
    tokio::select! {
        () = graceful.shutdown() => {}
        () = tokio::time::sleep(Duration::from_secs(10)) => tracing::warn!("open connections cut at shutdown"),
    }
    Ok(())
}

/// The `Peer` of a request in tests and the CLI.
pub fn peer(addr: SocketAddr) -> Peer {
    Peer(addr)
}

#[cfg(test)]
mod conn_tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Arc;

    #[test]
    fn connections_are_capped_per_address_and_in_all() {
        let table = Arc::new(ConnTable::default());
        let global = Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS));
        let a = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
        let held: Vec<_> = (0..MAX_CONNECTIONS_PER_IP).map(|_| table.admit(&global, a, false).unwrap()).collect();
        assert!(table.admit(&global, a, false).is_none(), "per-address cap");
        assert!(table.admit(&global, a, true).is_some(), "the proxy and loopback are exempt");
        drop(held);
        assert!(table.admit(&global, a, false).is_some(), "released with the connection");
        let mut many = Vec::new();
        for i in 0..MAX_CONNECTIONS {
            let ip = IpAddr::V4(Ipv4Addr::new(10, 0, (i / 250) as u8, (i % 250) as u8));
            many.push(table.admit(&global, ip, false).unwrap());
        }
        assert!(table.admit(&global, IpAddr::V4(Ipv4Addr::new(10, 9, 9, 9)), false).is_none(), "global cap");
        drop(many);
        assert!(table.open.lock().unwrap().is_empty());
    }
}
