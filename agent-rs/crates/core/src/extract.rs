//! Request extractors that reproduce the Python handler's parsing order.
//!
//! The front layer (`app::front`) reads the whole body before routing (Python `read_body`), and stores it as
//! [`RawBody`], with the caller's address as [`ClientIp`] and the socket peer as [`Peer`]. Extractors here only read
//! those extensions, so their order in a handler signature decides the order of failures, exactly like Python:
//!
//! ```text
//! async fn handler(State(s): State<AppState>, device: Device, JsonObject(data): JsonObject, q: PyQuery) -> ...
//!                                             ^ 401 / 429       ^ 400 bad JSON / not an object     ^ (lazy) 400
//! { device.require_owner()?;  // 403, after the body was parsed, as in Python
//!   ... }
//! ```

use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use axum::extract::FromRequestParts;
use bytes::Bytes;
use http::request::Parts;
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

/// The request body, read in full by the front layer (at most 256 KiB).
#[derive(Debug, Clone, Default)]
pub struct RawBody(pub Bytes);

/// The `{*rest}` wildcard of a prefix route, RAW (not percent-decoded, like Python's `urlparse(self.path).path`),
/// or `""` on the bare prefix route (`/devices/`). Python then took the last segment (`/devices/`, `/shield/ip/`,
/// `/logs/container/`: `path.rsplit("/", 1)[1]`), the first (`/db/`: `path.split("/")[2]`) or all of it
/// (`/dokploy/`, `/coolify/`: `path.split("/", 2)[2]`); see [`Rest::last_segment`] and [`Rest::first_segment`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Rest(pub String);

impl Rest {
    /// Python `path.rsplit("/", 1)[1]` of the full path.
    pub fn last_segment(&self) -> &str {
        self.0.rsplit('/').next().unwrap_or("")
    }

    /// Python `path.split("/")[2]` of the full path.
    pub fn first_segment(&self) -> &str {
        self.0.split('/').next().unwrap_or("")
    }
}

impl<S: Send + Sync> FromRequestParts<S> for Rest {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        // axum decodes path parameters; Python did not, so the remainder is cut from the raw path instead.
        let prefix = parts.extensions.get::<axum::extract::MatchedPath>().map(|m| m.as_str().trim_end_matches("{*rest}").to_owned());
        let raw = match prefix {
            Some(prefix) if prefix.ends_with('/') => parts.uri.path().strip_prefix(prefix.as_str()).unwrap_or("").to_owned(),
            _ => String::new(),
        };
        Ok(Self(raw))
    }
}

/// The caller's address after the proxy rules (Python `Handler.client_ip()`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientIp(pub String);

/// The socket peer address (Python `self.client_address`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Peer(pub SocketAddr);

impl Peer {
    /// The peer's IP.
    pub fn ip(&self) -> IpAddr {
        self.0.ip()
    }
}

impl<S: Send + Sync> FromRequestParts<S> for RawBody {
    type Rejection = ApiError;
    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        Ok(parts.extensions.get::<RawBody>().cloned().unwrap_or_default())
    }
}

impl<S: Send + Sync> FromRequestParts<S> for ClientIp {
    type Rejection = ApiError;
    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        parts.extensions.get::<ClientIp>().cloned().ok_or_else(|| ApiError::internal("ClientIp missing: front layer not installed"))
    }
}

impl<S: Send + Sync> FromRequestParts<S> for Peer {
    type Rejection = ApiError;
    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        Ok(peer_of(parts))
    }
}

/// The socket peer: the `ConnectInfo` the server inserts on every connection. A request without one (only possible
/// in tests that skip the harness) counts as coming from `0.0.0.0`, which is neither loopback nor a proxy.
pub fn peer_of(parts: &Parts) -> Peer {
    if let Some(p) = parts.extensions.get::<Peer>() {
        return *p;
    }
    parts
        .extensions
        .get::<axum::extract::ConnectInfo<SocketAddr>>()
        .map(|c| Peer(c.0))
        .unwrap_or(Peer(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)))
}

/// Prefix of the 400 message for a request body that is not JSON (`Invalid JSON body: expected value at line 1
/// column 1`): the position comes from the parser and points at the first byte it could not read.
pub const INVALID_JSON: &str = "Invalid JSON body: ";

/// An empty body reads as `{}`; anything else must be one JSON value (400 `Invalid JSON body: <where>` otherwise).
pub fn parse_json_body(body: &[u8]) -> ApiResult<Value> {
    if body.is_empty() {
        return Ok(Value::Object(Map::new()));
    }
    serde_json::from_slice(body).map_err(|e| ApiError::bad(format!("{INVALID_JSON}{e}")))
}

/// A Python-like message for command output that is not JSON (`Expecting value: line L column C`), used where an
/// external tool answered garbage.
pub fn json_error_message(e: &serde_json::Error) -> String {
    format!("Expecting value: line {} column {}", e.line(), e.column())
}

/// The body as a JSON object; `[]`, `"x"` or `1` give 400 `Send a JSON object` (Python authed POST block, `/notify`,
/// `/dokploy/*` POST, pairing).
#[derive(Debug, Clone, Default)]
pub struct JsonObject(pub Map<String, Value>);

impl<S: Send + Sync> FromRequestParts<S> for JsonObject {
    type Rejection = ApiError;
    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        let body = parts.extensions.get::<RawBody>().cloned().unwrap_or_default();
        match parse_json_body(&body.0)? {
            Value::Object(map) => Ok(Self(map)),
            _ => Err(ApiError::bad("Send a JSON object")),
        }
    }
}

/// The body as a JSON object where valid JSON that is not an object counts as `{}` (Python `extra_routes`). Invalid
/// JSON still gives 400.
#[derive(Debug, Clone, Default)]
pub struct LenientJson(pub Map<String, Value>);

impl<S: Send + Sync> FromRequestParts<S> for LenientJson {
    type Rejection = ApiError;
    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        let body = parts.extensions.get::<RawBody>().cloned().unwrap_or_default();
        match parse_json_body(&body.0)? {
            Value::Object(map) => Ok(Self(map)),
            _ => Ok(Self(Map::new())),
        }
    }
}

/// The query string with Python `parse_qs` semantics: blank values dropped, the first value of a repeated key used.
/// Conversions report Python's exact `int()` message as a 400.
#[derive(Debug, Clone, Default)]
pub struct PyQuery {
    /// The raw query (without `?`), as Python's `url.query` (used in cache keys and passthrough).
    pub raw: String,
    /// Parsed values.
    pub values: HashMap<String, Vec<String>>,
}

impl PyQuery {
    /// Parses a raw query string.
    pub fn parse(raw: &str) -> Self {
        Self { raw: raw.to_owned(), values: crate::py::parse_qs(raw) }
    }

    /// `qs.get(key, [None])[0]`.
    pub fn get(&self, key: &str) -> Option<&str> {
        self.values.get(key).and_then(|v| v.first()).map(String::as_str)
    }

    /// `qs.get(key, [default])[0]`.
    pub fn str_or<'a>(&'a self, key: &str, default: &'a str) -> &'a str {
        self.get(key).unwrap_or(default)
    }

    /// `int(qs.get(key, [default])[0])`: 400 with Python's message when not an integer.
    pub fn int_or(&self, key: &str, default: i64) -> ApiResult<i64> {
        match self.get(key) {
            None => Ok(default),
            Some(text) => crate::py::int(text).map_err(ApiError::BadRequest),
        }
    }

    /// `max(lo, min(int(...), hi))`.
    pub fn clamped(&self, key: &str, default: i64, lo: i64, hi: i64) -> ApiResult<i64> {
        Ok(self.int_or(key, default)?.clamp(lo, hi))
    }
}

impl<S: Send + Sync> FromRequestParts<S> for PyQuery {
    type Rejection = ApiError;
    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        let uri = parts.extensions.get::<axum::extract::OriginalUri>().map(|o| o.0.clone()).unwrap_or_else(|| parts.uri.clone());
        Ok(Self::parse(uri.query().unwrap_or("")))
    }
}

/// The `Accept-Language` asked for French (Python `self.headers.get("Accept-Language", "").lower().startswith("fr")`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct French(pub bool);

impl<S: Send + Sync> FromRequestParts<S> for French {
    type Rejection = ApiError;
    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        let v = parts.headers.get(http::header::ACCEPT_LANGUAGE).and_then(|v| v.to_str().ok());
        Ok(Self(crate::i18n::wants_french(v)))
    }
}

/// `AppState` is also reachable as an extractor argument through `axum::extract::State<AppState>`; this alias keeps
/// handler signatures short.
pub type St = axum::extract::State<AppState>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_like_python() {
        let q = PyQuery::parse("days=abc&limit=900&tail=&name=a+b");
        assert_eq!(q.int_or("days", 7).unwrap_err().to_string(), "invalid literal for int() with base 10: 'abc'");
        assert_eq!(q.clamped("limit", 100, 1, 300).unwrap(), 300);
        assert_eq!(q.int_or("tail", 200).unwrap(), 200, "blank values are dropped");
        assert_eq!(q.str_or("name", ""), "a b");
        assert_eq!(q.raw, "days=abc&limit=900&tail=&name=a+b");
    }

    #[test]
    fn json_bodies() {
        assert_eq!(parse_json_body(b"").unwrap(), Value::Object(Map::new()));
        assert!(
            matches!(parse_json_body(b"{nope"), Err(ApiError::BadRequest(m)) if m == "Invalid JSON body: key must be a string at line 1 column 2")
        );
        assert!(
            matches!(parse_json_body(b"{} x"), Err(ApiError::BadRequest(m)) if m == "Invalid JSON body: trailing characters at line 1 column 4")
        );
        assert!(matches!(parse_json_body(b" "), Err(ApiError::BadRequest(_))));
        assert_eq!(parse_json_body(b"[1]").unwrap(), serde_json::json!([1]));
    }

    #[tokio::test]
    async fn rest_is_raw_and_empty_on_the_bare_prefix() {
        use tower::ServiceExt;
        let app = axum::Router::new().route("/x/", axum::routing::get(|Rest(r): Rest| async move { r })).route(
            "/x/{*rest}",
            axum::routing::get(|r: Rest| async move { format!("{}|{}|{}", r.0, r.first_segment(), r.last_segment()) }),
        );
        let get = |uri: &'static str| {
            let app = app.clone();
            async move {
                let r = app.oneshot(http::Request::get(uri).body(axum::body::Body::empty()).unwrap()).await.unwrap();
                String::from_utf8(http_body_util::BodyExt::collect(r.into_body()).await.unwrap().to_bytes().to_vec()).unwrap()
            }
        };
        assert_eq!(get("/x/").await, "");
        assert_eq!(get("/x/a%2Fb/c").await, "a%2Fb/c|a%2Fb|c");
        assert_eq!(get("/x/pg/query").await, "pg/query|pg|query");
    }
}
