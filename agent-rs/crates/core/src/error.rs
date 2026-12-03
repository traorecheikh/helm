//! The one error type every handler returns. It renders as `{"error": "<message>"}` with the status code the
//! Python agent used for the same failure (see CONTRACT.md "Errors"):
//!
//! | Python                      | Rust                         | Status |
//! |-----------------------------|------------------------------|--------|
//! | `ValueError(msg)`           | `ApiError::BadRequest(msg)`  | 400    |
//! | `Unauthorized(msg)`         | `ApiError::Unauthorized(msg)`| 401    |
//! | `Denied(msg)`               | `ApiError::Forbidden(msg)`   | 403    |
//! | `reply(404, ...)`           | `ApiError::NotFound(msg)`    | 404    |
//! | `reply(409, ...)`           | `ApiError::Conflict(msg)`    | 409    |
//! | `reply(429, ...)`           | `ApiError::TooMany(msg)`     | 429    |
//! | `reply(503, ...)`           | `ApiError::Unavailable(msg)` | 503    |
//! | any other exception         | `ApiError::Internal(detail)` | 500, detail logged, never sent |
//!
//! French: the reply layer (`app::finish_reply`) translates the message with `i18n::to_french` when the request
//! has `Accept-Language: fr...`, except the exact word `revoked`.

use axum::response::{IntoResponse, Response};
use http::StatusCode;
use serde::Serialize;
use utoipa::ToSchema;

/// Every failure a handler can return.
#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    #[error("{0}")]
    BadRequest(String),
    #[error("{0}")]
    Unauthorized(String),
    #[error("{0}")]
    Forbidden(String),
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    Conflict(String),
    #[error("{0}")]
    TooMany(String),
    #[error("{0}")]
    Unavailable(String),
    /// Any status with a message (for passthrough codes such as 504 from the Dokploy proxy).
    #[error("{1}")]
    Status(StatusCode, String),
    /// A route or feature that is not ported yet (skeleton stubs). Never returned by a finished agent.
    #[error("Not implemented yet")]
    NotImplemented,
    /// Unexpected failure: logged with this detail, the phone only sees the generic message.
    #[error("{0}")]
    Internal(String),
}

/// Result alias for handlers and helpers.
pub type ApiResult<T> = Result<T, ApiError>;

/// The generic 500 message (Python: `The agent hit an internal error, it was logged`).
pub const INTERNAL_MESSAGE: &str = "The agent hit an internal error, it was logged";
/// 403 for every owner-only route reached by a member phone.
pub const OWNER_ONLY: &str = "Only the owner phone can do this";
/// 404 for unknown routes.
pub const NOT_FOUND: &str = "Not found";
/// 429 of the per-address and per-device budgets.
pub const SLOW_DOWN: &str = "Too many requests, slow down";

/// The JSON body of every error reply.
#[derive(Debug, Clone, Serialize, serde::Deserialize, ToSchema, PartialEq, Eq)]
pub struct ErrorBody {
    /// Human readable message, English unless the request asked for French.
    pub error: String,
}

/// `{"ok": true}`, the answer of many actions.
#[derive(Debug, Clone, Serialize, serde::Deserialize, ToSchema, PartialEq, Eq)]
pub struct OkReply {
    /// Always true.
    pub ok: bool,
}

impl OkReply {
    /// `{"ok": true}`.
    pub const YES: Self = Self { ok: true };
}

/// Marks a response produced from an `ApiError` so the reply layer can translate its message.
#[derive(Debug, Clone)]
pub struct ErrorMessage(pub String);

/// Marks a response whose body must reach the phone untouched (Dokploy/Coolify passthrough).
#[derive(Debug, Clone, Copy)]
pub struct RawReply;

impl ApiError {
    /// 400 with a message.
    pub fn bad(msg: impl Into<String>) -> Self {
        Self::BadRequest(msg.into())
    }

    /// 403 `Only the owner phone can do this`.
    pub fn owner_only() -> Self {
        Self::Forbidden(OWNER_ONLY.to_owned())
    }

    /// 404 `Not found`.
    pub fn not_found() -> Self {
        Self::NotFound(NOT_FOUND.to_owned())
    }

    /// 500 with a detail that is logged, never sent.
    pub fn internal(detail: impl std::fmt::Display) -> Self {
        Self::Internal(detail.to_string())
    }

    /// The HTTP status of this error.
    pub fn status(&self) -> StatusCode {
        match self {
            Self::BadRequest(_) => StatusCode::BAD_REQUEST,
            Self::Unauthorized(_) => StatusCode::UNAUTHORIZED,
            Self::Forbidden(_) => StatusCode::FORBIDDEN,
            Self::NotFound(_) => StatusCode::NOT_FOUND,
            Self::Conflict(_) => StatusCode::CONFLICT,
            Self::TooMany(_) => StatusCode::TOO_MANY_REQUESTS,
            Self::Unavailable(_) => StatusCode::SERVICE_UNAVAILABLE,
            Self::Status(code, _) => *code,
            Self::NotImplemented => StatusCode::NOT_IMPLEMENTED,
            Self::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    /// The message the phone sees (English).
    pub fn public_message(&self) -> String {
        match self {
            Self::Internal(_) => INTERNAL_MESSAGE.to_owned(),
            other => other.to_string(),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        if let Self::Internal(detail) = &self {
            tracing::error!(target: "helm::internal", "{detail}");
        }
        let message = self.public_message();
        let bytes = crate::pyjson::to_vec(&ErrorBody { error: message.clone() }).unwrap_or_default();
        let mut response = crate::pyjson::json_response(self.status(), bytes);
        response.extensions_mut().insert(ErrorMessage(message));
        response
    }
}

impl From<rusqlite::Error> for ApiError {
    fn from(e: rusqlite::Error) -> Self {
        Self::Internal(format!("sqlite: {e}"))
    }
}

impl From<std::io::Error> for ApiError {
    fn from(e: std::io::Error) -> Self {
        Self::Internal(format!("io: {e}"))
    }
}

impl From<serde_json::Error> for ApiError {
    fn from(e: serde_json::Error) -> Self {
        Self::Internal(format!("json: {e}"))
    }
}

impl From<tokio::task::JoinError> for ApiError {
    fn from(e: tokio::task::JoinError) -> Self {
        Self::Internal(format!("task: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;

    async fn body(e: ApiError) -> (StatusCode, serde_json::Value) {
        let r = e.into_response();
        let status = r.status();
        let bytes = r.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&bytes).unwrap())
    }

    #[tokio::test]
    async fn statuses_and_bodies_match_python() {
        let cases = [
            (ApiError::bad("Bad host name"), 400, "Bad host name"),
            (ApiError::Unauthorized("missing signature".into()), 401, "missing signature"),
            (ApiError::owner_only(), 403, OWNER_ONLY),
            (ApiError::not_found(), 404, "Not found"),
            (ApiError::Conflict("This phone is already paired".into()), 409, "This phone is already paired"),
            (ApiError::TooMany(SLOW_DOWN.into()), 429, SLOW_DOWN),
            (ApiError::Unavailable("Too many live connections".into()), 503, "Too many live connections"),
            (ApiError::Status(StatusCode::GATEWAY_TIMEOUT, "late".into()), 504, "late"),
            (ApiError::NotImplemented, 501, "Not implemented yet"),
        ];
        for (err, code, msg) in cases {
            let (status, json) = body(err).await;
            assert_eq!(status.as_u16(), code);
            assert_eq!(json, serde_json::json!({ "error": msg }));
        }
    }

    #[tokio::test]
    async fn internal_details_are_hidden() {
        let (status, json) = body(ApiError::internal("secret detail")).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(json["error"], INTERNAL_MESSAGE);
        let (_, json) = body(rusqlite::Error::InvalidQuery.into()).await;
        assert_eq!(json["error"], INTERNAL_MESSAGE);
    }

    #[test]
    fn error_message_extension_is_set() {
        let r = ApiError::bad("x").into_response();
        assert_eq!(r.extensions().get::<ErrorMessage>().map(|m| m.0.as_str()), Some("x"));
    }
}
