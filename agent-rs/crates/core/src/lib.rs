//! Shared foundation of the Helm agent.
//!
//! Every module crate builds on this: [`state::AppState`] (config, clock, DB, events, cache, rate limits, runner,
//! HTTP clients), [`error::ApiError`] (Python status codes and messages), the signed-request extractors
//! ([`auth::Device`], [`auth::OwnerDevice`]), request extractors with Python parsing ([`extract`]), Python-identical
//! JSON bytes ([`pyjson::Reply`]), background jobs ([`jobs::Job`]) and the HTTP shell ([`app::build`],
//! [`app::serve`]). See `agent-rs/CONTRACT.md` and `agent-rs/ARCHITECTURE.md`.
#![forbid(unsafe_code)]

pub mod accesslog;
pub mod app;
pub mod auth;
pub mod cache;
pub mod clients;
pub mod clock;
pub mod config;
pub mod db;
pub mod error;
pub mod events;
pub mod extract;
pub mod geo;
pub mod hostinfo;
pub mod i18n;
pub mod jobs;
pub mod jsonfile;
pub mod net;
pub mod openapi;
pub mod py;
pub mod pyjson;
pub mod ratelimit;
pub mod runner;
pub mod sse;
pub mod state;
pub mod util;

#[cfg(feature = "testing")]
pub mod testing;

pub use auth::{Device, OwnerDevice};
pub use error::{ApiError, ApiResult};
pub use extract::{ClientIp, French, JsonObject, LenientJson, Peer, PyQuery, RawBody, Rest};
pub use jobs::Job;
pub use pyjson::Reply;
pub use state::AppState;

/// Imports for handlers: `use helm_core::prelude::*;`.
pub mod prelude {
    pub use crate::auth::{Device, OwnerDevice};
    pub use crate::error::{ApiError, ApiResult, ErrorBody, OkReply};
    pub use crate::extract::{ClientIp, French, JsonObject, LenientJson, Peer, PyQuery, RawBody, Rest};
    pub use crate::i18n::{ev, fr};
    pub use crate::jobs::Job;
    pub use crate::pyjson::Reply;
    pub use crate::state::AppState;
    pub use axum::extract::{Path, State};
    pub use serde::{Deserialize, Serialize};
    pub use serde_json::{Map, Value, json};
    pub use utoipa::{IntoParams, ToSchema};
    pub use utoipa_axum::router::OpenApiRouter;
    pub use utoipa_axum::routes;
}
