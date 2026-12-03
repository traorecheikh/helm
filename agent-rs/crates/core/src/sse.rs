//! Server-Sent Events replies (Python `start_sse`, `sse`): `Content-Type: text/event-stream`, `Cache-Control:
//! no-store`, `X-Accel-Buffering: no`, `Connection: close`; frames `event: <name>\ndata: <json>\n\n`; keepalive
//! comment `: keepalive\n\n` after 25 s without events (`/events`). Streams stop when the device is revoked
//! ([`still_allowed`]) or the agent shuts down.

use crate::error::ApiError;
use crate::state::AppState;
use axum::body::Body;
use axum::response::Response;
use bytes::Bytes;
use futures::Stream;
use http::{HeaderValue, StatusCode, header};

/// Python's keepalive comment.
pub const KEEPALIVE: &[u8] = b": keepalive\n\n";
/// Seconds without an event before a keepalive.
pub const KEEPALIVE_SECS: u64 = 25;

pub use crate::pyjson::sse_frame as frame;

/// A streaming SSE reply.
pub fn response<S>(stream: S) -> Response
where
    S: Stream<Item = Bytes> + Send + 'static,
{
    use futures::StreamExt;
    let body = Body::from_stream(stream.map(Ok::<Bytes, std::convert::Infallible>));
    let mut r = Response::new(body);
    *r.status_mut() = StatusCode::OK;
    let h = r.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/event-stream"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert("x-accel-buffering", HeaderValue::from_static("no"));
    h.insert(header::CONNECTION, HeaderValue::from_static("close"));
    r
}

/// Python `still_allowed(device)`: the device exists and is not revoked.
pub async fn still_allowed(state: &AppState, device_id: &str) -> Result<bool, ApiError> {
    let id = device_id.to_owned();
    state
        .db
        .call(move |con| {
            let revoked: Option<i64> = con
                .query_row("SELECT revoked FROM devices WHERE id=?", [&id], |r| r.get(0))
                .map(Some)
                .or_else(|e| if matches!(e, rusqlite::Error::QueryReturnedNoRows) { Ok(None) } else { Err(e) })?;
            Ok(revoked == Some(0))
        })
        .await
}

/// Log streams (`docker logs -f`, deployment logs) open at once, all phones together. Each holds a request slot and
/// a child process, so they are capped well under the 64 slots: the rest of the API stays reachable.
pub const LOG_STREAMS_TOTAL: usize = 16;
/// Log streams one phone may hold at once.
pub const LOG_STREAMS_PER_DEVICE: usize = 4;

#[derive(Debug, Default)]
struct LogStreams {
    open: std::sync::Mutex<std::collections::HashMap<String, usize>>,
}

/// A held log-stream place, released when dropped (move it into the stream body).
#[derive(Debug)]
pub struct StreamPermit {
    streams: std::sync::Arc<LogStreams>,
    device: String,
}

impl Drop for StreamPermit {
    fn drop(&mut self) {
        if let Ok(mut open) = self.streams.open.lock()
            && let Some(n) = open.get_mut(&self.device)
        {
            *n = n.saturating_sub(1);
            if *n == 0 {
                open.remove(&self.device);
            }
        }
    }
}

/// A place for one more log stream of `device_id`: 503 `Too many live connections` past [`LOG_STREAMS_PER_DEVICE`]
/// for this phone or [`LOG_STREAMS_TOTAL`] in all.
pub fn log_stream_permit(state: &AppState, device_id: &str) -> Result<StreamPermit, ApiError> {
    let streams = state.module::<LogStreams>();
    let mut open = streams.open.lock().map_err(|_| ApiError::internal("log stream table poisoned"))?;
    let total: usize = open.values().sum();
    let mine = open.get(device_id).copied().unwrap_or(0);
    if total >= LOG_STREAMS_TOTAL || mine >= LOG_STREAMS_PER_DEVICE {
        return Err(ApiError::Unavailable("Too many live connections".into()));
    }
    open.insert(device_id.to_owned(), mine + 1);
    drop(open);
    Ok(StreamPermit { streams, device: device_id.to_owned() })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_streams_are_capped_per_phone_and_in_all() {
        let dir = tempfile::tempdir().unwrap();
        let s = AppState::new(crate::config::Config::for_root(dir.path())).unwrap();
        let mine: Vec<_> = (0..LOG_STREAMS_PER_DEVICE).map(|_| log_stream_permit(&s, "a").unwrap()).collect();
        assert!(matches!(log_stream_permit(&s, "a"), Err(ApiError::Unavailable(_))));
        let others: Vec<_> = (0..LOG_STREAMS_TOTAL - LOG_STREAMS_PER_DEVICE)
            .map(|i| log_stream_permit(&s, &format!("d{}", i % 3 + 1)).or_else(|_| log_stream_permit(&s, &format!("e{i}"))).unwrap())
            .collect();
        assert!(log_stream_permit(&s, "z").is_err(), "total cap");
        drop(mine);
        assert!(log_stream_permit(&s, "a").is_ok(), "released with the stream");
        drop(others);
    }
}
