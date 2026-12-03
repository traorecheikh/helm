//! The live event stream (`GET /events`, Python `stream_events`) and the history (`GET /events/history`).

use crate::state::OpsState;
use axum::response::Response;
use bytes::Bytes;
use helm_core::prelude::*;
use helm_core::sse;

/// Python `/events/history`: the last `limit` events, newest first.
pub fn history(state: &AppState, limit: i64) -> Vec<Value> {
    let all = state.events.history();
    let keep = usize::try_from(limit).unwrap_or(0).min(all.len());
    all.iter().skip(all.len() - keep).rev().map(|e| Value::Object((**e).clone())).collect()
}

/// The event as sent: `event: <type>` and the JSON without `type`.
fn frame(event: &Map<String, Value>) -> Bytes {
    let name = match event.get("type") {
        Some(Value::String(s)) => s.clone(),
        Some(other) => crate::py::py_str(other),
        None => String::new(),
    };
    let data: Map<String, Value> = event.iter().filter(|(k, _)| k.as_str() != "type").map(|(k, v)| (k.clone(), v.clone())).collect();
    sse::frame(&name, &data)
}

/// Python `stream_events(device)`: 503 `Too many live connections` past 20 streams; every event the device may
/// see, a keepalive comment after 25 s without one; ends when the phone is revoked (checked before each wait and
/// before each event) or the agent stops. The subscription is dropped with the stream (client gone).
pub fn stream(state: AppState, device: &Device) -> ApiResult<Response> {
    let mut sub = state.events.subscribe(device.is_owner())?;
    let id = device.id().to_owned();
    let body = async_stream::stream! {
        let keepalive = state.module::<OpsState>().keepalive();
        loop {
            if !sse::still_allowed(&state, &id).await.unwrap_or(false) {
                break;
            }
            tokio::select! {
                got = tokio::time::timeout(keepalive, sub.rx.recv()) => match got {
                    Ok(Some(event)) => {
                        if !sse::still_allowed(&state, &id).await.unwrap_or(false) {
                            break;
                        }
                        yield frame(&event);
                    }
                    Ok(None) => break,
                    Err(_) => yield Bytes::from_static(sse::KEEPALIVE),
                },
                () = state.shutdown.cancelled() => break,
            }
        }
        drop(sub);
    };
    Ok(sse::response(body))
}
