//! The event bus (Python `publish`, `history`, `subscribers`, `outbox_send`).
//!
//! `publish(topic, data, owners_only)` builds `{"type": topic, "id": data.id or "<topic>-<time_ns>", "at": <unix>,
//! ...data}` (keys of `data` override the first three in place). Unless `owners_only`, the event is appended to the
//! history (last 300, persisted to `STATE/events.json` on every publish; a write error is logged and the alert
//! still goes out). Every live subscriber gets it, members only when not `owners_only`. Then the event is pushed to
//! `HELM_OUTBOX_URL` when its `kind` is in `HELM_OUTBOX_KINDS` (one POST, 8 s timeout, never through Traefik).
//!
//! SSE (`GET /events`): `event: <type>\ndata: <json without "type">\n\n`, `: keepalive\n\n` after 25 s idle, at
//! most 20 live subscribers (503 `Too many live connections`).

use crate::clock::Clock;
use crate::error::ApiError;
use serde_json::{Map, Value, json};
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;

/// Python `history` maxlen.
pub const HISTORY_MAX: usize = 300;
/// Python: at most 20 live `/events` streams.
pub const MAX_SUBSCRIBERS: usize = 20;
/// Per-subscriber queue: a phone that stops reading loses events instead of growing memory without end.
pub const SUBSCRIBER_QUEUE: usize = 1024;

/// One event: an ordered JSON object with at least `type`, `id`, `at`.
pub type Event = Map<String, Value>;

struct Subscriber {
    id: u64,
    owner: bool,
    tx: mpsc::Sender<Arc<Event>>,
}

#[derive(Default)]
struct Inner {
    history: VecDeque<Arc<Event>>,
    subscribers: Vec<Subscriber>,
}

/// Where alerts are pushed.
#[derive(Debug, Clone, Default)]
pub struct OutboxConfig {
    pub url: Option<String>,
    pub kinds: Vec<String>,
    pub hostname: String,
}

/// The bus.
pub struct Events {
    clock: Arc<dyn Clock>,
    state_dir: PathBuf,
    outbox: OutboxConfig,
    http: reqwest::Client,
    inner: Mutex<Inner>,
    next_id: AtomicU64,
    /// Events handed to the outbox (tests read it; real pushes also happen when a URL is set).
    outbox_log: Mutex<Vec<(String, Value)>>,
}

impl std::fmt::Debug for Events {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Events").finish_non_exhaustive()
    }
}

/// A live subscription; dropping it unsubscribes.
pub struct Subscription {
    events: Arc<Events>,
    id: u64,
    /// Incoming events.
    pub rx: mpsc::Receiver<Arc<Event>>,
}

impl Drop for Subscription {
    fn drop(&mut self) {
        if let Ok(mut inner) = self.events.inner.lock() {
            inner.subscribers.retain(|s| s.id != self.id);
        }
    }
}

impl Events {
    /// A bus persisting to `state_dir/events.json`.
    pub fn new(clock: Arc<dyn Clock>, state_dir: PathBuf, outbox: OutboxConfig, http: reqwest::Client) -> Arc<Self> {
        Arc::new(Self {
            clock,
            state_dir,
            outbox,
            http,
            inner: Mutex::new(Inner::default()),
            next_id: AtomicU64::new(1),
            outbox_log: Mutex::new(Vec::new()),
        })
    }

    /// Loads the persisted history (Python `history.extend(load_json("events.json", []))` at start).
    pub fn load_history(&self) {
        let saved: Vec<Value> = crate::jsonfile::load_json(&self.state_dir, "events.json", Vec::new());
        if let Ok(mut inner) = self.inner.lock() {
            for v in saved {
                if let Value::Object(m) = v {
                    if inner.history.len() == HISTORY_MAX {
                        inner.history.pop_front();
                    }
                    inner.history.push_back(Arc::new(m));
                }
            }
        }
    }

    /// Python `publish(event_type, data, owners_only)`. Returns the event as sent.
    pub fn publish(self: &Arc<Self>, topic: &str, data: Map<String, Value>, owners_only: bool) -> Arc<Event> {
        let now = self.clock.now();
        let id = match data.get("id") {
            Some(v) if crate::py::truthy(v) => v.clone(),
            _ => json!(format!("{topic}-{}", (now * 1e9) as u128)),
        };
        let mut event = Map::new();
        event.insert("type".into(), json!(topic));
        event.insert("id".into(), id);
        event.insert("at".into(), json!(now.floor() as i64));
        for (k, v) in data {
            event.insert(k, v);
        }
        let event = Arc::new(event);
        if let Ok(mut inner) = self.inner.lock() {
            if !owners_only {
                if inner.history.len() == HISTORY_MAX {
                    inner.history.pop_front();
                }
                inner.history.push_back(Arc::clone(&event));
                let all: Vec<&Event> = inner.history.iter().map(AsRef::as_ref).collect();
                if let Err(e) = crate::jsonfile::save_json(&self.state_dir, "events.json", &all) {
                    // A full disk must not swallow the alert that says so.
                    tracing::error!("publish: events.json: {e}");
                }
            }
            for s in &inner.subscribers {
                if s.owner || !owners_only {
                    let _ = s.tx.try_send(Arc::clone(&event));
                }
            }
        }
        self.outbox_send(topic, &event);
        event
    }

    /// Opens a subscription for a device (`owner` gets owners-only events too).
    pub fn subscribe(self: &Arc<Self>, owner: bool) -> Result<Subscription, ApiError> {
        let mut inner = self.inner.lock().map_err(|_| ApiError::internal("events lock poisoned"))?;
        if inner.subscribers.len() >= MAX_SUBSCRIBERS {
            return Err(ApiError::Unavailable("Too many live connections".into()));
        }
        let (tx, rx) = mpsc::channel(SUBSCRIBER_QUEUE);
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        inner.subscribers.push(Subscriber { id, owner, tx });
        Ok(Subscription { events: Arc::clone(self), id, rx })
    }

    /// Number of live subscribers.
    pub fn subscriber_count(&self) -> usize {
        self.inner.lock().map(|i| i.subscribers.len()).unwrap_or(0)
    }

    /// The history, oldest first.
    pub fn history(&self) -> Vec<Arc<Event>> {
        self.inner.lock().map(|i| i.history.iter().cloned().collect()).unwrap_or_default()
    }

    /// Forgets the history (tests).
    pub fn clear_history(&self) {
        if let Ok(mut i) = self.inner.lock() {
            i.history.clear();
        }
    }

    /// Events handed to the outbox so far as `(type, event)` (tests).
    pub fn outbox_log(&self) -> Vec<(String, Value)> {
        self.outbox_log.lock().map(|l| l.clone()).unwrap_or_default()
    }

    /// Python `outbox_send`: POST the event straight out when configured and the kind is listed.
    fn outbox_send(&self, topic: &str, event: &Event) {
        if let Ok(mut log) = self.outbox_log.lock() {
            if log.len() >= 1000 {
                log.remove(0);
            }
            log.push((topic.to_owned(), Value::Object(event.clone())));
        }
        let Some(url) = self.outbox.url.clone() else { return };
        let kind = match event.get("kind") {
            Some(Value::String(s)) => s.clone(),
            Some(Value::Null) | None => String::new(),
            Some(v) => v.to_string(),
        };
        if !self.outbox.kinds.contains(&kind) {
            return;
        }
        let title = match event.get("title") {
            Some(Value::String(s)) if !s.is_empty() => s.clone(),
            _ => kind.clone(),
        };
        let body = json!({
            "type": topic,
            "kind": kind,
            "title": title,
            "message": event.get("message").and_then(Value::as_str).unwrap_or(""),
            "service": event.get("service").cloned().unwrap_or(Value::Null),
            "server": self.outbox.hostname,
            "at": event.get("at").cloned().unwrap_or(json!(self.clock.unix())),
        });
        let http = self.http.clone();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let sent = http.post(&url).timeout(std::time::Duration::from_secs(8)).json(&body).send().await;
                if let Err(e) = sent.and_then(reqwest::Response::error_for_status) {
                    tracing::warn!("outbox {kind}: {e}");
                }
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::ManualClock;

    fn bus(dir: &std::path::Path) -> Arc<Events> {
        Events::new(Arc::new(ManualClock::new(1000.5)), dir.to_path_buf(), OutboxConfig::default(), reqwest::Client::new())
    }

    fn obj(v: Value) -> Map<String, Value> {
        match v {
            Value::Object(m) => m,
            _ => Map::new(),
        }
    }

    #[tokio::test]
    async fn owner_only_events_skip_history_and_members() {
        let dir = tempfile::tempdir().unwrap();
        let b = bus(dir.path());
        let mut owner = b.subscribe(true).unwrap();
        let mut member = b.subscribe(false).unwrap();
        b.publish("system", obj(json!({"kind": "pair_request", "title": "x"})), true);
        b.publish("ban", obj(json!({"id": "fixed", "ip": "45.1.1.1"})), false);
        assert_eq!(owner.rx.try_recv().unwrap()["kind"], "pair_request");
        assert_eq!(owner.rx.try_recv().unwrap()["id"], "fixed");
        assert_eq!(member.rx.try_recv().unwrap()["id"], "fixed");
        assert!(member.rx.try_recv().is_err());
        let h = b.history();
        assert_eq!(h.len(), 1);
        assert_eq!(h[0]["id"], "fixed");
        let saved: Value = crate::jsonfile::load_json(dir.path(), "events.json", Value::Null);
        assert_eq!(saved[0]["type"], "ban");
        assert_eq!(b.outbox_log().len(), 2);
    }

    #[tokio::test]
    async fn event_shape() {
        let dir = tempfile::tempdir().unwrap();
        let b = bus(dir.path());
        let e = b.publish("system", obj(json!({"kind": "k", "at": 5})), false);
        let keys: Vec<_> = e.keys().cloned().collect();
        assert_eq!(keys, ["type", "id", "at", "kind"]);
        assert_eq!(e["at"], 5, "data overrides in place");
        assert!(e["id"].as_str().unwrap().starts_with("system-1000"));
    }

    #[tokio::test]
    async fn full_disk_does_not_swallow_the_alert() {
        let dir = tempfile::tempdir().unwrap();
        let b = Events::new(Arc::new(ManualClock::new(1.0)), dir.path().join("missing"), OutboxConfig::default(), reqwest::Client::new());
        let mut phone = b.subscribe(true).unwrap();
        b.publish("system", obj(json!({"kind": "disk_high"})), false);
        assert_eq!(phone.rx.try_recv().unwrap()["kind"], "disk_high");
        assert_eq!(b.history().last().unwrap()["kind"], "disk_high");
        assert_eq!(b.outbox_log()[0].0, "system");
    }

    #[tokio::test]
    async fn history_is_bounded_and_reloads() {
        let dir = tempfile::tempdir().unwrap();
        let b = bus(dir.path());
        for i in 0..(HISTORY_MAX + 5) {
            b.publish("system", obj(json!({"id": format!("e{i}")})), false);
        }
        assert_eq!(b.history().len(), HISTORY_MAX);
        let again = bus(dir.path());
        again.load_history();
        assert_eq!(again.history().len(), HISTORY_MAX);
        assert_eq!(again.history()[0]["id"], "e5");
    }

    #[tokio::test]
    async fn subscriber_limit_and_unsubscribe() {
        let dir = tempfile::tempdir().unwrap();
        let b = bus(dir.path());
        let subs: Vec<_> = (0..MAX_SUBSCRIBERS).map(|_| b.subscribe(false).unwrap()).collect();
        assert!(matches!(b.subscribe(true), Err(ApiError::Unavailable(m)) if m == "Too many live connections"));
        drop(subs);
        assert_eq!(b.subscriber_count(), 0);
        assert!(b.subscribe(true).is_ok());
    }
}

/// The JSON shape of an event (`/events` SSE `data`, `/events/history` rows, logwatch detections). Documentation
/// schema: handlers send the stored event maps as they are, which may carry more fields (`service`, `ip`,
/// `network`, ...) depending on `kind`.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, utoipa::ToSchema, PartialEq)]
pub struct EventDoc {
    /// Topic: `system`, `ban`, `login`, `dokploy`, `uptime`, ...
    #[serde(rename = "type")]
    pub topic: String,
    /// Unique id (`<topic>-<time_ns>` unless the publisher gave one).
    pub id: String,
    /// Unix seconds.
    pub at: i64,
    /// What happened (`service_down`, `disk_high`, `oom`, `panic_on`, ...).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    /// English title.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// English message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// French title.
    #[serde(default, rename = "titleFr", skip_serializing_if = "Option::is_none")]
    pub title_fr: Option<String>,
    /// French message.
    #[serde(default, rename = "messageFr", skip_serializing_if = "Option::is_none")]
    pub message_fr: Option<String>,
    /// Service or container concerned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
}
