//! Request and response bodies of the apps module. Field order is the Python dict order (the JSON bytes match).

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use utoipa::{IntoParams, ToSchema};

/// One sample of `GET /containers/history`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct ContainerPoint {
    /// Unix seconds.
    pub t: i64,
    /// CPU percent (all replicas of the service added up), rounded to one decimal like Python `round(x, 1)`.
    #[serde(rename = "cpuPercent")]
    pub cpu_percent: f64,
    /// Memory bytes (all replicas added up).
    #[serde(rename = "memBytes")]
    pub mem_bytes: i64,
}

/// One container in `GET /containers` (cached 10 s under `containers`), sorted by memory, largest first.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct Container {
    /// Container name (`docker stats` Name).
    pub name: String,
    /// Swarm service, compose service, or the name.
    pub service: String,
    /// Image reference (`""` when the container could not be inspected).
    pub image: String,
    /// `running`, `exited`, ... (`""` when the container could not be inspected).
    pub state: String,
    /// `healthy`, `unhealthy`, `starting` or null (no health check).
    pub health: Option<String>,
    /// CPU percent (`0.0` while docker prints `--`).
    #[serde(rename = "cpuPercent")]
    pub cpu_percent: f64,
    /// Memory used.
    #[serde(rename = "memBytes")]
    pub mem_bytes: i64,
    /// Memory limit.
    #[serde(rename = "memLimitBytes")]
    pub mem_limit_bytes: i64,
    /// Bytes received.
    #[serde(rename = "netRxBytes")]
    pub net_rx_bytes: i64,
    /// Bytes sent.
    #[serde(rename = "netTxBytes")]
    pub net_tx_bytes: i64,
    /// Docker restart count.
    pub restarts: i64,
    /// ISO time, null when unknown.
    #[serde(rename = "startedAt")]
    pub started_at: Option<String>,
    /// Swarm service or compose project, null when neither label is set.
    #[serde(rename = "appName")]
    pub app_name: Option<String>,
    /// Memory bytes of the service's last samples (5-minute samples of the last 3 hours, at most 24, oldest first).
    pub history: Vec<i64>,
}

/// `GET /logs/container/{name}` query.
#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct TailQuery {
    /// Lines of history before following, default 200, clamped to 1..2000. Not an integer: 400 with Python's
    /// `invalid literal for int() with base 10: '<value>'`.
    pub tail: Option<String>,
}

/// `GET /logs/deployment` query.
#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct DeploymentLogQuery {
    /// Deployment log path under the Dokploy logs folder (`/etc/dokploy/logs/...`).
    pub path: Option<String>,
}

/// `GET /containers/history` query.
#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct HistoryQuery {
    /// Container or swarm task name (`Bad container name` when invalid).
    pub name: Option<String>,
    /// Hours, default 24, clamped to 1..48 (not an integer: 400).
    pub hours: Option<String>,
}

/// One note in `GET /notes`, newest first.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct Note {
    /// Dokploy service id.
    #[serde(rename = "serviceId")]
    pub service_id: String,
    /// Text (at most 500 characters).
    pub text: Option<String>,
    /// Device name of the author.
    pub author: Option<String>,
    /// Unix seconds.
    pub at: Option<i64>,
}

/// `POST /notes` (owner): an empty text deletes the note. A body that is valid JSON but not an object counts as `{}`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct NoteBody {
    /// Service id, `[A-Za-z0-9_.-]{1,128}` (`Bad service id` otherwise). Numbers are taken as their text.
    #[serde(default, rename = "serviceId")]
    pub service_id: String,
    /// Text, stripped; empty or missing deletes the note; more than 500 characters: `Notes are limited to 500
    /// characters`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
}

/// Log watch settings (`logwatch.json`).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq, Eq)]
pub struct LogwatchSettings {
    /// Error lines in 5 minutes that make a burst (3..1000), default 20.
    pub burst: i64,
    /// Watching on, default true.
    pub enabled: bool,
}

impl Default for LogwatchSettings {
    fn default() -> Self {
        Self { burst: 20, enabled: true }
    }
}

/// `PUT /logwatch/settings` body (missing fields keep their value). 400 `Burst must be a number from 3 to 1000,
/// enabled true or false` for anything else (a boolean or a float burst included).
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema, PartialEq, Eq)]
pub struct LogwatchSettingsBody {
    /// Integer 3..1000.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub burst: Option<i64>,
    /// true or false.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
}

/// One log watch detection: the `log_crash` or `log_error_burst` event as it was published (also on `/events`).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct LogDetection {
    /// Event topic, always `system`.
    #[serde(rename = "type")]
    pub topic: String,
    /// Event id.
    pub id: String,
    /// Unix seconds.
    pub at: i64,
    /// French title.
    #[serde(rename = "titleFr")]
    pub title_fr: String,
    /// French message.
    #[serde(rename = "messageFr")]
    pub message_fr: String,
    /// `log_crash` or `log_error_burst`.
    pub kind: String,
    /// English title (`api logged a crash: Python traceback`, `api is logging many errors`).
    pub title: String,
    /// English message (the line for a crash, `<n> errors in 5 minutes. First: <line>` for a burst).
    pub message: String,
    /// Container name.
    pub container: String,
    /// `traceback`, `panic`, `unhandled_rejection`, `fatal`, `segfault`, `out_of_memory`, `econnrefused` or
    /// `error_burst`.
    pub signature: String,
    /// The log line (stripped, at most 200 characters).
    pub line: String,
}

/// `GET /logwatch`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct Logwatch {
    /// Current settings.
    pub settings: LogwatchSettings,
    /// Recent `log_crash` and `log_error_burst` events of the event history, newest first, at most 50. Sent as they
    /// were stored.
    #[schema(value_type = Vec<LogDetection>)]
    pub detections: Vec<Map<String, Value>>,
}

/// One row of `GET /secrets/findings` (owner), last seen first, at most 200.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct SecretFinding {
    /// Container name.
    pub container: String,
    /// Pattern id that matched: `aws_key`, `private_key`, `stripe_live`, `github_token`, `slack_token`, `jwt`,
    /// `generic_secret`.
    pub pattern: String,
    /// Masked sample of the first value seen (`AKIA…LE` for long keys, `••••r2` otherwise).
    pub sample: Option<String>,
    /// Unix seconds.
    #[serde(rename = "firstSeen")]
    pub first_seen: Option<i64>,
    /// Unix seconds.
    #[serde(rename = "lastSeen")]
    pub last_seen: Option<i64>,
    /// Matches seen, added up over the passes.
    pub count: Option<i64>,
}
