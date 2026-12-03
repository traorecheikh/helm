//! Request and response bodies of the proxy module. Dokploy and Coolify answers are opaque passthrough JSON.

use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

/// One run of a scheduled job (Dokploy's `deployments` of a `schedule.list` item).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct ScheduleRun {
    /// Dokploy deployment status (`done`, `error`, `running`...).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    /// ISO 8601 start time.
    #[serde(rename = "createdAt", default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    /// Every other Dokploy field.
    #[serde(flatten)]
    pub more: std::collections::BTreeMap<String, serde_json::Value>,
}

/// One scheduled job in `GET /schedules` (cached 120 s under `schedules`): every field of Dokploy's `schedule.list`
/// item, passed through as Dokploy sent it (the Dokploy fields below are the ones the apps read; Dokploy may send
/// more, or omit some), plus `serviceKind`, `serviceId`, `serviceName` and `projectName` set by the agent.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct Schedule {
    /// Dokploy schedule id.
    #[serde(rename = "scheduleId", default, skip_serializing_if = "Option::is_none")]
    pub schedule_id: Option<String>,
    /// Job name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Five-field cron expression or macro.
    #[serde(rename = "cronExpression", default, skip_serializing_if = "Option::is_none")]
    pub cron_expression: Option<String>,
    /// Whether Dokploy runs it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// IANA zone of the expression (UTC when null).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timezone: Option<String>,
    /// Recent runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deployments: Option<Vec<ScheduleRun>>,
    /// Every other Dokploy field.
    #[serde(flatten)]
    pub more: std::collections::BTreeMap<String, serde_json::Value>,
    /// `application` or `compose`.
    #[serde(rename = "serviceKind")]
    pub service_kind: String,
    /// Dokploy application or compose id.
    #[serde(rename = "serviceId")]
    pub service_id: String,
    /// Service name.
    #[serde(rename = "serviceName")]
    #[schema(required = true)]
    pub service_name: Option<String>,
    /// Project name.
    #[serde(rename = "projectName")]
    #[schema(required = true)]
    pub project_name: Option<String>,
}

/// `GET /env/history` query (owner).
#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct EnvHistoryQuery {
    /// `application` or `compose` (`Unknown service kind`).
    pub kind: Option<String>,
    /// Service id (`Bad service id`).
    pub id: Option<String>,
}

/// One change in `GET /env/history`, newest first (at most 50).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct EnvChange {
    /// Unix seconds the change was seen.
    pub at: i64,
    /// First 12 hex of the new version's SHA-256.
    pub sha: String,
    /// Same for the previous version.
    #[serde(rename = "prevSha")]
    pub prev_sha: String,
    /// Keys added, removed or changed, sorted.
    #[serde(rename = "changedKeys")]
    pub changed_keys: Vec<String>,
}

/// `GET /env/diff` query (owner).
#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct EnvDiffQuery {
    /// `application` or `compose`.
    pub kind: Option<String>,
    /// Service id.
    pub id: Option<String>,
    /// Old version: 6..64 lowercase hex prefix (`Bad version`, `Unknown version`).
    pub a: Option<String>,
    /// New version.
    pub b: Option<String>,
    /// `1` shows the values (audited `env_reveal` `<kind>:<id>`); otherwise values are masked.
    pub reveal: Option<String>,
}

/// One key in `GET /env/diff`, sorted by key.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct EnvDiffRow {
    /// Variable name.
    pub key: String,
    /// `added`, `removed`, `changed` or `same`.
    #[serde(rename = "type")]
    pub kind: String,
    /// Old value (masked unless reveal), null when added.
    pub old: Option<String>,
    /// New value (masked unless reveal), null when removed.
    pub new: Option<String>,
}
