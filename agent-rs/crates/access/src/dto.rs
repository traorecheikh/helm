//! Request and response bodies of the access module (field names are the JSON names).

use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

/// `GET /health`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct Health {
    /// Always true.
    pub ok: bool,
    /// Agent protocol version, `"3"`.
    pub version: String,
    /// True once an owner phone has claimed the server.
    pub claimed: bool,
}

/// `POST /notify` body (Dokploy webhook). Any JSON object; these fields are read (Python `str()` of any JSON value,
/// an empty or false value falls through to the next field).
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct NotifyBody {
    /// Title (first non-empty of `title`, `event`, else `Dokploy`), cut to 200 characters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Used when `title` is empty.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event: Option<String>,
    /// Message (first non-empty of `message`, `description`), cut to 1000 characters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// Used when `message` is empty.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// `POST /pair/claim` body. The agent reads it leniently (Python `str()` of each value; a missing `code` is a wrong
/// code, a missing `publicKey` a base64 error), but clients send these strings.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct ClaimBody {
    /// The pairing code shown on the server (`helm-agent reset` / install output), compared case-insensitively after
    /// trimming spaces.
    pub code: String,
    /// Base64 DER SubjectPublicKeyInfo of a P-256 key.
    #[serde(rename = "publicKey")]
    pub public_key: String,
    /// Shown in the device list, trimmed and cut to 60 characters, default `Phone`.
    #[serde(default, rename = "deviceName", skip_serializing_if = "Option::is_none")]
    pub device_name: Option<String>,
}

/// `POST /pair/claim` answer.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct Claimed {
    /// New device id (24 hex characters).
    #[serde(rename = "deviceId")]
    pub device_id: String,
    /// Always `owner`.
    pub role: String,
}

/// `POST /pair/request` body (read leniently like [`ClaimBody`]).
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct PairRequestBody {
    /// Base64 DER SubjectPublicKeyInfo of a P-256 key.
    #[serde(rename = "publicKey")]
    pub public_key: String,
    /// Device name, trimmed and cut to 60 characters, default `Phone`.
    #[serde(default, rename = "deviceName", skip_serializing_if = "Option::is_none")]
    pub device_name: Option<String>,
}

/// `POST /pair/request` answer.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct PairRequested {
    /// Request id (32 hex characters), polled with `GET /pair/status`.
    #[serde(rename = "requestId")]
    pub request_id: String,
    /// Key fingerprint `XXXXX-XXXXX` (first 10 hex of SHA-256 of the DER key, upper case).
    pub fingerprint: String,
}

/// `GET /pair/status` query.
#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct PairStatusQuery {
    /// Request id from `POST /pair/request`.
    #[serde(rename = "requestId")]
    #[param(rename = "requestId")]
    pub request_id: Option<String>,
}

/// `GET /pair/status` answer.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct PairStatus {
    /// `pending`, `approved`, `denied` or `expired`.
    pub status: String,
    /// Present once approved.
    #[serde(rename = "deviceId", skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
}

/// `GET /capabilities` (cached 60 s).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct Capabilities {
    /// `dokploy`, `coolify` or `none`.
    pub platform: String,
    /// Dokploy answered `settings.getDokployVersion` with 200.
    pub dokploy: bool,
    /// Coolify answered `version` with 200.
    pub coolify: bool,
    /// `docker version` printed a server version.
    pub docker: bool,
    /// fail2ban-client on PATH and its database present.
    pub fail2ban: bool,
    /// cscli found.
    pub crowdsec: bool,
    /// Traefik dynamic folder present or a traefik image running.
    pub traefik: bool,
    /// `HELM_STALWART_ENV` names an existing file.
    pub stalwart: bool,
    /// SSH countries configured (`HELM_SSH_ALLOW_COUNTRIES`).
    pub ssh: bool,
    /// Agent version, `"3"`.
    pub version: String,
    /// The calling phone's role now, `owner` or `member`. Never cached.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
}

/// One paired device in `GET /devices`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct DeviceInfo {
    /// Device id.
    #[serde(rename = "deviceId")]
    pub device_id: String,
    /// Name.
    pub name: Option<String>,
    /// `owner` or `member`.
    pub role: Option<String>,
    /// Unix seconds.
    #[serde(rename = "addedAt")]
    pub added_at: Option<i64>,
    /// Unix seconds of the last signed request.
    #[serde(rename = "lastSeenAt")]
    pub last_seen_at: Option<i64>,
    /// Address of the last signed request.
    #[serde(rename = "lastIp")]
    pub last_ip: Option<String>,
    /// The first owner: no other phone can remove or demote it.
    pub primary: bool,
}

/// A pairing request waiting for the owner.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct PendingRequest {
    /// Request id.
    #[serde(rename = "requestId")]
    pub request_id: String,
    /// Name sent by the phone.
    #[serde(rename = "deviceName")]
    pub device_name: Option<String>,
    /// Address it came from.
    pub ip: Option<String>,
    /// Unix seconds.
    #[serde(rename = "requestedAt")]
    pub requested_at: Option<i64>,
    /// Key fingerprint.
    pub fingerprint: String,
}

/// `GET /devices` (owner).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct Devices {
    /// Devices not revoked.
    pub devices: Vec<DeviceInfo>,
    /// Pending requests younger than the request TTL (10 minutes).
    pub pending: Vec<PendingRequest>,
}

/// `POST /devices/{action}` body: `requestId` for approve/deny; `deviceId` for revoke, rename, promote, demote.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct DeviceActionBody {
    /// Pairing request to approve or deny.
    #[serde(default, rename = "requestId", skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    /// Device to revoke, rename, promote or demote.
    #[serde(default, rename = "deviceId", skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
    /// New name (rename), cut to 60 characters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

/// One row of `GET /logins` (owner, cached 30 s): SSH logins grouped by (kind, user, ip) plus paired phones.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct Login {
    /// Unix seconds of the latest login (null for a phone approved but not seen yet).
    pub at: Option<i64>,
    /// `ssh` or `app`.
    pub kind: String,
    /// SSH user or device name.
    pub user: Option<String>,
    /// SSH method (`publickey`, `password`) or `device key`.
    pub method: String,
    /// Address.
    pub ip: Option<String>,
    /// Logins grouped in this row.
    pub count: i64,
    /// Unix seconds of the first login.
    #[serde(rename = "firstAt")]
    pub first_at: Option<i64>,
    /// Country code, or `LAN` for non-public addresses.
    pub country: String,
}

/// `GET /audit` query.
#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct AuditQuery {
    /// Rows, default 100, clamped to 1..500 (a value that is not an integer is a 400).
    pub limit: Option<i64>,
}

/// One row of `GET /audit` (owner), newest first.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct AuditRow {
    /// Unix seconds.
    pub at: Option<i64>,
    /// Device name, or `-` for unauthenticated events.
    #[serde(rename = "deviceName")]
    pub device_name: Option<String>,
    /// Action (`claimed`, `auth_failed`, `manual_ban`, `dokploy.<procedure>`, ...).
    pub action: Option<String>,
    /// Detail (at most 300 characters).
    pub detail: Option<String>,
    /// Address.
    pub ip: Option<String>,
}
