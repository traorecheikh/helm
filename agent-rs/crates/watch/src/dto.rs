//! Request and response bodies of the watch module. Field order is the Python dict order (the JSON bytes match).

use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

/// `?days=` query (`/uptime` default 60, clamped 1..90; `/incidents` default 30, clamped 1..90).
#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct DaysQuery {
    /// Days of history (a Python `int()`: anything else is a 400).
    pub days: Option<i64>,
}

/// One day of a monitored service.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct UptimeDay {
    /// `YYYY-MM-DD` (UTC).
    pub date: String,
    /// Percent of the checks that day that saw the service up, two decimals.
    #[serde(rename = "upPercent")]
    pub up_percent: f64,
    /// Checks that saw it down (one check a minute: minutes down).
    #[serde(rename = "downMinutes")]
    pub down_minutes: i64,
}

/// One outage of a monitored service (a row of the `incidents` table).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct Outage {
    /// Unix seconds.
    pub start: Option<i64>,
    /// Unix seconds, null while open.
    pub end: Option<i64>,
    /// Why it was considered down (`HTTP 502 · 3`, `exited (137)`, `unhealthy`...).
    pub reason: Option<String>,
}

/// One monitored service.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct UptimeService {
    /// Service name (swarm service, container or host name).
    pub name: String,
    /// `container` or `http`.
    pub kind: Option<String>,
    /// The host name for `http`, null for containers.
    pub target: Option<String>,
    /// `up` or `down`.
    pub current: Option<String>,
    /// Percent over the window, three decimals, null without samples.
    #[serde(rename = "uptimePercent")]
    pub uptime_percent: Option<f64>,
    /// Per day, oldest first.
    pub days: Vec<UptimeDay>,
    /// Last 20 outages, newest first.
    pub incidents: Vec<Outage>,
    /// Last HTTP latency in ms (only for a site that answered).
    #[serde(rename = "latencyMs")]
    pub latency_ms: Option<i64>,
    /// Unix seconds the TLS certificate expires.
    #[serde(rename = "certExpiresAt")]
    pub cert_expires_at: Option<i64>,
}

/// `GET /uptime`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct Uptime {
    /// Services sorted by kind then name.
    pub services: Vec<UptimeService>,
    /// Unix seconds of midnight UTC of the oldest recorded day (now when nothing is recorded).
    pub since: i64,
}

/// One step of an incident timeline.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct IncidentStep {
    /// Unix seconds.
    pub at: i64,
    /// Event kind (`service_down`, `service_up`, `container_died`, `oom`, `unhealthy`, `build_error`,
    /// `docker_restarted`, `config_changed`).
    pub kind: String,
    /// English title.
    pub title: String,
    /// French title.
    #[serde(rename = "titleFr")]
    pub title_fr: String,
}

/// One incident in `GET /incidents` (outages and events grouped when close in time), newest first.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct Incident {
    /// `inc-<start>`.
    pub id: String,
    /// Unix seconds.
    pub start: i64,
    /// Unix seconds, null while open.
    pub end: Option<i64>,
    /// Seconds (up to now while open).
    #[serde(rename = "durationSec")]
    pub duration_sec: i64,
    /// Services involved, sorted.
    pub services: Vec<String>,
    /// `down`, `crash`, `oom`, `build_error`, `docker_restart` or `config_change`.
    pub cause: String,
    /// Steps, oldest first.
    pub timeline: Vec<IncidentStep>,
}

/// One certificate in `GET /certs` (cached 3600 s under `certs`), soonest expiry first.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct Cert {
    /// Main domain.
    pub domain: String,
    /// Other names (at most 10).
    pub sans: Vec<String>,
    /// Issuer common name, else organisation, else "".
    pub issuer: String,
    /// Unix seconds.
    #[serde(rename = "notAfter")]
    pub not_after: i64,
    /// Days left (negative once expired).
    #[serde(rename = "daysLeft")]
    pub days_left: i64,
    /// A Traefik router serves one of its names.
    pub routed: bool,
    /// Always true (Traefik renews).
    #[serde(rename = "autoRenew")]
    pub auto_renew: bool,
    /// `daysLeft - 30`.
    #[serde(rename = "renewsInDays")]
    pub renews_in_days: i64,
}

/// One mail log event.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct MailEvent {
    /// Unix seconds.
    pub at: i64,
    /// Event name from the Stalwart log.
    pub event: String,
    /// Remote address ("" when the line had none).
    pub ip: String,
    /// Sender, recipient or EHLO domain ("" when unknown).
    pub domain: String,
    /// Reason or details ("" when none).
    pub detail: String,
}

/// Rejections grouped by event, domain and address.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct MailRejection {
    /// Event name.
    pub event: String,
    /// Domain.
    pub domain: String,
    /// Address.
    pub ip: String,
    /// Occurrences.
    pub count: i64,
}

/// `GET /mail/activity` (Stalwart log, events of the last 24 h).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct MailActivity {
    /// The Stalwart log exists.
    #[serde(rename = "logFound")]
    pub log_found: bool,
    /// Unix seconds of the last inbound message (`mail_pos.json`).
    #[serde(rename = "lastInboundAt")]
    pub last_inbound_at: Option<i64>,
    /// Inbound messages queued.
    #[serde(rename = "accepted24h")]
    pub accepted_24h: i64,
    /// Inbound rejections.
    #[serde(rename = "rejected24h")]
    pub rejected_24h: i64,
    /// Inbound EHLOs.
    #[serde(rename = "attempts24h")]
    pub attempts_24h: i64,
    /// Outbound deliveries.
    #[serde(rename = "delivered24h")]
    pub delivered_24h: i64,
    /// Outbound failures.
    #[serde(rename = "outboundFailed24h")]
    pub outbound_failed_24h: i64,
    /// Addresses banned by Stalwart.
    #[serde(rename = "authBans24h")]
    pub auth_bans_24h: i64,
    /// Authentication failures.
    #[serde(rename = "authFailures24h")]
    pub auth_failures_24h: i64,
    /// Top 8.
    #[serde(rename = "topRejections")]
    pub top_rejections: Vec<MailRejection>,
    /// Last 15 rejections, newest first.
    #[serde(rename = "recentRejections")]
    pub recent_rejections: Vec<MailEvent>,
    /// Last 15 outbound failures and auth bans, newest first.
    #[serde(rename = "recentFailures")]
    pub recent_failures: Vec<MailEvent>,
}

/// Stalwart queue.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct MailQueue {
    /// Messages queued.
    pub size: i64,
    /// Sampled messages with a recipient already retried.
    pub deferred: i64,
    /// Messages sampled (at most 200).
    pub sampled: i64,
}

/// One DNS check of a mail domain (MX, SPF).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct MailCheck {
    /// Passed.
    pub ok: bool,
    /// What was found.
    pub value: Option<String>,
    /// What to do, only when not ok.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fix: Option<String>,
    /// French fix, only when not ok.
    #[serde(default, rename = "fixFr", skip_serializing_if = "Option::is_none")]
    pub fix_fr: Option<String>,
}

/// The DMARC check of a mail domain.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct MailDmarcCheck {
    /// Policy is quarantine or reject.
    pub ok: bool,
    /// The DMARC record.
    pub value: Option<String>,
    /// What to do, only when not ok.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fix: Option<String>,
    /// French fix, only when not ok.
    #[serde(default, rename = "fixFr", skip_serializing_if = "Option::is_none")]
    pub fix_fr: Option<String>,
    /// The `p=` policy, null without a record.
    pub policy: Option<String>,
}

/// The DKIM check of a mail domain.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct MailDkimCheck {
    /// At least one selector is published.
    pub ok: bool,
    /// Published selectors, comma separated.
    pub value: Option<String>,
    /// What to do, only when not ok.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fix: Option<String>,
    /// French fix, only when not ok.
    #[serde(default, rename = "fixFr", skip_serializing_if = "Option::is_none")]
    pub fix_fr: Option<String>,
    /// Selectors of Stalwart's DNS zone file (at most 4).
    pub selectors: Vec<String>,
}

/// One mail domain.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct MailDomain {
    /// Domain.
    pub name: String,
    /// MX points here.
    pub mx: MailCheck,
    /// SPF allows this server.
    pub spf: MailCheck,
    /// DMARC policy quarantine or reject.
    pub dmarc: MailDmarcCheck,
    /// DKIM published.
    pub dkim: MailDkimCheck,
}

/// `GET /mail` (cached 300 s under `mail`).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct MailHealth {
    /// Null when Stalwart did not answer or is not configured.
    pub queue: Option<MailQueue>,
    /// At most 20 domains (names that are not domains are skipped).
    pub domains: Vec<MailDomain>,
}

/// One routed host in `GET /dns` (cached 300 s under `dns`).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct DnsRow {
    /// Host name.
    pub host: String,
    /// A records, sorted as text.
    pub a: Vec<String>,
    /// AAAA records, sorted as text.
    pub aaaa: Vec<String>,
    /// `missing` (no A), `ok` (an A is this server), `proxied` (every A is Cloudflare) or `mismatch`.
    pub status: String,
    /// This server's public address.
    #[serde(rename = "serverIp")]
    pub server_ip: String,
}
