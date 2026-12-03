//! Request and response bodies of the web module.

use helm_shield::dto::{CrowdsecState, F2bJail, PanicState};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use utoipa::{IntoParams, ToSchema};

/// A perimeter control in `/security` (fields absent and `error` set when it could not be read).
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct Control {
    /// Asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wanted: Option<bool>,
    /// Loaded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active: Option<bool>,
    /// Origin lock only: routed hosts not proxied by Cloudflare.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unproxied: Option<Vec<String>>,
    /// Why it could not be read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Geo state in `/security`: `geo_applied()`, or `{}` / `{"error": ...}` when it could not be read.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct GeoSection {
    /// The geo table is loaded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active: Option<bool>,
    /// Ranges loaded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ranges: Option<i64>,
    /// Countries asked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested: Option<i64>,
    /// IPv6 ranges loaded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv6: Option<bool>,
    /// Ports geo blocking applies to.
    #[serde(default, rename = "openPorts", skip_serializing_if = "Option::is_none")]
    pub open_ports: Option<Vec<i64>>,
    /// Why it could not be read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// SSH lock.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct SshLock {
    /// The `helm-ssh` set is loaded.
    pub active: bool,
    /// Addresses in it.
    pub entries: i64,
}

/// The agent port firewall in `/security`: shield's `agent_port_state()`, or only `error` when it could not be
/// read.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct SecurityAgentPort {
    /// Sources allowed by the saved rules.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed: Option<Vec<String>>,
    /// The `inet helm-agent` table is loaded and mentions 9311.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active: Option<bool>,
    /// Why it could not be read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// A measurement Python wrote as the integer `0` when there was nothing to measure (no request), else as a float.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub enum Measure {
    /// Nothing measured: `0`.
    #[default]
    Nothing,
    /// A value: always written with a decimal point (`30.0`).
    Value(f64),
}

impl Serialize for Measure {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Nothing => s.serialize_i64(0),
            Self::Value(v) => s.serialize_f64(*v),
        }
    }
}

impl<'de> Deserialize<'de> for Measure {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        f64::deserialize(d).map(Self::Value)
    }
}

/// fail2ban in `/security`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct Fail2banSection {
    /// Jails.
    pub jails: Vec<F2bJail>,
    /// Why it could not be read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// One open port.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct OpenPort {
    /// First port.
    pub port: i64,
    /// Last port of a range.
    #[serde(rename = "portEnd")]
    pub port_end: i64,
    /// `tcp` or `udp`.
    pub proto: String,
    /// Bound address or `*`.
    pub bind: String,
    /// Container or process.
    pub owner: String,
    /// `swarm`, `docker` or `host`.
    pub via: String,
    /// Limited by Helm (SSH lock for 22, agent firewall for 9311).
    pub restricted: bool,
}

/// Exposure in `/security`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct Exposure {
    /// Ports reachable from outside, by port then protocol.
    pub ports: Vec<OpenPort>,
    /// Why it could not be read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// `GET /security` (cached 15 s under `security`).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct Security {
    /// Geo blocking.
    pub geo: GeoSection,
    /// Low trust perimeter.
    #[serde(rename = "lowTrust")]
    pub low_trust: Control,
    /// Lockdown.
    pub panic: PanicState,
    /// Origin lock.
    #[serde(rename = "originLock")]
    pub origin_lock: Control,
    /// SSH lock.
    #[serde(rename = "sshLock")]
    pub ssh_lock: SshLock,
    /// Agent port firewall.
    #[serde(rename = "agentPort")]
    pub agent_port: SecurityAgentPort,
    /// fail2ban.
    pub fail2ban: Fail2banSection,
    /// CrowdSec.
    pub crowdsec: CrowdsecState,
    /// Open ports.
    pub exposure: Exposure,
    /// Access log path in use.
    #[serde(rename = "accessLog")]
    pub access_log: String,
}

/// A path count.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct PathCount {
    /// Path (query removed, 80 chars).
    pub path: String,
    /// Requests.
    pub count: i64,
}

/// One suspicious address in `GET /security/live` (cached 10 s under `live`; last 15 minutes, at most 50, most
/// recent first).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct Attacker {
    /// Address.
    pub ip: String,
    /// Requests.
    pub hits: i64,
    /// Requests per status code (as text), in the order the codes were first seen (newest line first).
    #[schema(value_type = std::collections::HashMap<String, i64>)]
    pub statuses: Map<String, Value>,
    /// Host of the first request seen (80 chars).
    pub host: String,
    /// Country code.
    pub country: String,
    /// User agent (120 chars).
    pub agent: String,
    /// Unix seconds.
    #[serde(rename = "lastSeen")]
    pub last_seen: i64,
    /// Requests to known attack paths on hosts that are not ours.
    pub probes: i64,
    /// 401/403/429 answers.
    pub denied: i64,
    /// Top 5 paths.
    #[serde(rename = "topPaths")]
    pub top_paths: Vec<PathCount>,
    /// Already banned.
    pub banned: bool,
    /// `fail2ban <jail>`, `CrowdSec <scenario>`.
    pub flags: Vec<String>,
    /// Near an owner phone.
    #[serde(rename = "probablyYou")]
    pub probably_you: bool,
}

/// One event of `GET /security/log` (owner, cached 30 s under `security_log`; at most 200, newest first).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct SecurityEvent {
    /// Unix seconds.
    pub at: i64,
    /// `fail2ban`, `crowdsec` or `helm`.
    pub source: String,
    /// Address.
    pub ip: String,
    /// Country code.
    pub country: String,
    /// What happened.
    pub what: String,
    /// Occurrences.
    pub count: i64,
    /// Web refusals (`source` `web`): how many of them were 429.
    #[serde(default, rename = "count429", skip_serializing_if = "Option::is_none")]
    pub count_429: Option<i64>,
    /// Helm events: device name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub by: Option<String>,
}

/// `GET /probes` query.
#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ProbesQuery {
    /// Days, default 7, clamped 1..30.
    pub days: Option<i64>,
}

/// A probed path.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct ProbePath {
    /// Path.
    pub path: String,
    /// Hits.
    pub hits: i64,
    /// Hits per status code.
    #[schema(value_type = std::collections::HashMap<String, i64>)]
    pub statuses: Map<String, Value>,
}

/// A country count.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct CountryHits {
    /// Code.
    pub code: String,
    /// Hits.
    pub hits: i64,
}

/// A probe that got a real answer.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct Exposed {
    /// Host.
    pub host: String,
    /// Path.
    pub path: String,
    /// Status.
    pub status: i64,
    /// Bytes sent.
    pub bytes: i64,
    /// Unix seconds.
    #[serde(rename = "lastAt")]
    pub last_at: i64,
}

/// One probe category.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct ProbeCategory {
    /// Category id.
    pub id: String,
    /// English name.
    #[serde(rename = "nameEn")]
    pub name_en: String,
    /// French name.
    #[serde(rename = "nameFr")]
    pub name_fr: String,
    /// Hits.
    pub hits: i64,
    /// Distinct addresses.
    pub ips: i64,
    /// Top 8 paths.
    #[serde(rename = "topPaths")]
    pub top_paths: Vec<ProbePath>,
    /// Top 5 countries.
    #[serde(rename = "topCountries")]
    pub top_countries: Vec<CountryHits>,
    /// Exposed paths of this category.
    pub exposed: Vec<Exposed>,
}

/// `GET /probes?days=7` (cached 300 s under `probes:<days>`).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct Probes {
    /// Hits.
    pub total: i64,
    /// Categories by hits.
    pub categories: Vec<ProbeCategory>,
    /// Exposed paths.
    #[serde(rename = "exposedCount")]
    pub exposed_count: i64,
}

/// A path of a site.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct SitePath {
    /// Path.
    pub path: String,
    /// Requests.
    pub count: i64,
    /// Mean duration (ms, one decimal).
    #[serde(rename = "avgMs", default, skip_serializing_if = "Option::is_none")]
    pub avg_ms: Option<f64>,
    /// 5xx answers.
    #[serde(rename = "errors5xx", default, skip_serializing_if = "Option::is_none")]
    pub errors_5xx: Option<i64>,
    /// 95th percentile (slowest paths).
    #[serde(rename = "p95Ms", default, skip_serializing_if = "Option::is_none")]
    pub p95_ms: Option<f64>,
}

/// A country count of a site.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct CountryCount {
    /// Code.
    pub code: String,
    /// Requests.
    pub count: i64,
}

/// One site of `GET /web` (cached 120 s under `web`, by requests) and `GET /web/host`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct Site {
    /// Host.
    pub host: String,
    /// Requests in 24 h.
    pub requests: i64,
    /// Per minute series.
    #[serde(rename = "requestsPerMin")]
    pub requests_per_min: Vec<i64>,
    /// 5xx answers.
    #[serde(rename = "errors5xx")]
    pub errors_5xx: i64,
    /// Percent, two decimals.
    #[serde(rename = "errorRate")]
    #[schema(value_type = f64)]
    pub error_rate: Measure,
    /// Median duration.
    #[serde(rename = "p50Ms")]
    #[schema(value_type = f64)]
    pub p50_ms: Measure,
    /// 95th percentile.
    #[serde(rename = "p95Ms")]
    #[schema(value_type = f64)]
    pub p95_ms: Measure,
    /// Distinct visitors.
    #[serde(rename = "uniqueVisitors")]
    pub unique_visitors: i64,
    /// Top 8 paths.
    #[serde(rename = "topPaths")]
    pub top_paths: Vec<SitePath>,
    /// 5 slowest paths with at least 3 requests.
    #[serde(rename = "slowestPaths")]
    pub slowest_paths: Vec<SitePath>,
    /// Top 10 countries.
    pub countries: Vec<CountryCount>,
}

/// `GET /web/host` query.
#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct HostQuery {
    /// Host name, lower-cased (`Bad host name`).
    pub name: Option<String>,
}
