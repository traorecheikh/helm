//! Request and response bodies of the shield module.

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// One ban (fail2ban, manual, CrowdSec or Stalwart).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct Ban {
    /// Banned address.
    pub ip: String,
    /// fail2ban jail or Helm's ban table (`helm-ban`); absent for mail bans.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jail: Option<String>,
    /// `ssh`, `web`, `repeat`, `mail` or `manual`.
    pub source: String,
    /// English reason.
    pub reason: String,
    /// French reason.
    #[serde(rename = "reasonFr")]
    pub reason_fr: String,
    /// Unix seconds.
    #[serde(rename = "bannedAt")]
    pub banned_at: i64,
    /// Manual bans only (key present): unix seconds it ends, null for a permanent ban.
    #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<i64>)]
    pub until: Option<Option<i64>>,
    /// Up to 10 log lines that caused it (left out of `GET /shield`'s `recent`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<Vec<String>>,
    /// Mail bans: Stalwart id (left out of `GET /shield`'s `recent`).
    #[serde(default, rename = "stalwartId", skip_serializing_if = "Option::is_none")]
    pub stalwart_id: Option<String>,
    /// Country code (`GET /shield` `recent`; "" when unknown).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
}

/// A key that is present (possibly `null`) deserialises to `Some(..)`; an absent key stays `None` (serde default).
fn present<'de, D, T>(d: D) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(d).map(Some)
}

/// Bans per source. fail2ban jails Helm does not know (`repeat`, `login`, a custom jail name) add their own key
/// after `manual`, in the order they were first seen.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct BansBySource {
    /// SSH bans.
    pub ssh: i64,
    /// Web bans.
    pub web: i64,
    /// Mail bans.
    pub mail: i64,
    /// Manual bans.
    pub manual: i64,
    /// Other sources (`repeat`, `login`, unknown jails), counted like the four above.
    #[serde(flatten)]
    #[schema(ignore)]
    pub other: serde_json::Map<String, serde_json::Value>,
}

/// One always-allowed entry.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct AllowedEntry {
    /// Country name, `Cloudflare`, `Docker networks` or `Allowed IP`.
    pub label: String,
    /// `<n> ranges`, a description, or the address.
    pub detail: String,
}

/// `GET /shield` (cached 10 s under `shield`).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct Shield {
    /// Active bans of public addresses.
    pub total: i64,
    /// Per source.
    #[serde(rename = "bySource")]
    pub by_source: BansBySource,
    /// Most recent bans.
    pub recent: Vec<Ban>,
    /// What is never blocked.
    pub allowed: Vec<AllowedEntry>,
}

/// `GET /shield/ip/{ip}`. The ban fields are present when the address is banned.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct IpDetail {
    /// Address (normalised).
    pub ip: String,
    /// Country code.
    pub country: String,
    /// Banned anywhere (tables or firewall).
    pub banned: bool,
    /// In the ignore list or allowed IPs.
    pub allowed: bool,
    /// Same /24 or /64 as an owner phone.
    #[serde(rename = "probablyYou")]
    pub probably_you: bool,
    /// Last 15 requests (`MM-DD HH:MM  METHOD hostpath  status`).
    #[serde(rename = "webRequests")]
    pub web_requests: Vec<String>,
    /// Requests found in the last 20 MB of the access log.
    #[serde(rename = "webRequestCount")]
    pub web_request_count: i64,
    /// Last 15 SSH log lines of 7 days.
    #[serde(rename = "sshLines")]
    pub ssh_lines: Vec<String>,
    /// Ban evidence.
    pub evidence: Vec<String>,
    /// Ban source.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// Ban reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Ban reason in French.
    #[serde(default, rename = "reasonFr", skip_serializing_if = "Option::is_none")]
    pub reason_fr: Option<String>,
    /// Unix seconds.
    #[serde(default, rename = "bannedAt", skip_serializing_if = "Option::is_none")]
    pub banned_at: Option<i64>,
}

/// Where an address is banned after an action (`POST /shield/ban`, `/shield/unban`, `/shield/allow`).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct BanState {
    /// Address.
    pub ip: String,
    /// fail2ban jails holding it.
    pub jails: Vec<String>,
    /// In Helm's or the perimeter's nft sets.
    pub firewall: bool,
    /// CrowdSec decision exists; null without CrowdSec or when it could not be read.
    pub crowdsec: Option<bool>,
}

/// `POST /shield/unban` and `/shield/allow` body.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct IpBody {
    /// Address (`Not an IP address`).
    #[serde(default)]
    pub ip: Option<serde_json::Value>,
}

/// `POST /shield/ban` body.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct BanBody {
    /// Address.
    #[serde(default)]
    pub ip: Option<serde_json::Value>,
    /// `24h` (default) or `permanent` (`Choose 24h or permanent`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration: Option<serde_json::Value>,
    /// Must be true to ban an address near an owner phone.
    #[serde(default, rename = "confirmOwnNetwork", skip_serializing_if = "Option::is_none")]
    pub confirm_own_network: Option<bool>,
    /// Must be true for a permanent ban.
    #[serde(default, rename = "confirmPermanent", skip_serializing_if = "Option::is_none")]
    pub confirm_permanent: Option<bool>,
}

/// `POST /geo/lowtrust` and `/shield/originlock` body.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct EnabledBody {
    /// true or false (`Send enabled as true or false`).
    #[serde(default)]
    pub enabled: Option<serde_json::Value>,
}

/// A perimeter control (low trust, origin lock).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct PerimeterState {
    /// The flag file asks for it.
    pub wanted: bool,
    /// Its nft chain is loaded.
    pub active: bool,
}

/// `GET /shield/panic`, `POST /shield/panic`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct PanicState {
    /// Lockdown asked and not expired.
    pub active: bool,
    /// The `helm-panic` table is loaded.
    pub enforced: bool,
    /// Unix seconds it ends, null when off.
    pub until: Option<i64>,
}

/// `POST /shield/panic` body.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct PanicBody {
    /// 0 turns it off; 1..720 minutes (`Choose between 0 and 720 minutes`); default 60.
    #[serde(default)]
    pub minutes: Option<serde_json::Value>,
}

/// Geo blocking as applied.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct GeoApplied {
    /// The geo table is loaded.
    pub active: bool,
    /// IPv4 + IPv6 ranges loaded.
    pub ranges: i64,
    /// Countries asked.
    pub requested: i64,
    /// IPv6 ranges loaded.
    pub ipv6: bool,
    /// Ports geo blocking applies to.
    #[serde(rename = "openPorts")]
    pub open_ports: Vec<i64>,
}

/// One country in `GET /geo`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct GeoCountry {
    /// ISO code.
    pub code: String,
    /// English name.
    pub name: String,
    /// Continent.
    pub continent: String,
    /// Active bans.
    pub bans: i64,
    /// Attempts in 24 h.
    #[serde(rename = "attempts24h")]
    pub attempts_24h: i64,
    /// Blocked.
    pub blocked: bool,
    /// Never blocked (SSH countries).
    pub protected: bool,
}

/// One continent in `GET /geo`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct GeoContinent {
    /// Name.
    pub name: String,
    /// Blocked as a whole.
    pub blocked: bool,
    /// Countries in it.
    pub countries: i64,
    /// Active bans.
    pub bans: i64,
}

/// A recent ban on the map.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct GeoBan {
    /// Address.
    pub ip: String,
    /// Country code.
    pub country: String,
    /// Source.
    pub source: String,
    /// Unix seconds.
    pub at: i64,
}

/// `GET /geo`: overview (cached 30 s under `geo`) plus `applied` and `yourCountry`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct Geo {
    /// Every country.
    pub countries: Vec<GeoCountry>,
    /// The six continents.
    pub continents: Vec<GeoContinent>,
    /// Recent bans.
    pub recent: Vec<GeoBan>,
    /// Codes blocked.
    #[serde(rename = "blockedCountries")]
    pub blocked_countries: Vec<String>,
    /// Bans counted.
    #[serde(rename = "totalBans")]
    pub total_bans: i64,
    /// Never blocked.
    #[serde(rename = "alwaysAllowed")]
    pub always_allowed: Vec<String>,
    /// Zone files loaded.
    #[serde(rename = "zonesLoaded")]
    pub zones_loaded: bool,
    /// Applied state.
    pub applied: GeoApplied,
    /// Country of the caller (public address), else the first always-allowed code, else null.
    #[serde(rename = "yourCountry")]
    pub your_country: Option<String>,
}

/// `POST /geo/block` body. 400 `Unknown country or continent`, `Always allowed, cannot be blocked: <codes>`,
/// `Nothing to block: every country chosen is always allowed`, `Your phones are in <codes>: blocking it would cut
/// them off`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct GeoBlockBody {
    /// ISO codes.
    #[serde(default)]
    pub countries: Option<serde_json::Value>,
    /// Continent names.
    #[serde(default)]
    pub continents: Option<serde_json::Value>,
}

/// `POST /geo/block` answer.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct GeoBlocked {
    /// Always true.
    pub ok: bool,
    /// Codes now blocked.
    #[serde(rename = "blockedCountries")]
    pub blocked_countries: Vec<String>,
    /// Ranges loaded.
    pub ranges: i64,
    /// Applied state.
    pub applied: GeoApplied,
}

/// One fail2ban jail.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct F2bJail {
    /// Jail name.
    pub name: String,
    /// Currently banned.
    pub banned: i64,
    /// Banned since start.
    #[serde(rename = "totalBanned")]
    pub total_banned: i64,
    /// Currently failing.
    pub failing: i64,
    /// Banned addresses (at most 300).
    pub ips: Vec<String>,
}

/// The agent port (9311) firewall.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct AgentPort {
    /// Sources allowed by the saved rules.
    #[serde(default)]
    pub allowed: Vec<String>,
    /// The `inet helm-agent` table is loaded and mentions 9311.
    #[serde(default)]
    pub active: bool,
    /// Set when it could not be read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// A CrowdSec bouncer.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct Bouncer {
    /// Name.
    pub name: String,
    /// Type.
    #[serde(rename = "type")]
    pub kind: String,
    /// Last pull time as CrowdSec prints it.
    #[serde(rename = "lastPull")]
    pub last_pull: String,
    /// Revoked.
    pub revoked: bool,
}

/// A CrowdSec acquisition source.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct AcquisitionSource {
    /// Source (file or journal).
    pub source: String,
    /// Lines read.
    pub read: i64,
    /// Lines parsed.
    pub parsed: i64,
    /// Lines not parsed.
    pub unparsed: i64,
}

/// CrowdSec state (`{"installed": false}` without cscli).
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct CrowdsecState {
    /// cscli found.
    pub installed: bool,
    /// Per-part failures (`<part>: <message>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    /// Active decisions as cscli prints them (opaque).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decisions: Option<Vec<serde_json::Value>>,
    /// Bouncers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bouncers: Option<Vec<Bouncer>>,
    /// Acquisition metrics.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sources: Option<Vec<AcquisitionSource>>,
    /// Set when the whole state could not be read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}
