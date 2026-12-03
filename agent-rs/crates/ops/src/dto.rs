//! Wire types of the ops module (host statistics, events, config watchdog, disk cleanup, Postgres browser).

use serde::{Deserialize, Serialize};
use serde_json::Value;
use utoipa::{IntoParams, ToSchema};

/// One memory point (every 15 min, 7 days kept, `STATE/mem.json`).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct MemPoint {
    /// Unix seconds.
    pub t: i64,
    /// Used memory percent, one decimal.
    #[serde(rename = "usedPercent")]
    pub used_percent: f64,
}

/// One disk point (`STATE/disk.json`).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq, Eq)]
pub struct DiskPoint {
    /// Unix seconds.
    pub t: i64,
    /// `(f_blocks - f_bavail) * f_frsize`.
    #[serde(rename = "usedBytes")]
    pub used_bytes: i64,
}

/// `GET /stats` (Python `stats()`, never cached).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct Stats {
    /// CPU percent over the last 5 s sample.
    #[serde(rename = "cpuPercent")]
    pub cpu_percent: f64,
    /// Logical CPUs.
    #[serde(rename = "cpuCount")]
    pub cpu_count: i64,
    /// `MemTotal - MemAvailable`.
    #[serde(rename = "memUsedBytes")]
    pub mem_used_bytes: i64,
    /// `MemTotal`.
    #[serde(rename = "memTotalBytes")]
    pub mem_total_bytes: i64,
    /// `(f_blocks - f_bfree) * f_frsize` of `/`.
    #[serde(rename = "diskUsedBytes")]
    pub disk_used_bytes: i64,
    /// `f_blocks * f_frsize`.
    #[serde(rename = "diskTotalBytes")]
    pub disk_total_bytes: i64,
    /// `/proc/uptime`.
    #[serde(rename = "uptimeSeconds")]
    pub uptime_seconds: i64,
    /// Node name.
    pub hostname: String,
    /// Memory history.
    #[serde(rename = "memHistory")]
    pub mem_history: Vec<MemPoint>,
    /// The last 168 disk points.
    #[serde(rename = "diskHistory")]
    pub disk_history: Vec<DiskPoint>,
    /// Linear fit over 7 days (>= 12 points spanning 1 day), one decimal, null when not growing.
    #[serde(rename = "diskFullInDays")]
    pub disk_full_in_days: Option<f64>,
}

/// One process group of `top`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct TopProcess {
    /// Container task name or `argv0 script` (40 chars).
    pub name: String,
    /// CPU percent of the whole machine, one decimal.
    #[serde(rename = "cpuPercent")]
    pub cpu_percent: f64,
    /// Resident memory.
    #[serde(rename = "memBytes")]
    pub mem_bytes: i64,
}

/// `GET /host` (cached 30 s under `host`).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct Host {
    /// `/proc/loadavg` 1, 5, 15.
    pub load: Vec<f64>,
    /// Receive rate.
    #[serde(rename = "netRxBytesPerSec")]
    pub net_rx_bytes_per_sec: i64,
    /// Send rate.
    #[serde(rename = "netTxBytesPerSec")]
    pub net_tx_bytes_per_sec: i64,
    /// Top 8 (cached 20 s under `top`).
    #[serde(rename = "topProcesses")]
    pub top_processes: Vec<TopProcess>,
    /// Pending updates (cached 3600 s under `updates`).
    #[serde(rename = "pendingUpdates")]
    pub pending_updates: i64,
    /// Of which security.
    #[serde(rename = "securityUpdates")]
    pub security_updates: i64,
    /// `/var/run/reboot-required` exists.
    #[serde(rename = "rebootRequired")]
    pub reboot_required: bool,
    /// journalctl ssh failures over 24 h (cached 300 s under `ssh24`).
    #[serde(rename = "failedSshLogins24h")]
    pub failed_ssh_logins_24h: i64,
    /// `docker system df` (cached 600 s under `dockerdf`): `imagesBytes`, `containersBytes`, `volumesBytes`,
    /// `buildCacheBytes` (unknown types keep their docker name), in `docker system df` order.
    #[serde(rename = "dockerDisk")]
    #[schema(value_type = std::collections::HashMap<String, i64>)]
    pub docker_disk: serde_json::Map<String, Value>,
}

/// `GET /events/history` query.
#[derive(Debug, Clone, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct HistoryQuery {
    /// 1..300, default 100 (400 when not an integer).
    pub limit: Option<i64>,
}

/// One config file and its recent changes (Python `watchdog_list`).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct WatchedFile {
    /// Absolute path.
    pub path: String,
    /// Up to 20 changes, newest first.
    pub changes: Vec<ConfigChange>,
}

/// One change between two stored versions.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct ConfigChange {
    /// Unix seconds, as stored in `config_versions.at`.
    #[schema(value_type = i64)]
    pub at: Value,
    /// New sha256 prefix (12).
    pub sha: String,
    /// Previous sha256 prefix (12).
    #[serde(rename = "prevSha")]
    pub prev_sha: String,
    /// Lines added.
    pub added: i64,
    /// Lines removed.
    pub removed: i64,
}

/// `GET /watchdog/diff` query.
#[derive(Debug, Clone, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct DiffQuery {
    /// Watched path.
    pub path: Option<String>,
    /// Old version (6..64 hex), else 400 `Bad version`; unknown: 400 `Unknown version`.
    pub a: Option<String>,
    /// New version.
    pub b: Option<String>,
}

/// One diff line (max 500).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq, Eq)]
pub struct DiffLine {
    /// `hunk`, `add`, `del`, `ctx`.
    #[serde(rename = "type")]
    pub kind: String,
    /// Text without the +/-/space prefix (hunks keep the whole `@@` line).
    pub text: String,
    /// Old line number.
    #[serde(rename = "oldLine")]
    pub old_line: Option<i64>,
    /// New line number.
    #[serde(rename = "newLine")]
    pub new_line: Option<i64>,
}

/// One Docker network's address usage (Python `networks()`, computed by the warmer only, cached 60 s under
/// `networks`; not served by a route).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct NetworkUsage {
    /// Network name.
    pub name: String,
    /// `overlay` or `bridge`.
    pub driver: String,
    /// `local` / `swarm` (empty when Docker did not say).
    pub scope: String,
    /// First IPv4 subnet.
    pub subnet: String,
    /// Usable addresses (`num_addresses - 2`, at least 1).
    pub capacity: i64,
    /// Addresses in use (containers, service VIPs, task endpoints).
    pub used: i64,
    /// `used / capacity`, one decimal.
    #[serde(rename = "percentUsed")]
    pub percent_used: f64,
}

/// One cleanable item.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq, Eq)]
pub struct CleanItem {
    /// `build_cache`, `dangling_images`, `unused_images`, `stopped_containers`.
    pub id: String,
    /// Count.
    pub count: i64,
    /// Reclaimable bytes.
    pub bytes: i64,
}

/// `GET /disk/preview` (cached 60 s under `disk_preview`).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq, Eq)]
pub struct DiskPreview {
    /// The four items, in this order.
    pub items: Vec<CleanItem>,
    /// Sum.
    #[serde(rename = "totalBytes")]
    pub total_bytes: i64,
}

/// `POST /disk/clean` body.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq, Eq)]
pub struct CleanBody {
    /// Item ids (non-empty, known), else 400 `Choose what to clean`.
    pub items: Vec<String>,
}

/// `POST /disk/clean` answer.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq, Eq)]
pub struct Cleaned {
    /// Freed bytes from the prune outputs.
    #[serde(rename = "freedBytes")]
    pub freed_bytes: i64,
}

/// `GET /db/{container}` query.
#[derive(Debug, Clone, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct DbQuery {
    /// Database name (default: the largest), unknown: 400 `Unknown database`.
    pub database: Option<String>,
}

/// One database of the cluster.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq, Eq)]
pub struct DbName {
    /// Name.
    pub name: String,
    /// `pg_database_size`.
    #[serde(rename = "sizeBytes")]
    pub size_bytes: i64,
}

/// One table.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq, Eq)]
pub struct DbTable {
    /// relname.
    pub name: String,
    /// `pg_total_relation_size`.
    pub bytes: i64,
    /// `n_live_tup`.
    pub rows: i64,
}

/// `GET /db/{container}` (owner, Python `db_info`).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq, Eq)]
pub struct DbInfo {
    /// Container name.
    pub container: String,
    /// Selected database.
    pub database: String,
    /// All non-template databases, largest first.
    pub databases: Vec<DbName>,
    /// Size of the selected one.
    #[serde(rename = "sizeBytes")]
    pub size_bytes: i64,
    /// Connections to it.
    #[serde(rename = "activeConnections")]
    pub active_connections: i64,
    /// `max_connections`.
    #[serde(rename = "maxConnections")]
    pub max_connections: i64,
    /// Server version.
    pub version: String,
    /// Ten largest tables.
    #[serde(rename = "largestTables")]
    pub largest_tables: Vec<DbTable>,
}

/// `POST /db/{container}/query` body.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq, Eq)]
pub struct SqlBody {
    /// One read-only statement under 4000 chars.
    pub sql: String,
    /// Database (default: the largest).
    pub database: Option<String>,
}

/// `POST /db/{container}/query` answer.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq, Eq)]
pub struct SqlResult {
    /// Column names.
    pub columns: Vec<String>,
    /// First 200 rows, cells as text.
    pub rows: Vec<Vec<String>>,
    /// More than 200 rows.
    pub truncated: bool,
    /// `(N rows)` / `(1 row)`, empty without output.
    pub summary: String,
}
