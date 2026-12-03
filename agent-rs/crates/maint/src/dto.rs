//! Wire types of the maint module (updates, reboots, vulnerability scans). Field names are the Python JSON keys.

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// One upgradable package (Python `apt_pending`).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq, Eq)]
pub struct PendingPackage {
    /// Package name.
    pub name: String,
    /// Installed version.
    pub from: String,
    /// Candidate version.
    pub to: String,
    /// `held`, `security` or `system`.
    pub group: String,
}

/// Python `unattended_status()`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq, Eq)]
pub struct Unattended {
    /// `unattended-upgrade` is on PATH.
    pub installed: bool,
    /// `APT::Periodic::Unattended-Upgrade "1"`.
    pub enabled: bool,
    /// Unix seconds of the last run in the log, local time parsed.
    #[serde(rename = "lastRun")]
    pub last_run: Option<i64>,
    /// Packages upgraded by the last run (max 100).
    pub upgraded: Vec<String>,
    /// Packages kept back by the last run (max 100).
    #[serde(rename = "keptBack")]
    pub kept_back: Vec<String>,
    /// No ERROR/CRITICAL line in the last run; null without a run.
    pub ok: Option<bool>,
    /// First error text (200 chars).
    pub error: Option<String>,
}

/// A skipped automatic reboot.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct RebootSkip {
    /// Unix seconds.
    pub at: i64,
    /// Reason code.
    pub reason: String,
}

/// The last reboot attempt.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct LastReboot {
    /// Unix seconds.
    pub at: i64,
    /// `required_hash` it was for, or null.
    #[serde(rename = "forHash")]
    pub for_hash: Option<String>,
    /// `done`, `failed`, `skipped:<reason>`...
    pub result: String,
}

/// `GET /updates`: `{**updates_center(), **reboot_status()}`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct Updates {
    /// Upgradable packages (max 300).
    pub pending: Vec<PendingPackage>,
    /// `apt-mark showhold`.
    pub held: Vec<String>,
    /// Why a reboot is needed (English).
    #[serde(rename = "rebootReason")]
    pub reboot_reason: String,
    /// Same in French.
    #[serde(rename = "rebootReasonFr")]
    pub reboot_reason_fr: String,
    /// `uname -r`.
    #[serde(rename = "runningKernel")]
    pub running_kernel: String,
    /// Unattended upgrades.
    pub unattended: Unattended,
    /// needrestart KSTA 2 or 3.
    #[serde(rename = "kernelPending")]
    pub kernel_pending: bool,
    /// needrestart UCSTA 2.
    #[serde(rename = "microcodePending")]
    pub microcode_pending: bool,
    /// Automatic reboots are on.
    #[serde(rename = "autoReboot")]
    pub auto_reboot: bool,
    /// Unix seconds of the next planned reboot or null.
    #[serde(rename = "nextReboot")]
    pub next_reboot: Option<i64>,
    /// Same as `nextReboot`.
    #[serde(rename = "scheduledReboot")]
    pub scheduled_reboot: Option<i64>,
    /// `auto` or `manual` when one is planned.
    #[serde(rename = "rebootPlan")]
    pub reboot_plan: Option<String>,
    /// The reboot unit is running (waiting for a deploy or apt).
    #[serde(rename = "rebootInProgress")]
    pub reboot_in_progress: bool,
    /// The last attempt.
    #[serde(rename = "lastReboot")]
    pub last_reboot: Option<LastReboot>,
    /// The last 10 skips.
    #[serde(rename = "skippedReasons")]
    pub skipped_reasons: Vec<RebootSkip>,
    /// `HH:MM` UTC of the quiet half hour.
    #[serde(rename = "quietSlot")]
    pub quiet_slot: String,
    /// Hour of the quiet slot.
    #[serde(rename = "quietHour")]
    pub quiet_hour: i64,
    /// Fewer than 3 days of traffic learned.
    pub learning: bool,
    /// Days learned.
    #[serde(rename = "learningDays")]
    pub learning_days: i64,
    /// Real visitors per hour (24).
    #[serde(rename = "trafficByHour")]
    pub traffic_by_hour: Vec<i64>,
    /// All requests per hour (24).
    #[serde(rename = "allByHour")]
    pub all_by_hour: Vec<i64>,
    /// `/var/run/reboot-required` exists.
    #[serde(rename = "rebootRequired")]
    pub reboot_required: bool,
    /// Unix seconds when the current requirement appeared (null without one).
    #[serde(rename = "requiredSince")]
    pub required_since: Option<i64>,
    /// Postponements of this pending reboot.
    pub postponements: i64,
    /// Reboot deadline, unix seconds (24 h after `requiredSince` for a security batch, 72 h otherwise).
    pub deadline: Option<i64>,
    /// The deadline has passed: the next reboot cannot be skipped.
    #[serde(rename = "final")]
    pub final_: bool,
}

/// `PUT /updates/settings` body.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq, Eq)]
pub struct AutoRebootBody {
    /// Must be a JSON boolean, else 400 `Send autoReboot as true or false`.
    #[serde(rename = "autoReboot")]
    pub auto_reboot: bool,
}

/// When to reboot: `"quiet"` (the next quiet half hour at least 30 minutes away), `"now"` (in 60 s) or unix seconds.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq, Eq)]
#[serde(untagged)]
pub enum RebootAt {
    /// `quiet` or `now`; any other text gives 400.
    Keyword(String),
    /// Unix seconds, an integer 60 s to 48 h ahead when a reboot is required, else 60 s to 30 days.
    Unix(i64),
}

/// `POST /reboot/schedule` body.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq, Eq)]
pub struct ScheduleBody {
    /// When to reboot.
    pub at: RebootAt,
}

/// `POST /reboot/schedule` / `POST /reboot/cancel` answer.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq, Eq)]
pub struct Scheduled {
    /// Unix seconds, or null after a cancel.
    #[serde(rename = "scheduledReboot")]
    pub scheduled_reboot: Option<i64>,
}

/// `POST /reboot/cancel` body.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq, Eq)]
pub struct CancelBody {
    /// `"postpone"` to cancel an overdue reboot.
    pub confirm: Option<String>,
}

/// `{"started": true}` (202).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq, Eq)]
pub struct Started {
    /// Always true.
    pub started: bool,
}

/// A service that owns containers (Python `service_owners` entry).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq, Eq)]
pub struct ServiceRef {
    /// `dokploy` or `coolify`.
    pub platform: String,
    /// `application`, `compose`, `postgres`... or `service`, `database`.
    pub kind: String,
    /// Platform id.
    pub id: String,
    /// Display name.
    pub name: String,
}

/// `POST /vulns/redeploy` body.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq, Eq)]
pub struct RedeployBody {
    /// Image reference (1..300 chars), else 400 `Send the image target to redeploy`.
    pub target: String,
}

/// `POST /vulns/redeploy` answer (202).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq, Eq)]
pub struct Redeployed {
    /// Always true.
    pub requested: bool,
    /// The redeployed service.
    pub service: ServiceRef,
    /// `Redeploy requested, check afterwards that the CVE count went down`.
    pub message: String,
    /// French.
    #[serde(rename = "messageFr")]
    pub message_fr: String,
}

/// `POST /vulns/fix-host` answer (202).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq, Eq)]
pub struct HostFix {
    /// Always true.
    pub started: bool,
    /// Packages being upgraded.
    pub packages: Vec<String>,
    /// `Update of these packages requested, check afterwards that the CVE count went down`.
    pub message: String,
    /// French.
    #[serde(rename = "messageFr")]
    pub message_fr: String,
}

/// Critical/high counters.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq, Eq, Default)]
pub struct SeverityCounts {
    /// Critical.
    pub critical: i64,
    /// High.
    pub high: i64,
}

/// One CVE (Python `scan_findings`).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq, Eq)]
pub struct Finding {
    /// CVE id (40 chars).
    pub id: String,
    /// Package (80 chars).
    pub package: String,
    /// Installed version (60 chars).
    pub installed: String,
    /// Fixed version or null.
    pub fixed: Option<String>,
    /// `critical` or `high`.
    pub severity: String,
    /// A fix exists.
    pub fixable: bool,
}

/// One scanned target (host or image).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct ScanTarget {
    /// `host` or `image`.
    pub kind: String,
    /// `host` or the image reference.
    pub target: String,
    /// Image id prefix (19 chars), images only.
    #[serde(rename = "imageId", skip_serializing_if = "Option::is_none")]
    pub image_id: Option<String>,
    /// Container names (10), images only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub containers: Option<Vec<String>>,
    /// Owning service, images only (may be null).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<Option<ServiceRef>>,
    /// Database image, images only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub database: Option<bool>,
    /// Has a volume mount, images only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stateful: Option<bool>,
    /// Counts.
    pub counts: SeverityCounts,
    /// Fixable counts.
    pub fixable: SeverityCounts,
    /// The first 20 findings.
    pub findings: Vec<Finding>,
    /// Scan error or null.
    pub error: Option<String>,
}

/// One day of the scan history.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq, Eq)]
pub struct ScanDay {
    /// `YYYY-MM-DD` UTC.
    pub day: String,
    /// Critical.
    pub critical: i64,
    /// High.
    pub high: i64,
}

/// The last result of an automatic fix.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq, Eq)]
pub struct FixResult {
    /// Unix seconds.
    pub at: i64,
    /// `running`, `done`, `skipped:<reason>`, `failed...`.
    pub result: String,
}

/// One autofix setting (`autofix.json` entry with its key).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct Autofix {
    /// `platform:kind:id`.
    pub key: String,
    /// Platform.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    /// Kind.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    /// Id.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Automatic fixes on.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// Fixes allowed with volumes.
    #[serde(rename = "allowStateful", skip_serializing_if = "Option::is_none")]
    pub allow_stateful: Option<bool>,
    /// Last attempt (unix seconds).
    #[serde(rename = "lastAttempt", skip_serializing_if = "Option::is_none")]
    pub last_attempt: Option<i64>,
    /// Last result.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last: Option<FixResult>,
}

/// `GET /vulns`: `{**audit.json, installed, running, autofixOff, autofix}`. The report keys are absent before the
/// first scan.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
pub struct Vulns {
    /// Unix seconds of the scan.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub at: Option<i64>,
    /// `daily`, `manual`, `host`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trigger: Option<String>,
    /// Trivy version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trivy: Option<Option<String>>,
    /// DB download error.
    #[serde(rename = "dbError", default, skip_serializing_if = "Option::is_none")]
    pub db_error: Option<Option<String>>,
    /// `deploy` when a deployment interrupted the scan.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interrupted: Option<Option<String>>,
    /// Scanned targets.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub targets: Option<Vec<ScanTarget>>,
    /// Totals.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub counts: Option<SeverityCounts>,
    /// Fixable totals.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fixable: Option<SeverityCounts>,
    /// 30 days.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub history: Option<Vec<ScanDay>>,
    /// Trivy is on PATH.
    pub installed: bool,
    /// A scan is running.
    pub running: bool,
    /// `HELM_NO_AUTOFIX=1`.
    #[serde(rename = "autofixOff")]
    pub autofix_off: bool,
    /// Autofix settings.
    pub autofix: Vec<Autofix>,
}

/// `PUT /vulns/autofix` body.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq, Eq)]
pub struct AutofixBody {
    /// `dokploy` or `coolify`.
    pub platform: String,
    /// dokploy: application/compose; coolify: application/service.
    pub kind: String,
    /// Service id (SERVICE_ID).
    pub id: String,
    /// JSON boolean.
    pub enabled: bool,
    /// JSON boolean, default false.
    #[serde(rename = "allowStateful", default)]
    pub allow_stateful: bool,
}
