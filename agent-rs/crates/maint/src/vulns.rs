//! Vulnerability scans with Trivy, the services that own containers, and the automatic fix of critical findings by
//! redeploying the owning service (Python `trivy_run`, `scan_findings`, `running_containers`, `svc_key`,
//! `service_owners`, `owner_of`, `image_repo`, `critical_keys`, `audit_start`, `audit_pass`, `audit_run`,
//! `autofix_settings`, `autofix_pass`, `service_hosts`, `deploy_state`, `service_container_ids`, `wait_healthy`,
//! `redeploy`, `vuln_redeploy`, `autofix_one`).
//!
//! Reports and settings stay free-form JSON (`audit.json`, `autofix.json`): an older agent's keys survive and a
//! host-only rescan keeps the previous image results byte for byte.

use crate::dto::ServiceRef;
use crate::seams::MaintState;
use crate::util::{COOLIFY_ID, SERVICE_ID, cut, full, int, is_domain, load_object, num, py_str, url_hostname, urlencode};
use bytes::Bytes;
use helm_core::prelude::*;
use helm_core::runner::{Cmd, RunError, RunnerExt};
use http::{Method, StatusCode};
use regex::Regex;
use std::collections::{BTreeSet, HashSet};
use std::sync::LazyLock;
use std::time::Duration;

/// Python `AUTOFIX_DEPLOY_TIMEOUT`: how long a redeploy may take.
pub(crate) const AUTOFIX_DEPLOY_TIMEOUT: f64 = 1800.0;
/// Python `AUTOFIX_HEALTH_TIMEOUT`: how long the new containers have to become healthy.
pub(crate) const AUTOFIX_HEALTH_TIMEOUT: f64 = 300.0;
/// Python `AUTOFIX_POLL`.
pub(crate) const AUTOFIX_POLL: f64 = 15.0;

static DB_IMAGE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"(?i)^(mariadb|mysql|percona|postgres|postgresql|postgis|timescaledb|redis|valkey|keydb|mongo|mongodb)\b").ok()
});
static TRIVY_VERSION: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"Version: (\S+)").ok());

/// Python `DB_KINDS`.
const DB_KINDS: [&str; 6] = ["postgres", "mysql", "mariadb", "mongo", "redis", "database"];
/// Python `DOKPLOY_KINDS`: project field, service kind.
const DOKPLOY_KINDS: [(&str, &str); 7] = [
    ("applications", "application"),
    ("compose", "compose"),
    ("postgres", "postgres"),
    ("mysql", "mysql"),
    ("mariadb", "mariadb"),
    ("mongo", "mongo"),
    ("redis", "redis"),
];
/// Python `AUTOFIX_CAUSES`.
const AUTOFIX_CAUSES: [(&str, &str, &str); 5] = [
    ("error", "the deployment failed", "le déploiement a échoué"),
    ("timeout", "the deployment did not finish in 30 min", "le déploiement n’a pas fini en 30 min"),
    ("refused", "the platform refused the redeploy", "la plateforme a refusé le redéploiement"),
    ("unhealthy", "the containers did not become healthy", "les conteneurs ne sont pas redevenus sains"),
    ("http", "the site answers with an error", "le site répond par une erreur"),
];

/// Python `AUTOFIX_KINDS[platform]`: the kinds that may be redeployed automatically.
pub(crate) fn autofix_kind(platform: &str, kind: &str) -> bool {
    match platform {
        "dokploy" => kind == "application" || kind == "compose",
        "coolify" => kind == "application" || kind == "service",
        _ => false,
    }
}

// ------------------------------------------------------------------ trivy

/// Why `trivy_run` failed: Python raised `ValueError(last stderr line)`, or the `OSError` / `TimeoutExpired` of
/// `subprocess.run`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum TrivyError {
    /// Non-zero exit: the last stderr line (200 chars) or `trivy failed`.
    #[error("{0}")]
    Failed(String),
    /// The command could not run or timed out.
    #[error("{0}")]
    Run(RunError),
    /// The JSON output could not be read.
    #[error("{0}")]
    Json(String),
}

impl TrivyError {
    /// Python `type(e).__name__`.
    pub(crate) fn type_name(&self) -> &'static str {
        match self {
            Self::Failed(_) | Self::Json(_) => "ValueError",
            Self::Run(RunError::NotFound(_)) => "FileNotFoundError",
            Self::Run(RunError::Timeout(..)) => "TimeoutExpired",
            Self::Run(RunError::Io(_)) => "OSError",
        }
    }
}

/// Python `trivy_run(args, timeout)`: Trivy with a private cache (`STATE/trivy`, 0700) and a bare environment
/// (`PATH`, `HOME`, `TMPDIR`: the agent's keys never reach a third-party binary), niced when `nice` / `ionice` exist.
/// A subcommand gets `--cache-dir <cache> --quiet` after it; global flags (`--version`) pass as is.
pub(crate) async fn trivy_run(state: &AppState, args: &[String], timeout: Duration) -> Result<String, TrivyError> {
    let cache_dir = state.config.paths.state_file("trivy");
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        let made = std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&cache_dir);
        made.map_err(|e| TrivyError::Run(RunError::Io(e.to_string())))?;
        let _ = std::fs::set_permissions(&cache_dir, std::fs::Permissions::from_mode(0o700));
    }
    let cache = cache_dir.to_string_lossy().into_owned();
    let mut argv: Vec<String> = Vec::new();
    if state.runner.which("nice").is_some() {
        argv.extend(["nice", "-n", "19"].map(str::to_owned));
    }
    if state.runner.which("ionice").is_some() {
        argv.extend(["ionice", "-c", "3"].map(str::to_owned));
    }
    argv.push("trivy".to_owned());
    match args.split_first() {
        Some((first, rest)) if !first.starts_with('-') => {
            argv.extend([first.clone(), "--cache-dir".to_owned(), cache.clone(), "--quiet".to_owned()]);
            argv.extend(rest.iter().cloned());
        }
        _ => argv.extend(args.iter().cloned()),
    }
    let path = std::env::var("PATH").unwrap_or_else(|_| "/usr/sbin:/usr/bin:/sbin:/bin".to_owned());
    let cmd = Cmd::new(argv, timeout).clear_env().env("PATH", path).env("HOME", cache.clone()).env("TMPDIR", cache);
    let out = state.runner.run(cmd).await.map_err(TrivyError::Run)?;
    if !out.success() {
        return Err(TrivyError::Failed(cut(crate::util::last_line(&out.stderr).unwrap_or("trivy failed"), 200)));
    }
    Ok(out.stdout)
}

/// Python `scan_findings(raw, limit)`: high and critical findings, de-duplicated by (CVE, package), criticals and
/// fixable ones first, with the totals over all of them.
pub(crate) fn scan_findings(raw: &str, limit: usize) -> Result<Map<String, Value>, TrivyError> {
    let raw = if raw.is_empty() { "{}" } else { raw };
    let doc: Value = serde_json::from_str(raw).map_err(|e| TrivyError::Json(helm_core::extract::json_error_message(&e)))?;
    let mut keys: HashSet<String> = HashSet::new();
    let mut found: Vec<Map<String, Value>> = Vec::new();
    let results = doc.get("Results").and_then(Value::as_array).cloned().unwrap_or_default();
    for result in &results {
        let vulns = result.get("Vulnerabilities").and_then(Value::as_array).cloned().unwrap_or_default();
        for v in vulns.iter().filter_map(Value::as_object) {
            let field = |k: &str| v.get(k).map(py_str).unwrap_or_default();
            let severity = field("Severity").to_lowercase();
            if severity != "critical" && severity != "high" {
                continue;
            }
            let key_part = |k: &str| v.get(k).map_or_else(|| "null".to_owned(), |x| helm_core::pyjson::to_string(x).unwrap_or_default());
            if !keys.insert(format!("{}\u{0}{}", key_part("VulnerabilityID"), key_part("PkgName"))) {
                continue;
            }
            let fixed = v.get("FixedVersion").filter(|x| helm_core::py::truthy(x));
            let mut row = Map::new();
            row.insert("id".into(), json!(cut(&field("VulnerabilityID"), 40)));
            row.insert("package".into(), json!(cut(&field("PkgName"), 80)));
            row.insert("installed".into(), json!(cut(&field("InstalledVersion"), 60)));
            row.insert("fixed".into(), fixed.map_or(Value::Null, |x| json!(cut(&py_str(x), 60))));
            row.insert("severity".into(), json!(severity));
            row.insert("fixable".into(), json!(fixed.is_some()));
            found.push(row);
        }
    }
    let flag = |f: &Map<String, Value>, k: &str| f.get(k).and_then(Value::as_bool).unwrap_or(false);
    let sev = |f: &Map<String, Value>| f.get("severity").and_then(Value::as_str).unwrap_or_default().to_owned();
    let id = |f: &Map<String, Value>| f.get("id").and_then(Value::as_str).unwrap_or_default().to_owned();
    found.sort_by_key(|a| (sev(a) != "critical", !flag(a, "fixable"), id(a)));
    let count = |s: &str, fixable_only: bool| found.iter().filter(|f| sev(f) == s && (!fixable_only || flag(f, "fixable"))).count();
    let mut out = Map::new();
    out.insert("counts".into(), json!({"critical": count("critical", false), "high": count("high", false)}));
    out.insert("fixable".into(), json!({"critical": count("critical", true), "high": count("high", true)}));
    out.insert("findings".into(), Value::Array(found.into_iter().take(limit).map(Value::Object).collect()));
    Ok(out)
}

// ------------------------------------------------------------------ containers and owners

/// Python `running_containers()`: `docker inspect` of the running containers (`docker ps -q`).
pub(crate) async fn running_containers(state: &AppState) -> ApiResult<Vec<Value>> {
    let ids = state.runner.run_text(&["docker", "ps", "-q"], 20).await;
    let ids: Vec<&str> = ids.split_whitespace().collect();
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let mut argv = vec!["docker", "inspect"];
    argv.extend(ids);
    let text = state.runner.run_text(&argv, 60).await;
    let text = if text.is_empty() { "[]" } else { text.as_str() };
    match serde_json::from_str::<Value>(text) {
        Ok(Value::Array(rows)) => Ok(rows),
        Ok(_) => Ok(Vec::new()),
        Err(e) => Err(ApiError::bad(helm_core::extract::json_error_message(&e))),
    }
}

/// Python `svc_key(svc)`: `platform:kind:id`.
pub(crate) fn svc_key(svc: &ServiceRef) -> String {
    format!("{}:{}:{}", svc.platform, svc.kind, svc.id)
}

/// A service as JSON (Python dict order: platform, kind, id, name).
pub(crate) fn svc_value(svc: &ServiceRef) -> Value {
    json!({"platform": svc.platform, "kind": svc.kind, "id": svc.id, "name": svc.name})
}

/// A service read back from a report (`None` when it is not a complete service).
pub(crate) fn svc_from(v: &Value) -> Option<ServiceRef> {
    let o = v.as_object()?;
    let get = |k: &str| o.get(k).map(py_str);
    Some(ServiceRef { platform: get("platform")?, kind: get("kind")?, id: get("id")?, name: get("name").unwrap_or_default() })
}

/// The owners of containers (Python `service_owners()`), in discovery order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Owners {
    /// Dokploy services by `appName` (swarm service name or compose project).
    pub by_app: Vec<(String, ServiceRef)>,
    /// Coolify resources by uuid (a container name contains it).
    pub by_uuid: Vec<(String, ServiceRef)>,
}

/// Python `d[key] = value`: replaces in place (keeping the first position) or appends.
fn put(list: &mut Vec<(String, ServiceRef)>, key: String, svc: ServiceRef) {
    match list.iter_mut().find(|(k, _)| *k == key) {
        Some(slot) => slot.1 = svc,
        None => list.push((key, svc)),
    }
}

impl Owners {
    /// Every service, Dokploy first.
    pub fn all(&self) -> impl Iterator<Item = &ServiceRef> {
        self.by_app.iter().chain(self.by_uuid.iter()).map(|(_, s)| s)
    }

    /// Python `owner_of(container, by_app, by_uuid)`: by the swarm service, stack or compose project label, else by a
    /// Coolify uuid inside the container name.
    pub fn owner_of(&self, container: &Value) -> Option<ServiceRef> {
        let labels = container.pointer("/Config/Labels").and_then(Value::as_object);
        for label in ["com.docker.swarm.service.name", "com.docker.stack.namespace", "com.docker.compose.project"] {
            if let Some(Value::String(name)) = labels.and_then(|l| l.get(label))
                && let Some((_, svc)) = self.by_app.iter().find(|(k, _)| k == name)
            {
                return Some(svc.clone());
            }
        }
        let name = container.get("Name").and_then(Value::as_str).unwrap_or_default().trim_start_matches('/');
        self.by_uuid.iter().find(|(uuid, _)| name.contains(uuid.as_str())).map(|(_, s)| s.clone())
    }
}

/// Python `service_owners()`: Dokploy services from `proxy:project.all:` (10 s) and Coolify applications, services
/// and databases (`coolify:<field>:`, 60 s).
pub async fn service_owners(state: &AppState) -> ApiResult<Owners> {
    let mut owners = Owners::default();
    let projects = crate::seams::projects(state).await;
    if projects.status == StatusCode::OK
        && let Some(Value::Array(list)) = projects.json()
    {
        for p in &list {
            for env in p.get("environments").and_then(Value::as_array).into_iter().flatten() {
                for (field, kind) in DOKPLOY_KINDS {
                    for svc in env.get(field).and_then(Value::as_array).into_iter().flatten() {
                        let Some(Value::String(app)) = svc.get("appName").filter(|v| helm_core::py::truthy(v)) else { continue };
                        let Some(id) = svc.get(format!("{kind}Id").as_str()).filter(|v| helm_core::py::truthy(v)) else { continue };
                        let name = svc.get("name").filter(|v| helm_core::py::truthy(v)).map_or_else(|| app.clone(), py_str);
                        let s = ServiceRef { platform: "dokploy".into(), kind: kind.into(), id: py_str(id), name };
                        put(&mut owners.by_app, app.clone(), s);
                    }
                }
            }
        }
    }
    for (field, kind) in [("applications", "application"), ("services", "service"), ("databases", "database")] {
        let st = state.clone();
        let answer = state
            .cached(&format!("coolify:{field}:"), 60.0, move || async move {
                Ok(crate::seams::coolify(&st, Method::GET, field, "", Bytes::new()).await)
            })
            .await?;
        if answer.status != StatusCode::OK {
            continue;
        }
        let Some(Value::Array(list)) = answer.json() else { continue };
        for svc in list.iter().filter_map(Value::as_object) {
            let uuid = svc.get("uuid").map(py_str).unwrap_or_default();
            if !full(&COOLIFY_ID, &uuid) {
                continue;
            }
            let name = svc.get("name").filter(|v| helm_core::py::truthy(v)).map_or_else(|| uuid.clone(), py_str);
            put(&mut owners.by_uuid, uuid.clone(), ServiceRef { platform: "coolify".into(), kind: kind.into(), id: uuid, name });
        }
    }
    Ok(owners)
}

/// Python `image_repo(ref)`: `registry/org/name:tag@digest` -> `name`.
pub(crate) fn image_repo(reference: &str) -> &str {
    let no_digest = reference.split('@').next().unwrap_or_default();
    let last = no_digest.rsplit('/').next().unwrap_or_default();
    last.split(':').next().unwrap_or_default()
}

/// Python `critical_keys(report)`: `target|cve|package` of the fixable critical findings.
pub(crate) fn critical_keys(report: &Map<String, Value>) -> BTreeSet<String> {
    let mut keys = BTreeSet::new();
    for t in report.get("targets").and_then(Value::as_array).into_iter().flatten() {
        for f in t.get("findings").and_then(Value::as_array).into_iter().flatten() {
            if f.get("severity").and_then(Value::as_str) == Some("critical") && f.get("fixable").is_some_and(helm_core::py::truthy) {
                let g = |v: Option<&Value>, k: &str| v.and_then(|x| x.get(k)).map(py_str).unwrap_or_default();
                keys.insert(format!("{}|{}|{}", g(Some(t), "target"), g(Some(f), "id"), g(Some(f), "package")));
            }
        }
    }
    keys
}

// ------------------------------------------------------------------ scans

/// Python `audit_start()`: a manual scan, refused without Trivy, while one runs, within 10 minutes of the last
/// manual one, or while a deploy or update runs.
pub(crate) async fn audit_start(state: &AppState) -> ApiResult<()> {
    let m = state.module::<MaintState>();
    if state.runner.which("trivy").is_none() {
        return Err(ApiError::bad("Trivy is not installed on the server"));
    }
    if m.audit_lock.try_lock().is_err() {
        return Err(ApiError::bad("A scan is already running"));
    }
    let manual_at = m.manual_at.lock().map(|t| *t).unwrap_or(0.0);
    if state.now() - manual_at < 600.0 {
        return Err(ApiError::bad("A scan ran less than 10 minutes ago, try again later"));
    }
    if crate::reboot::reboot_busy(state, false).await? {
        return Err(ApiError::bad("A deployment or update is running, try again after it finishes"));
    }
    if let Ok(mut t) = m.manual_at.lock() {
        *t = state.now();
    }
    let s = state.clone();
    tokio::spawn(async move {
        if let Err(e) = audit_run(&s, "manual", None, false).await {
            tracing::warn!("audit_run manual: {e}");
        }
    });
    Ok(())
}

/// Python `audit_pass()` (every 600 s): the daily scan, more than 20 h after the last one, in the quiet window (or
/// after 48 h whatever the hour), when nothing is deploying or installing.
pub(crate) async fn audit_pass(state: &AppState) -> ApiResult<()> {
    let last = num(load_object(&state.config.paths.state, "audit.json").get("at")).unwrap_or(0.0);
    let now = state.now();
    if state.runner.which("trivy").is_some()
        && now - last > 20.0 * 3600.0
        && (crate::quiet::in_quiet_window(state, now).await? || now - last > 48.0 * 3600.0)
        && !crate::reboot::reboot_busy(state, true).await?
    {
        audit_run(state, "daily", None, false).await?;
    }
    Ok(())
}

fn zero_counts() -> Value {
    json!({"critical": 0, "high": 0})
}

/// Python's inner `scan(args, timeout)`: one Trivy scan, its error recorded instead of raised.
async fn scan(state: &AppState, args: &[&str], timeout: Duration) -> Map<String, Value> {
    let mut argv: Vec<String> = Vec::new();
    if let Some((first, rest)) = args.split_first() {
        argv.push((*first).to_owned());
        argv.extend(["--scanners", "vuln", "--severity", "HIGH,CRITICAL", "--format", "json", "--skip-db-update"].map(str::to_owned));
        argv.extend(rest.iter().map(|s| (*s).to_owned()));
    }
    let result = match trivy_run(state, &argv, timeout).await {
        Ok(raw) => scan_findings(&raw, 20),
        Err(e) => Err(e),
    };
    match result {
        Ok(mut found) => {
            found.insert("error".into(), Value::Null);
            found
        }
        Err(e) => scan_error(&e),
    }
}

/// The empty result of a failed scan: `str(e)[:200] or type(e).__name__`.
pub(crate) fn scan_error(e: &TrivyError) -> Map<String, Value> {
    let text = cut(&e.to_string(), 200);
    let mut out = Map::new();
    out.insert("counts".into(), zero_counts());
    out.insert("fixable".into(), zero_counts());
    out.insert("findings".into(), json!([]));
    out.insert("error".into(), json!(if text.is_empty() { e.type_name().to_owned() } else { text }));
    out
}

struct Group {
    image_id: String,
    reference: String,
    containers: Vec<String>,
    service: Option<ServiceRef>,
    stateful: bool,
}

/// Python `audit_run(trigger, now, host_only)`: scans the host (and, unless `host_only`, every running image once),
/// saves `audit.json`, audits `vuln_scan`, alerts on new fixable criticals and runs the automatic fixes. `None` when
/// Trivy is missing or another scan holds the lock.
pub(crate) async fn audit_run(state: &AppState, trigger: &str, now: Option<f64>, host_only: bool) -> ApiResult<Option<Map<String, Value>>> {
    if state.runner.which("trivy").is_none() {
        return Ok(None);
    }
    let lock = state.module::<MaintState>().audit_lock.clone();
    let Ok(_held) = lock.try_lock_owned() else { return Ok(None) };
    let began = state.now();
    let now = now.filter(|n| *n != 0.0).unwrap_or(began);
    let dir = state.config.paths.state.clone();
    let prev = load_object(&dir, "audit.json");
    let mut db_error: Option<String> = None;
    let mut version: Option<String> = None;
    match trivy_run(state, &["--version".to_owned()], Duration::from_secs(30)).await {
        Ok(out) => {
            version = TRIVY_VERSION.as_ref().and_then(|re| re.captures(&out)).and_then(|c| c.get(1)).map(|m| m.as_str().to_owned());
            if let Err(e) = trivy_run(state, &["image".to_owned(), "--download-db-only".to_owned()], Duration::from_secs(900)).await {
                db_error = Some(cut(&e.to_string(), 200));
            }
        }
        Err(e) => db_error = Some(cut(&e.to_string(), 200)),
    }
    let host_args = [
        "rootfs",
        "--pkg-types",
        "os",
        "--timeout",
        "30m",
        "--skip-dirs",
        "/proc,/sys,/dev,/run,/var/lib/docker,/var/lib/containerd,/etc/dokploy,/data",
        "/",
    ];
    let mut host = Map::new();
    host.insert("kind".into(), json!("host"));
    host.insert("target".into(), json!("host"));
    host.extend(scan(state, &host_args, Duration::from_secs(1900)).await);
    let mut targets: Vec<Value> = vec![Value::Object(host)];
    let mut interrupted: Option<&str> = None;
    if host_only {
        let previous = prev.get("targets").and_then(Value::as_array).cloned().unwrap_or_default();
        targets.extend(previous.into_iter().filter(|t| t.get("kind").and_then(Value::as_str) == Some("image")));
    } else {
        let owners = service_owners(state).await?;
        let mut groups: Vec<Group> = Vec::new();
        for c in running_containers(state).await? {
            let image_id = c.get("Image").map(py_str).unwrap_or_default();
            let index = match groups.iter().position(|g| g.image_id == image_id) {
                Some(i) => i,
                None => {
                    let reference = c.pointer("/Config/Image").map(py_str).unwrap_or_default();
                    groups.push(Group { image_id: image_id.clone(), reference, containers: Vec::new(), service: None, stateful: false });
                    groups.len() - 1
                }
            };
            let Some(g) = groups.get_mut(index) else { continue };
            g.containers.push(c.get("Name").and_then(Value::as_str).unwrap_or_default().trim_start_matches('/').to_owned());
            if g.service.is_none() {
                g.service = owners.owner_of(&c);
            }
            g.stateful |= c
                .get("Mounts")
                .and_then(Value::as_array)
                .is_some_and(|ms| ms.iter().any(|m| m.get("Type").and_then(Value::as_str) == Some("volume")));
        }
        for g in groups {
            if crate::reboot::deploy_running(state).await? {
                interrupted = Some("deploy");
                break;
            }
            let database = DB_IMAGE.as_ref().is_some_and(|re| re.is_match(image_repo(&g.reference)))
                || g.service.as_ref().is_some_and(|s| DB_KINDS.contains(&s.kind.as_str()));
            let mut t = Map::new();
            t.insert("kind".into(), json!("image"));
            t.insert("target".into(), json!(g.reference));
            t.insert("imageId".into(), json!(cut(&g.image_id, 19)));
            t.insert("containers".into(), json!(g.containers.iter().take(10).collect::<Vec<_>>()));
            t.insert("service".into(), g.service.as_ref().map_or(Value::Null, svc_value));
            t.insert("database".into(), json!(database));
            t.insert("stateful".into(), json!(g.stateful));
            let args = ["image", "--image-src", "docker", "--timeout", "15m", g.reference.as_str()];
            t.extend(scan(state, &args, Duration::from_secs(1000)).await);
            targets.push(Value::Object(t));
        }
    }
    let total = |field: &str, s: &str| -> i64 { targets.iter().map(|t| int(t.get(field).and_then(|x| x.get(s))).unwrap_or(0)).sum() };
    let day = crate::util::gm(now, "%Y-%m-%d");
    let mut history: Vec<Value> = prev
        .get("history")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|h| h.get("day").and_then(Value::as_str) != Some(day.as_str()))
        .cloned()
        .collect();
    let keep = history.len().saturating_sub(29);
    history.drain(..keep);
    history.push(json!({"day": day, "critical": total("counts", "critical"), "high": total("counts", "high")}));
    let mut report = Map::new();
    report.insert("at".into(), json!(now.trunc() as i64));
    report.insert("trigger".into(), json!(trigger));
    report.insert("trivy".into(), json!(version));
    report.insert("dbError".into(), json!(db_error));
    report.insert("interrupted".into(), json!(interrupted));
    let counts = json!({"critical": total("counts", "critical"), "high": total("counts", "high")});
    let fixable = json!({"critical": total("fixable", "critical"), "high": total("fixable", "high")});
    report.insert("targets".into(), Value::Array(targets));
    report.insert("counts".into(), counts);
    report.insert("fixable".into(), fixable);
    report.insert("history".into(), Value::Array(history));
    let saved = report.clone();
    let d = dir.clone();
    tokio::task::spawn_blocking(move || helm_core::jsonfile::save_json(&d, "audit.json", &saved))
        .await
        .map_err(ApiError::internal)?
        .map_err(ApiError::internal)?;
    let detail = format!(
        "{trigger} critical={} high={} db={}",
        int(report.get("counts").and_then(|c| c.get("critical"))).unwrap_or(0),
        int(report.get("counts").and_then(|c| c.get("high"))).unwrap_or(0),
        if db_error.is_some() { "error" } else { "ok" }
    );
    state.audit("agent", "vuln_scan", detail, "local").await?;
    let new: Vec<String> = critical_keys(&report).difference(&critical_keys(&prev)).cloned().collect();
    if let Some(first) = new.first() {
        let mut parts = first.rsplitn(3, '|');
        let pkg = parts.next().unwrap_or_default();
        let cve = parts.next().unwrap_or_default();
        let target = parts.next().unwrap_or_default();
        let n = new.len();
        state.publish(
            "system",
            ev(
                "vuln_critical",
                "Critical vulnerability",
                &format!("{n} new critical issues with a fix, e.g. {cve} in {pkg} ({target})"),
                "Faille critique",
                &format!("{n} nouvelles failles critiques corrigeables, par ex. {cve} dans {pkg} ({target})"),
                json!({"count": n}),
            ),
            false,
        );
    }
    if !host_only {
        // A scan can take most of an hour: judge the quiet window when the redeploy would happen.
        let elapsed = (state.now() - began).trunc();
        autofix_pass(state, &report, now + elapsed).await?;
    }
    Ok(Some(report))
}

// ------------------------------------------------------------------ autofix

/// Python `autofix_settings(data, who, ip)` (`PUT /vulns/autofix`): turns the automatic fix of one application or
/// compose service on or off; databases are never turned on.
pub(crate) async fn autofix_settings(state: &AppState, data: &Map<String, Value>, who: &str, ip: &str) -> ApiResult<Map<String, Value>> {
    let field = |k: &str| crate::util::str_field(data, k);
    let (platform, kind, sid) = (field("platform"), field("kind"), field("id"));
    let enabled = data.get("enabled");
    let stateful = data.get("allowStateful").unwrap_or(&Value::Bool(false));
    if !autofix_kind(&platform, &kind) {
        return Err(ApiError::bad("Only applications and compose services can be fixed automatically"));
    }
    if !full(&SERVICE_ID, &sid) {
        return Err(ApiError::bad("Bad service id"));
    }
    let (Some(Value::Bool(enabled)), Value::Bool(stateful)) = (enabled, stateful) else {
        return Err(ApiError::bad("Send enabled and allowStateful as true or false"));
    };
    let (enabled, stateful) = (*enabled, *stateful);
    let key = format!("{platform}:{kind}:{sid}");
    let owners = service_owners(state).await?;
    let Some(svc) = owners.all().find(|s| svc_key(s) == key).cloned() else {
        return Err(ApiError::bad("Unknown service"));
    };
    if enabled {
        let report = load_object(&state.config.paths.state, "audit.json");
        let database = report.get("targets").and_then(Value::as_array).into_iter().flatten().any(|t| {
            t.get("database").is_some_and(helm_core::py::truthy) && t.get("service").and_then(svc_from).is_some_and(|s| svc_key(&s) == key)
        });
        if database {
            return Err(ApiError::bad("Databases are never fixed automatically"));
        }
    }
    let py = |b: bool| if b { "True" } else { "False" };
    state.audit(who, "autofix_settings", format!("{key} enabled={} allowStateful={}", py(enabled), py(stateful)), ip).await?;
    let mut changes = match svc_value(&svc) {
        Value::Object(m) => m,
        _ => Map::new(),
    };
    changes.insert("enabled".into(), json!(enabled));
    changes.insert("allowStateful".into(), json!(enabled && stateful));
    let entry = crate::store::autofix_save(state, &key, changes).await?;
    Ok(with_key(&key, entry))
}

/// `{"key": key, **entry}`.
pub(crate) fn with_key(key: &str, entry: Map<String, Value>) -> Map<String, Value> {
    let mut out = Map::new();
    out.insert("key".into(), json!(key));
    out.extend(entry);
    out
}

struct Candidate {
    svc: ServiceRef,
    critical: Vec<String>,
    database: bool,
    stateful: bool,
}

/// Python `autofix_pass(report, now)`: redeploys, one by one, the enabled services with fixable criticals, at most
/// once a day, only in the quiet window, never databases, stateful ones only when allowed, and not while the server
/// is busy or has visitors.
pub(crate) async fn autofix_pass(state: &AppState, report: &Map<String, Value>, now: f64) -> ApiResult<()> {
    let mut services: Vec<(String, Candidate)> = Vec::new();
    for t in report.get("targets").and_then(Value::as_array).into_iter().flatten() {
        if t.get("kind").and_then(Value::as_str) != Some("image") {
            continue;
        }
        let Some(svc) = t.get("service").filter(|v| helm_core::py::truthy(v)).and_then(svc_from) else { continue };
        let key = svc_key(&svc);
        let index = match services.iter().position(|(k, _)| *k == key) {
            Some(i) => i,
            None => {
                services.push((key, Candidate { svc, critical: Vec::new(), database: false, stateful: false }));
                services.len() - 1
            }
        };
        let Some((_, s)) = services.get_mut(index) else { continue };
        s.database |= t.get("database").is_some_and(helm_core::py::truthy);
        s.stateful |= t.get("stateful").is_some_and(helm_core::py::truthy);
        for f in t.get("findings").and_then(Value::as_array).into_iter().flatten() {
            if f.get("severity").and_then(Value::as_str) == Some("critical") && f.get("fixable").is_some_and(helm_core::py::truthy) {
                s.critical.push(f.get("id").map(py_str).unwrap_or_default());
            }
        }
    }
    let settings = load_object(&state.config.paths.state, "autofix.json");
    let start = state.now();
    for (key, s) in services {
        let now_at = now + (state.now() - start).trunc(); // an earlier redeploy may have taken half an hour
        let cfg = settings.get(&key).and_then(Value::as_object).cloned().unwrap_or_default();
        if !crate::util::truthy_field(&cfg, "enabled")
            || s.critical.is_empty()
            || now_at - num(cfg.get("lastAttempt")).unwrap_or(0.0) < 86400.0
        {
            continue;
        }
        if state.config.no_autofix || !crate::quiet::in_quiet_window(state, now_at).await? {
            return Ok(());
        }
        let mut reason = if s.database {
            Some("database")
        } else if s.stateful && !crate::util::truthy_field(&cfg, "allowStateful") {
            Some("stateful")
        } else {
            None
        };
        if reason.is_none() {
            let busy = crate::reboot::reboot_busy(state, true).await? || {
                let visitors = crate::seams::real_recent(state).await?;
                let average = crate::quiet::quiet_profile(state).await?.average.get(crate::quiet::slot_of(now_at)).copied().unwrap_or(0.0);
                visitors as f64 > average.max(10.0)
            };
            if busy {
                reason = Some("busy");
            }
        }
        if let Some(reason) = reason {
            let mut changes = Map::new();
            changes.insert("last".into(), json!({"at": now_at.trunc() as i64, "result": format!("skipped:{reason}")}));
            crate::store::autofix_save(state, &key, changes).await?;
            state.audit("agent", "autofix_skipped", format!("{key} {reason}"), "local").await?;
            continue;
        }
        match crate::seams::seams(state).autofix_one {
            Some(hook) => hook(key, s.svc, s.critical, now_at),
            None => autofix_one(state, &key, &s.svc, &s.critical, now_at).await?,
        }
    }
    Ok(())
}

/// The JSON of an answer 200, or `default` (Python `json.loads(body) if code == 200 else default`; a body that is not
/// JSON reads as the default instead of raising).
fn json_if_ok(answer: &helm_core::clients::Passthrough, default: Value) -> Value {
    if answer.status == StatusCode::OK { answer.json().unwrap_or(default) } else { default }
}

/// Python `service_hosts(svc)`: the public domains of a service (Dokploy domains, Coolify `fqdn`).
pub(crate) async fn service_hosts(state: &AppState, svc: &ServiceRef) -> Vec<String> {
    if svc.platform == "dokploy" {
        let procedure = if svc.kind == "application" { "domain.byApplicationId" } else { "domain.byComposeId" };
        let query = urlencode(&format!("{}Id", svc.kind), &svc.id);
        let answer = crate::seams::dokploy(state, Method::GET, procedure, &query, Bytes::new()).await;
        let rows = json_if_ok(&answer, json!([]));
        return rows
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_object)
            .map(|d| d.get("host").map(py_str).unwrap_or_default())
            .filter(|h| is_domain(h))
            .collect();
    }
    if svc.kind != "application" {
        return Vec::new();
    }
    let answer = crate::seams::coolify(state, Method::GET, &format!("applications/{}", svc.id), "", Bytes::new()).await;
    let doc = json_if_ok(&answer, json!({}));
    let fqdn = doc.get("fqdn").filter(|v| helm_core::py::truthy(v)).map(py_str).unwrap_or_default();
    fqdn.split(',').filter_map(|u| url_hostname(u.trim())).filter(|h| is_domain(h)).collect()
}

/// Python `deploy_state(svc, since, handle)`: `done`, `error` or `pending` for the redeploy started at `since`.
pub(crate) async fn deploy_state(state: &AppState, svc: &ServiceRef, since: f64, handle: Option<&str>) -> &'static str {
    if svc.platform == "coolify" {
        let Some(handle) = handle else { return "pending" };
        let answer = crate::seams::coolify(state, Method::GET, &format!("deployments/{handle}"), "", Bytes::new()).await;
        let doc = json_if_ok(&answer, json!({}));
        return match doc.get("status").and_then(Value::as_str) {
            Some("finished") => "done",
            Some("failed" | "cancelled-by-user") => "error",
            _ => "pending",
        };
    }
    let (procedure, field) =
        if svc.kind == "application" { ("deployment.all", "applicationId") } else { ("deployment.allByCompose", "composeId") };
    let answer = crate::seams::dokploy(state, Method::GET, procedure, &urlencode(field, &svc.id), Bytes::new()).await;
    let rows = json_if_ok(&answer, json!([]));
    let latest = rows
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_object)
        .filter_map(|d| {
            let created = d.get("createdAt").filter(|v| helm_core::py::truthy(v)).map(py_str)?;
            let at = helm_core::util::iso_time(&created)?;
            (at.timestamp() as f64 >= since - 60.0).then_some((at, d))
        })
        .fold(None::<(chrono::DateTime<chrono::FixedOffset>, &Map<String, Value>)>, |best, (at, d)| match best {
            Some((b, _)) if b >= at => best,
            _ => Some((at, d)),
        });
    match latest.and_then(|(_, d)| d.get("status")).and_then(Value::as_str) {
        Some("done") => "done",
        Some("error") => "error",
        _ => "pending",
    }
}

/// The running containers that belong to `svc`.
async fn mine(state: &AppState, svc: &ServiceRef) -> ApiResult<Vec<Value>> {
    let owners = service_owners(state).await?;
    let key = svc_key(svc);
    Ok(running_containers(state).await?.into_iter().filter(|c| owners.owner_of(c).is_some_and(|o| svc_key(&o) == key)).collect())
}

fn container_id(c: &Value) -> String {
    c.get("Id").map(py_str).unwrap_or_default()
}

/// Python `service_container_ids(svc)`.
pub(crate) async fn service_container_ids(state: &AppState, svc: &ServiceRef) -> ApiResult<HashSet<String>> {
    Ok(mine(state, svc).await?.iter().map(container_id).collect())
}

/// Python `wait_healthy(svc, host, before, old_ids)`: new containers (none of `old_ids`) running and healthy on two
/// polls in a row, then the site answers (below 500, or as before the redeploy). `(false, "unhealthy" | "http")`
/// after 5 minutes.
pub(crate) async fn wait_healthy(
    state: &AppState,
    svc: &ServiceRef,
    host: Option<&str>,
    before: Option<u16>,
    old_ids: &HashSet<String>,
) -> ApiResult<(bool, Option<&'static str>)> {
    let end = state.now() + AUTOFIX_HEALTH_TIMEOUT;
    let (mut streak, mut cause) = (0u32, "unhealthy");
    while state.now() < end {
        let containers = mine(state, svc).await?;
        let healthy = |c: &Value| {
            let Some(st) = c.get("State").and_then(Value::as_object) else { return false };
            let health = st
                .get("Health")
                .filter(|h| helm_core::py::truthy(h))
                .and_then(|h| h.get("Status"))
                .map_or_else(|| "healthy".to_owned(), py_str);
            st.get("Running").is_some_and(helm_core::py::truthy)
                && !st.get("Restarting").is_some_and(helm_core::py::truthy)
                && health == "healthy"
        };
        let good =
            !containers.is_empty() && !containers.iter().any(|c| old_ids.contains(&container_id(c))) && containers.iter().all(healthy);
        streak = if good { streak + 1 } else { 0 };
        if streak >= 2 {
            let status = match host {
                Some(h) => Some(crate::seams::http_status(state, h).await),
                None => None,
            };
            match status {
                None => return Ok((true, None)),
                Some(code) if (code > 0 && code < 500) || Some(code) == before => return Ok((true, None)),
                Some(_) => cause = "http",
            }
        }
        crate::seams::sleep(state, AUTOFIX_POLL).await;
    }
    Ok((false, Some(cause)))
}

/// Python `redeploy(svc)`: `(status, coolify deployment uuid)`.
pub(crate) async fn redeploy(state: &AppState, svc: &ServiceRef) -> (u16, Option<String>) {
    if svc.platform == "dokploy" {
        let mut body = Map::new();
        body.insert(format!("{}Id", svc.kind), json!(svc.id));
        let bytes = helm_core::pyjson::to_vec(&body).unwrap_or_default();
        let answer = crate::seams::dokploy(state, Method::POST, &format!("{}.redeploy", svc.kind), "", Bytes::from(bytes)).await;
        return (answer.status.as_u16(), None);
    }
    let answer = crate::seams::coolify(state, Method::GET, "deploy", &urlencode("uuid", &svc.id), Bytes::new()).await;
    let code = answer.status.as_u16();
    let Some(Value::Object(doc)) = answer.json() else { return (code, None) };
    for d in doc.get("deployments").and_then(Value::as_array).into_iter().flatten() {
        // Python: `d.get(...)` on a non-object raised AttributeError, caught as "no handle".
        let Some(d) = d.as_object() else { return (code, None) };
        if let Some(uuid) = d.get("deployment_uuid")
            && full(&COOLIFY_ID, &py_str(uuid))
        {
            return (code, Some(py_str(uuid)));
        }
    }
    (code, None)
}

/// Python `vuln_redeploy(ref)` (`POST /vulns/redeploy`): redeploys the service that runs the image `reference`.
pub(crate) async fn vuln_redeploy(state: &AppState, reference: Option<&Value>) -> ApiResult<ServiceRef> {
    let Some(Value::String(reference)) = reference.filter(|r| r.as_str().is_some_and(|s| (1..=300).contains(&s.chars().count()))) else {
        return Err(ApiError::bad("Send the image target to redeploy"));
    };
    if crate::reboot::reboot_busy(state, false).await? {
        return Err(ApiError::bad("A deployment or update is running, try again after it finishes"));
    }
    let owners = service_owners(state).await?;
    let svc = running_containers(state)
        .await?
        .iter()
        .filter(|c| c.pointer("/Config/Image").and_then(Value::as_str) == Some(reference.as_str()))
        .find_map(|c| owners.owner_of(c));
    let Some(svc) = svc else { return Err(ApiError::bad("No owning service found, cannot redeploy")) };
    if !autofix_kind(&svc.platform, &svc.kind) {
        return Err(ApiError::bad("Only applications and compose services can be redeployed"));
    }
    if redeploy(state, &svc).await.0 >= 300 {
        return Err(ApiError::bad("The platform refused the redeploy"));
    }
    Ok(svc)
}

fn last(at: i64, result: &str) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("last".into(), json!({"at": at, "result": result}));
    m
}

/// Python `autofix_one(key, svc, critical, now)`: redeploys one service, waits for the deployment and for healthy
/// containers, rolls a Dokploy application back to its last good deployment when the new one is unhealthy, and
/// reports `autofix_done` or `autofix_failed`.
pub(crate) async fn autofix_one(state: &AppState, key: &str, svc: &ServiceRef, critical: &[String], now: f64) -> ApiResult<()> {
    let stamp = now.trunc() as i64;
    let mut changes = last(stamp, "running");
    changes.insert("lastAttempt".into(), json!(stamp));
    crate::store::autofix_save(state, key, changes).await?;
    let cves: Vec<&str> = critical.iter().take(5).map(String::as_str).collect();
    state.audit("agent", "autofix_redeploy", format!("{key} {}", cves.join(",")), "local").await?;
    let hosts = service_hosts(state, svc).await;
    let host = hosts.first().map(String::as_str);
    let before = match host {
        Some(h) => Some(crate::seams::http_status(state, h).await),
        None => None,
    };
    let mut rollback_id: Option<Value> = None;
    if svc.platform == "dokploy" && svc.kind == "application" {
        let answer = crate::seams::dokploy(state, Method::GET, "deployment.all", &urlencode("applicationId", &svc.id), Bytes::new()).await;
        let rows = json_if_ok(&answer, json!([]));
        rollback_id = rows
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_object)
            .filter(|d| {
                d.get("status").and_then(Value::as_str) == Some("done")
                    && d.get("rollbackId").is_some_and(helm_core::py::truthy)
                    && d.get("createdAt").is_some_and(helm_core::py::truthy)
            })
            .filter_map(|d| Some((helm_core::util::iso_time(&py_str(d.get("createdAt")?))?, d)))
            .fold(None::<(chrono::DateTime<chrono::FixedOffset>, &Map<String, Value>)>, |best, (at, d)| match best {
                Some((b, _)) if b >= at => best,
                _ => Some((at, d)),
            })
            .and_then(|(_, d)| d.get("rollbackId").cloned());
    }
    let old_ids = service_container_ids(state, svc).await?;
    let started = state.now();
    let (code, handle) = redeploy(state, svc).await;
    let mut outcome = if code >= 300 { "refused" } else { "pending" };
    while outcome == "pending" && state.now() < started + AUTOFIX_DEPLOY_TIMEOUT {
        crate::seams::sleep(state, AUTOFIX_POLL).await;
        outcome = deploy_state(state, svc, started, handle.as_deref()).await;
    }
    if outcome == "pending" {
        outcome = "timeout";
    }
    let mut cause = outcome;
    let mut rolled: Option<bool> = None;
    if outcome == "done" {
        let (ok, why) = wait_healthy(state, svc, host, before, &old_ids).await?;
        if ok {
            crate::store::autofix_save(state, key, last(state.unix(), "done")).await?;
            state.audit("agent", "autofix_done", key, "local").await?;
            let name = &svc.name;
            state.publish(
                "system",
                ev(
                    "autofix_done",
                    "Auto-fix applied",
                    &format!("{name} redeployed and healthy"),
                    "Correctif automatique appliqué",
                    &format!("{name} redéployé et en bonne santé"),
                    json!({"serviceId": svc.id}),
                ),
                false,
            );
            return Ok(());
        }
        cause = why.unwrap_or("unhealthy");
        if let Some(rollback_id) = rollback_id {
            let failed_ids = service_container_ids(state, svc).await?;
            let body = helm_core::pyjson::to_vec(&json!({"rollbackId": rollback_id})).unwrap_or_default();
            let answer = crate::seams::dokploy(state, Method::POST, "rollback.rollback", "", Bytes::from(body)).await;
            rolled = Some(answer.status.as_u16() < 300 && wait_healthy(state, svc, host, before, &failed_ids).await?.0);
        }
    }
    let result = format!(
        "failed:{cause}{}",
        match rolled {
            None => "",
            Some(true) => ":rolled_back",
            Some(false) => ":rollback_failed",
        }
    );
    crate::store::autofix_save(state, key, last(state.unix(), &result)).await?;
    state.audit("agent", "autofix_failed", format!("{key} {result}"), "local").await?;
    let (en, fr_text) = AUTOFIX_CAUSES.iter().find(|(k, _, _)| *k == cause).map_or(("", ""), |(_, en, f)| (*en, *f));
    let (tail_en, tail_fr) = match rolled {
        Some(true) => (" Rolled back to the previous version.", " Retour à la version précédente."),
        Some(false) => (" Rollback failed, check it now.", " Le retour arrière a échoué, vérifiez maintenant."),
        None => (" Nothing was rolled back.", " Aucun retour arrière."),
    };
    let name = &svc.name;
    state.publish(
        "system",
        ev(
            "autofix_failed",
            "Auto-fix failed",
            &format!("{name}: {en}.{tail_en}"),
            "Échec du correctif automatique",
            &format!("{name} : {fr_text}.{tail_fr}"),
            json!({"serviceId": svc.id, "result": result}),
        ),
        false,
    );
    Ok(())
}

/// `GET /vulns`: `{**audit.json, installed, running, autofixOff, autofix}`.
pub(crate) fn vulns_view(state: &AppState) -> Map<String, Value> {
    let dir = &state.config.paths.state;
    let mut out = load_object(dir, "audit.json");
    out.insert("installed".into(), json!(state.runner.which("trivy").is_some()));
    out.insert("running".into(), json!(state.module::<MaintState>().audit_lock.try_lock().is_err()));
    out.insert("autofixOff".into(), json!(state.config.no_autofix));
    let settings = load_object(dir, "autofix.json");
    let list: Vec<Value> =
        settings.into_iter().map(|(k, v)| Value::Object(with_key(&k, if let Value::Object(m) = v { m } else { Map::new() }))).collect();
    out.insert("autofix".into(), Value::Array(list));
    out
}
