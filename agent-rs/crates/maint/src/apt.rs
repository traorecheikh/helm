//! System updates: the pending list (`apt list --upgradable`), unattended-upgrades and needrestart status, and the
//! upgrade job, which runs apt in its own transient systemd unit (Python `apt_pending`, `unattended_status`,
//! `needrestart_status`, `reboot_reason`, `updates_center`, `host_command`, `updates_job`, `updates_install`,
//! `clear_stale_updates_flag`, `vuln_fix_host`).

use crate::dto::{PendingPackage, Unattended};
use crate::seams::MaintState;
use crate::util::{cut, last_line};
use helm_core::prelude::*;
use helm_core::runner::{Cmd, Output, RunError, RunnerExt};
use regex::Regex;
use std::io::{Read, Seek, SeekFrom};
use std::sync::LazyLock;
use std::sync::atomic::Ordering;
use std::time::Duration;

/// Python `APT_UNIT`.
pub(crate) const APT_UNIT: &str = "helm-apt";
/// Python `APT_ENV`.
pub(crate) const APT_ENV: [(&str, &str); 3] =
    [("DEBIAN_FRONTEND", "noninteractive"), ("NEEDRESTART_MODE", "l"), ("APT_LISTCHANGES_FRONTEND", "none")];
/// Python `APT_OPTIONS`.
const APT_OPTIONS: [&str; 7] =
    ["-y", "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold", "-o", "DPkg::Lock::Timeout=300"];

static UPGRADABLE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?m)^([^/\s]+)/(\S+) (\S+) \S+ \[upgradable from: (\S+)\]").ok());
static UU_START: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?m)^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d),\d+ INFO Starting unattended upgrades script").ok());
static UU_ERROR: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r" (?:ERROR|CRITICAL) (.*)").ok());
static KERNEL: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"^linux-image-(\d+\.\d+\.\d+-\d+)").ok());
static UPGRADED: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"(\d+) upgraded(?:, (\d+) newly installed)?").ok());
static KSTA: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"NEEDRESTART-KSTA: (\d)").ok());
static UCSTA: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"NEEDRESTART-UCSTA: (\d)").ok());

/// The pending packages and the held ones (cache value of `pending`).
pub(crate) type Pending = (Vec<PendingPackage>, Vec<String>);

/// A command failure as Python's exception text (`[Errno 2] No such file...`, `Command ... timed out ...`).
fn run_error(e: &RunError) -> ApiError {
    ApiError::internal(e.to_string())
}

/// Python `apt_pending()`: upgradable packages (at most 300) grouped `held` / `security` / `system`, and the held
/// list. Fails when `apt` is missing or hangs (60 s).
pub(crate) async fn apt_pending(state: &AppState) -> ApiResult<Pending> {
    let cmd = Cmd::new(["apt", "list", "--upgradable"], Duration::from_secs(60)).env("LC_ALL", "C");
    let listing = state.runner.run(cmd).await.map_err(|e| run_error(&e))?.stdout;
    let held: Vec<String> = state
        .runner
        .run_text(&["apt-mark", "showhold"], 20)
        .await
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect();
    let mut pending = Vec::new();
    if let Some(re) = UPGRADABLE.as_ref() {
        for c in re.captures_iter(&listing) {
            let get = |i: usize| c.get(i).map_or("", |m| m.as_str()).to_owned();
            let name = get(1);
            let group = if held.contains(&name) {
                "held"
            } else if get(2).contains("-security") {
                "security"
            } else {
                "system"
            };
            pending.push(PendingPackage { name, from: get(4), to: get(3), group: group.to_owned() });
        }
    }
    pending.truncate(300);
    Ok((pending, held))
}

/// `cached("pending", 600, apt_pending)`.
pub(crate) async fn pending_cached(state: &AppState) -> ApiResult<Pending> {
    let s = state.clone();
    state.cached("pending", 600.0, move || async move { apt_pending(&s).await }).await
}

/// Python `reboot_reason()`: why the server wants a restart, English and French.
pub(crate) fn reboot_reason(state: &AppState) -> (String, String) {
    let pkgs = crate::store::required_pkgs(state);
    let kernels: std::collections::BTreeSet<String> = pkgs
        .iter()
        .filter_map(|p| KERNEL.as_ref().and_then(|re| re.captures(p)).and_then(|c| c.get(1)).map(|m| m.as_str().to_owned()))
        .collect();
    let others: Vec<String> = pkgs.iter().filter(|p| !p.starts_with("linux-")).take(3).cloned().collect();
    let join = |parts: &[String], word: &str| -> String {
        match parts.split_last() {
            Some((last, rest)) if !rest.is_empty() => format!("{} {word} {last}", rest.join(", ")),
            Some((last, _)) => last.clone(),
            None => String::new(),
        }
    };
    let en: Vec<String> = kernels.iter().map(|k| format!("New kernel {k}")).chain(others.iter().cloned()).collect();
    let fr_parts: Vec<String> = kernels.iter().map(|k| format!("Nouveau noyau {k}")).chain(others.iter().cloned()).collect();
    if en.is_empty() {
        return ("Some updates need a restart to take effect".into(), "Certaines mises à jour demandent un redémarrage".into());
    }
    let many = en.len() > 1;
    (
        join(&en, "and") + if many { " are installed" } else { " is installed" },
        join(&fr_parts, "et") + if many { " installés" } else { " installé" },
    )
}

/// Python `unattended_status()`.
pub(crate) async fn unattended_status(state: &AppState) -> Unattended {
    let installed = state.runner.which("unattended-upgrade").is_some();
    let enabled =
        installed && state.runner.run_text(&["apt-config", "dump", "APT::Periodic::Unattended-Upgrade"], 20).await.contains("\"1\"");
    let mut out = Unattended { installed, enabled, last_run: None, upgraded: Vec::new(), kept_back: Vec::new(), ok: None, error: None };
    let path = state.config.paths.uu_log.clone();
    let text = tokio::task::spawn_blocking(move || -> std::io::Result<String> {
        let mut f = std::fs::File::open(&path)?;
        let size = f.metadata()?.len();
        f.seek(SeekFrom::Start(size.saturating_sub(256 << 10)))?;
        let mut buf = Vec::new();
        f.take(256 << 10).read_to_end(&mut buf)?;
        Ok(String::from_utf8_lossy(&buf).into_owned())
    })
    .await;
    let Ok(Ok(text)) = text else { return out };
    let Some(start) = UU_START.as_ref().and_then(|re| re.captures_iter(&text).last()) else { return out };
    let (Some(whole), Some(stamp)) = (start.get(0), start.get(1)) else { return out };
    let block = &text[whole.start()..];
    out.last_run = chrono::NaiveDateTime::parse_from_str(stamp.as_str(), "%Y-%m-%d %H:%M:%S")
        .ok()
        .and_then(|n| n.and_local_timezone(chrono::Local).earliest())
        .map(|d| d.timestamp());
    for (label, upgraded) in [("Packages that will be upgraded: ", true), ("Packages that are kept back: ", false)] {
        let list: Vec<String> = block
            .find(label)
            .map(|i| block[i + label.len()..].lines().next().unwrap_or("").split_whitespace().take(100).map(str::to_owned).collect())
            .unwrap_or_default();
        if upgraded {
            out.upgraded = list;
        } else {
            out.kept_back = list;
        }
    }
    let error = UU_ERROR.as_ref().and_then(|re| re.captures(block)).and_then(|c| c.get(1)).map(|m| cut(m.as_str(), 200));
    out.ok = Some(error.is_none());
    out.error = error;
    out
}

/// Python `needrestart_status()`: `(kernelPending, microcodePending)`.
pub(crate) async fn needrestart_status(state: &AppState) -> (bool, bool) {
    let out = if state.runner.which("needrestart").is_some() {
        state.runner.run_text(&["needrestart", "-b", "-r", "l"], 120).await
    } else {
        String::new()
    };
    let digit =
        |re: &LazyLock<Option<Regex>>| re.as_ref().and_then(|r| r.captures(&out)).and_then(|c| c.get(1)).map(|m| m.as_str().to_owned());
    (digit(&KSTA).is_some_and(|d| d == "2" || d == "3"), digit(&UCSTA).is_some_and(|d| d == "2"))
}

/// The first half of `GET /updates` (cache key `updates_center`, 600 s).
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Center {
    pub pending: Vec<PendingPackage>,
    pub held: Vec<String>,
    pub reason: (String, String),
    pub running_kernel: String,
    pub unattended: Unattended,
    pub kernel_pending: bool,
    pub microcode_pending: bool,
}

/// The center as Python's dict (key order of `updates_center()`).
pub(crate) fn center_value(c: &Center) -> Map<String, Value> {
    let mut out = Map::new();
    out.insert("pending".into(), serde_json::to_value(&c.pending).unwrap_or_else(|_| json!([])));
    out.insert("held".into(), json!(c.held));
    out.insert("rebootReason".into(), json!(c.reason.0));
    out.insert("rebootReasonFr".into(), json!(c.reason.1));
    out.insert("runningKernel".into(), json!(c.running_kernel));
    out.insert("unattended".into(), serde_json::to_value(&c.unattended).unwrap_or(Value::Null));
    out.insert("kernelPending".into(), json!(c.kernel_pending));
    out.insert("microcodePending".into(), json!(c.microcode_pending));
    out
}

/// `os.uname().release`.
async fn kernel_release(state: &AppState) -> String {
    match std::fs::read_to_string(state.config.proc_file("sys/kernel/osrelease")) {
        Ok(text) => text.trim().to_owned(),
        Err(_) => state.runner.run_text(&["uname", "-r"], 20).await.trim().to_owned(),
    }
}

/// Python `updates_center()`.
pub(crate) async fn updates_center(state: &AppState) -> ApiResult<Center> {
    let (pending, held) = apt_pending(state).await?;
    let reason = reboot_reason(state);
    let running_kernel = kernel_release(state).await;
    let unattended = unattended_status(state).await;
    let (kernel_pending, microcode_pending) = needrestart_status(state).await;
    Ok(Center { pending, held, reason, running_kernel, unattended, kernel_pending, microcode_pending })
}

/// `cached("updates_center", 600, updates_center)`.
pub(crate) async fn center_cached(state: &AppState) -> ApiResult<Center> {
    let s = state.clone();
    state.cached("updates_center", 600.0, move || async move { updates_center(&s).await }).await
}

/// Python `unit_active(unit)`.
pub(crate) async fn unit_active(state: &AppState, unit: &str) -> bool {
    state.runner.run_text(&["systemctl", "is-active", unit], 20).await.trim() == "active"
}

/// Python `host_command(unit, argv, env, timeout)`: runs a command that changes the system in its own transient
/// unit (outside the agent's sandbox and cgroup, collected even when it fails), or directly without systemd.
pub(crate) async fn host_command(
    state: &AppState,
    unit: &str,
    argv: &[String],
    env: &[(&str, &str)],
    timeout: Duration,
) -> Result<Output, RunError> {
    if state.config.paths.systemd_runtime.is_dir() && state.runner.which("systemd-run").is_some() {
        state.runner.run_text(&["systemctl", "reset-failed", &format!("{unit}.service")], 20).await;
        let mut full: Vec<String> =
            ["systemd-run", &format!("--unit={unit}"), "--collect", "--wait", "--pipe", "--quiet", "-p", "TimeoutStartSec=infinity"]
                .iter()
                .map(|s| (*s).to_owned())
                .collect();
        full.extend(env.iter().map(|(k, v)| format!("--setenv={k}={v}")));
        full.extend(argv.iter().cloned());
        return state.runner.run(Cmd::new(full, timeout)).await;
    }
    let mut cmd = Cmd::new(argv.iter().cloned(), timeout);
    for (k, v) in env {
        cmd = cmd.env(*k, *v);
    }
    state.runner.run(cmd).await
}

fn owned(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

async fn updates_job_body(state: &AppState, packages: Option<&[String]>) -> Result<(), String> {
    let (pending, _) = apt_pending(state).await.map_err(|e| e.to_string())?;
    let packages = packages.filter(|p| !p.is_empty());
    let count = packages.map_or_else(|| pending.iter().filter(|p| p.group != "held").count(), <[String]>::len);
    std::fs::File::create(state.config.paths.updates_flag()).map_err(|e| e.to_string())?;
    state.publish(
        "system",
        ev(
            "updates_started",
            "Updating the server",
            &format!("Installing {count} updates"),
            "Mise à jour du serveur",
            &format!("Installation de {count} mises à jour"),
            json!({"count": count}),
        ),
        false,
    );
    // Stale lists 404 on security mirrors once a version is superseded; a failed refresh still lets the upgrade try.
    host_command(
        state,
        APT_UNIT,
        &owned(&["apt-get", "-o", "DPkg::Lock::Timeout=300", "-q", "update"]),
        &APT_ENV,
        Duration::from_secs(600),
    )
    .await
    .map_err(|e| e.to_string())?;
    // --with-new-pkgs: kernels and other upgrades that pull a new dependency are otherwise "kept back" forever.
    let mut argv = owned(&["apt-get"]);
    argv.extend(owned(&APT_OPTIONS));
    match packages {
        Some(p) => {
            argv.extend(owned(&["install", "--only-upgrade"]));
            argv.extend(p.iter().cloned());
        }
        None => argv.extend(owned(&["--with-new-pkgs", "upgrade"])),
    }
    let proc = host_command(state, APT_UNIT, &argv, &APT_ENV, Duration::from_secs(3600)).await.map_err(|e| e.to_string())?;
    if proc.success() {
        let done: i64 = UPGRADED
            .as_ref()
            .and_then(|re| re.captures(&proc.stdout))
            .and_then(|c| c.get(1))
            .map_or(0, |m| m.as_str().parse().unwrap_or(i64::MAX));
        let restart = crate::store::reboot_required(state);
        if pending.iter().any(|p| p.group == "security") {
            crate::store::rb_save(state, vec![("security_batch_at", json!(state.unix()))]).await.map_err(|e| e.to_string())?;
        }
        state.publish(
            "system",
            ev(
                "updates_done",
                "Server updated",
                &format!("{done} packages updated{}", if restart { ". A restart is needed." } else { "" }),
                "Serveur à jour",
                &format!("{done} paquets mis à jour{}", if restart { ". Un redémarrage est nécessaire." } else { "" }),
                json!({"count": done, "rebootRequired": restart}),
            ),
            false,
        );
    } else {
        let tail = cut(last_line(&proc.stderr).or_else(|| last_line(&proc.stdout)).unwrap_or("apt-get failed"), 200);
        state.publish(
            "system",
            ev("updates_failed", "Server update failed", &tail, "La mise à jour du serveur a échoué", &tail, json!({})),
            false,
        );
    }
    Ok(())
}

/// Python `updates_job(packages)`: `apt-get update` then the upgrade (everything, or only `packages`), events
/// `updates_started` / `updates_done` / `updates_failed`; then the flag, caches and a host rescan.
pub(crate) async fn updates_job(state: AppState, packages: Option<Vec<String>>) {
    if let Err(e) = updates_job_body(&state, packages.as_deref()).await {
        let msg = cut(&e, 200);
        state.publish(
            "system",
            ev("updates_failed", "Server update failed", &msg, "La mise à jour du serveur a échoué", &msg, json!({})),
            false,
        );
    }
    clear_stale_updates_flag(&state).await; // the apt unit may outlive our wait: keep the flag while it runs
    state.cache.pop("pending");
    state.cache.pop("updates");
    match updates_center(&state).await {
        Ok(center) => state.cache.set("updates_center", center),
        Err(_) => state.cache.pop("updates_center"),
    }
    state.module::<MaintState>().updates_running.store(false, Ordering::SeqCst);
    let s = state.clone();
    tokio::spawn(async move {
        if let Err(e) = crate::vulns::audit_run(&s, "host_patch", None, true).await {
            tracing::warn!("audit_run host_patch: {e}");
        }
    });
}

/// Python `clear_stale_updates_flag()`: a flag left by a crashed agent blocks reboots and installs for hours; apt
/// runs in its own unit, so the flag stays while that unit is active.
pub(crate) async fn clear_stale_updates_flag(state: &AppState) {
    let flag = state.config.paths.updates_flag();
    if flag.exists() && !unit_active(state, &format!("{APT_UNIT}.service")).await {
        let _ = std::fs::remove_file(flag);
    }
}

/// Python `updates_install(packages)`: refused while a deploy or update runs; starts the job in the background.
pub(crate) async fn updates_install(state: &AppState, packages: Option<Vec<String>>) -> ApiResult<()> {
    // Our own run first: "already running" says more than the generic busy message it would also trigger.
    if state.module::<MaintState>().updates_running.load(Ordering::SeqCst) {
        return Err(ApiError::bad("Updates are already running"));
    }
    if crate::reboot::reboot_busy(state, false).await? {
        return Err(ApiError::bad("A deployment or update is running, try again after it finishes"));
    }
    if state.module::<MaintState>().updates_running.swap(true, Ordering::SeqCst) {
        return Err(ApiError::bad("Updates are already running"));
    }
    tokio::spawn(updates_job(state.clone(), packages));
    Ok(())
}

/// Python `vuln_fix_host()`: upgrades the host packages the last scan found fixable.
pub(crate) async fn vuln_fix_host(state: &AppState) -> ApiResult<Vec<String>> {
    let report = crate::util::load_object(&state.config.paths.state, "audit.json");
    let host = report
        .get("targets")
        .and_then(Value::as_array)
        .and_then(|ts| ts.iter().find(|t| t.get("kind").and_then(Value::as_str) == Some("host")))
        .cloned()
        .unwrap_or(Value::Null);
    let packages: std::collections::BTreeSet<String> = host
        .get("findings")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|f| f.get("fixable").is_some_and(helm_core::py::truthy))
        .filter_map(|f| f.get("package").and_then(Value::as_str))
        .filter(|p| crate::util::full(&crate::util::DEB_PACKAGE, p))
        .map(str::to_owned)
        .collect();
    if packages.is_empty() {
        return Err(ApiError::bad("Nothing to fix"));
    }
    let packages: Vec<String> = packages.into_iter().collect();
    updates_install(state, Some(packages.clone())).await?;
    Ok(packages)
}
