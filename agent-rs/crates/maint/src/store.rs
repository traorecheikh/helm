//! `reboot.json` and `autofix.json`: read-modify-write under the module lock, and for `reboot.json` also under an
//! exclusive `flock` on `STATE/reboot.lock`, because the daemon and the `reboot-if-safe` process both write it
//! (Python `rb_load`, `rb_save`, `autofix_save`). The documents stay free-form JSON objects so keys written by an
//! older agent survive.

use crate::seams::MaintState;
use crate::util::{int, load_object, num};
use helm_core::prelude::*;
use sha2::{Digest, Sha256};
use std::path::Path;

/// The `reboot.json` document.
pub(crate) type Rb = Map<String, Value>;

/// Python `rb_load()` on a folder.
fn rb_read(dir: &Path) -> Rb {
    let mut rb = Map::new();
    rb.insert("autoReboot".into(), json!(false));
    rb.insert("postponements".into(), json!(0));
    rb.insert("skips".into(), json!([]));
    rb.insert("history".into(), json!([]));
    for (k, v) in load_object(dir, "reboot.json") {
        rb.insert(k, v);
    }
    rb
}

/// Python `rb_load()`.
pub(crate) fn rb_load(state: &AppState) -> Rb {
    rb_read(&state.config.paths.state)
}

/// Python `rb_save(**changes)`: merges `changes` into `reboot.json` and returns the new document.
pub(crate) async fn rb_save(state: &AppState, changes: Vec<(&'static str, Value)>) -> ApiResult<Rb> {
    let dir = state.config.paths.state.clone();
    let lock = state.module::<MaintState>().files.clone();
    tokio::task::spawn_blocking(move || -> ApiResult<Rb> {
        let _held = lock.lock().map_err(|_| ApiError::internal("maint lock poisoned"))?;
        let guard = std::fs::OpenOptions::new().append(true).create(true).open(dir.join("reboot.lock")).map_err(ApiError::internal)?;
        let _flock = nix::fcntl::Flock::lock(guard, nix::fcntl::FlockArg::LockExclusive).map_err(|(_, e)| ApiError::internal(e))?;
        let on_disk = load_object(&dir, "reboot.json");
        let mut rb = rb_read(&dir);
        for (k, v) in changes {
            rb.insert(k.to_owned(), v);
        }
        // Most passes change nothing: no write then (no disk churn every few seconds, no needless fsync).
        if rb != on_disk {
            helm_core::jsonfile::save_json(&dir, "reboot.json", &rb).map_err(ApiError::internal)?;
        }
        Ok(rb)
    })
    .await
    .map_err(ApiError::internal)?
}

/// Python `autofix_save(key, **changes)`: merges `changes` into `autofix.json[key]` and returns that entry.
pub(crate) async fn autofix_save(state: &AppState, key: &str, changes: Map<String, Value>) -> ApiResult<Map<String, Value>> {
    let dir = state.config.paths.state.clone();
    let lock = state.module::<MaintState>().files.clone();
    let key = key.to_owned();
    tokio::task::spawn_blocking(move || -> ApiResult<Map<String, Value>> {
        let _held = lock.lock().map_err(|_| ApiError::internal("maint lock poisoned"))?;
        let mut data = load_object(&dir, "autofix.json");
        let mut entry = match data.get(&key) {
            Some(Value::Object(m)) => m.clone(),
            _ => Map::new(),
        };
        for (k, v) in changes {
            entry.insert(k, v);
        }
        if data.get(&key) != Some(&Value::Object(entry.clone())) {
            data.insert(key, Value::Object(entry.clone()));
            helm_core::jsonfile::save_json(&dir, "autofix.json", &data).map_err(ApiError::internal)?;
        }
        Ok(entry)
    })
    .await
    .map_err(ApiError::internal)?
}

/// The sorted, de-duplicated, non-blank lines of `/var/run/reboot-required.pkgs` (empty when unreadable).
pub(crate) fn required_pkgs(state: &AppState) -> Vec<String> {
    let text =
        std::fs::read(state.config.paths.reboot_required_pkgs()).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
    let set: std::collections::BTreeSet<String> = text.lines().map(str::trim).filter(|l| !l.is_empty()).map(str::to_owned).collect();
    set.into_iter().collect()
}

/// Python `required_hash()`: 16 hex characters identifying the set of packages that asked for the reboot.
pub(crate) fn required_hash(state: &AppState) -> String {
    let digest = Sha256::digest(required_pkgs(state).join("\n").as_bytes());
    hex::encode(digest).chars().take(16).collect()
}

/// `/var/run/reboot-required` exists.
pub(crate) fn reboot_required(state: &AppState) -> bool {
    state.config.paths.reboot_required.exists()
}

/// Python `deadline(rb)`: 24 h after the requirement appeared for a security batch, 72 h otherwise.
pub(crate) fn deadline(rb: &Rb) -> Option<i64> {
    let since = int(rb.get("required_since")).filter(|s| *s != 0)?;
    let hours = if crate::util::truthy_field(rb, "security") { 24 } else { 72 };
    Some(since + hours * 3600)
}

/// Python `reboot_final(rb, now)`: the deadline passed or the reboot was postponed twice.
pub(crate) fn reboot_final(rb: &Rb, now: f64) -> bool {
    deadline(rb).is_some_and(|limit| now >= limit as f64 || int(rb.get("postponements")).unwrap_or(0) >= 2)
}

/// A planned reboot (`rb["plan"]`).
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Plan {
    pub at: i64,
    pub kind: String,
    pub final_: bool,
}

impl Plan {
    /// `{"at": .., "kind": .., "final": ..}`.
    pub fn to_value(&self) -> Value {
        json!({"at": self.at, "kind": self.kind, "final": self.final_})
    }
}

/// `rb.get("plan")` when it is a usable plan.
pub(crate) fn plan(rb: &Rb) -> Option<Plan> {
    let p = rb.get("plan")?.as_object()?;
    Some(Plan {
        at: int(p.get("at"))?,
        kind: p.get("kind").and_then(Value::as_str).unwrap_or_default().to_owned(),
        final_: p.get("final").is_some_and(helm_core::py::truthy),
    })
}

/// `rb["history"]` as unix times.
pub(crate) fn history(rb: &Rb) -> Vec<f64> {
    rb.get("history").and_then(Value::as_array).map(|a| a.iter().filter_map(|v| num(Some(v))).collect()).unwrap_or_default()
}

/// `rb["skips"]` as stored.
pub(crate) fn skips(rb: &Rb) -> Vec<Value> {
    rb.get("skips").and_then(Value::as_array).cloned().unwrap_or_default()
}
