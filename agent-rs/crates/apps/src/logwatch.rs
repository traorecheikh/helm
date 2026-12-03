//! Crash and error-burst detection in container logs (Python `CRASH_SIGNATURES`, `ERROR_LINE`, `logwatch_settings`,
//! `logwatch_pass` without its `cron_check` part, which helm-proxy runs, and `logwatch_detections`).

use crate::dto::{Logwatch, LogwatchSettings};
use crate::util::{docker_logs, running_names, rx};
use helm_core::jsonfile::{load_json, save_json};
use helm_core::prelude::*;
use helm_core::util::line_at;
use regex::Regex;
use std::collections::{HashMap, VecDeque};
use std::sync::LazyLock;

/// Settings file in `STATE`.
pub const SETTINGS_FILE: &str = "logwatch.json";
/// Seconds an error window covers (5 minutes).
pub const WINDOW_SECS: f64 = 300.0;
/// Seconds between two alerts of one container and signature (`notice_once`).
pub const ALERT_EVERY: i64 = 1800;
/// Detections returned by `GET /logwatch`.
pub const MAX_DETECTIONS: usize = 50;
/// 400 of `PUT /logwatch/settings`.
pub const BAD_SETTINGS: &str = "Burst must be a number from 3 to 1000, enabled true or false";

/// One crash signature: id, pattern, English label, French label.
pub struct Signature {
    /// Id (`signature` of the event).
    pub key: &'static str,
    re: LazyLock<Option<Regex>>,
    /// English label.
    pub label: &'static str,
    /// French label.
    pub label_fr: &'static str,
}

impl Signature {
    /// The compiled pattern (None only if it failed to compile, which a test rules out).
    pub fn regex(&self) -> Option<&Regex> {
        self.re.as_ref()
    }
}

/// Python `CRASH_SIGNATURES`, in Python's order.
pub static CRASH_SIGNATURES: [Signature; 7] = [
    Signature {
        key: "traceback",
        re: LazyLock::new(|| rx(r"Traceback \(most recent call last\)")),
        label: "Python traceback",
        label_fr: "traceback Python",
    },
    Signature { key: "panic", re: LazyLock::new(|| rx(r"\bpanic:")), label: "Go panic", label_fr: "panic Go" },
    Signature {
        key: "unhandled_rejection",
        re: LazyLock::new(|| rx(r"(?i)Unhandled\s*(?:promise\s*)?rejection")),
        label: "Unhandled promise rejection",
        label_fr: "promesse rejetée non gérée",
    },
    Signature { key: "fatal", re: LazyLock::new(|| rx(r"\bFATAL\b")), label: "FATAL error", label_fr: "erreur FATAL" },
    Signature {
        key: "segfault",
        re: LazyLock::new(|| rx(r"Segmentation fault")),
        label: "Segmentation fault",
        label_fr: "erreur de segmentation",
    },
    Signature {
        key: "out_of_memory",
        re: LazyLock::new(|| rx(r"OutOfMemoryError")),
        label: "Out of memory error",
        label_fr: "erreur de mémoire insuffisante",
    },
    Signature {
        key: "econnrefused",
        re: LazyLock::new(|| rx(r"ECONNREFUSED")),
        label: "Repeated connection refused",
        label_fr: "connexions refusées en boucle",
    },
];

/// Python `ERROR_LINE`.
static ERROR_LINE: LazyLock<Option<Regex>> = LazyLock::new(|| rx(r"(?i)\b(?:error|exception)\b"));

/// One window entry: when, how many error lines, the first error line ("" when none).
pub type WindowEntry = (f64, usize, String);

/// Python module globals `log_since` and `error_windows`.
#[derive(Debug, Default)]
pub struct LogwatchState {
    inner: tokio::sync::Mutex<Windows>,
}

/// The per-container memory of the log watch.
#[derive(Debug, Default, Clone)]
pub struct Windows {
    /// Python `log_since`: where the next read of each container starts (unix seconds).
    pub since: HashMap<String, f64>,
    /// Python `error_windows`: error counts of the last 5 minutes per container.
    pub errors: HashMap<String, VecDeque<WindowEntry>>,
}

impl LogwatchState {
    /// A copy of the windows (tests).
    pub async fn snapshot(&self) -> Windows {
        self.inner.lock().await.clone()
    }

    /// Replaces the windows (tests).
    pub async fn replace(&self, windows: Windows) {
        *self.inner.lock().await = windows;
    }
}

/// Python `{"burst": 20, "enabled": True, **load_json("logwatch.json", {})}` as stored: the defaults, then every
/// key of the file as it is (a missing file, broken JSON or a file that is not an object gives the defaults).
pub fn raw_settings(state: &AppState) -> Map<String, Value> {
    let mut out = Map::new();
    out.insert("burst".to_owned(), json!(20));
    out.insert("enabled".to_owned(), json!(true));
    if let Value::Object(file) = load_json(&state.config.paths.state, SETTINGS_FILE, Value::Null) {
        out.extend(file);
    }
    out
}

/// Python `logwatch_settings()`, typed: a hand-edited value of the wrong type reads as the default (Python kept it and
/// the next `logwatch_pass` failed on the comparison).
pub fn settings(state: &AppState) -> LogwatchSettings {
    let raw = raw_settings(state);
    let default = LogwatchSettings::default();
    LogwatchSettings {
        burst: raw.get("burst").filter(|v| !v.is_boolean()).and_then(Value::as_i64).unwrap_or(default.burst),
        enabled: raw.get("enabled").and_then(Value::as_bool).unwrap_or(default.enabled),
    }
}

/// `PUT /logwatch/settings` validation: a missing field keeps its stored value ([`raw_settings`]), which is then
/// validated too; burst must be an integer (not a boolean, not a float) from 3 to 1000 and enabled a boolean.
pub fn validate(data: &Map<String, Value>, current: &Map<String, Value>) -> ApiResult<LogwatchSettings> {
    let bad = || ApiError::bad(BAD_SETTINGS);
    let burst = match data.get("burst").or_else(|| current.get("burst")) {
        Some(Value::Number(n)) => n.as_i64().ok_or_else(bad)?,
        _ => return Err(bad()),
    };
    let enabled = match data.get("enabled").or_else(|| current.get("enabled")) {
        Some(Value::Bool(b)) => *b,
        _ => return Err(bad()),
    };
    if !(3..=1000).contains(&burst) {
        return Err(bad());
    }
    Ok(LogwatchSettings { burst, enabled })
}

/// Saves the settings file.
pub fn save(state: &AppState, s: &LogwatchSettings) -> ApiResult<()> {
    save_json(&state.config.paths.state, SETTINGS_FILE, s)?;
    Ok(())
}

/// Python `logwatch_detections()`.
pub fn detections(state: &AppState) -> Logwatch {
    let detections = state
        .events
        .history()
        .iter()
        .rev()
        .filter(|e| matches!(e.get("kind").and_then(Value::as_str), Some("log_crash" | "log_error_burst")))
        .take(MAX_DETECTIONS)
        .map(|e| e.as_ref().clone())
        .collect();
    Logwatch { settings: settings(state), detections }
}

/// Python `logwatch_pass()` (without `cron_check`): reads each running container's new log lines, alerts on crash
/// signatures (`ECONNREFUSED` from 10 lines) and on error bursts over 5 minutes.
pub async fn logwatch_pass(state: &AppState) -> ApiResult<()> {
    let cfg = settings(state);
    if !cfg.enabled {
        return Ok(());
    }
    let module = state.module::<LogwatchState>();
    let mut w = module.inner.lock().await;
    let now = state.now();
    let names = running_names(state).await;
    let running: std::collections::HashSet<&String> = names.iter().collect();
    let Windows { since, errors } = &mut *w;
    // Containers that stopped are forgotten (their next start reads the last minute again).
    since.retain(|n, _| running.contains(n));
    errors.retain(|n, _| running.contains(n));
    for name in &names {
        let from = format!("{:.3}", since.get(name).copied().unwrap_or(now - 60.0));
        let text = docker_logs(state, name, &["--since", &from, "--tail", "2000"]).await;
        since.insert(name.clone(), now);
        for sig in &CRASH_SIGNATURES {
            let Some(re) = sig.regex() else { continue };
            let need = if sig.key == "econnrefused" { 10 } else { 1 };
            if re.find_iter(&text).take(need).count() < need {
                continue;
            }
            let Some(m) = re.find(&text) else { continue };
            let line = line_at(&text, m.start(), m.end());
            let data = ev(
                "log_crash",
                &format!("{name} logged a crash: {}", sig.label),
                &line,
                &format!("{name} a journalisé un plantage : {}", sig.label_fr),
                &line,
                json!({"container": name, "signature": sig.key, "line": line}),
            );
            state.notice_once(&format!("logwatch:{name}:{}", sig.key), ALERT_EVERY, "system", data).await?;
        }
        let (count, first) = match ERROR_LINE.as_ref() {
            Some(re) => (re.find_iter(&text).count(), re.find(&text).map(|m| line_at(&text, m.start(), m.end())).unwrap_or_default()),
            None => (0, String::new()),
        };
        let window = errors.entry(name.clone()).or_default();
        window.push_back((now, count, first));
        while window.front().is_some_and(|w| w.0 < now - WINDOW_SECS) {
            window.pop_front();
        }
        let total: usize = window.iter().map(|w| w.1).sum();
        if i64::try_from(total).unwrap_or(i64::MAX) >= cfg.burst {
            let line = window.iter().find(|w| !w.2.is_empty()).map(|w| w.2.clone()).unwrap_or_default();
            let data = ev(
                "log_error_burst",
                &format!("{name} is logging many errors"),
                &format!("{total} errors in 5 minutes. First: {line}"),
                &format!("{name} journalise beaucoup d’erreurs"),
                &format!("{total} erreurs en 5 minutes. Première : {line}"),
                json!({"container": name, "signature": "error_burst", "line": line}),
            );
            state.notice_once(&format!("logwatch:{name}:burst"), ALERT_EVERY, "system", data).await?;
        }
    }
    Ok(())
}
