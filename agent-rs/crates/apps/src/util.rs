//! Patterns and small helpers of the apps module (Python `CONTAINER_NAME`, `SERVICE_ID`, `INFRA_CONTAINER`,
//! `running_names`, `docker_logs`, `mask`, `secret_sample`, `round(x, 1)`, `str(x)`).

use helm_core::prelude::*;
use helm_core::runner::{Cmd, RunnerExt};
use regex::Regex;
use std::sync::LazyLock;
use std::time::Duration;

/// Compiles a pattern known to be valid; a failure is logged and the pattern then matches nothing.
pub(crate) fn rx(pattern: &str) -> Option<Regex> {
    match Regex::new(pattern) {
        Ok(r) => Some(r),
        Err(e) => {
            tracing::error!("bad pattern {pattern}: {e}");
            None
        }
    }
}

/// Python `CONTAINER_NAME.match(name)`: `^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`, where Python's `$` also accepts one
/// trailing newline.
static CONTAINER_NAME: LazyLock<Option<Regex>> = LazyLock::new(|| rx(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\n?$"));
/// Python `SERVICE_ID.fullmatch(id)`.
static SERVICE_ID: LazyLock<Option<Regex>> = LazyLock::new(|| rx(r"^[A-Za-z0-9_.-]{1,128}$"));
/// Python `INFRA_CONTAINER.match(name)`: the platform's own containers (databases, mail, proxy) print credentials.
static INFRA_CONTAINER: LazyLock<Option<Regex>> = LazyLock::new(|| rx(r"(?i)^(dokploy|coolify|stalwart|crowdsec|traefik|helm)"));

fn matches(re: &LazyLock<Option<Regex>>, text: &str) -> bool {
    re.as_ref().is_some_and(|r| r.is_match(text))
}

/// True for a valid container name (Python `CONTAINER_NAME.match`).
pub fn container_name_ok(name: &str) -> bool {
    matches(&CONTAINER_NAME, name)
}

/// True for a valid Dokploy service id (Python `SERVICE_ID.fullmatch`).
pub fn service_id_ok(id: &str) -> bool {
    matches(&SERVICE_ID, id)
}

/// True for the platform's own containers, whose logs only the owner may read (Python `INFRA_CONTAINER.match`).
pub fn is_infra_container(name: &str) -> bool {
    matches(&INFRA_CONTAINER, name)
}

/// Seconds `docker logs` may take (Python `subprocess.run(..., timeout=60)`).
pub const DOCKER_LOGS_TIMEOUT: u64 = 60;
/// Output kept per stream of one `docker logs` call (the calls use `--tail 2000`; this bounds very long lines).
pub const DOCKER_LOGS_MAX: usize = 16 << 20;

/// Python `running_names()`: running container names that pass [`container_name_ok`] (`[]` without docker).
pub async fn running_names(state: &AppState) -> Vec<String> {
    let out = state.runner.run_text(&["docker", "ps", "--format", "{{.Names}}"], 20).await;
    out.split_whitespace().filter(|n| container_name_ok(n)).map(str::to_owned).collect()
}

/// Python `docker_logs(name, *args)`: `docker logs <args> <name>`, stdout then stderr (docker prints the
/// container's stderr there). A missing docker or a timeout gives `""` (Python raised and ended the whole pass).
pub async fn docker_logs(state: &AppState, name: &str, args: &[&str]) -> String {
    let mut argv = vec!["docker", "logs"];
    argv.extend_from_slice(args);
    argv.push(name);
    let mut cmd = Cmd::new(argv, Duration::from_secs(DOCKER_LOGS_TIMEOUT));
    cmd.max_output = DOCKER_LOGS_MAX;
    match state.runner.run(cmd).await {
        Ok(out) => out.stdout + &out.stderr,
        Err(e) => {
            tracing::warn!("docker logs {name}: {e}");
            String::new()
        }
    }
}

/// Python `mask(value)`: `••••` plus the last two characters when the value has at least 6.
pub fn mask(value: &str) -> String {
    let n = value.chars().count();
    if n >= 6 { format!("••••{}", value.chars().skip(n - 2).collect::<String>()) } else { "••••".to_owned() }
}

/// Python `secret_sample(secret)`: the kind-revealing prefix only on long keys (20+ characters), never a third of a
/// password.
pub fn secret_sample(secret: &str) -> String {
    let n = secret.chars().count();
    if n >= 20 {
        let head: String = secret.chars().take(4).collect();
        let tail: String = secret.chars().skip(n - 2).collect();
        format!("{head}…{tail}")
    } else {
        mask(secret)
    }
}

/// Python `round(x, 1)`: correctly rounded, ties to even on the exact binary value (`round(2.25, 1) == 2.2`).
pub fn round1(x: f64) -> f64 {
    if !x.is_finite() {
        return x;
    }
    format!("{x:.1}").parse().unwrap_or(x)
}

/// Python `str(value)` for a JSON value, except `null` which reads as `""` (Python wrote `"None"`).
pub fn py_str(value: &Value) -> String {
    match value {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        other => py_repr(other),
    }
}

/// Python `repr` of a JSON value (`True`, `None`, `'text'`, `[1, 2]`, `{'k': 'v'}`).
pub fn py_repr(value: &Value) -> String {
    match value {
        Value::Null => "None".to_owned(),
        Value::Bool(true) => "True".to_owned(),
        Value::Bool(false) => "False".to_owned(),
        Value::Number(n) => match (n.as_i64(), n.as_u64(), n.as_f64()) {
            (Some(i), _, _) => i.to_string(),
            (None, Some(u), _) => u.to_string(),
            (None, None, Some(f)) if f.is_finite() && f == f.trunc() && f.abs() < 1e16 => format!("{f:.1}"),
            (None, None, Some(f)) => f.to_string(),
            _ => n.to_string(),
        },
        Value::String(s) => helm_core::py::repr(s),
        Value::Array(items) => format!("[{}]", items.iter().map(py_repr).collect::<Vec<_>>().join(", ")),
        Value::Object(map) => {
            let inner: Vec<String> = map.iter().map(|(k, v)| format!("{}: {}", helm_core::py::repr(k), py_repr(v))).collect();
            format!("{{{}}}", inner.join(", "))
        }
    }
}

/// Python `str.strip()`: Unicode white space plus the ASCII separators `\x1c`..`\x1f` Python also strips.
pub fn py_strip(s: &str) -> &str {
    s.trim_matches(|c: char| c.is_whitespace() || ('\x1c'..='\x1f').contains(&c))
}

/// Python `bool` as text (`True` / `False`).
pub fn py_bool(b: bool) -> &'static str {
    if b { "True" } else { "False" }
}

/// Unix seconds as `YYYY-MM-DDTHH:MM:SSZ` (Python `time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))`).
pub fn utc_stamp(unix: i64) -> String {
    chrono::DateTime::from_timestamp(unix, 0).map(|d| d.format("%Y-%m-%dT%H:%M:%SZ").to_string()).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patterns_compile() {
        assert!(CONTAINER_NAME.is_some() && SERVICE_ID.is_some() && INFRA_CONTAINER.is_some());
    }

    #[test]
    fn container_names() {
        for good in ["web", "shop_web.1.q1w2e3r4t5y6u7i8o9p0a1s2d", "a", "A-b_c.d", &"a".repeat(128), "web\n"] {
            assert!(container_name_ok(good), "{good:?}");
        }
        for bad in ["", "-web", "../etc", "..%2fetc", "web;rm", &"a".repeat(129), "a b", "web\n\n", "\nweb", ".web", "wéb"] {
            assert!(!container_name_ok(bad), "{bad:?}");
        }
    }

    #[test]
    fn service_ids() {
        for good in ["a1", "app-1", "x.y_z", &"x".repeat(128)] {
            assert!(service_id_ok(good), "{good:?}");
        }
        for bad in ["", "a/b", "a b", &"x".repeat(129), "a/../b", "a\n"] {
            assert!(!service_id_ok(bad), "{bad:?}");
        }
    }

    #[test]
    fn infra_containers() {
        for infra in ["dokploy-postgres.1.x", "Coolify-db", "stalwart", "crowdsec", "TRAEFIK", "helm-agent"] {
            assert!(is_infra_container(infra), "{infra}");
        }
        for app in ["web", "my-dokploy", "shop"] {
            assert!(!is_infra_container(app), "{app}");
        }
    }

    #[test]
    fn masks_and_samples() {
        assert_eq!(mask("abcdefgh"), "••••gh");
        assert_eq!(mask("abcde"), "••••");
        assert_eq!(mask(""), "••••");
        assert_eq!(secret_sample("hunter2hunter2"), "••••r2", "a 14-character password shows 2 characters, not 6");
        assert_eq!(secret_sample(concat!("AKIA", "IOSFODNN7EXAMPLE")), "AKIA…LE");
        assert_eq!(secret_sample("ééééééééééééééééééé€"), "éééé…é€", "characters, not bytes");
    }

    #[test]
    fn python_round() {
        assert_eq!(round1(2.25), 2.2);
        assert_eq!(round1(12.345), 12.3);
        assert_eq!(round1(1.04), 1.0);
        assert_eq!(round1(0.25), 0.2);
        assert_eq!(round1(0.35), 0.3);
        assert_eq!(round1(2.35), 2.4);
        assert_eq!(round1(15.0), 15.0);
        assert_eq!(round1(-1.25), -1.2);
        assert!(round1(f64::NAN).is_nan());
    }

    #[test]
    fn python_str() {
        assert_eq!(py_str(&json!("a1")), "a1");
        assert_eq!(py_str(&json!(5)), "5");
        assert_eq!(py_str(&json!(1.5)), "1.5");
        assert_eq!(py_str(&json!(2.0)), "2.0");
        assert_eq!(py_str(&json!(true)), "True");
        assert_eq!(py_str(&Value::Null), "");
        assert_eq!(py_str(&json!([1, "a", null])), "[1, 'a', None]");
        assert_eq!(py_str(&json!({"k": false})), "{'k': False}");
        assert_eq!(py_bool(false), "False");
        assert_eq!(py_strip(" \u{a0}\x1fnote\u{2003}\n"), "note");
    }

    #[test]
    fn stamps() {
        assert_eq!(utc_stamp(1_796_205_600), "2026-12-02T10:00:00Z");
    }
}
