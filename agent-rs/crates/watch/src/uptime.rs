//! Uptime monitoring: Python `service_states`, `uptime_pass`, `uptime`, `rule_hosts`, `routed_hosts` and
//! `docker_events`.

use crate::dto;
use crate::probe::probe;
use crate::pyfmt::{day_start, py_round, utc_day};
use futures::StreamExt;
use helm_core::prelude::*;
use helm_core::runner::RunnerExt;
use helm_core::state::clear_alerts;
use regex::Regex;
use rusqlite::OptionalExtension;
use std::collections::{BTreeSet, HashMap};
use std::sync::{LazyLock, Mutex};

/// Python `monitor_pass`: (started, finished) of the last complete uptime pass, Unix seconds.
#[derive(Default)]
pub struct MonitorPass(Mutex<(f64, f64)>);

/// Python `monitor_pass` (the reboot follow-up of maint waits for a pass that started after boot).
pub fn monitor_pass(state: &AppState) -> (f64, f64) {
    state.module::<MonitorPass>().0.lock().map(|g| *g).unwrap_or((0.0, 0.0))
}

/// One checked service: Python's `(kind, target, state, reason)` tuple.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceState {
    /// `container` or `http`.
    pub kind: String,
    /// The host name for `http`.
    pub target: Option<String>,
    /// `up` or `down`.
    pub state: String,
    /// `1/3 replicas`, `running (0)`, `unhealthy`, `HTTP 200 · 12`...
    pub reason: String,
}

impl ServiceState {
    /// A container or swarm service.
    pub fn container(up: bool, reason: impl Into<String>) -> Self {
        Self { kind: "container".into(), target: None, state: if up { "up" } else { "down" }.into(), reason: reason.into() }
    }

    /// A site.
    pub fn http(host: &str, state: &str, reason: impl Into<String>) -> Self {
        Self { kind: "http".into(), target: Some(host.to_owned()), state: state.into(), reason: reason.into() }
    }
}

/// Services in Python dict order: a name seen again keeps its first position and takes the new value.
pub type States = Vec<(String, ServiceState)>;

fn put(states: &mut States, name: String, value: ServiceState) {
    match states.iter_mut().find(|(n, _)| *n == name) {
        Some(slot) => slot.1 = value,
        None => states.push((name, value)),
    }
}

fn text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => "None".into(),
        Value::Bool(true) => "True".into(),
        Value::Bool(false) => "False".into(),
        other => other.to_string(),
    }
}

/// Python `service_states()`: swarm services with replicas wanted, standalone containers that should run, and every
/// routed site (checked over HTTPS, 8 at a time, results in host order).
pub async fn service_states(state: &AppState) -> ApiResult<States> {
    let mut states: States = Vec::new();
    let listing = state.runner.run_text(&["docker", "service", "ls", "--format", "{{json .}}"], 20).await;
    for line in listing.lines() {
        let s: Value = serde_json::from_str(line).map_err(|e| ApiError::bad(helm_core::extract::json_error_message(&e)))?;
        let replicas = s.get("Replicas").and_then(Value::as_str).unwrap_or("");
        let first = replicas.split(' ').next().unwrap_or("");
        let (running, desired) = first.split_once('/').unwrap_or((first, ""));
        let wanted = !desired.is_empty() && desired.bytes().all(|b| b.is_ascii_digit()) && desired.parse::<u64>().map_or(true, |d| d > 0);
        if wanted && let Some(name) = s.get("Name").and_then(Value::as_str) {
            put(&mut states, name.to_owned(), ServiceState::container(running == desired, format!("{running}/{desired} replicas")));
        }
    }
    for c in helm_core::util::inspect_all(state).await? {
        let labels = c.pointer("/Config/Labels").and_then(Value::as_object);
        if labels.is_some_and(|l| l.contains_key("com.docker.swarm.service.name")) {
            continue;
        }
        let st = c.get("State").cloned().unwrap_or(Value::Null);
        let status = st.get("Status").and_then(Value::as_str).unwrap_or("");
        let code = st.get("ExitCode").cloned().unwrap_or(Value::Null);
        let policy = c.pointer("/HostConfig/RestartPolicy/Name").and_then(Value::as_str).unwrap_or("");
        let exited_ok = status == "exited" && (code.as_i64() == Some(0) || code.as_f64() == Some(0.0));
        if matches!(policy, "" | "no" | "on-failure") && exited_ok {
            continue;
        }
        let health = st.pointer("/Health/Status").and_then(Value::as_str);
        let up = status == "running" && health != Some("unhealthy");
        let reason = if health == Some("unhealthy") { "unhealthy".to_owned() } else { format!("{status} ({})", text(&code)) };
        let name = c.get("Name").and_then(Value::as_str).unwrap_or("").trim_start_matches('/').to_owned();
        put(&mut states, name, ServiceState::container(up, reason));
    }
    let hosts = routed_hosts_fresh(state).await?;
    let net = probe(state);
    let checks: Vec<(String, (String, String))> = futures::stream::iter(hosts)
        .map(|h| {
            let fut = net.http_check_owned(h.clone());
            async move { (h, fut.await) }
        })
        .buffered(8)
        .collect()
        .await;
    for (h, (st, reason)) in checks {
        put(&mut states, h.clone(), ServiceState::http(&h, &st, reason));
    }
    Ok(states)
}

/// Owned-argument helpers so the futures can be buffered.
trait ProbeOwned {
    fn http_check_owned(&self, host: String) -> futures::future::BoxFuture<'static, (String, String)>;
}

impl ProbeOwned for std::sync::Arc<dyn crate::probe::Probe> {
    fn http_check_owned(&self, host: String) -> futures::future::BoxFuture<'static, (String, String)> {
        let p = std::sync::Arc::clone(self);
        Box::pin(async move { p.http_check(&host).await })
    }
}

/// Python: the latency of a site that answered (`HTTP 200 · 42` -> 42).
pub fn latency_of(kind: &str, state: &str, reason: &str) -> Option<i64> {
    if kind != "http" || state != "up" {
        return None;
    }
    let (_, tail) = reason.rsplit_once("\u{b7} ")?;
    helm_core::py::int(tail).ok()
}

/// Python `uptime_pass()`: checks every service, records it, opens and closes outages, alerts.
pub async fn uptime_pass(state: AppState) -> ApiResult<()> {
    let started = state.now();
    let states = service_states(&state).await?;
    record_pass(&state, started, states).await
}

/// The recording half of `uptime_pass` (tests feed it states directly).
pub async fn record_pass(state: &AppState, started: f64, states: States) -> ApiResult<()> {
    let now = started.floor() as i64;
    let today = utc_day(now);
    let previous: HashMap<String, Option<String>> = state
        .db
        .call(|con| {
            let mut stmt = con.prepare("SELECT name, state FROM services")?;
            let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?)))?;
            rows.collect()
        })
        .await?;
    let net = probe(state);
    for (name, s) in &states {
        let latency = latency_of(&s.kind, &s.state, &s.reason);
        let expires: Option<i64> = if s.kind == "http" {
            let (net, host) = (net.clone(), name.clone());
            state.cached(&format!("cert:{name}"), 21600.0, move || async move { Ok(net.cert_expiry(&host).await) }).await?
        } else {
            None
        };
        let was = previous.get(name).cloned().flatten();
        let down = s.state == "down";
        let up = s.state == "up";
        let checked_at = state.unix();
        let row = (name.clone(), s.clone(), today.clone(), was.clone());
        let armed = state
            .db
            .call(move |con| {
                let (name, s, today, was) = row;
                con.execute(
                    "INSERT OR REPLACE INTO services VALUES(?,?,?,?,?,?,?)",
                    rusqlite::params![name, s.kind, s.target, s.state, latency, expires, checked_at],
                )?;
                con.execute(
                    "INSERT INTO uptime_days VALUES(?,?,?,1) ON CONFLICT(day, service) DO UPDATE SET up=up+excluded.up, total=total+1",
                    rusqlite::params![today, name, i64::from(s.state == "up")],
                )?;
                if s.state == "down" && was.as_deref() != Some("down") {
                    con.execute("INSERT INTO incidents VALUES(?,?,NULL,?)", rusqlite::params![name, now, s.reason])?;
                }
                // Seen down from the start (a deploy still booting): no alert armed, so no "is back" for an outage
                // nobody heard of.
                let prefix = format!("alert:{name}:");
                let armed = con
                    .query_row("SELECT 1 FROM notices WHERE substr(key, 1, length(?1)) = ?1", [&prefix], |r| r.get::<_, i64>(0))
                    .optional()?
                    .is_some();
                if s.state == "up" && was.as_deref() == Some("down") {
                    con.execute("UPDATE incidents SET end=? WHERE service=? AND end IS NULL", rusqlite::params![now, name])?;
                }
                Ok(armed)
            })
            .await?;
        let was_up = was.as_deref() == Some("up");
        if down && (was_up || armed) && state.alert_once(name, "service_down").await? && was_up {
            state.publish(
                "system",
                ev(
                    "service_down",
                    &format!("{name} is down"),
                    &s.reason,
                    &format!("{name} est hors service"),
                    &s.reason,
                    json!({"service": name}),
                ),
                false,
            );
        }
        // Crash loops alternate up/down between polls: "back" only after 120 s without any failure signal.
        if up {
            let n = name.clone();
            if state.db.call(move |con| clear_alerts(con, &n, now - 120)).await? {
                state.publish(
                    "system",
                    ev(
                        "service_up",
                        &format!("{name} is back"),
                        "Running again",
                        &format!("{name} est de retour"),
                        "Fonctionne de nouveau",
                        Value::Null,
                    ),
                    false,
                );
            }
        }
        if let Some(exp) = expires
            && exp != 0
            && exp - now < 14 * 86400
        {
            let days = (exp - now).div_euclid(86400);
            state
                .notice_once(
                    &format!("cert:{name}"),
                    86400,
                    "system",
                    ev(
                        "cert_expiring",
                        &format!("Certificate for {name} expires soon"),
                        &format!("In {days} days"),
                        &format!("Le certificat de {name} expire bientôt"),
                        &format!("Dans {days} jours"),
                        Value::Null,
                    ),
                )
                .await?;
        }
    }
    let current: BTreeSet<&String> = states.iter().map(|(n, _)| n).collect();
    let gone: Vec<String> = previous.keys().filter(|n| !current.contains(n)).cloned().collect::<BTreeSet<_>>().into_iter().collect();
    let cutoff = utc_day(now - 90 * 86400);
    state
        .db
        .call(move |con| {
            for name in &gone {
                con.execute("DELETE FROM services WHERE name=?", [name])?;
                con.execute("UPDATE incidents SET end=? WHERE service=? AND end IS NULL", rusqlite::params![now, name])?;
                clear_alerts(con, name, now)?;
            }
            con.execute("DELETE FROM uptime_days WHERE day < ?", [cutoff])?;
            Ok(())
        })
        .await?;
    if let Ok(mut g) = state.module::<MonitorPass>().0.lock() {
        *g = (started, state.now());
    }
    Ok(())
}

/// Python `uptime(days)`: the report of `GET /uptime`.
pub async fn uptime(state: &AppState, days: i64) -> ApiResult<dto::Uptime> {
    let days = days.clamp(1, 90);
    let now = state.unix();
    let from = utc_day(now - (days - 1) * 86400);
    let (services, first) = state
        .db
        .call(move |con| {
            let mut out = Vec::new();
            let mut stmt = con.prepare("SELECT name, kind, target, state, latency, cert_expires FROM services ORDER BY kind, name")?;
            #[allow(clippy::type_complexity)]
            let rows: Vec<(String, Option<String>, Option<String>, Option<String>, Option<i64>, Option<i64>)> = stmt
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)))?
                .collect::<Result<_, _>>()?;
            for (name, kind, target, current, latency, cert) in rows {
                let mut days_stmt = con.prepare("SELECT day, up, total FROM uptime_days WHERE service=? AND day >= ? ORDER BY day")?;
                let days: Vec<(String, i64, i64)> = days_stmt
                    .query_map(rusqlite::params![name, from], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                    .collect::<Result<_, _>>()?;
                let (up, total) = days.iter().fold((0i64, 0i64), |(u, t), d| (u.saturating_add(d.1), t.saturating_add(d.2)));
                let mut inc_stmt = con.prepare("SELECT start, end, reason FROM incidents WHERE service=? ORDER BY start DESC LIMIT 20")?;
                let incidents: Vec<dto::Outage> = inc_stmt
                    .query_map([&name], |r| Ok(dto::Outage { start: r.get(0)?, end: r.get(1)?, reason: r.get(2)? }))?
                    .collect::<Result<_, _>>()?;
                out.push(dto::UptimeService {
                    name,
                    kind,
                    target,
                    current,
                    uptime_percent: (total != 0).then(|| py_round(100.0 * up as f64 / total as f64, 3)),
                    days: days
                        .into_iter()
                        .map(|(date, up, total)| dto::UptimeDay {
                            date,
                            up_percent: if total == 0 { 0.0 } else { py_round(100.0 * up as f64 / total as f64, 2) },
                            down_minutes: total.saturating_sub(up),
                        })
                        .collect(),
                    incidents,
                    latency_ms: latency,
                    cert_expires_at: cert,
                });
            }
            let first: Option<String> = con.query_row("SELECT min(day) FROM uptime_days", [], |r| r.get(0))?;
            Ok((out, first))
        })
        .await?;
    let since = match first {
        Some(day) => day_start(&day).ok_or_else(|| ApiError::bad(format!("Invalid isoformat string: {}", helm_core::py::repr(&day))))?,
        None => now,
    };
    Ok(dto::Uptime { services, since })
}

static HOST_RULE: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"Host\(([^)]*)\)").ok());
static HOST_NAME: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"`([A-Za-z0-9.-]+)`").ok());

/// Python `rule_hosts(text)`: hosts in Traefik rules, `Host(`a`)` and Traefik v2's `Host(`a`, `b`)`, lower-cased.
pub fn rule_hosts(text: &str) -> BTreeSet<String> {
    let (Some(rule), Some(name)) = (HOST_RULE.as_ref(), HOST_NAME.as_ref()) else { return BTreeSet::new() };
    rule.captures_iter(text)
        .filter_map(|c| c.get(1))
        .flat_map(|args| name.captures_iter(args.as_str()).filter_map(|n| n.get(1)).map(|m| m.as_str().to_lowercase()).collect::<Vec<_>>())
        .collect()
}

/// Python `routed_hosts()` without the cache: hosts of the `*.yml` files of Traefik's dynamic folder and of every
/// container label ending in `.rule`, sorted.
pub async fn routed_hosts_fresh(state: &AppState) -> ApiResult<Vec<String>> {
    let dir = state.config.paths.traefik_dynamic.clone();
    let mut hosts: BTreeSet<String> = tokio::task::spawn_blocking(move || {
        let mut found = BTreeSet::new();
        if let Ok(entries) = std::fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                if !name.to_string_lossy().ends_with(".yml") {
                    continue;
                }
                // A rule file is small; 8 MiB is far beyond any real one.
                if let Ok(meta) = entry.metadata()
                    && meta.is_file()
                    && meta.len() <= 8 << 20
                    && let Ok(bytes) = std::fs::read(entry.path())
                {
                    found.extend(rule_hosts(&String::from_utf8_lossy(&bytes)));
                }
            }
        }
        found
    })
    .await?;
    for c in helm_core::util::inspect_all(state).await? {
        if let Some(labels) = c.pointer("/Config/Labels").and_then(Value::as_object) {
            for (k, v) in labels {
                if k.ends_with(".rule")
                    && let Some(v) = v.as_str()
                {
                    hosts.extend(rule_hosts(v));
                }
            }
        }
    }
    Ok(hosts.into_iter().collect())
}

/// Python `cached("routed", 120, routed_hosts)`.
pub async fn routed_hosts(state: &AppState) -> ApiResult<Vec<String>> {
    let s = state.clone();
    state.cached("routed", 120.0, move || async move { routed_hosts_fresh(&s).await }).await
}

/// The `docker events` command of Python `docker_events()`.
pub const DOCKER_EVENTS: &[&str] = &[
    "docker",
    "events",
    "--format",
    "{{json .}}",
    "--filter",
    "type=container",
    "--filter",
    "event=die",
    "--filter",
    "event=oom",
    "--filter",
    "event=health_status",
];

/// One `docker events` line: publishes `oom`, `container_died` (exit code not 0 or 143) and `unhealthy`, once per
/// service until its alerts clear. Lines that are not event objects are skipped.
pub async fn docker_event(state: &AppState, line: &str) -> ApiResult<()> {
    let Ok(Value::Object(e)) = serde_json::from_str::<Value>(line) else { return Ok(()) };
    let attrs = match e.get("Actor") {
        None | Some(Value::Null) => Map::new(),
        Some(Value::Object(actor)) => match actor.get("Attributes") {
            Some(Value::Object(a)) => a.clone(),
            Some(v) if helm_core::py::truthy(v) => return Ok(()),
            _ => Map::new(),
        },
        Some(v) if helm_core::py::truthy(v) => return Ok(()),
        Some(_) => Map::new(),
    };
    let swarm = attrs.get("com.docker.swarm.service.name").filter(|v| helm_core::py::truthy(v));
    let name = match swarm {
        Some(v) => text(v),
        None => attrs.get("name").map_or_else(|| "container".to_owned(), text),
    };
    let action = e.get("Action").and_then(Value::as_str).unwrap_or("");
    let code = attrs.get("exitCode");
    if action == "oom" {
        if state.alert_once(&name, "oom").await? {
            state.publish(
                "system",
                ev(
                    "oom",
                    &format!("{name} ran out of memory"),
                    "The kernel killed it. It restarts if its policy allows.",
                    &format!("{name} a manqué de mémoire"),
                    "Le noyau l’a arrêté. Il redémarre si sa politique le permet.",
                    json!({"service": name}),
                ),
                false,
            );
        }
    } else if action == "die"
        && code.is_some_and(|c| c != &json!("0") && c != &json!("143") && !c.is_null())
        && state.alert_once(&name, "container_died").await?
    {
        let code = code.map(text).unwrap_or_default();
        state.publish(
            "system",
            ev(
                "container_died",
                &format!("{name} crashed"),
                &format!("Exit code {code}"),
                &format!("{name} a planté"),
                &format!("Code de sortie {code}"),
                json!({"service": name}),
            ),
            false,
        );
    } else if action.starts_with("health_status") && action.contains("unhealthy") && state.alert_once(&name, "unhealthy").await? {
        state.publish(
            "system",
            ev(
                "unhealthy",
                &format!("{name} is unhealthy"),
                "Its health check is failing",
                &format!("{name} est en mauvaise santé"),
                "Son contrôle de santé échoue",
                json!({"service": name}),
            ),
            false,
        );
    }
    Ok(())
}

/// One `docker events` session: false when docker could not be started.
pub async fn docker_events_round(state: &AppState) -> ApiResult<bool> {
    let argv: Vec<String> = DOCKER_EVENTS.iter().map(|s| (*s).to_owned()).collect();
    let Ok(mut lines) = state.runner.stream(argv, false) else { return Ok(false) };
    loop {
        tokio::select! {
            line = lines.next() => match line {
                Some(line) => {
                    if let Err(e) = docker_event(state, &line).await {
                        tracing::warn!("docker_events: {e}");
                    }
                }
                None => break,
            },
            () = state.shutdown.cancelled() => break,
        }
    }
    Ok(true)
}

/// Python `docker_events()`: follows `docker events` forever; restarts it 5 s after it ends, 300 s after docker
/// could not be started. Returns when the agent stops.
pub async fn docker_events(state: AppState) -> ApiResult<()> {
    loop {
        let wait = if docker_events_round(&state).await? { 5 } else { 300 };
        tokio::select! {
            () = tokio::time::sleep(std::time::Duration::from_secs(wait)) => {}
            () = state.shutdown.cancelled() => return Ok(()),
        }
    }
}
