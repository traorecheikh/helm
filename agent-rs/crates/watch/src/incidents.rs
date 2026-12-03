//! Python `incidents(days)` and `INCIDENT_CAUSES`: outages of the `incidents` table and incident-like events of the
//! history, clustered when they are less than 10 minutes apart and share a service (or one side names none).

use crate::dto;
use helm_core::prelude::*;
use regex::Regex;
use std::collections::BTreeSet;
use std::sync::LazyLock;

/// Python `INCIDENT_CAUSES`: event kind -> cause.
pub const INCIDENT_CAUSES: &[(&str, &str)] = &[
    ("service_down", "down"),
    ("unhealthy", "down"),
    ("container_died", "crash"),
    ("oom", "oom"),
    ("build_error", "build_error"),
    ("docker_restarted", "docker_restart"),
    ("config_changed", "config_change"),
];

/// The cause of an event kind.
pub fn cause_of(kind: &str) -> Option<&'static str> {
    INCIDENT_CAUSES.iter().find(|(k, _)| *k == kind).map(|(_, c)| *c)
}

/// Causes in the order that names a cluster (the first present wins).
const PRIORITY: &[&str] = &["config_change", "docker_restart", "build_error", "oom", "crash", "down"];

static APP_NAME: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"(?i)(?:application|compose)\s*name\s*[:=]\s*(\S+)").ok());

#[derive(Debug, Clone)]
struct Item {
    start: f64,
    end: f64,
    kind: String,
    title: String,
    title_fr: String,
    services: BTreeSet<String>,
    open: bool,
}

#[derive(Debug)]
struct Cluster {
    start: f64,
    last: f64,
    services: BTreeSet<String>,
    items: Vec<Item>,
    open: bool,
}

fn as_text(v: Option<&Value>) -> String {
    v.and_then(Value::as_str).unwrap_or("").to_owned()
}

/// Python `incidents(days)` (days clamped 1..90), newest first.
pub async fn incidents(state: &AppState, days: i64) -> ApiResult<Vec<dto::Incident>> {
    let days = days.clamp(1, 90);
    let now = state.now();
    let since = now - (days * 86400) as f64;
    let rows: Vec<(Option<String>, Option<i64>, Option<i64>)> = state
        .db
        .call(move |con| {
            let mut stmt = con.prepare("SELECT service, start, end FROM incidents WHERE start > ? OR end IS NULL ORDER BY start")?;
            let rows = stmt.query_map([since], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
            rows.collect()
        })
        .await?;
    let mut items = Vec::new();
    for (service, start, end) in rows {
        let s = service.unwrap_or_default();
        let start = start.unwrap_or(0) as f64;
        items.push(Item {
            start,
            end: end.map_or(start, |e| e as f64),
            kind: "service_down".into(),
            title: format!("{s} is down"),
            title_fr: format!("{s} est hors service"),
            services: BTreeSet::from([s.clone()]),
            open: end.is_none(),
        });
        if let Some(e) = end.filter(|e| *e != 0) {
            items.push(Item {
                start: e as f64,
                end: e as f64,
                kind: "service_up".into(),
                title: format!("{s} is back"),
                title_fr: format!("{s} est de retour"),
                services: BTreeSet::from([s]),
                open: false,
            });
        }
    }
    for e in state.events.history() {
        let kind = as_text(e.get("kind"));
        let at = e.get("at").and_then(Value::as_f64).unwrap_or(0.0);
        // Outages come from the incidents table.
        if cause_of(&kind).is_none() || kind == "service_down" || at < since {
            continue;
        }
        let service = match e.get("service").filter(|v| helm_core::py::truthy(v)) {
            Some(Value::String(s)) => Some(s.clone()),
            Some(v) => Some(v.to_string()),
            None => {
                let message = as_text(e.get("message"));
                APP_NAME.as_ref().and_then(|re| re.captures(&message)).and_then(|c| c.get(1)).map(|m| m.as_str().to_owned())
            }
        };
        items.push(Item {
            start: at,
            end: at,
            title: as_text(e.get("title")),
            title_fr: as_text(e.get("titleFr")),
            kind,
            services: service.into_iter().collect(),
            open: false,
        });
    }
    items.sort_by(|a, b| a.start.total_cmp(&b.start));
    let mut clusters: Vec<Cluster> = Vec::new();
    for item in items {
        let last = if item.open { now } else { item.end };
        let home = clusters.iter_mut().find(|c| {
            item.start <= c.last + 600.0 && (c.services.is_empty() || item.services.is_empty() || !c.services.is_disjoint(&item.services))
        });
        let home = match home {
            Some(h) => h,
            None => {
                clusters.push(Cluster { start: item.start, last, services: BTreeSet::new(), items: Vec::new(), open: false });
                match clusters.last_mut() {
                    Some(h) => h,
                    None => continue,
                }
            }
        };
        home.last = home.last.max(last);
        home.services.extend(item.services.iter().cloned());
        home.open = home.open || item.open;
        home.items.push(item);
    }
    let mut out = Vec::new();
    for c in clusters {
        let causes: BTreeSet<&str> = c.items.iter().filter_map(|i| cause_of(&i.kind)).collect();
        if !["down", "crash", "oom", "build_error"].iter().any(|x| causes.contains(x)) {
            continue;
        }
        let Some(cause) = PRIORITY.iter().find(|x| causes.contains(*x)) else { continue };
        let end = if c.open { None } else { Some(c.last as i64) };
        out.push(dto::Incident {
            id: format!("inc-{}", c.start as i64),
            start: c.start as i64,
            end,
            duration_sec: (end.filter(|e| *e != 0).map_or(now, |e| e as f64) - c.start) as i64,
            services: c.services.into_iter().collect(),
            cause: (*cause).to_owned(),
            timeline: c
                .items
                .into_iter()
                .map(|i| dto::IncidentStep { at: i.start as i64, kind: i.kind, title: i.title, title_fr: i.title_fr })
                .collect(),
        });
    }
    out.sort_by_key(|i| std::cmp::Reverse(i.start));
    Ok(out)
}
