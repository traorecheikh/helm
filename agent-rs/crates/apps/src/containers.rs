//! Containers and their history (Python `containers`, `task_stats`, `sample_containers`, `memory_history`,
//! `container_history`).

use crate::dto::{Container, ContainerPoint};
use crate::util::{container_name_ok, round1};
use helm_core::prelude::*;
use helm_core::runner::RunnerExt;
use helm_core::util::{inspect_all, percent, size_bytes, task_name};
use std::collections::HashMap;

/// Cache key and lifetime of `GET /containers` (Python `cached("containers", 10, containers)`).
pub const CACHE_KEY: &str = "containers";
/// Seconds.
pub const CACHE_TTL: f64 = 10.0;
/// Samples older than this are deleted (48 hours).
pub const SAMPLE_KEEP_SECS: i64 = 48 * 3600;

/// Python `str(s.get(k) or "")` for one `docker stats` field.
fn stat_field(row: &Map<String, Value>, key: &str) -> String {
    match row.get(key) {
        Some(v) if helm_core::py::truthy(v) => crate::util::py_str(v),
        _ => String::new(),
    }
}

/// Python `labels.get(a) or labels.get(b)`: the first truthy value, else the second lookup as it is.
fn label_or(labels: &Map<String, Value>, a: &str, b: &str) -> Option<String> {
    let as_text = |v: Option<&Value>| match v {
        Some(Value::String(s)) => Some(s.clone()),
        Some(Value::Null) | None => None,
        Some(other) => Some(crate::util::py_str(other)),
    };
    match labels.get(a) {
        Some(v) if helm_core::py::truthy(v) => as_text(Some(v)),
        _ => as_text(labels.get(b)),
    }
}

fn obj(v: Option<&Value>) -> Option<&Map<String, Value>> {
    v.and_then(Value::as_object)
}

fn text(v: Option<&Value>) -> Option<String> {
    v.and_then(Value::as_str).map(str::to_owned)
}

/// Builds the rows from `docker stats` lines, `docker inspect` documents and the memory history (Python
/// `containers()` after its commands ran).
pub fn build_rows(stats: &str, inspected: &[Value], recent: &HashMap<String, Vec<i64>>) -> Vec<Container> {
    let empty = Map::new();
    let by_name: HashMap<String, &Map<String, Value>> = inspected
        .iter()
        .filter_map(Value::as_object)
        .filter_map(|c| c.get("Name").and_then(Value::as_str).map(|n| (n.trim_start_matches('/').to_owned(), c)))
        .collect();
    let mut rows = Vec::new();
    for line in stats.lines() {
        // Not JSON or not an object ("--" while a container starts, garbage): skipped.
        let Ok(Value::Object(s)) = serde_json::from_str::<Value>(line) else { continue };
        let name = stat_field(&s, "Name");
        if name.is_empty() {
            continue;
        }
        let c = by_name.get(&name).copied().unwrap_or(&empty);
        let config = obj(c.get("Config")).unwrap_or(&empty);
        let state = obj(c.get("State")).unwrap_or(&empty);
        let labels = match config.get("Labels") {
            Some(Value::Object(l)) => l,
            _ => &empty,
        };
        let mem = stat_field(&s, "MemUsage");
        let (mem_used, mem_limit) = mem.split_once('/').unwrap_or((mem.as_str(), ""));
        let net = stat_field(&s, "NetIO");
        let (net_rx, net_tx) = net.split_once('/').unwrap_or((net.as_str(), ""));
        rows.push(Container {
            service: label_or(labels, "com.docker.swarm.service.name", "com.docker.compose.service")
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| name.clone()),
            image: text(config.get("Image")).unwrap_or_default(),
            state: text(state.get("Status")).unwrap_or_default(),
            health: obj(state.get("Health")).and_then(|h| text(h.get("Status"))),
            cpu_percent: percent(&stat_field(&s, "CPUPerc")),
            mem_bytes: size_bytes(mem_used),
            mem_limit_bytes: size_bytes(mem_limit),
            net_rx_bytes: size_bytes(net_rx),
            net_tx_bytes: size_bytes(net_tx),
            restarts: c.get("RestartCount").and_then(Value::as_i64).unwrap_or(0),
            started_at: text(state.get("StartedAt")),
            app_name: label_or(labels, "com.docker.swarm.service.name", "com.docker.compose.project"),
            history: recent.get(&task_name(&name)).cloned().unwrap_or_default(),
            name,
        });
    }
    // Python sorted(key=-memBytes) is stable: equal memory keeps the docker stats order.
    rows.sort_by_key(|r| std::cmp::Reverse(r.mem_bytes));
    rows
}

/// Python `containers()`: `docker inspect` of every container, `docker stats --no-stream` (40 s), the memory history.
pub async fn containers(state: &AppState) -> ApiResult<Vec<Container>> {
    let inspected = inspect_all(state).await?;
    let recent = memory_history(state).await?;
    let stats = state.runner.run_text(&["docker", "stats", "--no-stream", "--format", "{{json .}}"], 40).await;
    Ok(build_rows(&stats, &inspected, &recent))
}

/// `containers()` through the shared cache (`containers`, 10 s, stale-while-revalidate). Every crate must read the
/// containers through this function so the cached type stays the same.
pub async fn containers_cached(state: &AppState) -> ApiResult<Vec<Container>> {
    let s = state.clone();
    state.cached(CACHE_KEY, CACHE_TTL, move || async move { containers(&s).await }).await
}

/// Python `task_stats(rows)`: rows keyed by service (`task_name`); the last replica wins.
pub fn task_stats(rows: &[Container]) -> HashMap<String, Container> {
    rows.iter().map(|r| (task_name(&r.name), r.clone())).collect()
}

/// Python `sample_containers()`: one row per service (replicas added up) into `container_samples`, rows older than
/// 48 hours deleted.
pub async fn sample_containers(state: &AppState) -> ApiResult<()> {
    let now = state.unix();
    let rows = containers_cached(state).await?;
    let mut order: Vec<String> = Vec::new();
    let mut grouped: HashMap<String, (f64, i64)> = HashMap::new();
    for r in &rows {
        let key = task_name(&r.name);
        let g = grouped.entry(key.clone()).or_insert_with(|| {
            order.push(key);
            (0.0, 0)
        });
        g.0 += r.cpu_percent;
        g.1 = g.1.saturating_add(r.mem_bytes);
    }
    let samples: Vec<(String, f64, i64)> = order.into_iter().filter_map(|k| grouped.remove(&k).map(|(c, m)| (k, c, m))).collect();
    state
        .db
        .call(move |con| {
            let tx = con.transaction()?;
            {
                let mut insert = tx.prepare("INSERT INTO container_samples VALUES(?,?,?,?)")?;
                for (name, cpu, mem) in &samples {
                    insert.execute(rusqlite::params![now, name, cpu, mem])?;
                }
            }
            tx.execute("DELETE FROM container_samples WHERE at < ?", [now - SAMPLE_KEEP_SECS])?;
            tx.commit()
        })
        .await
}

/// Python `memory_history()`: memory of each service over the last 3 hours, the last 24 points, oldest first.
pub async fn memory_history(state: &AppState) -> ApiResult<HashMap<String, Vec<i64>>> {
    let since = state.now() - 3.0 * 3600.0;
    state
        .db
        .call(move |con| {
            let mut stmt = con.prepare("SELECT name, mem FROM container_samples WHERE at > ? ORDER BY at")?;
            let mut rows = stmt.query([since])?;
            let mut out: HashMap<String, Vec<i64>> = HashMap::new();
            while let Some(r) = rows.next()? {
                let name: Option<String> = r.get(0)?;
                let mem: Option<i64> = r.get(1)?;
                out.entry(name.unwrap_or_default()).or_default().push(mem.unwrap_or(0));
            }
            for v in out.values_mut() {
                let extra = v.len().saturating_sub(24);
                v.drain(..extra);
            }
            Ok(out)
        })
        .await
}

/// Python `container_history(name, hours)`: the samples of a container's service over 1..48 hours.
pub async fn container_history(state: &AppState, name: &str, hours: i64) -> ApiResult<Vec<ContainerPoint>> {
    if !container_name_ok(name) {
        return Err(ApiError::bad("Bad container name"));
    }
    let service = task_name(name);
    let since = state.now() - (hours.clamp(1, 48) * 3600) as f64;
    state
        .db
        .call(move |con| {
            let mut stmt = con.prepare("SELECT at, cpu, mem FROM container_samples WHERE name=? AND at>? ORDER BY at")?;
            let rows = stmt.query_map(rusqlite::params![service, since], |r| {
                Ok(ContainerPoint {
                    t: r.get::<_, Option<i64>>(0)?.unwrap_or(0),
                    cpu_percent: round1(r.get::<_, Option<f64>>(1)?.unwrap_or(0.0)),
                    mem_bytes: r.get::<_, Option<i64>>(2)?.unwrap_or(0),
                })
            })?;
            rows.collect()
        })
        .await
}
