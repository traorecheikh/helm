//! Docker disk cleanup. Python: `CLEAN_ITEMS`, `disk_preview`, `disk_clean`.

use crate::dto::{CleanItem, DiskPreview};
use crate::py;
use crate::state::OpsState;
use helm_core::prelude::*;
use helm_core::runner::RunnerExt;
use helm_core::util::size_bytes;
use std::collections::HashSet;
use std::sync::LazyLock;

/// Python `CLEAN_ITEMS`.
pub const CLEAN_ITEMS: [&str; 4] = ["build_cache", "dangling_images", "unused_images", "stopped_containers"];

/// One JSON object per line (`docker ... --format '{{json .}}'`).
fn json_lines(text: &str) -> ApiResult<Vec<Value>> {
    py::splitlines(text).into_iter().map(py::json_loads).collect()
}

/// `(x or "0B").split()[0]`.
fn first_word(v: Option<&Value>) -> ApiResult<String> {
    let text = match v {
        Some(v) if helm_core::py::truthy(v) => py::py_str(v),
        _ => "0B".to_owned(),
    };
    text.split_whitespace().next().map(str::to_owned).ok_or_else(|| ApiError::internal("list index out of range"))
}

fn size_of(row: &Value) -> i64 {
    size_bytes(&row.get("Size").map(py::py_str).unwrap_or_default())
}

/// Python `disk_preview()` (cached 60 s under `disk_preview` by the route): what each cleanup would free.
/// An image with several tags counts once.
pub async fn disk_preview(state: AppState) -> ApiResult<DiskPreview> {
    let mut df: Map<String, Value> = Map::new();
    for row in json_lines(&state.runner.run_text(&["docker", "system", "df", "--format", "{{json .}}"], 120).await)? {
        let kind = row.get("Type").map(py::py_str).ok_or_else(|| ApiError::internal("docker system df: no Type"))?;
        df.insert(kind, row);
    }
    let used: HashSet<String> = helm_core::util::inspect_all(&state).await?.iter().filter_map(|c| c.get("Image").map(py::py_str)).collect();
    let dangling =
        json_lines(&state.runner.run_text(&["docker", "images", "--no-trunc", "-f", "dangling=true", "--format", "{{json .}}"], 60).await)?;
    let dangling_ids: HashSet<String> = dangling.iter().filter_map(|i| i.get("ID").map(py::py_str)).collect();
    let mut unused: Map<String, Value> = Map::new();
    for image in json_lines(&state.runner.run_text(&["docker", "images", "--no-trunc", "--format", "{{json .}}"], 60).await)? {
        let id = image.get("ID").map(py::py_str).ok_or_else(|| ApiError::internal("docker images: no ID"))?;
        if !used.contains(&id) && !dangling_ids.contains(&id) {
            unused.insert(id, image);
        }
    }
    let stopped =
        state.runner.run_text(&["docker", "ps", "-a", "-q", "-f", "status=exited", "-f", "status=created", "-f", "status=dead"], 20).await;
    let stopped = stopped.split_whitespace().count() as i64;
    let empty = Value::Object(Map::new());
    let cache_row = df.get("Build Cache").unwrap_or(&empty);
    let cache_count = py::int_value(cache_row.get("TotalCount"))? - py::int_value(cache_row.get("Active"))?;
    let containers_bytes =
        if stopped > 0 { size_bytes(&first_word(df.get("Containers").and_then(|row| row.get("Reclaimable")))?) } else { 0 };
    let items = vec![
        CleanItem { id: "build_cache".into(), count: cache_count.max(0), bytes: size_bytes(&first_word(cache_row.get("Reclaimable"))?) },
        CleanItem { id: "dangling_images".into(), count: dangling.len() as i64, bytes: dangling.iter().map(size_of).sum() },
        CleanItem { id: "unused_images".into(), count: unused.len() as i64, bytes: unused.values().map(size_of).sum() },
        CleanItem { id: "stopped_containers".into(), count: stopped, bytes: containers_bytes },
    ];
    let total_bytes = items.iter().map(|i| i.bytes).sum();
    Ok(DiskPreview { items, total_bytes })
}

static RECLAIMED: LazyLock<Option<regex::Regex>> = LazyLock::new(|| regex::Regex::new(r"Total(?: reclaimed space)?:\s*(\S+)").ok());

/// Python `disk_clean(items)`'s checks: a non-empty list of known ids (duplicates dropped, order kept), else 400
/// `Choose what to clean`.
pub fn clean_choice(items: Option<&Value>) -> ApiResult<Vec<String>> {
    let bad = || ApiError::bad("Choose what to clean");
    let Some(Value::Array(list)) = items else { return Err(bad()) };
    let mut out: Vec<String> = Vec::new();
    for item in list {
        let Value::String(s) = item else { return Err(bad()) };
        if !out.contains(s) {
            out.push(s.clone());
        }
    }
    if out.is_empty() || out.iter().any(|i| !CLEAN_ITEMS.contains(&i.as_str())) {
        return Err(bad());
    }
    Ok(out)
}

/// Python `disk_clean(items)`: one cleanup at a time (400 `Busy, try again`), prunes what was chosen, drops the
/// `dockerdf` and `disk_preview` caches and publishes `cleanup_done`. Returns the bytes Docker says it freed.
pub async fn disk_clean(state: &AppState, items: &[String]) -> ApiResult<i64> {
    let ops = state.module::<OpsState>();
    let Ok(guard) = ops.clean_lock.try_lock() else { return Err(ApiError::bad("Busy, try again")) };
    let has = |id: &str| items.iter().any(|i| i == id);
    let mut commands: Vec<&[&str]> = Vec::new();
    if has("stopped_containers") {
        commands.push(&["docker", "container", "prune", "-f"]);
    }
    if has("unused_images") {
        commands.push(&["docker", "image", "prune", "-f", "-a"]);
    } else if has("dangling_images") {
        commands.push(&["docker", "image", "prune", "-f"]);
    }
    if has("build_cache") {
        commands.push(&["docker", "builder", "prune", "-f", "-a"]);
    }
    let mut freed = 0i64;
    for cmd in commands {
        let out = state.runner.run_text(cmd, 900).await;
        if let Some(m) = RECLAIMED.as_ref().and_then(|re| re.captures(&out)).and_then(|c| c.get(1)) {
            freed = freed.saturating_add(size_bytes(m.as_str()));
        }
    }
    drop(guard);
    state.cache.pop("dockerdf");
    state.cache.pop("disk_preview");
    let human = helm_core::util::human(freed as f64, false);
    let human_fr = helm_core::util::human(freed as f64, true);
    state.publish(
        "system",
        ev(
            "cleanup_done",
            "Cleanup done",
            &format!("Freed {human}"),
            "Nettoyage terminé",
            &format!("{human_fr} libérés"),
            json!({"freedBytes": freed}),
        ),
        false,
    );
    Ok(freed)
}
