//! Small formatting and parsing helpers shared by modules (Python `human`, `percentile`, `task_name`, `line_at`,
//! `iso_time`, `percent`, `size_bytes`, `inspect_all`).

use crate::error::{ApiError, ApiResult};
use crate::runner::RunnerExt;
use crate::state::AppState;
use serde_json::Value;
use std::sync::LazyLock;

/// Python `human(n, french)`: `1.5\u{202f}MB` / `1,5\u{202f}Mo` (powers of 1000).
pub fn human(n: f64, french: bool) -> String {
    let units: [&str; 5] = if french { ["o", "Ko", "Mo", "Go", "To"] } else { ["B", "KB", "MB", "GB", "TB"] };
    let (mut n, mut i) = (n, 0usize);
    while round1(n) >= 1000.0 && i < 4 {
        n /= 1000.0;
        i += 1;
    }
    let text = if i > 0 { format!("{n:.1}") } else { format!("{}", n.trunc() as i64) };
    let text = if french { text.replace('.', ",") } else { text };
    format!("{text}\u{202f}{}", units[i])
}

fn round1(n: f64) -> f64 {
    (n * 10.0).round() / 10.0
}

/// Python `percentile(values, p)` (nearest rank; 0 for no values).
pub fn percentile(values: &[f64], p: f64) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    let mut ordered = values.to_vec();
    ordered.sort_by(f64::total_cmp);
    let rank = (p / 100.0 * ordered.len() as f64).ceil() as i64 - 1;
    ordered[rank.clamp(0, ordered.len() as i64 - 1) as usize]
}

static TASK_SUFFIX: LazyLock<Option<regex::Regex>> = LazyLock::new(|| regex::Regex::new(r"\.\d+\.[a-z0-9]{25}$").ok());

/// Python `task_name(name)`: a swarm task container name without its `.<slot>.<task id>` suffix.
pub fn task_name(name: &str) -> String {
    match TASK_SUFFIX.as_ref() {
        Some(re) => re.replace(name, "").into_owned(),
        None => name.to_owned(),
    }
}

/// Python `line_at(text, match)`: the whole line around the byte range `start..end`, stripped, 200 characters.
pub fn line_at(text: &str, start: usize, end: usize) -> String {
    let start = start.min(text.len());
    let end = end.min(text.len()).max(start);
    let from = text[..start].rfind('\n').map(|i| i + 1).unwrap_or(0);
    let to = text[end..].find('\n').map(|i| i + end).filter(|i| *i != 0).unwrap_or(text.len());
    crate::py::truncate_chars(text[from..to.max(from)].trim(), 200)
}

/// Python `iso_time(text)`: `datetime.fromisoformat` (with `Z`), naive times taken as UTC. None when unparsable.
pub fn iso_time(text: &str) -> Option<chrono::DateTime<chrono::FixedOffset>> {
    use chrono::{DateTime, NaiveDate, NaiveDateTime, TimeZone, Utc};
    let t = text.trim().replace('Z', "+00:00");
    if let Ok(d) = DateTime::parse_from_rfc3339(&t) {
        return Some(d);
    }
    for fmt in ["%Y-%m-%dT%H:%M:%S%.f%:z", "%Y-%m-%d %H:%M:%S%.f%:z", "%Y-%m-%dT%H:%M%:z"] {
        if let Ok(d) = DateTime::parse_from_str(&t, fmt) {
            return Some(d);
        }
    }
    for fmt in ["%Y-%m-%dT%H:%M:%S%.f", "%Y-%m-%d %H:%M:%S%.f", "%Y-%m-%dT%H:%M"] {
        if let Ok(n) = NaiveDateTime::parse_from_str(&t, fmt) {
            return Some(Utc.from_utc_datetime(&n).fixed_offset());
        }
    }
    NaiveDate::parse_from_str(&t, "%Y-%m-%d").ok().and_then(|d| d.and_hms_opt(0, 0, 0)).map(|n| Utc.from_utc_datetime(&n).fixed_offset())
}

/// Python `percent(text)`: `"12.5%"` -> 12.5, `"--"` -> 0.
pub fn percent(text: &str) -> f64 {
    text.trim().trim_end_matches('%').replace(',', ".").parse().unwrap_or(0.0)
}

static SIZE: LazyLock<Option<regex::Regex>> = LazyLock::new(|| regex::Regex::new(r"^([\d.]+)\s*([kKMGT]?)(i?)B").ok());

/// Python `size_bytes(text)`: `"1.5MiB"` -> 1572864, `"2kB"` -> 2000, anything else 0.
pub fn size_bytes(text: &str) -> i64 {
    let Some(c) = SIZE.as_ref().and_then(|re| re.captures(text.trim())) else { return 0 };
    let Ok(n) = c.get(1).map_or("", |m| m.as_str()).parse::<f64>() else { return 0 };
    let unit = c.get(2).map_or("", |m| m.as_str()).to_uppercase();
    let power = " KMGT".find(if unit.is_empty() { " " } else { unit.as_str() }).unwrap_or(0) as i32;
    let base: f64 = if c.get(3).is_some_and(|m| !m.as_str().is_empty()) { 1024.0 } else { 1000.0 };
    (n * base.powi(power)) as i64
}

/// Python `inspect_all()`: `docker inspect` of every container (`docker ps -aq`), 60 s.
pub async fn inspect_all(state: &AppState) -> ApiResult<Vec<Value>> {
    let ids = state.runner.run_text(&["docker", "ps", "-aq"], 20).await;
    let ids: Vec<&str> = ids.split_whitespace().collect();
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let mut argv = vec!["docker", "inspect"];
    argv.extend(ids);
    let text = state.runner.run_text(&argv, 60).await;
    serde_json::from_str(&text).map_err(|e| ApiError::bad(crate::extract::json_error_message(&e)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn human_like_python() {
        assert_eq!(human(999.0, false), "999\u{202f}B");
        assert_eq!(human(1500.0, false), "1.5\u{202f}KB");
        assert_eq!(human(999_960.0, false), "1.0\u{202f}MB");
        assert_eq!(human(2_500_000_000.0, true), "2,5\u{202f}Go");
    }

    #[test]
    fn small_helpers() {
        assert_eq!(percentile(&[], 95.0), 0.0);
        assert_eq!(percentile(&[5.0, 1.0, 3.0, 2.0, 4.0], 50.0), 3.0);
        assert_eq!(percentile(&[1.0, 2.0], 100.0), 2.0);
        assert_eq!(task_name("web.1.abcdefghijklmnopqrstuvwxy"), "web");
        assert_eq!(task_name("web"), "web");
        assert_eq!(percent("12,5%"), 12.5);
        assert_eq!(percent("--"), 0.0);
        assert_eq!(size_bytes("1.5MiB"), 1_572_864);
        assert_eq!(size_bytes("2kB"), 2000);
        assert_eq!(size_bytes("12B"), 12);
        assert_eq!(size_bytes("x"), 0);
        let text = "one\ntwo error here\nthree";
        let at = text.find("error").unwrap();
        assert_eq!(line_at(text, at, at + 5), "two error here");
        assert_eq!(iso_time("2026-12-02T10:00:00Z").unwrap().timestamp(), 1_796_205_600);
        assert_eq!(iso_time("2026-12-02T10:00:00").unwrap().timestamp(), 1_796_205_600);
        assert!(iso_time("nope").is_none());
    }
}
