//! CrowdSec through `cscli` (Python `cscli_cmd`, `cscli_json`, `crowdsec_decisions`, `crowdsec_state`).

use crate::util::{no_get, py_int, py_str, py_type};
use crate::{ShieldState, dto};
use helm_core::prelude::*;
use helm_core::runner::{Cmd, RunnerExt};
use std::time::Duration;

/// Python `cscli_cmd()`: `["cscli"]` when installed on the host, else `docker exec <id> cscli` when a container named
/// exactly `crowdsec` runs, else None. Remembers the answer for [`cscli_cmd`].
pub async fn cscli_resolve(s: &AppState) -> Option<Vec<String>> {
    let found = if s.config.paths.cscli_bins.iter().any(|p| p.exists()) {
        Some(vec!["cscli".to_owned()])
    } else {
        let out = s.runner.run_text(&["docker", "ps", "-q", "--filter", "name=^crowdsec$"], 20).await;
        out.split_whitespace().next().map(|id| vec!["docker".to_owned(), "exec".to_owned(), id.to_owned(), "cscli".to_owned()])
    };
    let shield = s.module::<ShieldState>();
    if let Ok(mut slot) = shield.cscli.write() {
        slot.clone_from(&found);
    }
    found
}

/// Synchronous view of [`cscli_resolve`] for callers that cannot run a command: the host binary, else the Docker
/// argv found by the last [`cscli_resolve`] (the warmer resolves it every 8 s, the ban watcher every 15 s).
pub fn cscli_cmd(s: &AppState) -> Option<Vec<String>> {
    if s.config.paths.cscli_bins.iter().any(|p| p.exists()) {
        return Some(vec!["cscli".to_owned()]);
    }
    s.module::<ShieldState>().cscli.read().ok().and_then(|slot| slot.clone())
}

/// Python `json.loads(text)` error as a 400.
fn json_error(e: &serde_json::Error) -> ApiError {
    ApiError::bad(format!("Expecting value: line {} column {}", e.line(), e.column()))
}

/// Python `cscli_json(*args)`: `cscli <args> -o json` (30 s), parsed; empty output is null. 400 when CrowdSec is
/// missing, the command fails or the output is not JSON.
pub async fn cscli_json(s: &AppState, args: &[&str]) -> ApiResult<Value> {
    let Some(mut argv) = cscli_resolve(s).await else {
        return Err(ApiError::bad("'NoneType' object is not iterable"));
    };
    argv.extend(args.iter().map(|a| (*a).to_owned()));
    argv.extend(["-o".to_owned(), "json".to_owned()]);
    let out = s.runner.must_cmd(Cmd::new(argv, Duration::from_secs(30))).await?;
    let text = if out.is_empty() { "null" } else { out.as_str() };
    serde_json::from_str(text).map_err(|e| json_error(&e))
}

/// Python `for x in value` over a JSON value: list items, dict keys, string characters; anything else is a
/// `TypeError`.
pub fn py_iter(v: &Value) -> ApiResult<Vec<Value>> {
    match v {
        Value::Array(items) => Ok(items.clone()),
        Value::Object(m) => Ok(m.keys().map(|k| Value::String(k.clone())).collect()),
        Value::String(text) => Ok(text.chars().map(|c| Value::String(c.to_string())).collect()),
        other => Err(ApiError::bad(format!("'{}' object is not iterable", py_type(other)))),
    }
}

/// Python `value or default`.
fn or_else(v: Value, default: Value) -> Value {
    if helm_core::py::truthy(&v) { v } else { default }
}

/// Python `d.get(key, default)` with the `AttributeError` of a non-dict.
fn get(d: &Value, key: &str, default: Value) -> ApiResult<Value> {
    match d {
        Value::Object(m) => Ok(m.get(key).cloned().unwrap_or(default)),
        other => Err(no_get(other)),
    }
}

/// Python `crowdsec_decisions(ip)`: `{id, ip, type, origin, reason, duration, country}` per decision, at most 300.
pub async fn crowdsec_decisions(s: &AppState, ip: Option<&str>) -> ApiResult<Vec<Value>> {
    let mut args = vec!["decisions", "list"];
    if let Some(ip) = ip.filter(|i| !i.is_empty()) {
        args.extend(["--ip", ip]);
    }
    let alerts = or_else(cscli_json(s, &args).await?, json!([]));
    let mut out = Vec::new();
    for a in py_iter(&alerts)? {
        let decisions = or_else(get(&a, "decisions", Value::Null)?, json!([]));
        for d in py_iter(&decisions)? {
            let source = or_else(get(&a, "source", Value::Null)?, json!({}));
            out.push(json!({
                "id": get(&d, "id", Value::Null)?,
                "ip": get(&d, "value", json!(""))?,
                "type": get(&d, "type", json!(""))?,
                "origin": get(&d, "origin", json!(""))?,
                "reason": get(&d, "scenario", json!(""))?,
                "duration": get(&d, "duration", json!(""))?,
                "country": get(&source, "cn", json!(""))?,
            }));
        }
    }
    out.truncate(300);
    Ok(out)
}

/// Python `cscli_json("alerts", "list", "--since", since, "-l", limit) or []`, iterated.
pub async fn crowdsec_alerts(s: &AppState, since: &str, limit: u32) -> ApiResult<Vec<Value>> {
    let limit = limit.to_string();
    let alerts = or_else(cscli_json(s, &["alerts", "list", "--since", since, "-l", &limit]).await?, json!([]));
    py_iter(&alerts)
}

fn text(v: Value) -> String {
    match v {
        Value::String(s) => s,
        other => py_str(&other),
    }
}

async fn bouncers(s: &AppState) -> ApiResult<Vec<dto::Bouncer>> {
    let rows = or_else(cscli_json(s, &["bouncers", "list"]).await?, json!([]));
    let mut out = Vec::new();
    for b in py_iter(&rows)? {
        out.push(dto::Bouncer {
            name: text(get(&b, "name", json!(""))?),
            kind: text(get(&b, "type", json!(""))?),
            last_pull: text(get(&b, "last_pull", json!(""))?),
            revoked: helm_core::py::truthy(&get(&b, "revoked", Value::Null)?),
        });
    }
    Ok(out)
}

async fn sources(s: &AppState) -> ApiResult<Vec<dto::AcquisitionSource>> {
    let metrics = or_else(cscli_json(s, &["metrics", "show", "acquisition"]).await?, json!({}));
    let acquisition = or_else(get(&metrics, "acquisition", Value::Null)?, json!({}));
    let Value::Object(map) = acquisition else {
        return Err(ApiError::bad(format!("'{}' object has no attribute 'items'", py_type(&acquisition))));
    };
    let mut out = Vec::new();
    for (k, v) in map {
        if !v.is_object() {
            continue;
        }
        let num = |key: &str| py_int(v.get(key).unwrap_or(&json!(0))).map_err(ApiError::bad);
        out.push(dto::AcquisitionSource { source: k, read: num("reads")?, parsed: num("parsed")?, unparsed: num("unparsed")? });
    }
    Ok(out)
}

fn record<T>(r: ApiResult<Vec<T>>, key: &str, errors: &mut Vec<String>) -> ApiResult<Vec<T>> {
    match r {
        Ok(v) => Ok(v),
        Err(ApiError::BadRequest(m)) => {
            errors.push(helm_core::py::truncate_chars(&format!("{key}: {m}"), 200));
            Ok(Vec::new())
        }
        Err(e) => Err(e),
    }
}

/// Python `crowdsec_state()`: `{installed: false}` without CrowdSec, else decisions, bouncers and acquisition
/// sources, each empty with an `errors` line when it could not be read.
pub async fn crowdsec_state(s: &AppState) -> ApiResult<dto::CrowdsecState> {
    if cscli_resolve(s).await.is_none() {
        return Ok(dto::CrowdsecState { installed: false, errors: None, decisions: None, bouncers: None, sources: None, error: None });
    }
    let mut errors = Vec::new();
    let decisions = record(crowdsec_decisions(s, None).await, "decisions", &mut errors)?;
    let bouncers = record(bouncers(s).await, "bouncers", &mut errors)?;
    let sources = record(sources(s).await, "sources", &mut errors)?;
    Ok(dto::CrowdsecState {
        installed: true,
        errors: Some(errors),
        decisions: Some(decisions),
        bouncers: Some(bouncers),
        sources: Some(sources),
        error: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn python_iteration() {
        assert_eq!(py_iter(&json!([1])).ok(), Some(vec![json!(1)]));
        assert_eq!(py_iter(&json!({"a": 1})).ok(), Some(vec![json!("a")]));
        assert_eq!(py_iter(&json!("ab")).ok(), Some(vec![json!("a"), json!("b")]));
        assert_eq!(py_iter(&json!(3)).err().map(|e| e.to_string()), Some("'int' object is not iterable".to_owned()));
        assert_eq!(or_else(json!(0), json!([])), json!([]));
        assert_eq!(get(&json!([]), "x", Value::Null).err().map(|e| e.to_string()), Some("'list' object has no attribute 'get'".into()));
        assert_eq!(text(json!(null)), "None");
        let e = serde_json::from_str::<Value>("x").err();
        assert!(e.is_some_and(|e| json_error(&e).to_string().starts_with("Expecting value")));
    }
}
