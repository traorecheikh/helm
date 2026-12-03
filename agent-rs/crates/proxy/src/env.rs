//! Environment watchdog: versions of every service's environment file (Python `parse_env`, `mask`, `env_pass`,
//! `env_target`, `env_history`, `env_diff`).

use crate::dto::{EnvChange, EnvDiffRow};
use crate::names::{dokploy_get, projects_with_app_names};
use crate::rules::{py_str, urlencode};
use helm_core::prelude::*;
use helm_core::py::truthy;
use http::StatusCode;
use regex::Regex;
use rusqlite::OptionalExtension;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

/// Versions kept per service.
pub const KEEP_VERSIONS: i64 = 50;

/// `(kind, environment field, id field)` of the services whose environment is watched.
const WATCHED: [(&str, &str, &str); 2] = [("application", "applications", "applicationId"), ("compose", "compose", "composeId")];

static ENV_LINE: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"^\s*([^=#\s][^=]*?)\s*=(.*)$").ok());
static SERVICE_ID: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"\A[A-Za-z0-9_.-]{1,128}\z").ok());
static VERSION: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"\A[0-9a-f]{6,64}\z").ok());

fn full(re: &LazyLock<Option<Regex>>, text: &str) -> bool {
    re.as_ref().is_some_and(|r| r.is_match(text))
}

/// Python `str.splitlines()` line boundaries.
fn is_line_break(c: char) -> bool {
    matches!(c, '\n' | '\r' | '\u{0b}' | '\u{0c}' | '\u{1c}' | '\u{1d}' | '\u{1e}' | '\u{85}' | '\u{2028}' | '\u{2029}')
}

/// Python `parse_env(text)`: `KEY=value` lines (the key trimmed, the value kept as written; comments, blank lines and
/// lines without `=` skipped; the last duplicate wins).
pub fn parse_env(text: Option<&str>) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    let Some(re) = ENV_LINE.as_ref() else { return env };
    for line in text.unwrap_or("").split(is_line_break) {
        if let Some(c) = re.captures(line)
            && let (Some(k), Some(v)) = (c.get(1), c.get(2))
        {
            env.insert(k.as_str().to_owned(), v.as_str().to_owned());
        }
    }
    env
}

/// Python `mask(value)`: `••••` plus the last two characters of values of six characters or more.
pub fn mask(value: &str) -> String {
    let chars: Vec<char> = value.chars().collect();
    if chars.len() >= 6 {
        format!("••••{}", chars[chars.len() - 2..].iter().collect::<String>())
    } else {
        "••••".to_owned()
    }
}

/// Python `env_target(kind, service_id)`: 400 `Unknown service kind` / `Bad service id`.
pub fn env_target(kind: &str, service_id: &str) -> ApiResult<()> {
    if kind != "application" && kind != "compose" {
        return Err(ApiError::bad("Unknown service kind"));
    }
    if !full(&SERVICE_ID, service_id) {
        return Err(ApiError::bad("Bad service id"));
    }
    Ok(())
}

/// Python `env_pass()`: records the environment of every Dokploy application and compose service when it changed
/// since the last version (50 versions kept per service).
pub async fn env_pass(state: AppState) -> ApiResult<()> {
    let projects = projects_with_app_names(&state).await;
    if projects.status != StatusCode::OK {
        return Ok(());
    }
    let Some(Value::Array(projects)) = projects.json() else { return Ok(()) };
    let now = state.unix();
    for project in &projects {
        let Some(envs) = project.get("environments").and_then(Value::as_array) else { continue };
        for environment in envs {
            for (kind, field, key) in WATCHED {
                let Some(services) = environment.get(field).and_then(Value::as_array) else { continue };
                for svc in services {
                    // Python stopped the whole pass on a service without an id (KeyError); it is skipped here.
                    let Some(sid) = svc.get(key) else { continue };
                    let sid = py_str(sid);
                    let answer = dokploy_get(&state, &format!("{kind}.one"), &urlencode(&[(key, sid.clone())])).await;
                    if answer.status != StatusCode::OK {
                        continue;
                    }
                    let content = match answer.json().as_ref().and_then(|v| v.get("env")) {
                        Some(Value::String(s)) => s.clone(),
                        Some(v) if truthy(v) => continue,
                        _ => String::new(),
                    };
                    record_version(&state, sid, kind, now, content).await?;
                }
            }
        }
    }
    Ok(())
}

async fn record_version(state: &AppState, sid: String, kind: &'static str, now: i64, content: String) -> ApiResult<()> {
    let sha = hex::encode(Sha256::digest(content.as_bytes()));
    state
        .db
        .call(move |con| {
            let tx = con.transaction()?;
            let last: Option<String> = tx
                .query_row(
                    "SELECT sha FROM env_versions WHERE service_id=? AND kind=? ORDER BY rowid DESC LIMIT 1",
                    rusqlite::params![sid, kind],
                    |r| r.get(0),
                )
                .optional()?;
            if last.as_deref() == Some(sha.as_str()) {
                return Ok(());
            }
            tx.execute("INSERT INTO env_versions VALUES(?,?,?,?,?)", rusqlite::params![sid, kind, now, sha, content])?;
            tx.execute(
                "DELETE FROM env_versions WHERE service_id=? AND kind=? AND rowid NOT IN (SELECT rowid FROM env_versions WHERE service_id=? AND kind=? ORDER BY rowid DESC LIMIT ?)",
                rusqlite::params![sid, kind, sid, kind, KEEP_VERSIONS],
            )?;
            tx.commit()
        })
        .await
}

fn short(sha: &str) -> String {
    sha.chars().take(12).collect()
}

/// Python `env_history(kind, service_id)`: the changes between the last 51 versions, newest first.
pub async fn env_history(state: &AppState, kind: &str, service_id: &str) -> ApiResult<Vec<EnvChange>> {
    env_target(kind, service_id)?;
    let (kind, sid) = (kind.to_owned(), service_id.to_owned());
    let mut rows: Vec<(i64, String, Option<String>)> = state
        .db
        .call(move |con| {
            let mut stmt =
                con.prepare("SELECT at, sha, content FROM env_versions WHERE service_id=? AND kind=? ORDER BY rowid DESC LIMIT 51")?;
            let rows = stmt.query_map(rusqlite::params![sid, kind], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
            rows.collect()
        })
        .await?;
    rows.reverse();
    let mut out = Vec::new();
    let mut prev: Option<(String, BTreeMap<String, String>)> = None;
    for (at, sha, content) in rows {
        let env = parse_env(content.as_deref());
        if let Some((prev_sha, prev_env)) = &prev {
            let keys: BTreeSet<&String> = env.keys().chain(prev_env.keys()).collect();
            let changed = keys.into_iter().filter(|k| env.get(*k) != prev_env.get(*k)).cloned().collect();
            out.push(EnvChange { at, sha: short(&sha), prev_sha: prev_sha.clone(), changed_keys: changed });
        }
        prev = Some((short(&sha), env));
    }
    out.reverse();
    Ok(out)
}

/// Python `env_diff(kind, service_id, a, b, reveal)`: every key of two versions (6..64 hex prefixes of their
/// SHA-256), sorted, with values masked unless `reveal`.
pub async fn env_diff(state: &AppState, kind: &str, service_id: &str, a: &str, b: &str, reveal: bool) -> ApiResult<Vec<EnvDiffRow>> {
    env_target(kind, service_id)?;
    let (kind, sid, a, b) = (kind.to_owned(), service_id.to_owned(), a.to_owned(), b.to_owned());
    let found = state
        .db
        .call(move |con| {
            let version = |sha: &str| -> rusqlite::Result<Result<BTreeMap<String, String>, &'static str>> {
                if !full(&VERSION, sha) {
                    return Ok(Err("Bad version"));
                }
                let row: Option<Option<String>> = con
                    .query_row(
                        "SELECT content FROM env_versions WHERE service_id=? AND kind=? AND substr(sha,1,?)=? ORDER BY rowid DESC LIMIT 1",
                        rusqlite::params![sid, kind, sha.len() as i64, sha],
                        |r| r.get(0),
                    )
                    .optional()?;
                Ok(row.map(|c| parse_env(c.as_deref())).ok_or("Unknown version"))
            };
            let old = match version(&a)? {
                Ok(v) => v,
                Err(e) => return Ok(Err(e)),
            };
            Ok(version(&b)?.map(|new| (old, new)))
        })
        .await?;
    let (old, new) = found.map_err(ApiError::bad)?;
    let show = |v: Option<&String>| v.map(|v| if reveal { v.clone() } else { mask(v) });
    let keys: BTreeSet<&String> = old.keys().chain(new.keys()).collect();
    Ok(keys
        .into_iter()
        .map(|key| {
            let (o, n) = (old.get(key), new.get(key));
            let kind = match (o, n) {
                (None, _) => "added",
                (_, None) => "removed",
                (Some(o), Some(n)) if o != n => "changed",
                _ => "same",
            };
            EnvDiffRow { key: key.clone(), kind: kind.to_owned(), old: show(o), new: show(n) }
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_env_lines() {
        // ParseEnvTest.test_lines
        let text = "# comment=1\n\nDATABASE_URL=postgres://u:p@db/app?sslmode=disable\n  SPACED = value \nEMPTY=\n=nokey\nnot a pair\nexport A=1\nDUP=1\nDUP=2";
        let want: BTreeMap<String, String> = [
            ("DATABASE_URL", "postgres://u:p@db/app?sslmode=disable"),
            ("SPACED", " value "),
            ("EMPTY", ""),
            ("export A", "1"),
            ("DUP", "2"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect();
        assert_eq!(parse_env(Some(text)), want);
        assert!(parse_env(None).is_empty());
        assert!(parse_env(Some("")).is_empty());
        let crlf = parse_env(Some("A=1\r\nB=2\r\n"));
        assert_eq!((crlf["A"].as_str(), crlf["B"].as_str(), crlf.len()), ("1", "2", 2));
        let other = parse_env(Some("A=1\u{2028}B=2\u{0b}C=3"));
        assert_eq!(other.len(), 3, "every Python line boundary");
        assert_eq!(parse_env(Some("A=b=c"))["A"], "b=c");
    }

    #[test]
    fn mask_values() {
        // MaskTest.test_mask
        assert_eq!(mask(""), "••••");
        assert_eq!(mask("12345"), "••••");
        assert_eq!(mask("123456"), "••••56");
        assert_eq!(mask("postgres://u:secret@db/app"), "••••pp");
        assert_eq!(mask("ééééé€"), "••••é€", "characters, not bytes");
    }

    #[test]
    fn targets_are_checked() {
        for (kind, sid, message) in [
            ("postgres", "a1", "Unknown service kind"),
            ("application", "a/b", "Bad service id"),
            ("compose", "", "Bad service id"),
            ("application", &"x".repeat(129), "Bad service id"),
            ("application", "a1\n", "Bad service id"),
            ("", "", "Unknown service kind"),
        ] {
            assert_eq!(env_target(kind, sid).unwrap_err().to_string(), message, "{kind} {sid}");
        }
        assert!(env_target("compose", "Zx_9.-a").is_ok());
        assert!(env_target("application", &"x".repeat(128)).is_ok());
    }
}
