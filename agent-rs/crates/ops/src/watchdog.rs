//! Config watchdog: snapshots of Docker's and Traefik's config files (`config_versions`), change events, Docker
//! restarts, the change list and line diffs. Python: `config_pass`, `diff_counts`, `watchdog_list`, `watchdog_diff`.
//!
//! Paths are stored and shown as host paths (`/etc/docker/daemon.json`); files are read under `HELM_ROOT`.

use crate::difflib::{SequenceMatcher, Tag, diff_counts, format_range_unified};
use crate::dto::{ConfigChange, DiffLine, WatchedFile};
use crate::py;
use crate::state::OpsState;
use helm_core::prelude::*;
use helm_core::runner::RunnerExt;
use rusqlite::OptionalExtension;
use sha2::{Digest, Sha256};
use std::sync::LazyLock;

/// Python `CONFIG_FIXED`.
pub const CONFIG_FIXED: [&str; 2] = ["/etc/docker/daemon.json", "/etc/dokploy/traefik/traefik.yml"];
/// Python `TRAEFIK_DYNAMIC`.
pub const TRAEFIK_DYNAMIC: &str = "/etc/dokploy/traefik/dynamic";
/// Python `f.read(262144)`: characters kept per snapshot.
pub const MAX_CHARS: usize = 262_144;
/// Versions kept per file.
pub const KEEP: i64 = 50;
/// Lines of a diff at most.
pub const MAX_DIFF_LINES: usize = 500;

/// Python `open(path, errors="replace").read(262144)`: UTF-8 with replacement, universal newlines (`\r\n` and `\r`
/// become `\n`), the first 262144 characters.
pub fn read_text(path: &std::path::Path) -> std::io::Result<String> {
    use std::io::Read;
    let mut raw = Vec::new();
    // At most 4 bytes per character, plus a pending "\r\n".
    std::fs::File::open(path)?.take((MAX_CHARS as u64) * 4 + 4).read_to_end(&mut raw)?;
    let text = String::from_utf8_lossy(&raw);
    let mut out = String::with_capacity(text.len().min(MAX_CHARS * 4));
    let mut count = 0usize;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if count == MAX_CHARS {
            break;
        }
        if c == '\r' {
            if chars.peek() == Some(&'\n') {
                chars.next();
            }
            out.push('\n');
        } else {
            out.push(c);
        }
        count += 1;
    }
    Ok(out)
}

/// The watched files: the two fixed ones, then every `*.yml` of Traefik's dynamic folder, sorted.
fn watched_paths(state: &AppState) -> Vec<String> {
    let mut paths: Vec<String> = CONFIG_FIXED.iter().map(|p| (*p).to_owned()).collect();
    let dir = state.config.host(TRAEFIK_DYNAMIC);
    let mut dynamic: Vec<String> = std::fs::read_dir(&dir)
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .filter_map(|e| e.file_name().into_string().ok())
                .filter(|n| n.ends_with(".yml"))
                .map(|n| format!("{TRAEFIK_DYNAMIC}/{n}"))
                .collect()
        })
        .unwrap_or_default();
    dynamic.sort();
    paths.extend(dynamic);
    paths
}

/// Python `config_pass()`: records a new version of every watched file that changed (50 kept per file) and
/// publishes `config_changed` (not for the first version), then `docker_restarted` when Docker's start time moved
/// (`daemonConfigChanged` when daemon.json was edited in the 10 minutes before).
pub async fn config_pass(state: AppState) -> ApiResult<()> {
    let now = state.unix();
    for path in watched_paths(&state) {
        let Ok(content) = read_text(&state.config.host(&path)) else { continue };
        let sha = hex::encode(Sha256::digest(content.as_bytes()));
        let (p, c, s) = (path.clone(), content.clone(), sha.clone());
        let last: Option<(String, String)> = state
            .db
            .call(move |con| {
                let last: Option<(String, String)> = con
                    .query_row("SELECT sha256, content FROM config_versions WHERE path=? ORDER BY rowid DESC LIMIT 1", [&p], |r| {
                        Ok((r.get::<_, Option<String>>(0)?.unwrap_or_default(), r.get::<_, Option<String>>(1)?.unwrap_or_default()))
                    })
                    .optional()?;
                if last.as_ref().is_some_and(|(sha, _)| *sha == s) {
                    return Ok(Some(None));
                }
                con.execute("INSERT INTO config_versions VALUES(?,?,?,?)", rusqlite::params![p, now, s, c])?;
                con.execute(
                    "DELETE FROM config_versions WHERE path=?1 AND rowid NOT IN (SELECT rowid FROM config_versions WHERE path=?1 ORDER BY rowid DESC LIMIT ?2)",
                    rusqlite::params![p, KEEP],
                )?;
                Ok(Some(last))
            })
            .await?
            .flatten();
        let Some((_, old)) = last else { continue };
        let old_lines = py::splitlines(&old);
        let new_lines = py::splitlines(&content);
        let (added, removed) = diff_counts(&old_lines, &new_lines);
        let base = py::basename(&path);
        let critical = CONFIG_FIXED.contains(&path.as_str());
        state.publish(
            "system",
            ev(
                "config_changed",
                &format!("{base} changed"),
                &format!("+{added} \u{2212}{removed} lines"),
                &format!("{base} modifié"),
                &format!("+{added} \u{2212}{removed} lignes"),
                json!({"path": path, "critical": critical}),
            ),
            false,
        );
    }
    let started = state.runner.run_text(&["systemctl", "show", "docker", "-p", "ActiveEnterTimestamp", "--value"], 20).await;
    let started = py::strip(&started).to_owned();
    let ops = state.module::<OpsState>();
    let previous = {
        let mut slot = py::lock(&ops.docker_started);
        let previous = slot.clone();
        if !started.is_empty() {
            *slot = Some(started.clone());
        }
        previous
    };
    if let Some(previous) = previous.filter(|p| !p.is_empty())
        && !started.is_empty()
        && started != previous
    {
        let daemon = CONFIG_FIXED[0];
        let edited = state
            .db
            .call(move |con| {
                con.query_row(
                    "SELECT 1 FROM config_versions WHERE path=?1 AND at>?2 AND rowid > (SELECT min(rowid) FROM config_versions WHERE path=?1)",
                    rusqlite::params![daemon, now - 600],
                    |_| Ok(()),
                )
                .optional()
                .map(|r| r.is_some())
            })
            .await?;
        let (message, message_fr) = if edited {
            ("daemon.json was changed in the 10 minutes before", "daemon.json a été modifié dans les 10 minutes précédentes")
        } else {
            ("Its settings did not change", "Ses réglages n\u{2019}ont pas changé")
        };
        state.publish(
            "system",
            ev("docker_restarted", "Docker restarted", message, "Docker a redémarré", message_fr, json!({"daemonConfigChanged": edited})),
            false,
        );
    }
    Ok(())
}

/// One stored version: `at`, `sha256`, `content`.
type Version = (Value, String, String);

/// Python `watchdog_list()`: every watched path (sorted) with up to 20 changes, newest first.
pub async fn watchdog_list(state: &AppState) -> ApiResult<Vec<WatchedFile>> {
    let rows: Vec<(String, Vec<Version>)> = state
        .db
        .call(|con| {
            let mut paths = con.prepare("SELECT DISTINCT path FROM config_versions ORDER BY path")?;
            let paths: Vec<Option<String>> = paths.query_map([], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
            let mut versions = con.prepare("SELECT at, sha256, content FROM config_versions WHERE path=? ORDER BY rowid DESC LIMIT 21")?;
            let mut out = Vec::new();
            for path in paths.into_iter().flatten() {
                let mut rows: Vec<Version> = versions
                    .query_map([&path], |r| {
                        Ok((
                            helm_core::db::value_to_json(r.get_ref(0)?),
                            r.get::<_, Option<String>>(1)?.unwrap_or_default(),
                            r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                        ))
                    })?
                    .collect::<rusqlite::Result<_>>()?;
                rows.reverse();
                out.push((path, rows));
            }
            Ok(out)
        })
        .await?;
    Ok(tokio::task::spawn_blocking(move || {
        rows.into_iter()
            .map(|(path, versions)| {
                let mut changes = Vec::new();
                let mut prev: Option<(String, Vec<&str>)> = None;
                for (at, sha, content) in &versions {
                    let lines = py::splitlines(content);
                    let short = helm_core::py::truncate_chars(sha, 12);
                    if let Some((prev_sha, prev_lines)) = &prev {
                        let (added, removed) = diff_counts(prev_lines, &lines);
                        changes.push(ConfigChange { at: at.clone(), sha: short.clone(), prev_sha: prev_sha.clone(), added, removed });
                    }
                    prev = Some((short, lines));
                }
                changes.reverse();
                WatchedFile { path, changes }
            })
            .collect()
    })
    .await?)
}

static VERSION: LazyLock<Option<regex::Regex>> = LazyLock::new(|| regex::Regex::new(r"^[0-9a-f]{6,64}$").ok());

/// Python `watchdog_diff(path, a, b)`: the unified diff (3 lines of context) between two stored versions, at most
/// 500 lines, with line numbers. 400 `Bad version` (not 6..64 lowercase hex), `Unknown version`.
pub async fn watchdog_diff(state: &AppState, path: &str, a: &str, b: &str) -> ApiResult<Vec<DiffLine>> {
    let path = path.to_owned();
    let (a, b) = (a.to_owned(), b.to_owned());
    let (old, new) = state
        .db
        .call(move |con| {
            let version = |sha: &str| -> rusqlite::Result<Result<String, &'static str>> {
                if !VERSION.as_ref().is_some_and(|re| re.is_match(sha)) {
                    return Ok(Err("Bad version"));
                }
                let row: Option<Option<String>> = con
                    .query_row(
                        "SELECT content FROM config_versions WHERE path=? AND substr(sha256,1,?)=? ORDER BY rowid DESC LIMIT 1",
                        rusqlite::params![path, sha.len() as i64, sha],
                        |r| r.get(0),
                    )
                    .optional()?;
                Ok(row.map(Option::unwrap_or_default).ok_or("Unknown version"))
            };
            let old = version(&a)?;
            let new = match &old {
                Ok(_) => version(&b)?,
                Err(_) => Ok(String::new()),
            };
            Ok((old, new))
        })
        .await?;
    let old = old.map_err(ApiError::bad)?;
    let new = new.map_err(ApiError::bad)?;
    Ok(tokio::task::spawn_blocking(move || unified_lines(&py::splitlines(&old), &py::splitlines(&new))).await?)
}

/// The lines of Python's `difflib.unified_diff(old, new, lineterm="", n=3)` after the two file headers, numbered
/// like Python's `watchdog_diff` does.
pub fn unified_lines(old: &[&str], new: &[&str]) -> Vec<DiffLine> {
    let mut out = Vec::new();
    for group in SequenceMatcher::new(old, new, true).grouped_opcodes(3) {
        let (Some(first), Some(last)) = (group.first(), group.last()) else { continue };
        if out.len() >= MAX_DIFF_LINES {
            break;
        }
        let (r1, mut o) = format_range_unified(first.i1, last.i2);
        let (r2, mut n) = format_range_unified(first.j1, last.j2);
        out.push(DiffLine { kind: "hunk".into(), text: format!("@@ -{r1} +{r2} @@"), old_line: None, new_line: None });
        for op in group {
            let olds = old.get(op.i1..op.i2).unwrap_or(&[]);
            let news = new.get(op.j1..op.j2).unwrap_or(&[]);
            let mut lines: Vec<(char, &str)> = Vec::new();
            if op.tag == Tag::Equal {
                lines.extend(olds.iter().map(|l| (' ', *l)));
            } else {
                if matches!(op.tag, Tag::Replace | Tag::Delete) {
                    lines.extend(olds.iter().map(|l| ('-', *l)));
                }
                if matches!(op.tag, Tag::Replace | Tag::Insert) {
                    lines.extend(news.iter().map(|l| ('+', *l)));
                }
            }
            for (sign, text) in lines {
                if out.len() >= MAX_DIFF_LINES {
                    return out;
                }
                let (kind, old_line, new_line) = match sign {
                    '+' => {
                        n += 1;
                        ("add", None, Some(n - 1))
                    }
                    '-' => {
                        o += 1;
                        ("del", Some(o - 1), None)
                    }
                    _ => {
                        o += 1;
                        n += 1;
                        ("ctx", Some(o - 1), Some(n - 1))
                    }
                };
                out.push(DiffLine {
                    kind: kind.into(),
                    text: text.to_owned(),
                    old_line: old_line.map(|x| x as i64),
                    new_line: new_line.map(|x| x as i64),
                });
            }
        }
    }
    out
}
