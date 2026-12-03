//! Traefik's JSON access log, read newest first (Python `access_log`, `access_lines`, `header`, `real_ip`).
//! Used by web (probes, traffic, threats), shield (live attackers) and access (logins).

use crate::state::AppState;
use regex::bytes::Regex;
use serde_json::{Map, Value};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

/// Python `STARTUTC`.
static STARTUTC: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r#""StartUTC":\s*"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)"#).ok());

/// Default `scan_cap` of `access_lines` (512 MiB).
pub const DEFAULT_SCAN_CAP: u64 = 512 << 20;
/// A run of this many lines older than the window ends the scan.
pub const OLD_RUN: usize = 1000;
const STEP: u64 = 1 << 20;

/// Python `access_log()`: the most recently modified existing candidate, else the last candidate.
pub fn access_log(candidates: &[PathBuf]) -> Option<PathBuf> {
    let newest = candidates.iter().filter_map(|p| std::fs::metadata(p).and_then(|m| m.modified()).ok().map(|t| (t, p))).fold(
        None::<(std::time::SystemTime, &PathBuf)>,
        |best, (t, p)| match best {
            Some((bt, _)) if bt >= t => best,
            _ => Some((t, p)),
        },
    );
    newest.map(|(_, p)| p.clone()).or_else(|| candidates.last().cloned())
}

/// `time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t))`.
pub fn utc_stamp(t: f64) -> String {
    let secs = t.floor() as i64;
    match time::OffsetDateTime::from_unix_timestamp(secs) {
        Ok(d) => format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}", d.year(), u8::from(d.month()), d.day(), d.hour(), d.minute(), d.second()),
        Err(_) => "0000-00-00T00:00:00".to_owned(),
    }
}

/// Python `access_lines(seconds, scan_cap)`: `(StartUTC, line)` pairs, newest first, while they are inside the window.
/// Lines without `StartUTC` are skipped; a line older than the window is skipped, and 1000 old lines in a row end
/// the scan (long requests are logged late with an old start). At most `scan_cap` bytes are read. Blocking: run it
/// in `spawn_blocking`.
pub struct AccessLines {
    file: Option<File>,
    pos: u64,
    buf: Vec<u8>,
    scanned: u64,
    scan_cap: u64,
    old: usize,
    cutoff: Vec<u8>,
    pending: Vec<Vec<u8>>,
    done: bool,
}

impl AccessLines {
    /// Reads `path`, keeping lines that started at or after `now - seconds`.
    pub fn open(path: &Path, now: f64, seconds: f64, scan_cap: u64) -> Self {
        let mut file = File::open(path).ok();
        let pos = file.as_mut().and_then(|f| f.seek(SeekFrom::End(0)).ok()).unwrap_or(0);
        Self {
            file,
            pos,
            buf: Vec::new(),
            scanned: 0,
            scan_cap,
            old: 0,
            cutoff: utc_stamp(now - seconds).into_bytes(),
            pending: Vec::new(),
            done: false,
        }
    }

    fn refill(&mut self) -> bool {
        let Some(f) = self.file.as_mut() else { return false };
        if self.pos == 0 || self.scanned >= self.scan_cap {
            return false;
        }
        let step = STEP.min(self.pos);
        self.pos -= step;
        self.scanned += step;
        let mut chunk = vec![0u8; step as usize];
        if f.seek(SeekFrom::Start(self.pos)).is_err() || f.read_exact(&mut chunk).is_err() {
            return false;
        }
        chunk.extend_from_slice(&self.buf);
        let mut lines: Vec<Vec<u8>> = chunk.split(|b| *b == b'\n').map(<[u8]>::to_vec).collect();
        if self.pos > 0 {
            // The first piece may be the end of a line that starts in the previous chunk.
            self.buf = if lines.is_empty() { Vec::new() } else { lines.remove(0) };
        } else {
            self.buf = Vec::new();
        }
        // `pending` is popped from the end: keep file order so the last line comes out first.
        self.pending = lines;
        true
    }
}

impl Iterator for AccessLines {
    type Item = (String, Vec<u8>);

    fn next(&mut self) -> Option<Self::Item> {
        let re = STARTUTC.as_ref()?;
        loop {
            if self.done {
                return None;
            }
            let Some(line) = self.pending.pop() else {
                if !self.refill() {
                    self.done = true;
                }
                continue;
            };
            let Some(stamp) = re.captures(&line).and_then(|c| c.get(1)).map(|m| m.as_bytes().to_vec()) else { continue };
            if stamp < self.cutoff {
                self.old += 1;
                if self.old >= OLD_RUN {
                    self.done = true;
                    return None;
                }
                continue;
            }
            self.old = 0;
            return Some((String::from_utf8_lossy(&stamp).into_owned(), line));
        }
    }
}

/// [`AccessLines`] on the agent's current access log.
pub fn access_lines(state: &AppState, seconds: f64, scan_cap: u64) -> AccessLines {
    let path = access_log(&state.config.paths.access_logs).unwrap_or_default();
    AccessLines::open(&path, state.now(), seconds, scan_cap)
}

/// Python `header(entry, name)`: the `request_<name>` field, case-insensitive, as text ("" when absent).
pub fn header(entry: &Map<String, Value>, name: &str) -> String {
    let wanted = format!("request_{name}").to_lowercase();
    entry
        .iter()
        .find(|(k, _)| k.to_lowercase() == wanted)
        .map(|(_, v)| match v {
            Value::String(s) => s.clone(),
            other => crate::pyjson::to_string(other).unwrap_or_default(),
        })
        .unwrap_or_default()
}

/// Python `real_ip(entry)`: `Cf-Connecting-Ip` when the client was a Cloudflare edge, else `ClientHost`.
pub fn real_ip(state: &AppState, entry: &Map<String, Value>) -> String {
    let ip = match entry.get("ClientHost") {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Null) | None => String::new(),
        Some(other) => other.to_string(),
    };
    let forwarded = header(entry, "Cf-Connecting-Ip");
    if !forwarded.is_empty() && crate::net::in_networks(&ip, &crate::app::cloudflare(state)) { forwarded } else { ip }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn entry(now: f64, ago: f64, path: &str, pad: usize) -> String {
        format!("{{\"StartUTC\": \"{}Z\", \"RequestPath\": \"{path}\", \"ua\": \"{}\"}}\n", utc_stamp(now - ago), "x".repeat(pad))
    }

    fn paths(it: AccessLines) -> Vec<String> {
        it.map(|(_, l)| serde_json::from_slice::<Value>(&l).unwrap()["RequestPath"].as_str().unwrap().to_owned()).collect()
    }

    #[test]
    fn newest_first_and_stops_at_the_cutoff() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("access.log");
        let now = 1_800_000_000.0;
        let mut f = File::create(&p).unwrap();
        for (ago, path) in [(7200.0, "/old"), (1800.0, "/a")] {
            f.write_all(entry(now, ago, path, 0).as_bytes()).unwrap();
        }
        f.write_all(b"time=\"2026-12-02T10:00:00Z\" level=info msg=\"Configuration loaded\"\n").unwrap();
        for (ago, path) in [(60.0, "/b"), (1.0, "/c")] {
            f.write_all(entry(now, ago, path, 0).as_bytes()).unwrap();
        }
        drop(f);
        assert_eq!(paths(AccessLines::open(&p, now, 3600.0, DEFAULT_SCAN_CAP)), ["/c", "/b", "/a"]);
        assert_eq!(paths(AccessLines::open(&dir.path().join("missing"), now, 3600.0, DEFAULT_SCAN_CAP)), Vec::<String>::new());
    }

    #[test]
    fn lines_across_read_chunks_stay_whole() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("access.log");
        let now = 1_800_000_000.0;
        let mut text = String::new();
        for i in 0..5000 {
            text.push_str(&entry(now, 0.0, &format!("/item/{i}"), 200));
        }
        std::fs::write(&p, &text).unwrap();
        assert!(text.len() > 1 << 20);
        let got = paths(AccessLines::open(&p, now, 3600.0, DEFAULT_SCAN_CAP));
        let want: Vec<String> = (0..5000).rev().map(|i| format!("/item/{i}")).collect();
        assert_eq!(got, want);
        let capped = paths(AccessLines::open(&p, now, 3600.0, 1 << 20));
        assert!(!capped.is_empty() && capped.len() < 5000);
        assert_eq!(capped[0], "/item/4999");
    }

    #[test]
    fn a_long_run_of_old_lines_ends_the_scan() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("access.log");
        let now = 1_800_000_000.0;
        let mut text = entry(now, 5.0, "/before-the-gap", 0);
        for _ in 0..1000 {
            text.push_str(&entry(now, 7200.0, "/old", 0));
        }
        text.push_str(&entry(now, 5.0, "/new", 0));
        std::fs::write(&p, text).unwrap();
        assert_eq!(paths(AccessLines::open(&p, now, 3600.0, DEFAULT_SCAN_CAP)), ["/new"]);
    }

    #[test]
    fn newest_existing_candidate() {
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = (dir.path().join("a.log"), dir.path().join("b.log"));
        assert_eq!(access_log(&[a.clone(), b.clone()]), Some(b.clone()));
        std::fs::write(&a, "x").unwrap();
        assert_eq!(access_log(&[a.clone(), b.clone()]), Some(a.clone()));
    }

    #[test]
    fn headers_are_case_insensitive() {
        let e: Map<String, Value> = serde_json::from_str(r#"{"request_Cf-Ipcountry": "FR", "ClientHost": "1.2.3.4"}"#).unwrap();
        assert_eq!(header(&e, "Cf-IpCountry"), "FR");
        assert_eq!(header(&e, "X"), "");
    }
}
