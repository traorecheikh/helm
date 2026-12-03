//! Real-visitor traffic per half hour (Python `count_real`, `traffic_pass`, the `quiet_profile` inputs and
//! `real_recent`). fail2ban's banned addresses and the perimeter blocklist come from shield (through
//! [`crate::shield_io`]).

use crate::logline::{self, Entry};
use crate::patterns::{SCANNER, matches};
use crate::probes::{ExposureNotice, ProbeCollector};
use helm_core::prelude::*;
use ipnet::IpNet;
use regex::bytes::Regex;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::os::unix::fs::MetadataExt;
use std::sync::LazyLock;

/// At most this much of the log is read by one pass (Python: the last 64 MiB when the agent fell behind).
pub const PASS_WINDOW: u64 = 64 << 20;
/// Python's `scan_cap` for `real_recent` (`access_lines` default).
const RECENT_SCAN_CAP: u64 = helm_core::accesslog::DEFAULT_SCAN_CAP;

static STARTUTC: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r#""StartUTC":\s*"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)"#).ok());

/// The start stamp of a raw line (Python `STARTUTC.search(raw).group(1)`).
pub fn start_utc(raw: &[u8]) -> Option<String> {
    let m = STARTUTC.as_ref()?.captures(raw)?.get(1)?;
    Some(String::from_utf8_lossy(m.as_bytes()).into_owned())
}

// ---------------------------------------------------------------- fail2ban and the blocklist (shield's)

/// The merged IPv4 ranges of the perimeter blocklist: Python `blocklist_ranges()` `(starts, ends)`.
pub type Ranges = (Vec<u128>, Vec<u128>);

/// Python `ip_blocked(ip, starts, ends)`.
pub fn blocked(ip: &str, ranges: &Ranges) -> bool {
    helm_shield::nft::ip_blocked(ip, &ranges.0, &ranges.1)
}

// ---------------------------------------------------------------- counting

/// Sees every parsed line of [`count_real`] (the probe collector).
pub type Observer<'a> = dyn FnMut(&str, &Entry) + 'a;

/// `(real, total)` requests of one half-hour slot.
pub type SlotCount = (i64, i64);

/// Python `count_real(lines, banned, starts, ends, observe)`: requests per (day, half-hour slot), total and "real"
/// (not a scanner path, not from an address that is banned, blocklisted or flooding 404s: 20 requests or more, half
/// of them 404). `observe` sees every parsed line first.
pub fn count_real<I>(
    lines: I,
    banned: &BTreeSet<String>,
    ranges: &Ranges,
    cloudflare: &[IpNet],
    mut observe: Option<&mut Observer<'_>>,
) -> BTreeMap<(String, i64), SlotCount>
where
    I: IntoIterator<Item = (String, Vec<u8>)>,
{
    let mut per_ip: HashMap<String, (i64, i64)> = HashMap::new();
    let mut cells: HashMap<(String, i64, String), (i64, i64)> = HashMap::new();
    for (ts, line) in lines {
        let Some(e) = logline::parse(&line) else { continue };
        if let Some(f) = observe.as_mut() {
            f(&ts, &e);
        }
        let Some(slot) = logline::half_hour_slot(&ts) else { continue };
        let ip = logline::real_ip(&e, cloudflare);
        let seen = per_ip.entry(ip.clone()).or_insert((0, 0));
        seen.0 += 1;
        seen.1 += i64::from(logline::equals(&e, "DownstreamStatus", 404.0));
        let cell = cells.entry((logline::cut(&ts, 10), slot, ip)).or_insert((0, 0));
        cell.0 += 1;
        cell.1 += i64::from(!matches(&SCANNER, &logline::text(&e, "RequestPath")));
    }
    let excluded: HashSet<&String> = per_ip
        .iter()
        .filter(|(ip, (n, n404))| (*n >= 20 && *n404 as f64 / *n as f64 >= 0.5) || banned.contains(*ip) || blocked(ip, ranges))
        .map(|(ip, _)| ip)
        .collect();
    let mut out: BTreeMap<(String, i64), SlotCount> = BTreeMap::new();
    for ((day, slot, ip), (n, clean)) in &cells {
        let total = out.entry((day.clone(), *slot)).or_insert((0, 0));
        total.1 += n;
        if !excluded.contains(ip) {
            total.0 += clean;
        }
    }
    out
}

/// Python `real_recent(minutes)`: real requests in the last minutes (the reboot planner's "visitors right now").
pub async fn real_recent(state: &AppState, minutes: i64) -> ApiResult<i64> {
    let sh = crate::shield_io::shield(state);
    let ranges = sh.blocklist_ranges(state).await;
    let banned = sh.banned_ips(state).await;
    let cf = helm_core::app::cloudflare(state);
    let s = state.clone();
    let seconds = minutes.max(0) as f64 * 60.0;
    let cells = tokio::task::spawn_blocking(move || {
        count_real(helm_core::accesslog::access_lines(&s, seconds, RECENT_SCAN_CAP), &banned, &ranges, &cf, None)
    })
    .await?;
    Ok(cells.values().map(|c| c.0).sum())
}

// ---------------------------------------------------------------- the pass

/// The whole lines appended since the last pass, from `offset` up to `end` (a line still being written stays for
/// the next pass). Counts the bytes it consumed.
struct NewLines<R> {
    reader: BufReader<std::io::Take<R>>,
    consumed: u64,
    done: bool,
}

impl<R: Read> Iterator for NewLines<R> {
    type Item = (String, Vec<u8>);

    fn next(&mut self) -> Option<Self::Item> {
        while !self.done {
            let mut raw = Vec::new();
            match self.reader.read_until(b'\n', &mut raw) {
                Ok(n) if n > 0 && raw.last() == Some(&b'\n') => {
                    self.consumed += n as u64;
                    if let Some(ts) = start_utc(&raw) {
                        return Some((ts, raw));
                    }
                }
                _ => self.done = true,
            }
        }
        None
    }
}

fn saved_position(state: &AppState) -> (Option<u64>, u64) {
    let pos: Value = helm_core::jsonfile::load_json(&state.config.paths.state, "access_pos.json", json!({}));
    let inode = pos.get("inode").and_then(Value::as_u64);
    let offset = pos.get("offset").and_then(Value::as_u64).unwrap_or(0);
    (inode, offset)
}

fn pass_blocking(
    state: &AppState,
    meta: (u64, u64),
    log: &std::path::Path,
    banned: &BTreeSet<String>,
    ranges: &Ranges,
    cf: &[IpNet],
) -> ApiResult<Vec<ExposureNotice>> {
    let (inode, size) = meta;
    let (saved_inode, saved_offset) = saved_position(state);
    let mut offset = if saved_inode == Some(inode) && saved_offset <= size { saved_offset } else { 0 };
    offset = offset.max(size.saturating_sub(PASS_WINDOW));
    let mut file = std::fs::File::open(log)?;
    file.seek(SeekFrom::Start(offset))?;
    let mut lines = NewLines { reader: BufReader::new(file.take(size.saturating_sub(offset))), consumed: offset, done: false };
    let mut collector = ProbeCollector::new(cf.to_vec());
    let geo = std::sync::Arc::clone(&state.geo);
    let cells = {
        let mut observe = |ts: &str, e: &Entry| collector.observe(&geo, ts, e);
        count_real(&mut lines, banned, ranges, cf, Some(&mut observe))
    };
    let consumed = lines.consumed;
    let now = state.now();
    let state_dir = state.config.paths.state.clone();
    let notices = state.db.with(move |con| {
        let tx = con.transaction()?;
        let notices = match collector.finish(&tx, &state_dir, now) {
            Ok(n) => n,
            Err(e) => return Ok(Err(e)),
        };
        {
            let mut stmt = tx.prepare(
                "INSERT INTO traffic_slots VALUES(?,?,?,?) ON CONFLICT(day, slot) DO UPDATE SET real=real+excluded.real, total=total+excluded.total",
            )?;
            for ((day, slot), (real, total)) in &cells {
                stmt.execute(rusqlite::params![day, slot, real, total])?;
            }
        }
        tx.execute("DELETE FROM traffic_slots WHERE day < ?", [logline::utc_day(now - 30.0 * 86400.0)])?;
        tx.commit()?;
        Ok(Ok(notices))
    })??;
    helm_core::jsonfile::save_json(&state.config.paths.state, "access_pos.json", &json!({"inode": inode, "offset": consumed}))?;
    Ok(notices)
}

/// Python `traffic_pass()` (every 600 s): reads the access-log lines appended since the last pass (from the saved
/// inode and offset; a rotated or truncated log starts over; at most the last 64 MiB), adds real and total requests
/// to `traffic_slots`, feeds the probe collector, drops rows older than 30 days, saves the new position.
pub async fn traffic_pass(state: AppState) -> ApiResult<()> {
    let Some(log) = helm_core::accesslog::access_log(&state.config.paths.access_logs) else { return Ok(()) };
    let Ok(meta) = std::fs::metadata(&log) else { return Ok(()) };
    let sh = crate::shield_io::shield(&state);
    let banned = sh.banned_ips(&state).await;
    let ranges = sh.blocklist_ranges(&state).await;
    let cf = helm_core::app::cloudflare(&state);
    let s = state.clone();
    let notices = tokio::task::spawn_blocking(move || pass_blocking(&s, (meta.ino(), meta.len()), &log, &banned, &ranges, &cf)).await??;
    crate::probes::announce(&state, notices).await
}

/// Real and total requests per half-hour slot summed over the learning days (Python `quiet_profile` reads): the
/// days of `traffic_slots` from 14 days ago to yesterday, without the oldest one when more than 3 (it is usually
/// partial). Returns `(real_by_slot, all_by_slot, days_learned)`, 48 slots each.
pub async fn traffic_by_slot(state: &AppState) -> ApiResult<(Vec<i64>, Vec<i64>, i64)> {
    let now = state.now();
    let today = logline::utc_day(now);
    let since = logline::utc_day(now - 14.0 * 86400.0);
    let rows: Vec<(String, i64, i64, i64)> = state
        .db
        .call(move |con| {
            let mut stmt = con.prepare("SELECT day, slot, real, total FROM traffic_slots WHERE day >= ? AND day < ?")?;
            let rows = stmt.query_map([&since, &today], |r| {
                Ok((
                    r.get::<_, Option<String>>(0)?.unwrap_or_default(),
                    r.get::<_, Option<i64>>(1)?.unwrap_or(-1),
                    r.get::<_, Option<i64>>(2)?.unwrap_or(0),
                    r.get::<_, Option<i64>>(3)?.unwrap_or(0),
                ))
            })?;
            rows.collect()
        })
        .await?;
    let mut days: Vec<&String> = rows.iter().map(|r| &r.0).collect::<std::collections::BTreeSet<_>>().into_iter().collect();
    if days.len() > 3 {
        days.remove(0);
    }
    let (mut real, mut total) = (vec![0i64; 48], vec![0i64; 48]);
    for (day, slot, r, t) in &rows {
        let Ok(i) = usize::try_from(*slot) else { continue };
        if !days.contains(&day) {
            continue;
        }
        if let (Some(x), Some(y)) = (real.get_mut(i), total.get_mut(i)) {
            *x = x.saturating_add(*r);
            *y = y.saturating_add(*t);
        }
    }
    Ok((real, total, days.len() as i64))
}
