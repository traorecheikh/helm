//! The quiet half hour: learned from `traffic_slots` (14 days, today and the first partial day ignored), never 04:00
//! (the slot many cron jobs use) nor a slot next to a Dokploy backup (Python `quiet_profile`, `backup_slots`,
//! `next_slot`, `slot_name`, `in_quiet_window`).

use chrono::{Duration as ChronoDuration, TimeZone, Timelike, Utc};
use helm_core::prelude::*;
use std::collections::BTreeSet;

/// Python `quiet_profile()`.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Quiet {
    pub slot: usize,
    pub quiet_slot: String,
    pub learning: bool,
    pub learning_days: i64,
    pub traffic_by_hour: Vec<i64>,
    pub all_by_hour: Vec<i64>,
    pub average: Vec<f64>,
}

/// Python `slot_name(slot)`: `HH:MM`.
pub(crate) fn slot_name(slot: usize) -> String {
    format!("{:02}:{:02}", slot / 2, 30 * (slot % 2))
}

/// The half-hour slot (0..48) of a unix time, UTC.
pub(crate) fn slot_of(t: f64) -> usize {
    let d = crate::util::utc(t);
    d.hour() as usize * 2 + usize::from(d.minute() >= 30)
}

/// Python `next_slot(slot, earliest)`: the first start of `slot` (UTC) at or after `earliest`.
pub(crate) fn next_slot(slot: usize, earliest: f64) -> i64 {
    let day = crate::util::utc(earliest).date_naive();
    let hour = u32::try_from(slot / 2).unwrap_or(0).min(23);
    let minute = if slot % 2 == 1 { 30 } else { 0 };
    let Some(t) = day.and_hms_opt(hour, minute, 0).map(|n| Utc.from_utc_datetime(&n)) else { return earliest.ceil() as i64 };
    let t = if t.timestamp() as f64 >= earliest { t } else { t + ChronoDuration::days(1) };
    t.timestamp()
}

const CRON_MACROS: [(&str, &str); 7] = [
    ("@yearly", "0 0 1 1 *"),
    ("@annually", "0 0 1 1 *"),
    ("@monthly", "0 0 1 * *"),
    ("@weekly", "0 0 * * 0"),
    ("@daily", "0 0 * * *"),
    ("@midnight", "0 0 * * *"),
    ("@hourly", "0 * * * *"),
];
const MONTHS: [&str; 12] = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"];
const DAYS: [&str; 7] = ["sun", "mon", "tue", "wed", "thu", "fri", "sat"];

fn names(field: &str, table: &[&str], first: usize) -> Option<String> {
    let mut out = String::with_capacity(field.len());
    let mut word = String::new();
    let flush = |word: &mut String, out: &mut String| -> Option<()> {
        if !word.is_empty() {
            let i = table.iter().position(|n| *n == word.to_lowercase())?;
            out.push_str(&(i + first).to_string());
            word.clear();
        }
        Some(())
    };
    for c in field.chars() {
        if c.is_ascii_alphabetic() {
            word.push(c);
        } else {
            flush(&mut word, &mut out)?;
            out.push(c);
        }
    }
    flush(&mut word, &mut out)?;
    Some(out)
}

fn field_values(field: &str, lo: i64, hi: i64) -> Option<BTreeSet<i64>> {
    let mut values = BTreeSet::new();
    for part in field.split(',') {
        let (rng, step) = match part.split_once('/') {
            Some((r, s)) => (r, Some(helm_core::py::int(s).ok()?)),
            None => (part, None),
        };
        let (a, b) = if rng == "*" {
            (lo, hi)
        } else if let Some((x, y)) = rng.split_once('-') {
            if y.contains('-') {
                return None;
            }
            (helm_core::py::int(x).ok()?, helm_core::py::int(y).ok()?)
        } else {
            let a = helm_core::py::int(rng).ok()?;
            (a, if step.is_some() { hi } else { a })
        };
        let step = step.unwrap_or(1);
        if step == 0 {
            return None;
        }
        if step < 0 || a > b {
            continue;
        }
        let last = a + (b - a) / step * step;
        if a < lo || last > hi {
            return None;
        }
        let mut v = a;
        while v <= b {
            values.insert(v);
            v += step;
        }
    }
    (!values.is_empty()).then_some(values)
}

/// Python `cron_parse(expr)[0][:2]`: the minutes and hours of a valid cron expression, None when Python raised
/// `ValueError("Bad cron expression")`.
pub(crate) fn cron_minutes_hours(expr: &str) -> Option<(BTreeSet<i64>, BTreeSet<i64>)> {
    let key = expr.trim().to_lowercase();
    let text = CRON_MACROS.iter().find(|(k, _)| *k == key).map_or(expr, |(_, v)| *v);
    let mut fields: Vec<String> = text.split_whitespace().map(str::to_owned).collect();
    if fields.len() != 5 {
        return None;
    }
    fields[3] = names(&fields[3], &MONTHS, 1)?;
    fields[4] = names(&fields[4], &DAYS, 0)?;
    let bounds = [(0, 59), (0, 23), (1, 31), (1, 12), (0, 7)];
    let mut sets = Vec::with_capacity(5);
    for (field, (lo, hi)) in fields.iter().zip(bounds) {
        sets.push(field_values(field, lo, hi)?);
    }
    let mut it = sets.into_iter();
    Some((it.next()?, it.next()?))
}

/// Python `backup_slots()`: the half hours of Dokploy backups (and the one after each).
pub(crate) async fn backup_slots(state: &AppState) -> BTreeSet<usize> {
    let platform = crate::seams::seams(state).platform;
    let answer = platform.projects(state).await;
    let mut found = BTreeSet::new();
    if answer.status != http::StatusCode::OK {
        return found;
    }
    let Some(root) = answer.json() else { return found };
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        match node {
            Value::Object(map) => {
                if map.contains_key("backupId")
                    && let Some(Value::String(schedule)) = map.get("schedule")
                {
                    let Some((minutes, hours)) = cron_minutes_hours(schedule) else { continue };
                    if hours.len() < 24 {
                        for h in &hours {
                            for m in &minutes {
                                let slot = usize::try_from(h * 2 + m / 30).unwrap_or(0);
                                found.insert(slot);
                                found.insert((slot + 1) % 48);
                            }
                        }
                    }
                }
                stack.extend(map.into_iter().map(|(_, v)| v));
            }
            Value::Array(list) => stack.extend(list),
            _ => {}
        }
    }
    found
}

/// Python `round(x)`: half to even.
fn py_round(x: f64) -> i64 {
    x.round_ties_even() as i64
}

/// Python `quiet_profile()`.
pub(crate) async fn quiet_profile(state: &AppState) -> ApiResult<Quiet> {
    let now = state.now();
    let today = crate::util::gm(now, "%Y-%m-%d");
    let t = today.clone();
    let rows: Vec<(String, i64, i64, i64)> = state
        .db
        .call(move |con| {
            let mut stmt = con.prepare("SELECT day, slot, real, total FROM traffic_slots WHERE day >= date(?1,'-14 days') AND day < ?1")?;
            let rows = stmt.query_map([&t], |r| {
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
    let mut days: Vec<&String> = rows.iter().map(|r| &r.0).collect::<BTreeSet<_>>().into_iter().collect();
    if days.len() > 3 {
        days.remove(0);
    }
    let (mut real, mut total) = (vec![0i64; 48], vec![0i64; 48]);
    for (day, slot, r, t) in &rows {
        if days.contains(&day)
            && let Ok(i) = usize::try_from(*slot)
            && i < 48
        {
            real[i] += r;
            total[i] += t;
        }
    }
    let n = days.len() as i64;
    let average: Vec<f64> = real.iter().map(|x| if n > 0 { *x as f64 / n as f64 } else { 0.0 }).collect();
    let learning = n < 3;
    let slot = if learning {
        9
    } else {
        let excluded = backup_slots(state).await;
        let mut allowed: Vec<usize> = (0..48).filter(|s| *s != 8 && !excluded.contains(s)).collect();
        if allowed.is_empty() {
            allowed = (0..48).collect();
        }
        let key = |s: &usize| (average.get(*s).copied().unwrap_or(0.0), s.abs_diff(9));
        allowed
            .iter()
            .copied()
            .fold(None::<usize>, |best, s| match best {
                Some(b) if key(&b).partial_cmp(&key(&s)) != Some(std::cmp::Ordering::Greater) => Some(b),
                _ => Some(s),
            })
            .unwrap_or(9)
    };
    let by_hour = |v: &[i64]| -> Vec<i64> {
        (0..24).map(|h| if n > 0 { py_round((v[2 * h] + v[2 * h + 1]) as f64 / n as f64) } else { 0 }).collect()
    };
    Ok(Quiet {
        slot,
        quiet_slot: slot_name(slot),
        learning,
        learning_days: n,
        traffic_by_hour: by_hour(&real),
        all_by_hour: by_hour(&total),
        average,
    })
}

/// Python `in_quiet_window(now)`: inside the two hours that start at the quiet slot (UTC).
pub(crate) async fn in_quiet_window(state: &AppState, now: f64) -> ApiResult<bool> {
    let slot = quiet_profile(state).await?.slot as i64;
    Ok((slot_of(now) as i64 - slot).rem_euclid(48) < 4)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cron_fields() {
        let (m, h) = cron_minutes_hours("30 2 * * *").unwrap();
        assert_eq!((m.into_iter().collect::<Vec<_>>(), h.into_iter().collect::<Vec<_>>()), (vec![30], vec![2]));
        let (m, h) = cron_minutes_hours("*/15 1-3 * jan mon-fri").unwrap();
        assert_eq!(m.len(), 4);
        assert_eq!(h.len(), 3);
        assert_eq!(cron_minutes_hours("@daily").unwrap().1.len(), 1);
        assert_eq!(cron_minutes_hours("@HOURLY").unwrap().1.len(), 24);
        for bad in
            ["@reboot", "* * * *", "61 * * * *", "* 24 * * *", "*/0 * * * *", "x * * * *", "* * * foo *", "5-1 * * * *", "1-2-3 * * * *"]
        {
            assert!(cron_minutes_hours(bad).is_none(), "{bad}");
        }
        assert!(cron_minutes_hours("0 0 * * 7").is_some());
    }

    #[test]
    fn slot_helpers() {
        assert_eq!(slot_name(9), "04:30");
        assert_eq!(slot_name(20), "10:00");
        assert_eq!(slot_of(1_795_669_800.0), 10);
        assert_eq!(py_round(2.5), 2);
        assert_eq!(py_round(3.5), 4);
    }
}
