//! Scheduled jobs: cron parsing, missed-run checks, backup times and the schedule list (Python `CRON_MACROS`,
//! `CRON_NAMES`, `cron_parse`, `cron_prev`, `cron_check`, `cron_late`, `backup_slots`, `all_schedules`).

use crate::names::{dokploy_get, fetch_projects_with_app_names, projects_with_app_names};
use crate::rules::{py_str, urlencode};
use chrono::{
    DateTime, Datelike, Duration, FixedOffset, LocalResult, NaiveDate, NaiveDateTime, NaiveTime, Offset, TimeZone, Timelike, Utc,
};
use chrono_tz::Tz;
use helm_core::prelude::*;
use helm_core::py::truthy;
use http::StatusCode;
use std::collections::BTreeSet;

/// Any expression the agent does not understand (Python `ValueError("Bad cron expression")` or an `int()` error).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("Bad cron expression")]
pub struct BadCron;

/// A parsed five-field expression (Python `cron_parse` result).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cron {
    /// Minutes 0..=59.
    pub minutes: BTreeSet<u32>,
    /// Hours 0..=23.
    pub hours: BTreeSet<u32>,
    /// Days of the month 1..=31.
    pub doms: BTreeSet<u32>,
    /// Months 1..=12.
    pub months: BTreeSet<u32>,
    /// Days of the week 0..=6, Sunday is 0 (7 folds to 0).
    pub dows: BTreeSet<u32>,
    /// The day-of-month field starts with `*`.
    pub dom_any: bool,
    /// The day-of-week field starts with `*`.
    pub dow_any: bool,
}

/// Python `str.isspace()` (what `str.split()` and `str.strip()` cut on): Unicode white space plus the four
/// information separators `\x1c`..`\x1f`.
fn py_space(c: char) -> bool {
    c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
}

fn macro_of(expr: &str) -> Option<&'static str> {
    Some(match expr.trim_matches(py_space).to_lowercase().as_str() {
        "@yearly" | "@annually" => "0 0 1 1 *",
        "@monthly" => "0 0 1 * *",
        "@weekly" => "0 0 * * 0",
        "@daily" | "@midnight" => "0 0 * * *",
        "@hourly" => "0 * * * *",
        _ => return None,
    })
}

const MONTHS: [&str; 12] = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"];
const DAYS: [&str; 7] = ["sun", "mon", "tue", "wed", "thu", "fri", "sat"];

/// Python `re.sub(r"[A-Za-z]+", names[...], field)`: every run of ASCII letters replaced by its number.
fn substitute_names(field: &str, names: &[&str], first: usize) -> Result<String, BadCron> {
    let mut out = String::with_capacity(field.len());
    let mut word = String::new();
    let flush = |word: &mut String, out: &mut String| -> Result<(), BadCron> {
        if !word.is_empty() {
            let lower = word.to_ascii_lowercase();
            let i = names.iter().position(|n| *n == lower).ok_or(BadCron)?;
            out.push_str(&(i + first).to_string());
            word.clear();
        }
        Ok(())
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
    Ok(out)
}

fn int(text: &str) -> Result<i128, BadCron> {
    helm_core::py::int(text).map(i128::from).map_err(|_| BadCron)
}

/// One field: Python `values.update(range(a, b + 1, step))` for every comma part, then the bounds check. The ranges
/// are checked before they are expanded, so `0-99999999999` is refused without building a huge set.
fn parse_field(field: &str, lo: i128, hi: i128) -> Result<BTreeSet<u32>, BadCron> {
    let mut values = BTreeSet::new();
    for part in field.split(',') {
        let (rng, step) = match part.split_once('/') {
            Some((r, s)) => (r, s),
            None => (part, ""),
        };
        let (a, b) = if rng == "*" {
            (lo, hi)
        } else if rng.contains('-') {
            let mut ends = rng.split('-');
            match (ends.next(), ends.next(), ends.next()) {
                (Some(a), Some(b), None) => (int(a)?, int(b)?),
                _ => return Err(BadCron),
            }
        } else {
            let a = int(rng)?;
            (a, if step.is_empty() { a } else { hi })
        };
        let step = if step.is_empty() { 1 } else { int(step)? };
        if step == 0 {
            return Err(BadCron); // range() arg 3 must not be zero
        }
        // Python `range(a, b + 1, step)` as the set `first, first + |step|, ..., last`.
        let (first, last, stride) = if step > 0 {
            if a > b {
                continue; // an empty range
            }
            (a, a + (b - a) / step * step, step)
        } else {
            // A negative step counts down from `a` while the value stays above `b + 1` (`50-10/-5` is 15..=50).
            if a <= b + 1 {
                continue; // an empty range
            }
            let stride = -step;
            (a - (a - b - 2) / stride * stride, a, stride)
        };
        if first < lo || last > hi {
            return Err(BadCron);
        }
        let mut v = first;
        while v <= last {
            values.insert(u32::try_from(v).map_err(|_| BadCron)?);
            v += stride;
        }
    }
    if values.is_empty() {
        return Err(BadCron);
    }
    Ok(values)
}

/// Python `cron_parse(expr)`: five fields (or a macro; `@reboot` has no time and is refused), month and day names,
/// `*`, ranges, steps and lists, Sunday as 0 or 7.
pub fn cron_parse(expr: &str) -> Result<Cron, BadCron> {
    let text = macro_of(expr).map(str::to_owned).unwrap_or_else(|| expr.to_owned());
    let mut fields: Vec<String> = text.split(py_space).filter(|f| !f.is_empty()).map(str::to_owned).collect();
    if fields.len() != 5 {
        return Err(BadCron);
    }
    if let Some(f) = fields.get_mut(3) {
        *f = substitute_names(f, &MONTHS, 1)?;
    }
    if let Some(f) = fields.get_mut(4) {
        *f = substitute_names(f, &DAYS, 0)?;
    }
    let field = |i: usize| fields.get(i).map(String::as_str).unwrap_or("");
    let minutes = parse_field(field(0), 0, 59)?;
    let hours = parse_field(field(1), 0, 23)?;
    let doms = parse_field(field(2), 1, 31)?;
    let months = parse_field(field(3), 1, 12)?;
    let dows = parse_field(field(4), 0, 7)?.into_iter().map(|v| v % 7).collect();
    Ok(Cron { minutes, hours, doms, months, dows, dom_any: field(2).starts_with('*'), dow_any: field(4).starts_with('*') })
}

/// A wall-clock time in a zone with Python's `fold` (which of two repeated times, or which side of a gap).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Local {
    /// The zone.
    pub tz: Tz,
    /// The wall-clock time.
    pub naive: NaiveDateTime,
    /// Python `datetime.fold`.
    pub fold: bool,
}

impl Local {
    /// Python `instant.astimezone(tz)`: the wall time, with `fold` set on the second of two repeated times.
    pub fn of(instant: DateTime<Utc>, tz: Tz) -> Self {
        let naive = instant.with_timezone(&tz).naive_local();
        let fold = matches!(tz.from_local_datetime(&naive), LocalResult::Ambiguous(_, later) if later.with_timezone(&Utc) == instant);
        Self { tz, naive, fold }
    }

    /// The instant this wall time means, like Python `zoneinfo`: on a repeated time `fold` picks the occurrence; in a
    /// gap `fold=0` uses the offset before the change (02:30 in a 02:00 -> 03:00 jump is 03:30), `fold=1` the one
    /// after.
    pub fn instant(&self) -> DateTime<FixedOffset> {
        match self.tz.from_local_datetime(&self.naive) {
            LocalResult::Single(d) => d.fixed_offset(),
            LocalResult::Ambiguous(first, later) => if self.fold { later } else { first }.fixed_offset(),
            LocalResult::None => {
                let probe = if self.fold { self.naive + Duration::days(1) } else { self.naive - Duration::days(1) };
                let offset = self.tz.offset_from_utc_datetime(&probe).fix();
                let utc = Utc.from_utc_datetime(&(self.naive - Duration::seconds(i64::from(offset.local_minus_utc()))));
                utc.with_timezone(&self.tz).fixed_offset()
            }
        }
    }

    /// Python `self - timedelta(...)`: wall-clock arithmetic, `fold` kept.
    pub fn minus(&self, d: Duration) -> Self {
        Self { naive: self.naive - d, ..*self }
    }
}

/// Python `cron_prev(expr, now)`: the last time at or before `now` (wall clock, minute precision) the expression
/// fires, looking back at most 400 days; `None` when it never does. Day of month and day of week combine like Vixie
/// cron: either one when both are restricted, both otherwise.
pub fn cron_prev(expr: &str, now: Local) -> Result<Option<Local>, BadCron> {
    let c = cron_parse(expr)?;
    let today = now.naive.date();
    for back in 0..400 {
        let Some(day) = today.checked_sub_signed(Duration::days(back)) else { break };
        let dom_ok = c.doms.contains(&day.day());
        let dow_ok = c.dows.contains(&day.weekday().num_days_from_sunday());
        let day_ok = if !c.dom_any && !c.dow_any { dom_ok || dow_ok } else { dom_ok && dow_ok };
        if !c.months.contains(&day.month()) || !day_ok {
            continue;
        }
        let limit = if back == 0 { (now.naive.hour(), now.naive.minute()) } else { (23, 59) };
        let found = c.hours.iter().flat_map(|h| c.minutes.iter().map(move |m| (*h, *m))).filter(|hm| *hm <= limit).max();
        if let Some((h, m)) = found
            && let Some(time) = NaiveTime::from_hms_opt(h, m, 0)
        {
            return Ok(Some(Local { naive: NaiveDateTime::new(day, time), ..now }));
        }
    }
    Ok(None)
}

/// The zone of a Dokploy schedule (Python `ZoneInfo(s.get("timezone") or "UTC")`, UTC when unknown).
pub fn zone_of(job: &Map<String, Value>) -> Tz {
    match job.get("timezone") {
        Some(Value::String(name)) if !name.is_empty() => name.parse().unwrap_or(Tz::UTC),
        _ => Tz::UTC,
    }
}

fn iso(v: &Value) -> Option<DateTime<FixedOffset>> {
    helm_core::util::iso_time(&py_str(v))
}

/// Python `cron_late(s, service, now)`: one `cron_late` notice (once per due time, key `cron:<id>:<due unix>`, kept
/// 7 days) when an enabled job was due more than 10 minutes ago (in its own time zone), after it was created, and
/// Dokploy's run history has no run since a minute before the due time. Unreadable jobs and an unknown history are
/// not alerts.
pub async fn cron_late(state: &AppState, job: &Map<String, Value>, service: &str, now: DateTime<Utc>) -> ApiResult<()> {
    let tz = zone_of(job);
    let Some(Value::String(expr)) = job.get("cronExpression") else { return Ok(()) };
    let Ok(Some(expected)) = cron_prev(expr, Local::of(now, tz)) else { return Ok(()) };
    let due = expected.instant();
    if now.signed_duration_since(due) < Duration::minutes(10) {
        return Ok(());
    }
    if let Some(created) = job.get("createdAt").filter(|v| truthy(v)) {
        // Python raised (and stopped the whole pass) on an unreadable creation time; that job is skipped here.
        let Some(created) = iso(created) else { return Ok(()) };
        if due < created {
            return Ok(());
        }
    }
    let Some(schedule_id) = job.get("scheduleId") else { return Ok(()) };
    let answer =
        dokploy_get(state, "deployment.allByType", &urlencode(&[("id", py_str(schedule_id)), ("type", "schedule".to_owned())])).await;
    if answer.status != StatusCode::OK {
        return Ok(()); // the run history is unknown: no alert
    }
    let Some(history) = answer.json() else { return Ok(()) };
    let runs = history
        .as_array()
        .map(|items| items.iter().filter_map(|d| d.get("createdAt").filter(|v| truthy(v)).and_then(iso)).max())
        .unwrap_or(None);
    if runs.is_some_and(|last| last >= expected.minus(Duration::minutes(1)).instant()) {
        return Ok(());
    }
    let late = now.signed_duration_since(due).num_seconds().div_euclid(60);
    let label = match job.get("name") {
        Some(v) if truthy(v) => py_str(v),
        _ => service.to_owned(),
    };
    let key = format!("cron:{}:{}", py_str(schedule_id), due.timestamp());
    state
        .notice_once(
            &key,
            7 * 86400,
            "system",
            ev(
                "cron_late",
                &format!("Scheduled job {label} did not run"),
                &format!("It was due {late} minutes ago on {service}."),
                &format!("La tâche planifiée {label} ne s’est pas exécutée"),
                &format!("Elle était attendue il y a {late} minutes sur {service}."),
                json!({"scheduleId": schedule_id}),
            ),
        )
        .await?;
    Ok(())
}

/// `(kind, environment field, id field)` of the services that have schedules.
const SCHEDULED: [(&str, &str, &str); 2] = [("application", "applications", "applicationId"), ("compose", "compose", "composeId")];

/// Every Dokploy service with schedules: `(kind, service)` in Python's order.
fn services(projects: &Value) -> Vec<(&'static str, &Value, &Value)> {
    let mut out = Vec::new();
    for project in projects.as_array().into_iter().flatten() {
        for env in project.get("environments").and_then(Value::as_array).into_iter().flatten() {
            for (kind, field, _) in SCHEDULED {
                for svc in env.get(field).and_then(Value::as_array).into_iter().flatten() {
                    out.push((kind, svc, project));
                }
            }
        }
    }
    out
}

fn id_field(kind: &str) -> &'static str {
    if kind == "application" { "applicationId" } else { "composeId" }
}

async fn schedule_list(state: &AppState, sid: &Value, kind: &str) -> Option<Vec<Value>> {
    let answer = dokploy_get(state, "schedule.list", &urlencode(&[("id", py_str(sid)), ("scheduleType", kind.to_owned())])).await;
    if answer.status != StatusCode::OK {
        return None;
    }
    match answer.json() {
        Some(Value::Array(items)) => Some(items),
        Some(_) => Some(Vec::new()),
        None => None,
    }
}

/// Python `cron_check()`: `cron_late` for every enabled schedule of every application and compose service.
pub async fn cron_check(state: AppState) -> ApiResult<()> {
    let projects = projects_with_app_names(&state).await;
    if projects.status != StatusCode::OK {
        return Ok(());
    }
    let Some(projects) = projects.json() else { return Ok(()) };
    let now = DateTime::<Utc>::from_timestamp_micros((state.now() * 1e6) as i64).unwrap_or_default();
    for (kind, svc, _) in services(&projects) {
        // Python stopped the pass on a service without an id (KeyError); it is skipped here.
        let Some(sid) = svc.get(id_field(kind)) else { continue };
        for s in schedule_list(&state, sid, kind).await.unwrap_or_default() {
            let Value::Object(job) = s else { continue };
            if !job.get("enabled").is_none_or(truthy) {
                continue;
            }
            let service = match svc.get("name") {
                Some(v) if truthy(v) => py_str(v),
                _ => job.get("name").map(py_str).unwrap_or_default(),
            };
            cron_late(&state, &job, &service, now).await?;
        }
    }
    Ok(())
}

/// Python `all_schedules()`: every schedule of every application and compose service, with `serviceKind`,
/// `serviceId`, `serviceName` and `projectName`; services without an id and failed lists are skipped.
pub async fn all_schedules(state: &AppState) -> Vec<Map<String, Value>> {
    let projects = fetch_projects_with_app_names(state).await;
    if projects.status != StatusCode::OK {
        return Vec::new();
    }
    let Some(projects) = projects.json() else { return Vec::new() };
    let mut out = Vec::new();
    for (kind, svc, project) in services(&projects) {
        let sid = svc.get(id_field(kind)).cloned().unwrap_or(Value::Null);
        if !truthy(&sid) {
            continue;
        }
        for job in schedule_list(state, &sid, kind).await.unwrap_or_default() {
            // Python crashed on an item that was not an object; it is skipped here.
            let Value::Object(mut job) = job else { continue };
            job.insert("serviceKind".into(), json!(kind));
            job.insert("serviceId".into(), sid.clone());
            job.insert("serviceName".into(), svc.get("name").cloned().unwrap_or(Value::Null));
            job.insert("projectName".into(), project.get("name").cloned().unwrap_or(Value::Null));
            out.push(job);
        }
    }
    out
}

/// Python `backup_slots()`: the half-hour slots (0..48) at and right after every scheduled Dokploy backup (found at
/// any depth of `project.all`), so the reboot planner keeps away from them. Backups that run every hour are ignored.
pub async fn backup_slots(state: &AppState) -> BTreeSet<u32> {
    let projects = projects_with_app_names(state).await;
    let mut found = BTreeSet::new();
    let mut stack: Vec<Value> = match projects.json() {
        Some(v) if projects.status == StatusCode::OK => vec![v],
        _ => Vec::new(),
    };
    while let Some(node) = stack.pop() {
        match node {
            Value::Object(map) => {
                if map.contains_key("backupId")
                    && let Some(Value::String(schedule)) = map.get("schedule")
                {
                    let Ok(cron) = cron_parse(schedule) else { continue };
                    if cron.hours.len() < 24 {
                        for h in &cron.hours {
                            for m in &cron.minutes {
                                let slot = h * 2 + m / 30;
                                found.insert(slot);
                                found.insert((slot + 1) % 48);
                            }
                        }
                    }
                }
                stack.extend(map.into_iter().map(|(_, v)| v));
            }
            Value::Array(items) => stack.extend(items),
            _ => {}
        }
    }
    found
}

/// A UTC instant (tests and callers that build times by hand).
pub fn utc(y: i32, mo: u32, d: u32, h: u32, mi: u32) -> DateTime<Utc> {
    NaiveDate::from_ymd_opt(y, mo, d).and_then(|day| day.and_hms_opt(h, mi, 0)).map(|n| Utc.from_utc_datetime(&n)).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(v: impl IntoIterator<Item = u32>) -> BTreeSet<u32> {
        v.into_iter().collect()
    }

    fn sets(c: &Cron) -> [BTreeSet<u32>; 5] {
        [c.minutes.clone(), c.hours.clone(), c.doms.clone(), c.months.clone(), c.dows.clone()]
    }

    #[test]
    fn parse_fields() {
        let c = cron_parse("*/15 9-17 1,15 * 1-5").unwrap();
        assert_eq!(sets(&c), [set([0, 15, 30, 45]), set(9..18), set([1, 15]), set(1..13), set([1, 2, 3, 4, 5])]);
        assert_eq!((c.dom_any, c.dow_any), (false, false));
        let c = cron_parse("0 0 * * *").unwrap();
        assert_eq!((c.dom_any, c.dow_any), (true, true));
        let c = cron_parse("5/20 0-23/6 */2 1-12/3 *").unwrap();
        assert_eq!(sets(&c)[..4], [set([5, 25, 45]), set([0, 6, 12, 18]), set((1..32).step_by(2)), set([1, 4, 7, 10])]);
        assert!(cron_parse("0 0 */2 * 1").unwrap().dom_any, "a stepped star still counts as any day (Vixie cron)");
        assert_eq!(cron_parse("5/ * * * *").unwrap().minutes, set([5]), "Python: an empty step is no step");
        assert_eq!(cron_parse("1,*/-1 * * * *").unwrap().minutes, set([1]), "Python: a negative step is an empty range");
        assert_eq!(cron_parse("5-1,3 * * * *").unwrap().minutes, set([3]));
        assert_eq!(cron_parse("+5 * * * *").unwrap().minutes, set([5]));
        assert_eq!(cron_parse("50-10/-5 * * * *").unwrap().minutes, set((15..=50).step_by(5)), "Python range() counts down");
        assert_eq!(cron_parse("0 23-0/-7 * * *").unwrap().hours, set([2, 9, 16, 23]));
        assert_eq!(cron_parse("1,11-10/-1 * * * *").unwrap().minutes, set([1]), "range(11, 11, -1) is empty");
        assert_eq!(cron_parse("0 0 * * 7-1/-3").unwrap().dows, set([0, 4]), "7 and 4");
        assert_eq!(cron_parse("0\u{1f}0\u{a0}*\t* *\u{1c}").unwrap(), cron_parse("0 0 * * *").unwrap(), "Python str.split()");
        assert_eq!(cron_parse("\u{1e}@daily\u{2003}"), cron_parse("0 0 * * *"));
    }

    #[test]
    fn sunday_is_0_or_7() {
        assert_eq!(cron_parse("0 0 * * 7").unwrap().dows, set([0]));
        assert_eq!(cron_parse("0 0 * * 0,7").unwrap().dows, set([0]));
        assert_eq!(cron_parse("0 0 * * 5-7").unwrap().dows, set([5, 6, 0]));
        assert_eq!(cron_parse("0 0 * * *").unwrap().dows, set(0..7));
    }

    #[test]
    fn names_and_macros() {
        assert_eq!(cron_parse("0 9 * * MON-FRI"), cron_parse("0 9 * * 1-5"));
        assert_eq!(cron_parse("0 0 1 jan,Jul *"), cron_parse("0 0 1 1,7 *"));
        assert_eq!(cron_parse("0 0 * * sun").unwrap().dows, set([0]));
        for (m, same) in [
            ("@yearly", "0 0 1 1 *"),
            ("@annually", "0 0 1 1 *"),
            ("@monthly", "0 0 1 * *"),
            ("@weekly", "0 0 * * 0"),
            ("@daily", "0 0 * * *"),
            ("@midnight", "0 0 * * *"),
            ("@hourly", "0 * * * *"),
            (" @DAILY ", "0 0 * * *"),
        ] {
            assert_eq!(cron_parse(m), cron_parse(same), "{m}");
        }
    }

    #[test]
    fn refused() {
        for e in [
            "",
            "* * * *",
            "* * * * * *",
            "60 * * * *",
            "* 24 * * *",
            "* * 0 * *",
            "* * 32 * *",
            "* * * 0 *",
            "* * * 13 *",
            "* * * * 8",
            "a * * * *",
            "*/0 * * * *",
            "5-1 * * * *",
            "1,,2 * * * *",
            "-1 * * * *",
            "0 0 * * FUNDAY",
            "0 0 1 JANUARY *",
            "0 0 * JAN-XYZ *",
            "@reboot",
            "@often",
            "MON * * * *",
            "0-99999999999999999999999 * * * *",
            "1-2-3 * * * *",
            "*/1/2 * * * *",
            "*/x * * * *",
            "70-10/-5 * * * *",
            "0 0 * * 9-1/-2",
            "0 0 0-0/-1 * *",
        ] {
            assert_eq!(cron_parse(e), Err(BadCron), "{e:?}");
        }
    }

    fn at(y: i32, mo: u32, d: u32, h: u32, mi: u32) -> Local {
        Local::of(utc(y, mo, d, h, mi), Tz::UTC)
    }

    fn prev(expr: &str, now: Local) -> Option<DateTime<FixedOffset>> {
        cron_prev(expr, now).unwrap().map(|l| l.instant())
    }

    #[test]
    fn prev_cases() {
        let now = Local::of(utc(2026, 12, 2, 10, 7) + Duration::seconds(30), Tz::UTC); // a Wednesday
        for (expr, want) in [
            ("*/15 * * * *", utc(2026, 12, 2, 10, 0)),
            ("7 10 * * *", utc(2026, 12, 2, 10, 7)),
            ("30 23 * * *", utc(2026, 12, 1, 23, 30)),
            ("0 6 * * 7", utc(2026, 11, 29, 6, 0)),
            ("0 6 * * 0", utc(2026, 11, 29, 6, 0)),
            ("0 0 1,15 * *", utc(2026, 12, 1, 0, 0)),
            ("0 9-17 * * 1-5", utc(2026, 12, 2, 10, 0)),
            ("0 12 13 * 5", utc(2026, 11, 27, 12, 0)),
            ("0 0 */2 * 1", utc(2026, 11, 23, 0, 0)),
            ("5/20 * * * *", utc(2026, 12, 2, 10, 5)),
            ("50/20 * * * *", utc(2026, 12, 2, 9, 50)),
            ("0 0 1 1 *", utc(2026, 1, 1, 0, 0)),
        ] {
            assert_eq!(prev(expr, now), Some(want.fixed_offset()), "{expr}");
        }
    }

    #[test]
    fn weekend_and_month_boundaries() {
        assert_eq!(prev("0 9-17 * * 1-5", at(2026, 12, 5, 12, 0)), Some(utc(2026, 12, 4, 17, 0).fixed_offset()));
        assert_eq!(prev("0 0 31 * *", at(2026, 3, 15, 0, 0)), Some(utc(2026, 1, 31, 0, 0).fixed_offset()));
        assert_eq!(prev("0 0 29 2 *", at(2028, 3, 1, 0, 0)), Some(utc(2028, 2, 29, 0, 0).fixed_offset()));
        assert_eq!(prev("59 23 31 12 *", at(2027, 1, 1, 0, 0)), Some(utc(2026, 12, 31, 23, 59).fixed_offset()));
    }

    #[test]
    fn never() {
        assert_eq!(prev("0 0 30 2 *", at(2026, 12, 2, 0, 0)), None);
        assert_eq!(prev("0 0 29 2 *", at(2026, 12, 2, 0, 0)), None, "more than 400 days back");
        assert_eq!(cron_prev("@reboot", at(2026, 12, 2, 0, 0)), Err(BadCron));
    }

    #[test]
    fn local_wall_clock() {
        let paris: Tz = "Europe/Paris".parse().unwrap();
        let now = Local::of(utc(2026, 3, 29, 0, 45), paris); // 01:45 local, before the 02:30 run
        let got = cron_prev("30 2 * * *", now).unwrap().unwrap();
        assert_eq!(got.naive.to_string(), "2026-03-28 02:30:00");
        assert_eq!(got.instant(), utc(2026, 3, 28, 1, 30).fixed_offset());
    }

    #[test]
    fn gaps_and_repeated_times_like_zoneinfo() {
        let paris: Tz = "Europe/Paris".parse().unwrap();
        let gap = NaiveDate::from_ymd_opt(2026, 3, 29).unwrap().and_hms_opt(2, 30, 0).unwrap();
        assert_eq!(Local { tz: paris, naive: gap, fold: false }.instant(), utc(2026, 3, 29, 1, 30).fixed_offset());
        assert_eq!(Local { tz: paris, naive: gap, fold: true }.instant(), utc(2026, 3, 29, 0, 30).fixed_offset());
        let twice = NaiveDate::from_ymd_opt(2026, 10, 25).unwrap().and_hms_opt(2, 30, 0).unwrap();
        assert_eq!(Local { tz: paris, naive: twice, fold: false }.instant(), utc(2026, 10, 25, 0, 30).fixed_offset());
        assert_eq!(Local { tz: paris, naive: twice, fold: true }.instant(), utc(2026, 10, 25, 1, 30).fixed_offset());
        assert!(Local::of(utc(2026, 10, 25, 1, 30), paris).fold);
        assert!(!Local::of(utc(2026, 10, 25, 0, 30), paris).fold);
    }

    #[test]
    fn zones() {
        let job = |tz: Value| serde_json::from_value::<Map<String, Value>>(json!({"timezone": tz})).unwrap();
        assert_eq!(zone_of(&job(json!("America/New_York"))).name(), "America/New_York");
        for bad in [json!("Mars/Olympus"), json!(""), json!(null), json!("../../etc/passwd"), json!(5)] {
            assert_eq!(zone_of(&job(bad)), Tz::UTC);
        }
        assert_eq!(zone_of(&Map::new()), Tz::UTC);
    }
}
