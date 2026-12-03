//! Scanner probes: the collector the traffic pass feeds with every new access-log line (Python
//! `probe_collector`, `origin_of`) and the `GET /probes` report (Python `probes(days)`).

use crate::dto;
use crate::logline::{self, Entry, Origins};
use crate::patterns::{PROBE_CATEGORIES, probe_category};
use helm_core::geo::GeoDb;
use helm_core::prelude::*;
use ipnet::IpNet;
use rusqlite::Connection;
use std::collections::{HashMap, HashSet};
use std::path::Path;

/// Lines without a category kept for the "3 categories from one address" rule (Python cap).
pub const LEFTOVERS_MAX: usize = 20_000;
/// Answers to probes kept per pass (Python kept them all; a catch-all site answers 200 to every probe).
pub const EXPOSED_MAX: usize = 50_000;
/// Paths kept per answer size and host in `probe_sizes.json`.
pub const SIZE_PATHS: usize = 3;

/// Key of a `probe_hits` row: day, category, path, status, country.
type HitKey = (String, &'static str, String, i64, String);

#[derive(Debug, Clone)]
struct ExposedHit {
    host: String,
    path: String,
    status: i64,
    size: i64,
    stamp: String,
    category: &'static str,
}

/// An exposed path to announce once a day (`notice_once("exposure:<host><path>", ...)`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExposureNotice {
    /// Host (lower-case, no port).
    pub host: String,
    /// Path.
    pub path: String,
}

/// Python `probe_collector(nets)`: `observe` every line, then `finish` once.
#[derive(Debug, Default)]
pub struct ProbeCollector {
    nets: Vec<IpNet>,
    origins: Origins,
    hits: HashMap<HitKey, i64>,
    ips: HashSet<(String, &'static str, String)>,
    exposed: Vec<ExposedHit>,
    leftovers: Vec<(String, String, String, String)>,
    cats: HashMap<String, HashSet<&'static str>>,
}

impl ProbeCollector {
    /// A collector; `nets` are the Cloudflare networks (their edges count as country `CF`).
    pub fn new(nets: Vec<IpNet>) -> Self {
        Self { nets, ..Self::default() }
    }

    /// Python `observe(ts, e)`.
    pub fn observe(&mut self, geo: &GeoDb, ts: &str, e: &Entry) {
        let path = logline::cut(&logline::path_without_query(e).to_lowercase(), 120);
        let category = probe_category(&path);
        let Some(status) = logline::int(e, "DownstreamStatus") else { return };
        if category.is_none() && status != 404 {
            return;
        }
        let ip = logline::text(e, "ClientHost");
        let day = logline::cut(ts, 10);
        let mut country = self.origins.of(geo, &ip, &self.nets);
        if country.is_empty() {
            country = "??".to_owned();
        }
        let Some(category) = category else {
            if self.leftovers.len() < LEFTOVERS_MAX {
                self.leftovers.push((day, path, ip, country));
            }
            return;
        };
        self.cats.entry(ip.clone()).or_default().insert(category);
        *self.hits.entry((day.clone(), category, path.clone(), status, country)).or_insert(0) += 1;
        self.ips.insert((day, category, ip));
        let size = logline::int(e, "DownstreamContentSize").unwrap_or(0);
        if (status == 200 || status == 206) && size > 0 && self.exposed.len() < EXPOSED_MAX {
            self.exposed.push(ExposedHit { host: logline::host_key(e), path, status, size, stamp: ts.to_owned(), category });
        }
    }

    /// Python `finish(con)`: leftovers from addresses that probed 3 categories count as `other`; answers whose size
    /// matches the site's catch-all page (3 paths of that size, within 5 %) are not exposures; the rest is stored and
    /// returned for a daily notice. Old rows (30 days) go. `probe_sizes.json` keeps 10 sizes for 50 hosts.
    pub fn finish(mut self, con: &Connection, state_dir: &Path, now: f64) -> Result<Vec<ExposureNotice>, ApiError> {
        for (day, path, ip, country) in std::mem::take(&mut self.leftovers) {
            if self.cats.get(&ip).is_some_and(|c| c.len() >= 3) {
                *self.hits.entry((day.clone(), "other", path, 404, country)).or_insert(0) += 1;
                self.ips.insert((day, "other", ip));
            }
        }
        let mut sizes: Map<String, Value> = helm_core::jsonfile::load_json(state_dir, "probe_sizes.json", Map::new());
        for hit in &self.exposed {
            let host = sizes.entry(hit.host.clone()).or_insert_with(|| Value::Object(Map::new()));
            if !host.is_object() {
                *host = Value::Object(Map::new());
            }
            if let Value::Object(by_size) = host {
                let seen = by_size.entry(hit.size.to_string()).or_insert_with(|| Value::Array(Vec::new()));
                if !seen.is_array() {
                    *seen = Value::Array(Vec::new());
                }
                if let Value::Array(paths) = seen
                    && paths.len() < SIZE_PATHS
                    && !paths.iter().any(|p| p.as_str() == Some(hit.path.as_str()))
                {
                    paths.push(Value::String(hit.path.clone()));
                }
            }
        }
        let mut notices = Vec::new();
        for hit in &self.exposed {
            let catch_all = sizes.get(&hit.host).and_then(Value::as_object).is_some_and(|by_size| {
                by_size.iter().any(|(s, paths)| {
                    let Ok(s) = s.parse::<i64>() else { return false };
                    paths.as_array().is_some_and(|p| p.len() >= SIZE_PATHS)
                        && (hit.size.saturating_sub(s)).unsigned_abs() as f64 <= 0.05 * s as f64
                })
            });
            if catch_all {
                continue;
            }
            let Some(at) = logline::stamp_unix(&hit.stamp) else { continue };
            con.execute(
                "INSERT OR REPLACE INTO probe_exposed VALUES(?,?,?,?,?,?)",
                rusqlite::params![hit.host, hit.path, hit.category, hit.status, hit.size, at],
            )?;
            notices.push(ExposureNotice { host: hit.host.clone(), path: hit.path.clone() });
        }
        {
            let mut stmt = con.prepare(
                "INSERT INTO probe_hits VALUES(?,?,?,?,?,?) ON CONFLICT(day, category, path, status, country) DO UPDATE SET count=count+excluded.count",
            )?;
            for ((day, category, path, status, country), n) in &self.hits {
                stmt.execute(rusqlite::params![day, category, path, status, country, n])?;
            }
            let mut stmt = con.prepare("INSERT OR IGNORE INTO probe_ips VALUES(?,?,?)")?;
            for (day, category, ip) in &self.ips {
                stmt.execute(rusqlite::params![day, category, ip])?;
            }
        }
        let cutoff = logline::utc_day(now - 30.0 * 86400.0);
        con.execute("DELETE FROM probe_hits WHERE day < ?", [&cutoff])?;
        con.execute("DELETE FROM probe_ips WHERE day < ?", [&cutoff])?;
        con.execute("DELETE FROM probe_exposed WHERE at < ?", [now - 30.0 * 86400.0])?;
        let keep_hosts = sizes.len().saturating_sub(50);
        let kept: Map<String, Value> = sizes
            .into_iter()
            .skip(keep_hosts)
            .map(|(host, by_size)| {
                let by_size = match by_size {
                    Value::Object(m) => {
                        let skip = m.len().saturating_sub(10);
                        Value::Object(m.into_iter().skip(skip).collect())
                    }
                    other => other,
                };
                (host, by_size)
            })
            .collect();
        helm_core::jsonfile::save_json(state_dir, "probe_sizes.json", &kept)?;
        Ok(notices)
    }
}

/// Publishes the daily exposure notices (Python `notice_once` inside `finish`).
pub async fn announce(state: &AppState, notices: Vec<ExposureNotice>) -> ApiResult<()> {
    for n in notices {
        let (host, path) = (&n.host, &n.path);
        let data = ev(
            "exposure",
            &format!("{host}{path} answered 200 to a scanner, check it"),
            "Make sure this address is meant to be public.",
            &format!("{host}{path} a r\u{e9}pondu 200 \u{e0} un scanner, v\u{e9}rifiez-le"),
            "Assurez-vous que cette adresse doit \u{ea}tre publique.",
            json!({"host": host, "path": path}),
        );
        state.notice_once(&format!("exposure:{host}{path}"), 86400, "system", data).await?;
    }
    Ok(())
}

/// Python `probes(days)`: hits per category over the last `days` days (clamped 1..30), top paths and countries,
/// and the probes that got a real answer.
pub async fn probes(state: &AppState, days: i64) -> ApiResult<dto::Probes> {
    let days = days.clamp(1, 30);
    let now = state.now();
    let since_day = logline::utc_day(now - (days - 1) as f64 * 86400.0);
    let since_at = now - days as f64 * 86400.0;
    type Row = (String, String, i64, String, i64);
    type ExposedRow = (String, String, String, i64, i64, i64);
    let (rows, ip_counts, exposed) = state
        .db
        .call(move |con| {
            let mut stmt = con.prepare(
                "SELECT category, path, status, country, sum(count) n FROM probe_hits WHERE day >= ? GROUP BY category, path, status, country",
            )?;
            let rows: Vec<Row> = stmt
                .query_map([&since_day], |r| {
                    Ok((
                        r.get::<_, Option<String>>(0)?.unwrap_or_default(),
                        r.get::<_, Option<String>>(1)?.unwrap_or_default(),
                        r.get::<_, Option<i64>>(2)?.unwrap_or_default(),
                        r.get::<_, Option<String>>(3)?.unwrap_or_default(),
                        r.get::<_, Option<i64>>(4)?.unwrap_or_default(),
                    ))
                })?
                .collect::<rusqlite::Result<_>>()?;
            let mut stmt = con.prepare("SELECT category, count(DISTINCT ip) n FROM probe_ips WHERE day >= ? GROUP BY category")?;
            let ip_counts: HashMap<String, i64> = stmt
                .query_map([&since_day], |r| Ok((r.get::<_, Option<String>>(0)?.unwrap_or_default(), r.get::<_, i64>(1)?)))?
                .collect::<rusqlite::Result<_>>()?;
            let mut stmt =
                con.prepare("SELECT category, host, path, status, bytes, at FROM probe_exposed WHERE at >= ? ORDER BY at DESC")?;
            let exposed: Vec<ExposedRow> = stmt
                .query_map([since_at], |r| {
                    Ok((
                        r.get::<_, Option<String>>(0)?.unwrap_or_default(),
                        r.get::<_, Option<String>>(1)?.unwrap_or_default(),
                        r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                        r.get::<_, Option<i64>>(3)?.unwrap_or_default(),
                        r.get::<_, Option<i64>>(4)?.unwrap_or_default(),
                        r.get::<_, Option<i64>>(5)?.unwrap_or_default(),
                    ))
                })?
                .collect::<rusqlite::Result<_>>()?;
            Ok((rows, ip_counts, exposed))
        })
        .await?;
    let mut out: Vec<dto::ProbeCategory> = Vec::new();
    for cat in PROBE_CATEGORIES {
        let mine: Vec<&Row> = rows.iter().filter(|r| r.0 == cat.id).collect();
        if mine.is_empty() {
            continue;
        }
        let mut paths: Vec<dto::ProbePath> = Vec::new();
        let mut path_at: HashMap<&str, usize> = HashMap::new();
        let mut countries: Vec<(String, i64)> = Vec::new();
        for (_, path, status, country, n) in &mine {
            let i = *path_at.entry(path.as_str()).or_insert_with(|| {
                paths.push(dto::ProbePath { path: path.clone(), hits: 0, statuses: Map::new() });
                paths.len() - 1
            });
            if let Some(p) = paths.get_mut(i) {
                p.hits += n;
                let slot = p.statuses.entry(status.to_string()).or_insert(json!(0));
                *slot = json!(slot.as_i64().unwrap_or(0) + n);
            }
            match countries.iter_mut().find(|(c, _)| c == country) {
                Some((_, hits)) => *hits += n,
                None => countries.push((country.clone(), *n)),
            }
        }
        paths.sort_by_key(|p| std::cmp::Reverse(p.hits));
        paths.truncate(8);
        countries.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
        out.push(dto::ProbeCategory {
            id: cat.id.to_owned(),
            name_en: cat.en.to_owned(),
            name_fr: cat.fr.to_owned(),
            hits: mine.iter().map(|r| r.4).sum(),
            ips: ip_counts.get(cat.id).copied().unwrap_or(0),
            top_paths: paths,
            top_countries: countries.into_iter().take(5).map(|(code, hits)| dto::CountryHits { code, hits }).collect(),
            exposed: exposed
                .iter()
                .filter(|e| e.0 == cat.id)
                .map(|e| dto::Exposed { host: e.1.clone(), path: e.2.clone(), status: e.3, bytes: e.4, last_at: e.5 })
                .collect(),
        });
    }
    let total = out.iter().map(|c| c.hits).sum();
    out.sort_by_key(|c| std::cmp::Reverse(c.hits));
    Ok(dto::Probes { total, categories: out, exposed_count: exposed.len() as i64 })
}
