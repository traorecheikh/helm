//! Per-site statistics of the routed hosts over 24 h (Python `new_site`, `aggregate_web`, `web_stats`).

use crate::dto::{self, Measure};
use crate::logline::{self, Origins};
use helm_core::geo::GeoDb;
use helm_core::prelude::*;
use helm_core::util::percentile;
use ipnet::IpNet;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;

/// Duration samples kept per site.
pub const SAMPLES_MAX: usize = 100_000;
/// Paths tracked per site.
pub const PATHS_MAX: usize = 2000;
/// Duration samples kept per path.
pub const PATH_SAMPLES_MAX: usize = 200;
/// Distinct visitors counted per site (Python kept them all).
pub const VISITORS_MAX: usize = 1_000_000;
/// The window of `GET /web`.
pub const WINDOW: f64 = 86400.0;

#[derive(Debug, Default)]
struct PathStat {
    count: i64,
    total_ms: f64,
    errors: i64,
    samples: Vec<f64>,
}

/// Python `new_site()`: the running totals of one host.
#[derive(Debug, Default)]
pub struct SiteStats {
    requests: i64,
    minutes: HashMap<String, i64>,
    errors: i64,
    ms: Vec<f64>,
    paths: Vec<(String, PathStat)>,
    path_at: HashMap<String, usize>,
    countries: Vec<(String, i64)>,
    visitors: HashSet<String>,
}

impl SiteStats {
    fn add(&mut self, ts: &str, e: &logline::Entry, minute_set: &HashSet<String>, status: i64, ip: String, code: String) {
        let ms = logline::duration_ms(e);
        self.requests += 1;
        let minute = logline::cut(ts, 16);
        if minute_set.contains(&minute) {
            *self.minutes.entry(minute).or_insert(0) += 1;
        }
        if status >= 500 {
            self.errors += 1;
        }
        if self.ms.len() < SAMPLES_MAX {
            self.ms.push(ms);
        }
        let path = logline::cut(&logline::text(e, "RequestPath"), 120);
        let index = match self.path_at.get(&path) {
            Some(i) => Some(*i),
            None if self.paths.len() < PATHS_MAX => {
                self.paths.push((path.clone(), PathStat::default()));
                self.path_at.insert(path, self.paths.len() - 1);
                Some(self.paths.len() - 1)
            }
            None => None,
        };
        if let Some((_, p)) = index.and_then(|i| self.paths.get_mut(i)) {
            p.count += 1;
            p.total_ms += ms;
            p.errors += i64::from(status >= 500);
            if p.samples.len() < PATH_SAMPLES_MAX {
                p.samples.push(ms);
            }
        }
        if self.visitors.len() < VISITORS_MAX || self.visitors.contains(&ip) {
            self.visitors.insert(ip);
        }
        if !code.is_empty() {
            match self.countries.iter_mut().find(|(c, _)| *c == code) {
                Some((_, n)) => *n += 1,
                None => self.countries.push((code, 1)),
            }
        }
    }

    fn finish(self, host: &str, minute_keys: &[String]) -> dto::Site {
        let n = self.requests;
        let mut top: Vec<&(String, PathStat)> = self.paths.iter().collect();
        top.sort_by_key(|(_, p)| std::cmp::Reverse(p.count));
        let mut slow: Vec<(&String, i64, f64)> =
            self.paths.iter().filter(|(_, p)| p.count >= 3).map(|(k, p)| (k, p.count, percentile(&p.samples, 95.0))).collect();
        slow.sort_by(|a, b| b.2.total_cmp(&a.2));
        let mut countries = self.countries;
        countries.sort_by_key(|(_, k)| std::cmp::Reverse(*k));
        let measure = |v: &[f64], p: f64| if v.is_empty() { Measure::Nothing } else { Measure::Value(percentile(v, p)) };
        dto::Site {
            host: host.to_owned(),
            requests: n,
            requests_per_min: minute_keys.iter().map(|k| self.minutes.get(k).copied().unwrap_or(0)).collect(),
            errors_5xx: self.errors,
            error_rate: if n > 0 { Measure::Value(logline::py_round(100.0 * self.errors as f64 / n as f64, 2)) } else { Measure::Nothing },
            p50_ms: measure(&self.ms, 50.0),
            p95_ms: measure(&self.ms, 95.0),
            unique_visitors: self.visitors.len() as i64,
            top_paths: top
                .into_iter()
                .take(8)
                .map(|(k, p)| dto::SitePath {
                    path: k.clone(),
                    count: p.count,
                    avg_ms: Some(logline::py_round(p.total_ms / p.count.max(1) as f64, 1)),
                    errors_5xx: Some(p.errors),
                    p95_ms: None,
                })
                .collect(),
            slowest_paths: slow
                .into_iter()
                .take(5)
                .map(|(k, count, p95)| dto::SitePath { path: k.clone(), count, avg_ms: None, errors_5xx: None, p95_ms: Some(p95) })
                .collect(),
            countries: countries.into_iter().take(10).map(|(code, count)| dto::CountryCount { code, count }).collect(),
        }
    }
}

/// The 60 minute keys (`YYYY-MM-DDTHH:MM`) ending at `now`, oldest first.
pub fn minute_keys(now: f64) -> Vec<String> {
    (0..60).rev().map(|i| logline::cut(&helm_core::accesslog::utc_stamp(now - 60.0 * f64::from(i)), 16)).collect()
}

/// Python `aggregate_web(lines, hosts, nets, now)`: one [`dto::Site`] per routed host (sorted by host), from the
/// access-log lines of those hosts (the request host lower-cased, without port). `nets` are the Cloudflare networks
/// (client address behind Cloudflare, and `CF` as the country of an edge).
pub fn aggregate_web<I>(geo: &GeoDb, lines: I, hosts: &BTreeSet<String>, nets: &[IpNet], now: f64) -> Vec<dto::Site>
where
    I: IntoIterator<Item = (String, Vec<u8>)>,
{
    let keys = minute_keys(now);
    let minute_set: HashSet<String> = keys.iter().cloned().collect();
    let mut sites: HashMap<&str, SiteStats> = hosts.iter().map(|h| (h.as_str(), SiteStats::default())).collect();
    let mut origins = Origins::default();
    for (ts, line) in lines {
        let Some(e) = logline::parse(&line) else { continue };
        let host = logline::host_key(&e);
        let Some(site) = sites.get_mut(host.as_str()) else { continue };
        let Some(status) = logline::int(&e, "DownstreamStatus") else { continue };
        let ip = logline::real_ip(&e, nets);
        let code = origins.of(geo, &ip, nets);
        site.add(&ts, &e, &minute_set, status, ip, code);
    }
    hosts.iter().filter_map(|h| sites.remove(h.as_str()).map(|s| s.finish(h, &keys))).collect()
}

/// Python `web_stats()` for the given routed hosts: the last 24 h of the access log.
pub async fn web_stats_for(state: &AppState, hosts: Vec<String>) -> ApiResult<Arc<Vec<dto::Site>>> {
    let s = state.clone();
    let sites = tokio::task::spawn_blocking(move || {
        let hosts: BTreeSet<String> = hosts.into_iter().collect();
        let nets = helm_core::app::cloudflare(&s);
        let lines = helm_core::accesslog::access_lines(&s, WINDOW, helm_core::accesslog::DEFAULT_SCAN_CAP);
        aggregate_web(&s.geo, lines, &hosts, &nets, s.now())
    })
    .await?;
    Ok(Arc::new(sites))
}

/// Python `web_stats()`: the routed hosts come from watch (cached under `routed`).
pub async fn web_stats(state: &AppState) -> ApiResult<Arc<Vec<dto::Site>>> {
    let hosts = helm_watch::routed_hosts(state).await?;
    web_stats_for(state, hosts).await
}

/// `cached("web", 120, web_stats)`.
pub async fn web_cached(state: &AppState) -> ApiResult<Arc<Vec<dto::Site>>> {
    let s = state.clone();
    state.cached("web", 120.0, move || async move { web_stats(&s).await }).await
}
