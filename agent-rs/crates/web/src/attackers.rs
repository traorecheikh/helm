//! Per-address traffic of the last minutes, live attackers, threat alerts and web refusals (Python
//! `access_by_ip`, `live_attackers`, `threat_pass`, `web_rejections`).

use crate::dto;
use crate::logline;
use crate::patterns::{ASSET, ATTACK_PATH, ATTACK_TOOL_UA, HUMAN_FETCHER, SCANNER, SCANNER_UA, STRONG_ATTACK_PATH, SUSPECT_PATH, matches};
use helm_core::prelude::*;
use ipnet::IpNet;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Mutex;

pub use helm_shield::alerts::Alert;

/// Python's `scan_cap` for the per-address views (128 MiB).
pub const SCAN_CAP: u64 = 128 << 20;

/// One client address over the window (Python `access_by_ip` row).
#[derive(Debug, Clone, PartialEq)]
pub struct IpTraffic {
    /// Address.
    pub ip: String,
    /// Requests.
    pub hits: i64,
    /// Requests per status code, in first-seen order.
    pub statuses: Map<String, Value>,
    /// Host of the newest request (80 chars).
    pub host: String,
    /// `Cf-Ipcountry` of the newest request when it came through Cloudflare, else the zone lists' country.
    pub country: String,
    /// User agent of the newest request (120 chars).
    pub agent: String,
    /// Unix seconds of the newest request.
    pub last_seen: i64,
    /// Requests to attack paths on hosts that are not ours.
    pub probes: i64,
    /// 401, 403 and 429 answers.
    pub denied: i64,
    /// Top 5 paths.
    pub top_paths: Vec<dto::PathCount>,
    /// Distinct attack paths that count as life-ban evidence: a scanner User-Agent, or `Sec-Fetch-Site` none or
    /// same-origin.
    pub attacks: i64,
    /// Distinct attack paths without that proof of intent (a page elsewhere can make a browser request them).
    pub browser_attacks: i64,
    /// Evidence attack paths answered 2xx.
    pub leaks: i64,
    /// Attack paths answered 2xx, whatever the headers.
    pub exposed: i64,
    /// `/v1/` requests answered 2xx.
    pub api: i64,
    /// Static assets answered 2xx or 3xx.
    pub assets: i64,
    /// Requests that reached the server without the CDN.
    pub direct: i64,
}

impl IpTraffic {
    fn status_count(&self, code: &str) -> i64 {
        self.statuses.get(code).and_then(Value::as_i64).unwrap_or(0)
    }
}

/// What `access_by_ip` leaves out: the phones, the server itself and the trusted networks.
#[derive(Debug, Clone, Default)]
pub struct Exclusions {
    /// Phone and server addresses.
    pub owners: HashSet<String>,
    /// fail2ban's ignore list and the allowed addresses.
    pub trusted: Vec<IpNet>,
    /// `HELM_OWN_HOSTS`: requests to them are never probes.
    pub own_hosts: HashSet<String>,
}

/// Reads the exclusions of `access_by_ip` (Python: `phone_ips()`, `cached("host_ips", 3600, host_ips)`,
/// `ignore_list() + allowed_ips()`).
pub async fn exclusions(state: &AppState) -> ApiResult<Exclusions> {
    let mut owners: HashSet<String> = helm_core::hostinfo::phone_ips(state).await?.into_iter().collect();
    let s = state.clone();
    let hosts: BTreeSet<String> =
        state.cached("host_ips", 3600.0, move || async move { Ok(helm_core::hostinfo::host_ips(&s).await) }).await?;
    owners.extend(hosts);
    let mut trusted_text = helm_core::hostinfo::ignore_list(state);
    trusted_text.extend(helm_core::hostinfo::allowed_ips(state).await?);
    let trusted = trusted_text.iter().filter_map(|x| helm_core::net::net_or_none(x)).collect();
    let own_hosts = state.config.own_hosts.iter().map(|h| h.to_lowercase()).collect();
    Ok(Exclusions { owners, trusted, own_hosts })
}

struct Building {
    row: IpTraffic,
    attack_paths: HashSet<String>,
    browser_paths: HashSet<String>,
    stamp: String,
    paths: Vec<(String, i64)>,
    path_at: HashMap<String, usize>,
}

/// Python `access_by_ip(minutes)` on given lines (newest first): requests per public client address, in first-seen
/// order. Lines that are not JSON objects, from excluded or non-global addresses, or with an unreadable status or
/// start time are skipped.
pub fn access_by_ip<I>(geo: &helm_core::geo::GeoDb, lines: I, ex: &Exclusions, cloudflare: &[IpNet]) -> Vec<IpTraffic>
where
    I: IntoIterator<Item = (String, Vec<u8>)>,
{
    let mut per: Vec<Building> = Vec::new();
    let mut index: HashMap<String, usize> = HashMap::new();
    for (ts, line) in lines {
        let Some(e) = logline::parse(&line) else { continue };
        let ip = logline::real_ip(&e, cloudflare);
        if ex.owners.contains(&ip) || helm_core::net::in_networks(&ip, &ex.trusted) {
            continue;
        }
        if !helm_core::net::parse_ip(&ip).is_some_and(helm_core::net::is_global) {
            continue;
        }
        let Some(status) = logline::int(&e, "DownstreamStatus") else { continue };
        if logline::stamp_unix(&ts).is_none() {
            continue;
        }
        let path = logline::cut(&logline::path_without_query(&e), 80);
        let i = match index.get(&ip) {
            Some(i) => *i,
            None => {
                per.push(Building {
                    row: IpTraffic {
                        ip: ip.clone(),
                        hits: 0,
                        statuses: Map::new(),
                        host: logline::cut(&logline::text(&e, "RequestHost"), 80),
                        country: logline::cf_country(&e, cloudflare),
                        agent: logline::cut(&helm_core::accesslog::header(&e, "User-Agent"), 120),
                        last_seen: 0,
                        probes: 0,
                        denied: 0,
                        top_paths: Vec::new(),
                        attacks: 0,
                        browser_attacks: 0,
                        leaks: 0,
                        exposed: 0,
                        api: 0,
                        assets: 0,
                        direct: 0,
                    },
                    attack_paths: HashSet::new(),
                    browser_paths: HashSet::new(),
                    stamp: ts.clone(),
                    paths: Vec::new(),
                    path_at: HashMap::new(),
                });
                index.insert(ip.clone(), per.len() - 1);
                per.len() - 1
            }
        };
        let Some(b) = per.get_mut(i) else { continue };
        b.row.hits += 1;
        let ok = (200..300).contains(&status);
        let attack = matches(&ATTACK_PATH, &path);
        // Fail closed: a page elsewhere can make a browser request attack paths, even without a Referer, and a
        // browser's own headers prove nothing. Only a dedicated attack tool's User-Agent is evidence.
        let intent = matches(&ATTACK_TOOL_UA, &helm_core::accesslog::header(&e, "User-Agent"));
        b.row.exposed += i64::from(attack && ok);
        if attack && intent && matches(&STRONG_ATTACK_PATH, &path) {
            b.attack_paths.insert(path.clone());
            b.row.leaks += i64::from(ok);
        } else if attack {
            b.browser_paths.insert(path.clone());
        }
        b.row.api += i64::from(path.starts_with("/v1/") && ok);
        b.row.assets += i64::from(matches(&ASSET, &path) && (200..400).contains(&status));
        b.row.direct += i64::from(e.get("ClientHost").map(logline::py_str).is_some_and(|c| c == ip));
        let slot = b.row.statuses.entry(status.to_string()).or_insert(json!(0));
        *slot = json!(slot.as_i64().unwrap_or(0) + 1);
        match b.path_at.get(&path) {
            Some(j) => {
                if let Some(p) = b.paths.get_mut(*j) {
                    p.1 += 1;
                }
            }
            None => {
                b.path_at.insert(path.clone(), b.paths.len());
                b.paths.push((path.clone(), 1));
            }
        }
        let own_host = ex.own_hosts.contains(&logline::host_key(&e));
        b.row.probes += i64::from(!own_host && (matches(&SUSPECT_PATH, &path) || matches(&SCANNER, &path)));
        b.row.denied += i64::from(matches!(status, 401 | 403 | 429));
    }
    per.into_iter()
        .map(|mut b| {
            b.row.last_seen = logline::stamp_unix(&b.stamp).unwrap_or(0);
            b.row.attacks = b.attack_paths.len() as i64;
            b.row.browser_attacks = b.browser_paths.len() as i64;
            if b.row.country.is_empty() {
                b.row.country = geo.local_country(&b.row.ip);
            }
            b.paths.sort_by_key(|p| std::cmp::Reverse(p.1));
            b.row.top_paths = b.paths.into_iter().take(5).map(|(path, count)| dto::PathCount { path, count }).collect();
            b.row
        })
        .collect()
}

/// [`access_by_ip`] on the access log of the last `minutes`.
pub async fn access_by_ip_now(state: &AppState, minutes: i64) -> ApiResult<Vec<IpTraffic>> {
    let ex = exclusions(state).await?;
    let s = state.clone();
    let seconds = minutes.max(0) as f64 * 60.0;
    Ok(tokio::task::spawn_blocking(move || {
        let cf = helm_core::app::cloudflare(&s);
        access_by_ip(&s.geo, helm_core::accesslog::access_lines(&s, seconds, SCAN_CAP), &ex, &cf)
    })
    .await?)
}

// ---------------------------------------------------------------- live attackers

/// Signals from the ban tools used by `GET /security/live`.
#[derive(Debug, Clone, Default)]
pub struct LiveSignals {
    /// Addresses in a ban set (nft, CrowdSec decisions).
    pub banned: HashSet<String>,
    /// Labels per address (`fail2ban <jail>` for bans of the last hour, `CrowdSec <scenario>` for alerts).
    pub flagged: HashMap<String, Vec<String>>,
}

/// Python `live_attackers()` once the signals are read: addresses that were flagged, probed, were refused 5 times,
/// got 10 404s or made 300 requests; most recent first, at most 50.
pub fn attackers(per: Vec<IpTraffic>, signals: &LiveSignals, owner_nets: &[IpNet]) -> Vec<dto::Attacker> {
    let mut rows: Vec<dto::Attacker> = per
        .into_iter()
        .filter(|r| signals.flagged.contains_key(&r.ip) || r.probes > 0 || r.denied >= 5 || r.status_count("404") >= 10 || r.hits >= 300)
        .map(|r| {
            let flags: BTreeSet<String> = signals.flagged.get(&r.ip).into_iter().flatten().cloned().collect();
            dto::Attacker {
                banned: signals.banned.contains(&r.ip),
                flags: flags.into_iter().collect(),
                probably_you: helm_core::net::in_networks(&r.ip, owner_nets),
                ip: r.ip,
                hits: r.hits,
                statuses: r.statuses,
                host: r.host,
                country: r.country,
                agent: r.agent,
                last_seen: r.last_seen,
                probes: r.probes,
                denied: r.denied,
                top_paths: r.top_paths,
            }
        })
        .collect();
    rows.sort_by_key(|r| std::cmp::Reverse(r.last_seen));
    rows.truncate(50);
    rows
}

fn flag(flagged: &mut HashMap<String, Vec<String>>, ip: String, label: String) {
    flagged.entry(ip).or_default().push(label);
}

/// `source.ip or source.value` of a CrowdSec alert, and its scenario.
pub fn crowdsec_alert_source(a: &Value) -> (String, String) {
    let src = a.get("source").filter(|s| helm_core::py::truthy(s));
    let ip = src.and_then(|s| s.get("ip")).filter(|v| helm_core::py::truthy(v)).map(logline::py_str);
    let ip = ip.or_else(|| src.and_then(|s| s.get("value")).map(logline::py_str)).unwrap_or_default();
    let scenario = a.get("scenario").map(logline::py_str).unwrap_or_default();
    (ip, scenario)
}

/// Reads the ban signals (Python: `f2b_bans(limit=100)` of the last hour, `firewall_banned()`, CrowdSec decisions
/// and alerts of the last hour; a CrowdSec failure is ignored, a firewall failure fails the view).
pub async fn live_signals(state: &AppState) -> ApiResult<LiveSignals> {
    let since = state.now() - 3600.0;
    let mut flagged: HashMap<String, Vec<String>> = HashMap::new();
    for b in f2b_bans_or_empty(state, 100).await {
        if b.banned_at as f64 >= since {
            flag(&mut flagged, b.ip.clone(), format!("fail2ban {}", b.jail.as_deref().unwrap_or("")));
        }
    }
    let sh = crate::shield_io::shield(state);
    let mut banned: HashSet<String> = sh.firewall_banned(state).await?.into_iter().collect();
    if sh.crowdsec_installed(state) {
        match sh.crowdsec_decisions(state).await {
            Ok(decisions) => {
                banned.extend(decisions.iter().filter_map(|d| d.get("ip")).map(logline::py_str));
                match sh.crowdsec_alerts(state, "1h", 100).await {
                    Ok(alerts) => {
                        for a in alerts.iter().filter(|a| a.is_object()) {
                            let (ip, scenario) = crowdsec_alert_source(a);
                            flag(&mut flagged, ip, format!("CrowdSec {scenario}"));
                        }
                    }
                    Err(e) => tracing::debug!("live attackers: crowdsec alerts: {e}"),
                }
            }
            Err(e) => tracing::debug!("live attackers: crowdsec decisions: {e}"),
        }
    }
    Ok(LiveSignals { banned, flagged })
}

/// `f2b_bans(limit)`, empty (and logged) when fail2ban's database cannot be read.
pub async fn f2b_bans_or_empty(state: &AppState, limit: usize) -> Vec<helm_shield::dto::Ban> {
    match crate::shield_io::shield(state).f2b_bans(state, limit).await {
        Ok(bans) => bans,
        Err(e) => {
            tracing::warn!("fail2ban bans: {e}");
            Vec::new()
        }
    }
}

/// Python `live_attackers(minutes=15)`.
pub async fn live_attackers(state: &AppState) -> ApiResult<Vec<dto::Attacker>> {
    let per = access_by_ip_now(state, 15).await?;
    let signals = live_signals(state).await?;
    let nets = helm_core::hostinfo::owner_networks(state).await?;
    Ok(attackers(per, &signals, &nets))
}

// ---------------------------------------------------------------- threat alerts

/// Countries seen by the threat pass and when (Python `country_seen`).
#[derive(Debug, Default)]
pub struct CountrySeen(pub Mutex<HashMap<String, f64>>);

/// Python `threat_pass()`, first half: a spike of 100 requests in 5 minutes from a country not seen for a day
/// (never on the first pass, when nothing was learned yet, never for `NEVER_BLOCK` countries). Every country of
/// the window is then marked as seen now.
pub fn country_spikes(per: &[IpTraffic], seen: &mut HashMap<String, f64>, never_block: &BTreeSet<String>, now: f64) -> Vec<Alert> {
    let first = seen.is_empty();
    let mut hits: Vec<(&str, i64)> = Vec::new();
    for r in per {
        match hits.iter_mut().find(|(c, _)| *c == r.country) {
            Some((_, n)) => *n += r.hits,
            None => hits.push((&r.country, r.hits)),
        }
    }
    let mut batch = Vec::new();
    for (cc, n) in &hits {
        if cc.is_empty() || never_block.contains(*cc) || *n < 100 || first || now - seen.get(*cc).copied().unwrap_or(0.0) <= 86400.0 {
            continue;
        }
        let mut top: Option<&IpTraffic> = None;
        for r in per.iter().filter(|r| r.country == *cc) {
            if top.is_none_or(|t| r.hits > t.hits) {
                top = Some(r);
            }
        }
        let Some(top) = top else { continue };
        batch.push((
            "system".to_owned(),
            ev(
                "threat",
                &format!("Traffic spike from a new country: {cc}"),
                &format!("{n} requests in 5 min, mostly {}", top.ip),
                &format!("Pic de trafic depuis un nouveau pays : {cc}"),
                &format!("{n} requêtes en 5 min, surtout {}", top.ip),
                json!({"ip": top.ip}),
            ),
        ));
    }
    for (cc, _) in &hits {
        seen.insert((*cc).to_owned(), now);
    }
    batch
}

/// Python `threat_pass()`, second half: each address that is not banned and not near an owner phone, and that
/// probed or was refused 20 times.
pub fn address_threats(per: &[IpTraffic], banned: &HashSet<String>, owner_nets: &[IpNet]) -> Vec<Alert> {
    let mut batch = Vec::new();
    for r in per {
        if banned.contains(&r.ip) || helm_core::net::in_networks(&r.ip, owner_nets) || !(r.probes > 0 || r.denied >= 20) {
            continue;
        }
        let what = r.top_paths.first().map(|p| p.path.as_str()).unwrap_or("");
        let cc = if r.country.is_empty() { "?" } else { r.country.as_str() };
        let (title, title_fr) = if r.probes > 0 {
            (format!("{} ({cc}) is probing {what}", r.ip), format!("{} ({cc}) sonde {what}", r.ip))
        } else {
            (format!("{} ({cc}) was refused {} times", r.ip, r.denied), format!("{} ({cc}) a été refusée {} fois", r.ip, r.denied))
        };
        let message = format!("{} requests on {} in 5 min, not banned yet", r.hits, r.host);
        let message_fr = format!("{} requêtes sur {} en 5 min, pas encore bannie", r.hits, r.host);
        batch.push(("system".to_owned(), ev("threat", &title, &message, &title_fr, &message_fr, json!({"ip": r.ip}))));
    }
    batch
}

/// Python `threat_pass()` (every 60 s): alerts on attacks of the last 5 minutes through shield's `emit`. The countries are
/// learned before the ban sets are read, like Python (a failing `nft` still teaches them).
pub async fn threat_pass(state: AppState) -> ApiResult<()> {
    let now = state.now();
    let per = access_by_ip_now(&state, 5).await?;
    let never_block = helm_core::geo::never_block(&state.config);
    let mut batch = {
        let seen = state.module::<CountrySeen>();
        let Ok(mut map) = seen.0.lock() else { return Err(ApiError::internal("country_seen lock poisoned")) };
        country_spikes(&per, &mut map, &never_block, now)
    };
    // Unknown hosts (a made-up Host header) never reach the phone; if the routes cannot be read, no alert.
    let known = helm_watch::uptime::routed_hosts(&state).await.unwrap_or_default();
    exposure_alerts(&state, &per, &known, now);
    let banned: HashSet<String> = crate::shield_io::shield(&state).firewall_banned(&state).await?.into_iter().collect();
    let nets = helm_core::hostinfo::owner_networks(&state).await?;
    batch.extend(address_threats(&per, &banned, &nets));
    crate::shield_io::shield(&state).emit(&state, batch);
    Ok(())
}

const EXPOSURE_ALERTS_PER_PASS: usize = 5;

/// When each site last raised an exposure alert.
#[derive(Debug, Default)]
pub struct ExposureSeen(pub Mutex<HashMap<String, f64>>);

/// One alert per site and hour when it answers an attack path with 2xx. Published directly, not through `emit`:
/// its per-address deduplication would hide the address alerts.
pub fn exposure_alerts(state: &AppState, per: &[IpTraffic], known: &[String], now: f64) {
    // The Host header is the client's: normalised, and at most EXPOSURE_ALERTS_PER_PASS alerts, so made-up hosts
    // cannot flood the phone.
    let mut per_host: Vec<(String, i64)> = Vec::new();
    for r in per.iter().filter(|r| r.exposed > 0) {
        let host = r.host.split(':').next().unwrap_or_default().trim_end_matches('.').to_lowercase();
        if !known.iter().any(|k| k.eq_ignore_ascii_case(&host)) {
            continue;
        }
        match per_host.iter_mut().find(|(h, _)| *h == host) {
            Some((_, n)) => *n += r.exposed,
            None => per_host.push((host, r.exposed)),
        }
    }
    let seen = state.module::<ExposureSeen>();
    let Ok(mut seen) = seen.0.lock() else { return };
    seen.retain(|_, at| now - *at < 86_400.0);
    let mut sent = 0;
    for (host, n) in per_host {
        let host = host.as_str();
        if sent >= EXPOSURE_ALERTS_PER_PASS {
            break;
        }
        if now - seen.get(host).copied().unwrap_or(f64::NEG_INFINITY) < 3600.0 {
            continue;
        }
        seen.insert(host.to_owned(), now);
        let data = ev(
            "threat",
            &format!("{host} answered an attack path with 2xx"),
            &format!("{n} requests in 5 min: check what the site exposes"),
            &format!("{host} a répondu 2xx sur un chemin d\u{2019}attaque"),
            &format!("{n} requêtes en 5 min : vérifiez ce que le site expose"),
            json!({}),
        );
        state.publish("system", data, false);
        sent += 1;
    }
}

/// Score bar of a life ban.
pub const LIFE_BAN_SCORE: i64 = 8;
/// Senegalese mobile addresses sit behind carrier NAT: one ban reaches many subscribers.
pub const LIFE_BAN_SCORE_SN: i64 = 14;

/// The judge's weighing of one address.
#[derive(Debug, Clone, PartialEq)]
pub struct Verdict {
    /// Total score.
    pub score: i64,
    /// Bar the score must reach.
    pub bar: i64,
    /// Ban for life.
    pub life: bool,
    /// Signed reasons (`+4 1 attack paths`).
    pub why: Vec<String>,
}

/// Weighs the evidence of one address; a life ban needs an unambiguous attack path and a score at the bar.
pub fn judge(r: &IpTraffic, past_bans: i64, probably_you: bool) -> Verdict {
    let (mut score, mut why) = (0, Vec::new());
    let mut add = |points: i64, reason: String| {
        score += points;
        why.push(format!("{points:+} {reason}"));
    };
    if r.attacks > 0 {
        add(4 + 2 * (r.attacks.min(6) - 1), format!("{} attack paths", r.attacks));
    }
    if r.leaks > 0 {
        add(6, "an attack path answered 2xx".into());
    }
    if matches(&SCANNER_UA, &r.agent) {
        add(2, "scanner or bare client".into());
    }
    if r.direct > 0 && r.attacks > 0 {
        add(2, "bypassed the CDN".into());
    }
    if r.hits >= 10 && r.status_count("404") as f64 >= 0.8 * r.hits as f64 {
        add(2, "mostly 404".into());
    }
    if past_bans > 0 {
        add(2 * past_bans.min(3), format!("banned {past_bans}× before"));
    }
    if matches(&HUMAN_FETCHER, &r.agent) {
        add(-8, "assistant reading for a person".into());
    }
    if r.api > 0 {
        add(-6, "real API client".into());
    }
    if r.assets >= 3 {
        add(-3, "loaded the site like a browser".into());
    }
    let bar = if r.country == "SN" { LIFE_BAN_SCORE_SN } else { LIFE_BAN_SCORE };
    let life = r.attacks > 0 && !probably_you && score >= bar;
    Verdict { score, bar, life, why }
}

/// Every 60 s: bans for life the addresses of the last 15 minutes the [`judge`] condemns, never an operator, an
/// owner's network or an address already banned.
pub async fn judge_pass(state: AppState) -> ApiResult<()> {
    let owners = helm_core::hostinfo::owner_networks(&state).await?;
    let operators = helm_core::hostinfo::operator_ips(&state).await?;
    let sh = crate::shield_io::shield(&state);
    let mut banned: HashSet<String> = sh.firewall_banned(&state).await?.into_iter().collect();
    if sh.crowdsec_installed(&state) {
        banned.extend(sh.crowdsec_decisions(&state).await?.iter().filter_map(|d| d.get("ip")).map(logline::py_str));
    }
    for r in access_by_ip_now(&state, 15).await? {
        if banned.contains(&r.ip) || operators.contains(&r.ip) || r.attacks == 0 || helm_core::net::in_networks(&r.ip, &owners) {
            continue;
        }
        // Same refusals as a manual ban: phones, this server, Cloudflare, private and never-blocked addresses.
        if helm_shield::bans::ban_protected(&state, &r.ip, "").await?.is_some() {
            continue;
        }
        let past = helm_shield::f2b_bans(&state, None, Some(&r.ip), false).await?.len() as i64;
        let v = judge(&r, past, false);
        if !v.life {
            continue;
        }
        if let Err(e) = helm_shield::bans::ban(&state, &r.ip, "judge", "permanent").await {
            tracing::warn!("judge ban {}: {e}", r.ip);
            continue;
        }
        let detail = format!("score {}/{}: {}", v.score, v.bar, v.why.join(", "));
        state.audit("judge", "life_ban", format!("{} {detail}", r.ip), &r.ip).await?;
        let data = json!({"id": format!("judge-{}", r.ip), "ip": r.ip, "source": "judge", "reason": detail, "reasonFr": detail});
        if let Value::Object(map) = data {
            state.publish("ban", map, false);
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- web refusals

/// Python `web_rejections(minutes)` on given lines: 4xx answers per public client address, the 25 busiest.
pub fn web_rejections<I>(geo: &helm_core::geo::GeoDb, lines: I, cloudflare: &[IpNet]) -> Vec<dto::SecurityEvent>
where
    I: IntoIterator<Item = (String, Vec<u8>)>,
{
    struct Row {
        ip: String,
        n: i64,
        n429: i64,
        at: i64,
        host: String,
        country: String,
    }
    let mut rows: Vec<Row> = Vec::new();
    let mut index: HashMap<String, usize> = HashMap::new();
    for (ts, line) in lines {
        let Some(e) = logline::parse(&line) else { continue };
        let Some(status) = logline::int(&e, "DownstreamStatus") else { continue };
        if !(400..500).contains(&status) {
            continue;
        }
        let ip = logline::real_ip(&e, cloudflare);
        if !helm_core::net::parse_ip(&ip).is_some_and(helm_core::net::is_global) {
            continue;
        }
        let i = match index.get(&ip) {
            Some(i) => *i,
            None => {
                let Some(at) = logline::stamp_unix(&ts) else { continue };
                rows.push(Row {
                    ip: ip.clone(),
                    n: 0,
                    n429: 0,
                    at,
                    host: logline::cut(&logline::text(&e, "RequestHost"), 80),
                    country: logline::cf_country(&e, cloudflare),
                });
                index.insert(ip, rows.len() - 1);
                rows.len() - 1
            }
        };
        if let Some(r) = rows.get_mut(i) {
            r.n += 1;
            r.n429 += i64::from(status == 429);
        }
    }
    rows.sort_by_key(|r| std::cmp::Reverse(r.n));
    rows.into_iter()
        .take(25)
        .map(|r| dto::SecurityEvent {
            at: r.at,
            source: "web".to_owned(),
            country: if r.country.is_empty() { geo.local_country(&r.ip) } else { r.country },
            ip: r.ip,
            what: r.host,
            count: r.n,
            count_429: Some(r.n429),
            by: None,
        })
        .collect()
}

/// [`web_rejections`] on the access log of the last `minutes`.
pub async fn web_rejections_now(state: &AppState, minutes: i64) -> ApiResult<Vec<dto::SecurityEvent>> {
    let s = state.clone();
    let seconds = minutes.max(0) as f64 * 60.0;
    Ok(tokio::task::spawn_blocking(move || {
        let cf = helm_core::app::cloudflare(&s);
        web_rejections(&s.geo, helm_core::accesslog::access_lines(&s, seconds, SCAN_CAP), &cf)
    })
    .await?)
}
