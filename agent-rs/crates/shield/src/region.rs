//! Country blocking (Python `geo_config`, `blocked_codes`, `trusted`, `geo_rules`, `geo_apply`, `geo_applied`,
//! `geo_overview`, `write_zone`, `geo_refresh`, `geo_watcher`), the SSH lock (`ssh_lock_apply`) and
//! `firewall_refresh`.

use crate::bans::{f2b_bans, manual_bans, stalwart_bans};
use crate::nft::{INTERVAL, nft_drop_table, nft_elements, nft_load, nft_set};
use crate::util::{py_str, soft, warn};
use crate::{ShieldState, dto, lockdown};
use helm_core::geo::{CONTINENTS, COUNTRIES, country_meta, is_country, zone_path, zone_ranges, zone_size};
use helm_core::hostinfo::{allowed_ips, ignore_list, phone_ips};
use helm_core::net::{PRIVATE4, PRIVATE6, collapse, is_public, net_or_none};
use helm_core::prelude::*;
use helm_core::runner::RunnerExt;
use std::collections::{BTreeSet, HashMap};
use std::io::Read;
use std::path::Path;

/// Python `GEO_OPEN_PORTS`: SMTP (most senders live in blocked countries) and port 80 (Let's Encrypt validates from
/// several continents) stay open.
pub const GEO_OPEN_PORTS: [i64; 2] = [25, 80];

/// Python `NEVER_BLOCK`.
pub fn never_block(s: &AppState) -> BTreeSet<String> {
    helm_core::geo::never_block(&s.config)
}

/// Python `geo_config()`: `STATE/geo.json`, default `{"countries": [], "continents": []}`.
pub fn geo_config(s: &AppState) -> Value {
    helm_core::jsonfile::load_json(&s.config.paths.state, "geo.json", json!({"countries": [], "continents": []}))
}

/// Python `blocked_codes(config)`: countries asked plus every country of the continents asked, minus the
/// always-allowed ones, sorted.
pub fn blocked_codes(s: &AppState, config: &Value) -> Vec<String> {
    let list = |key: &str| config.get(key).and_then(Value::as_array).cloned().unwrap_or_default();
    let mut codes: BTreeSet<String> = list("countries").iter().map(|c| py_str(c).to_uppercase()).filter(|c| is_country(c)).collect();
    let continents: BTreeSet<String> = list("continents").iter().filter_map(|c| c.as_str().map(str::to_owned)).collect();
    codes.extend(COUNTRIES.iter().filter(|c| continents.contains(c.continent)).map(|c| c.code.to_owned()));
    let never = never_block(s);
    codes.into_iter().filter(|c| !never.contains(c)).collect()
}

/// Python `trusted(keep_open, home, cloudflare)`: every address Helm's own rules must never cut off (allowed IPs,
/// paired phones, private networks, loopback, Cloudflare and, when asked, the always-allowed home countries), merged
/// per family.
pub async fn trusted(s: &AppState, keep_open: &[String], home: bool, cloudflare: bool) -> ApiResult<(Vec<String>, Vec<String>)> {
    let mut sources = ignore_list(s);
    sources.extend(allowed_ips(s).await?);
    sources.extend(PRIVATE4.iter().chain(PRIVATE6).map(|x| (*x).to_owned()));
    sources.push("127.0.0.0/8".to_owned());
    sources.extend(keep_open.iter().filter(|x| !x.is_empty()).cloned());
    sources.extend(phone_ips(s).await?);
    if cloudflare {
        sources.extend(helm_core::net::cloudflare_ranges(&s.config.paths.perimeter));
    }
    if home {
        let codes: Vec<String> = never_block(s).into_iter().collect();
        sources.extend(zone_ranges(&s.config.paths.state, &codes, 4));
        sources.extend(zone_ranges(&s.config.paths.state, &codes, 6));
    }
    Ok((collapse(&sources, 4), collapse(&sources, 6)))
}

/// Python `geo_rules(config, keep_open)`: the `helm-geo` table and the number of ranges blocked.
pub async fn geo_rules(s: &AppState, config: &Value, keep_open: &[String]) -> ApiResult<(String, usize)> {
    let codes = blocked_codes(s, config);
    let v4 = zone_ranges(&s.config.paths.state, &codes, 4);
    let v6 = zone_ranges(&s.config.paths.state, &codes, 6);
    if v4.is_empty() {
        return Err(ApiError::bad("The country IP lists are not downloaded yet, nothing was blocked. Try again in a few minutes."));
    }
    let (allow4, allow6) = trusted(s, keep_open, false, true).await?;
    let mut rules = vec![
        "table inet helm-geo".to_owned(),
        "delete table inet helm-geo".to_owned(),
        "table inet helm-geo {".to_owned(),
        nft_set("allow4", 4, &allow4, INTERVAL),
        nft_set("allow6", 6, &allow6, INTERVAL),
        nft_set("blocked4", 4, &v4, INTERVAL),
        nft_set("blocked6", 6, &v6, INTERVAL),
    ];
    let ports: Vec<String> = GEO_OPEN_PORTS.iter().map(i64::to_string).collect();
    for hook in ["input", "forward"] {
        rules.push(format!(
            " chain {hook} {{ type filter hook {hook} priority filter - 5; policy accept; ct state established,related accept; \
             iif lo accept; tcp dport {{ {} }} accept; ip saddr @allow4 accept; ip6 saddr @allow6 accept; \
             ip saddr @blocked4 drop; ip6 saddr @blocked6 drop; }}",
            ports.join(", ")
        ));
    }
    rules.push("}".to_owned());
    Ok((rules.join("\n"), v4.len() + v6.len()))
}

/// Python `geo_apply(config, keep_open)` (takes the firewall lock).
pub async fn geo_apply(s: &AppState, config: &Value, keep_open: &[String]) -> ApiResult<usize> {
    let shield = s.module::<ShieldState>();
    let _guard = shield.firewall.lock().await;
    geo_apply_locked(s, config, keep_open).await
}

/// [`geo_apply`] for a caller that holds the firewall lock.
pub async fn geo_apply_locked(s: &AppState, config: &Value, keep_open: &[String]) -> ApiResult<usize> {
    if blocked_codes(s, config).is_empty() {
        nft_drop_table(s, "helm-geo").await;
        return Ok(0);
    }
    let (rules, count) = geo_rules(s, config, keep_open).await?;
    nft_load(s, &rules, "region").await?;
    Ok(count)
}

/// Python `geo_applied()`.
pub async fn geo_applied(s: &AppState) -> dto::GeoApplied {
    let v4 = nft_elements(s, "helm-geo", "blocked4").await;
    let v6 = nft_elements(s, "helm-geo", "blocked6").await;
    dto::GeoApplied {
        active: v4.is_some(),
        ranges: v4.unwrap_or(0).saturating_add(v6.unwrap_or(0)),
        requested: i64::try_from(blocked_codes(s, &geo_config(s)).len()).unwrap_or(i64::MAX),
        ipv6: v6.unwrap_or(0) != 0,
        open_ports: GEO_OPEN_PORTS.to_vec(),
    }
}

/// The cached part of `GET /geo` (Python `geo_overview()`, cache key `geo`, 30 s).
#[derive(Debug, Clone, PartialEq)]
pub struct GeoOverview {
    pub countries: Vec<dto::GeoCountry>,
    pub continents: Vec<dto::GeoContinent>,
    pub recent: Vec<dto::GeoBan>,
    pub blocked_countries: Vec<String>,
    pub total_bans: i64,
    pub always_allowed: Vec<String>,
    pub zones_loaded: bool,
}

const IP_CHARS: &str = "[0-9a-fA-F.:]+";

/// Python `FAILED_SSH.search(line).group(1)`. The Python pattern has a lookahead (`for (?!invalid user)`), which the
/// regex crate does not support: the `Failed ... for` alternative is matched separately and the leftmost match of the
/// whole alternation wins, as with Python's backtracking engine.
pub fn failed_ssh_ip(line: &str) -> Option<&str> {
    static OTHERS: crate::util::Re = std::sync::LazyLock::new(|| {
        crate::util::re(&format!(
            r"(?:Invalid user \S* from|authenticating user \S+|maximum authentication attempts exceeded for .* from) ({IP_CHARS})"
        ))
    });
    static FAILED_AT: crate::util::Re = std::sync::LazyLock::new(|| crate::util::re("Failed (?:password|publickey) for "));
    static TAIL: crate::util::Re = std::sync::LazyLock::new(|| crate::util::re(&format!(r"^.* from ({IP_CHARS})")));
    let other = OTHERS.as_ref().and_then(|re| re.captures(line)).and_then(|c| Some((c.get(0)?.start(), c.get(1)?.as_str())));
    let mut failed = None;
    if let (Some(at), Some(tail)) = (FAILED_AT.as_ref(), TAIL.as_ref()) {
        for m in at.find_iter(line) {
            let rest = line.get(m.end()..).unwrap_or_default();
            if rest.starts_with("invalid user") {
                continue;
            }
            if let Some(ip) = tail.captures(rest).and_then(|c| c.get(1)) {
                failed = Some((m.start(), ip.as_str()));
                break;
            }
        }
    }
    match (other, failed) {
        (Some(o), Some(f)) => Some(if f.0 < o.0 { f.1 } else { o.1 }),
        (o, f) => o.or(f).map(|x| x.1),
    }
}

/// Python `geo_overview()`.
pub async fn geo_overview(s: &AppState) -> ApiResult<GeoOverview> {
    let config = geo_config(s);
    let blocked: BTreeSet<String> = blocked_codes(s, &config).into_iter().collect();
    let never = never_block(s);
    let mut stats: HashMap<String, (i64, i64)> = HashMap::new();
    let mut bans: Vec<dto::Ban> = f2b_bans(s, None, None, true).await?.into_iter().filter(|b| is_public(&b.ip)).collect();
    bans.extend(stalwart_bans(s).await);
    bans.extend(manual_bans(s).await?);
    let now = s.now();
    for b in bans.iter_mut().take(500) {
        let mut cc = s.geo.local_country(&b.ip);
        if cc.is_empty() {
            cc = s.geo.country(&s.config, &s.http, now, &b.ip).await;
        }
        if !cc.is_empty() {
            stats.entry(cc.clone()).or_default().0 += 1;
        }
        b.country = Some(cc);
    }
    let journal = s.runner.run_text(&["journalctl", "-u", "ssh", "--since", "-24h", "--no-pager", "-q", "-o", "cat"], 60).await;
    for line in journal.lines() {
        if let Some(ip) = failed_ssh_ip(line) {
            let cc = s.geo.local_country(ip);
            if !cc.is_empty() {
                stats.entry(cc).or_default().1 += 1;
            }
        }
    }
    let countries: Vec<dto::GeoCountry> = COUNTRIES
        .iter()
        .map(|m| {
            let (bans, attempts) = stats.get(m.code).copied().unwrap_or_default();
            dto::GeoCountry {
                code: m.code.to_owned(),
                name: m.name.to_owned(),
                continent: m.continent.to_owned(),
                bans,
                attempts_24h: attempts,
                blocked: blocked.contains(m.code),
                protected: never.contains(m.code),
            }
        })
        .collect();
    let asked: Vec<&Value> = config.get("continents").and_then(Value::as_array).map(|a| a.iter().collect()).unwrap_or_default();
    let continents = CONTINENTS
        .iter()
        .map(|c| dto::GeoContinent {
            name: (*c).to_owned(),
            blocked: asked.iter().any(|a| a.as_str() == Some(c)),
            countries: i64::try_from(COUNTRIES.iter().filter(|m| m.continent == *c).count()).unwrap_or(0),
            bans: countries.iter().filter(|r| r.continent == *c).map(|r| r.bans).sum(),
        })
        .collect();
    let mut recent: Vec<&dto::Ban> = bans.iter().take(500).collect();
    recent.sort_by_key(|b| std::cmp::Reverse(b.banned_at));
    let recent = recent
        .into_iter()
        .take(25)
        .map(|b| dto::GeoBan {
            ip: b.ip.clone(),
            country: b.country.clone().unwrap_or_default(),
            source: b.source.clone(),
            at: b.banned_at,
        })
        .collect();
    Ok(GeoOverview {
        countries,
        continents,
        recent,
        blocked_countries: blocked.into_iter().collect(),
        total_bans: i64::try_from(bans.len()).unwrap_or(i64::MAX),
        always_allowed: never.into_iter().collect(),
        zones_loaded: s.geo.zones_loaded(),
    })
}

/// `cached("geo", 30, geo_overview)`.
pub async fn geo_overview_cached(s: &AppState) -> ApiResult<GeoOverview> {
    let st = s.clone();
    s.cached("geo", 30.0, move || async move { geo_overview(&st).await }).await
}

// ------------------------------------------------------------------------------------------------------- zones

/// Python `write_zone(path, data)`: keeps the valid networks of the zone's family (`zones6/` is IPv6), refuses an
/// empty list or one that lost more than half of the current file (a broken download), replaces atomically.
pub fn write_zone(path: &Path, data: &[u8]) -> std::io::Result<bool> {
    let ipv6 = path.parent().and_then(Path::file_name).is_some_and(|n| n == "zones6");
    let text = String::from_utf8_lossy(data);
    let nets: Vec<String> = text.lines().filter_map(net_or_none).filter(|n| n.addr().is_ipv6() == ipv6).map(|n| n.to_string()).collect();
    let before = std::fs::read_to_string(path).map(|t| t.lines().filter(|l| !l.trim().is_empty()).count()).unwrap_or(0);
    if nets.is_empty() || nets.len() < before / 2 {
        return Ok(false);
    }
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    std::fs::write(&tmp, format!("{}\n", nets.join("\n")))?;
    std::fs::rename(&tmp, path)?;
    Ok(true)
}

/// Biggest archive accepted from ipdeny (the real ones are about 1 MB).
const MAX_ARCHIVE: usize = 64 << 20;
/// Biggest zone file read from an archive.
const MAX_ZONE: u64 = 16 << 20;

/// Extracts `<cc>.zone` members of a (gzipped) tarball into the zone folder of `family`.
fn unpack_zones(state_dir: &Path, family: u8, raw: &[u8]) -> std::io::Result<()> {
    let folder = zone_path(state_dir, "xx", family).parent().map(Path::to_path_buf).unwrap_or_default();
    std::fs::create_dir_all(&folder)?;
    let reader: Box<dyn Read> = if raw.starts_with(&[0x1f, 0x8b]) { Box::new(flate2::read::GzDecoder::new(raw)) } else { Box::new(raw) };
    let mut archive = tar::Archive::new(reader);
    for entry in archive.entries()? {
        let entry = entry?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let name = entry.path()?.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let code = name.strip_suffix(".zone").unwrap_or_default();
        if code.len() != 2 || !code.bytes().all(|b| b.is_ascii_lowercase()) || !is_country(&code.to_uppercase()) {
            continue;
        }
        let mut data = Vec::new();
        entry.take(MAX_ZONE).read_to_end(&mut data)?;
        write_zone(&zone_path(state_dir, code, family), &data)?;
    }
    Ok(())
}

/// Python `geo_refresh()`: downloads both ipdeny archives (120 s each), rewrites the zone files, reloads the index.
/// Off when `HELM_NO_EXTERNAL_LOOKUPS=1`.
pub async fn geo_refresh(s: &AppState) -> ApiResult<()> {
    if s.config.no_lookups {
        return Ok(());
    }
    for (family, url) in s.config.zone_sources.clone() {
        let resp = s
            .http
            .get(&url)
            .timeout(std::time::Duration::from_secs(120))
            .send()
            .await
            .map_err(|e| ApiError::internal(format!("{url}: {e}")))?;
        if !resp.status().is_success() {
            return Err(ApiError::internal(format!("{url}: HTTP {}", resp.status())));
        }
        if resp.content_length().is_some_and(|n| n > MAX_ARCHIVE as u64) {
            return Err(ApiError::internal(format!("{url}: archive too large")));
        }
        let raw = resp.bytes().await.map_err(|e| ApiError::internal(format!("{url}: {e}")))?;
        if raw.len() > MAX_ARCHIVE {
            return Err(ApiError::internal(format!("{url}: archive too large")));
        }
        let dir = s.config.paths.state.clone();
        tokio::task::spawn_blocking(move || unpack_zones(&dir, family, &raw)).await??;
    }
    s.geo.reload(&s.config.paths.state);
    Ok(())
}

// ------------------------------------------------------------------------------------------------- SSH lock

/// Python `ssh_lock_apply()` (takes the firewall lock).
pub async fn ssh_lock_apply(s: &AppState) -> ApiResult<usize> {
    let shield = s.module::<ShieldState>();
    let _guard = shield.firewall.lock().await;
    ssh_lock_apply_locked(s).await
}

/// SSH only from the always-allowed countries, paired phones and allowed IPs. Off unless
/// `HELM_SSH_ALLOW_COUNTRIES` is set; off while a home country's list is missing (never lock the owner out on a
/// guess); a refused rule set leaves SSH open (logged).
pub async fn ssh_lock_apply_locked(s: &AppState) -> ApiResult<usize> {
    let never = never_block(s);
    if never.is_empty() {
        nft_drop_table(s, "helm-ssh").await;
        return Ok(0);
    }
    let missing: Vec<&String> = never.iter().filter(|cc| zone_size(&s.config.paths.state, cc) == 0).collect();
    if !missing.is_empty() {
        let list: Vec<&str> = missing.iter().map(|x| x.as_str()).collect();
        warn("ssh lock", &format!("no IP list for {} yet, SSH stays open", list.join(", ")));
        nft_drop_table(s, "helm-ssh").await;
        return Ok(0);
    }
    let (allow4, allow6) = trusted(s, &[], true, false).await?;
    let v6_ready = never.iter().all(|cc| zone_path(&s.config.paths.state, cc, 6).exists());
    let mut chain = "tcp dport 22 ip saddr @allow4 accept; tcp dport 22 meta nfproto ipv4 drop;".to_owned();
    if v6_ready {
        chain.push_str(" tcp dport 22 ip6 saddr @allow6 accept; tcp dport 22 meta nfproto ipv6 drop;");
    }
    let rules = [
        "table inet helm-ssh".to_owned(),
        "delete table inet helm-ssh".to_owned(),
        "table inet helm-ssh {".to_owned(),
        nft_set("allow4", 4, &allow4, INTERVAL),
        nft_set("allow6", 6, &allow6, INTERVAL),
        format!(" chain input {{ type filter hook input priority filter - 6; policy accept; {chain} }}"),
        "}".to_owned(),
    ];
    match nft_load(s, &rules.join("\n"), "SSH").await {
        Ok(()) => Ok(allow4.len() + allow6.len()),
        Err(ApiError::BadRequest(m)) => {
            warn("ssh lock", &m);
            Ok(0)
        }
        Err(e) => Err(e),
    }
}

/// Python `firewall_refresh()`: a phone or an allowed IP changed, rebuild every Helm rule set that must keep them
/// open (SSH lock, region blocking, lockdown). A refused rule set is logged; the others are still rebuilt.
pub async fn firewall_refresh(s: &AppState) -> ApiResult<()> {
    let shield = s.module::<ShieldState>();
    let _guard = shield.firewall.lock().await;
    ssh_lock_apply_locked(s).await?;
    let config = geo_config(s);
    if !blocked_codes(s, &config).is_empty() {
        soft(geo_apply_locked(s, &config, &[]).await.map(|_| ()), "geo refresh")?;
    }
    let until = lockdown::saved_until(s);
    if until > s.now() {
        soft(lockdown::panic_apply_locked(s, until, None).await, "panic refresh")?;
    }
    Ok(())
}

/// State of [`geo_watcher`] between two rounds.
#[derive(Debug, Default)]
pub struct GeoWatch {
    /// When the zones were last downloaded.
    pub last: f64,
}

impl GeoWatch {
    /// Python `geo_watcher()` set-up: load the zones, rebuild the rules.
    pub async fn start(s: &AppState) -> ApiResult<Self> {
        s.geo.reload(&s.config.paths.state);
        firewall_refresh(s).await?;
        Ok(Self::default())
    }

    /// One round: download daily, or at once while no zone is loaded. Failures are logged, the next round retries.
    pub async fn round(&mut self, s: &AppState) {
        if s.now() - self.last > 86400.0 || !s.geo.zones_loaded() {
            let result = async {
                geo_refresh(s).await?;
                self.last = s.now();
                firewall_refresh(s).await
            }
            .await;
            if let Err(e) = result {
                warn("geo refresh", &e);
            }
        }
    }
}

/// Python `geo_watcher()`: every 600 s.
pub async fn geo_watcher(s: AppState) -> ApiResult<()> {
    let mut w = GeoWatch::start(&s).await?;
    loop {
        w.round(&s).await;
        tokio::select! {
            () = tokio::time::sleep(std::time::Duration::from_secs(600)) => {}
            () = s.shutdown.cancelled() => return Ok(()),
        }
    }
}

/// Name of a country code (for the shield's always-allowed list).
pub fn country_name(code: &str) -> String {
    country_meta(code).map(|c| c.name.to_owned()).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_ssh_lines() {
        assert_eq!(failed_ssh_ip("Invalid user admin from 2.0.4.4 port 22"), Some("2.0.4.4"));
        assert_eq!(failed_ssh_ip("Failed password for root from 3.0.0.9 port 1"), Some("3.0.0.9"));
        assert_eq!(failed_ssh_ip("Failed publickey for root from 3.0.0.9 port 1 from 4.4.4.4"), Some("4.4.4.4"), "greedy");
        assert_eq!(failed_ssh_ip("Failed password for invalid user admin from 5.5.5.5 port 1"), None);
        assert_eq!(failed_ssh_ip("Connection closed by authenticating user root 6.6.6.6 port 2 [preauth]"), Some("6.6.6.6"));
        assert_eq!(
            failed_ssh_ip("error: maximum authentication attempts exceeded for root from 7.7.7.7 port 3 ssh2 [preauth]"),
            Some("7.7.7.7")
        );
        assert_eq!(failed_ssh_ip("noise"), None);
        assert_eq!(
            failed_ssh_ip("Failed password for x from 8.8.8.8 Invalid user y from 9.9.9.9"),
            Some("9.9.9.9"),
            "greedy .* in the Failed branch reaches the last ' from '"
        );
        assert_eq!(failed_ssh_ip("Invalid user y from 9.9.9.9 Failed password for x from 8.8.8.8"), Some("9.9.9.9"), "leftmost wins");
    }

    #[test]
    fn writes_zones() {
        let dir = tempfile::tempdir().unwrap();
        let v4 = zone_path(dir.path(), "de", 4);
        let v6 = zone_path(dir.path(), "de", 6);
        std::fs::create_dir_all(v4.parent().unwrap()).unwrap();
        std::fs::create_dir_all(v6.parent().unwrap()).unwrap();
        assert!(write_zone(&v4, b"5.1.0.0/16\nnot-a-net\n2a00::/16\n5.2.0.0/16\n\n").unwrap());
        assert_eq!(std::fs::read_to_string(&v4).unwrap(), "5.1.0.0/16\n5.2.0.0/16\n");
        assert!(write_zone(&v6, b"2a00::/16\n5.1.0.0/16\n").unwrap());
        assert_eq!(std::fs::read_to_string(&v6).unwrap(), "2a00::/16\n");
    }

    #[test]
    fn refuses_a_broken_download() {
        let dir = tempfile::tempdir().unwrap();
        let path = zone_path(dir.path(), "de", 4);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let ten: Vec<String> = (0..10).map(|i| format!("5.{i}.0.0/16")).collect();
        assert!(write_zone(&path, ten.join("\n").as_bytes()).unwrap());
        assert!(!write_zone(&path, b"5.0.0.0/16\n5.1.0.0/16\n").unwrap(), "a list that lost more than half is a bad download");
        assert!(!write_zone(&path, b"<html>error</html>").unwrap());
        assert_eq!(std::fs::read_to_string(&path).unwrap().split_whitespace().count(), 10);
        let mut tmp = path.clone().into_os_string();
        tmp.push(".tmp");
        assert!(!Path::new(&tmp).exists());
        let six: Vec<String> = (0..6).map(|i| format!("5.{i}.0.0/16")).collect();
        assert!(write_zone(&path, six.join("\n").as_bytes()).unwrap(), "losing less than half is fine");
        assert!(write_zone(&dir.path().join("missing/de.zone"), b"5.1.0.0/16").is_err());
    }
}
