//! The shield summary and the per-address view (Python `shield()`, `ip_detail()`).

use crate::bans::{f2b_bans, manual_bans, stalwart_bans};
use crate::dto;
use crate::nft::firewall_has;
use crate::region::{country_name, never_block};
use crate::util::py_str;
use helm_core::geo::zone_size;
use helm_core::hostinfo::{allowed_ips, ignore_list, is_allowed, near_owner};
use helm_core::net::{is_public, parse_ip};
use helm_core::prelude::*;
use helm_core::runner::RunnerExt;
use std::collections::BTreeSet;
use std::io::{BufRead, Read, Seek, SeekFrom};

/// How many bans `GET /shield` lists.
const RECENT: usize = 30;
/// How much of the end of the access log `ip_detail` reads.
const WEB_TAIL: u64 = 20_000_000;
/// Longest access-log line considered (longer lines are skipped).
const MAX_LINE: usize = 1 << 20;

/// Python `shield()`: active bans per source, the 30 most recent (with their country, without evidence) and what is
/// never blocked.
pub async fn shield(s: &AppState) -> ApiResult<dto::Shield> {
    let f2b: Vec<dto::Ban> = f2b_bans(s, None, None, true).await?.into_iter().filter(|b| is_public(&b.ip)).collect();
    let mail = stalwart_bans(s).await;
    let manual = manual_bans(s).await?;
    let mut counts: Vec<(String, i64)> = vec![
        ("ssh".into(), 0),
        ("web".into(), 0),
        ("mail".into(), i64::try_from(mail.len()).unwrap_or(i64::MAX)),
        ("manual".into(), i64::try_from(manual.len()).unwrap_or(i64::MAX)),
    ];
    for b in &f2b {
        match counts.iter_mut().find(|(k, _)| *k == b.source) {
            Some((_, n)) => *n += 1,
            None => counts.push((b.source.clone(), 1)),
        }
    }
    let total = counts.iter().map(|(_, n)| *n).sum();
    let mut recent: Vec<dto::Ban> = f2b.into_iter().chain(mail).chain(manual).collect();
    recent.sort_by_key(|b| std::cmp::Reverse(b.banned_at));
    recent.truncate(RECENT);
    let now = s.now();
    for b in &mut recent {
        b.country = Some(s.geo.country(&s.config, &s.http, now, &b.ip).await);
        b.evidence = None;
        b.stalwart_id = None;
    }
    let mut custom_sources = ignore_list(s);
    custom_sources.extend(allowed_ips(s).await?);
    let custom: BTreeSet<String> = custom_sources.into_iter().filter(|x| !x.contains('/') && is_public(x)).collect();
    let mut allowed: Vec<dto::AllowedEntry> = never_block(s)
        .into_iter()
        .map(|cc| dto::AllowedEntry { label: country_name(&cc), detail: format!("{} ranges", zone_size(&s.config.paths.state, &cc)) })
        .collect();
    allowed.push(dto::AllowedEntry { label: "Cloudflare".into(), detail: "Proxies your sites".into() });
    allowed.push(dto::AllowedEntry { label: "Docker networks".into(), detail: "Internal traffic".into() });
    allowed.extend(custom.into_iter().map(|ip| dto::AllowedEntry { label: "Allowed IP".into(), detail: ip }));
    let mut by_source = dto::BansBySource::default();
    for (k, n) in counts {
        match k.as_str() {
            "ssh" => by_source.ssh = n,
            "web" => by_source.web = n,
            "mail" => by_source.mail = n,
            "manual" => by_source.manual = n,
            _ => {
                by_source.other.insert(k, json!(n));
            }
        }
    }
    Ok(dto::Shield { total, by_source, recent, allowed })
}

/// `cached("shield", 10, shield)`.
pub async fn shield_cached(s: &AppState) -> ApiResult<dto::Shield> {
    let st = s.clone();
    s.cached("shield", 10.0, move || async move { shield(&st).await }).await
}

/// Python `ipaddress.ip_address(text)` then `str()`: the canonical address, a scoped IPv6 address keeps its scope
/// (`fe80::1%eth0`). The error is Python's message.
pub fn canonical_ip(text: &str) -> ApiResult<String> {
    let bad = || ApiError::bad(format!("{} does not appear to be an IPv4 or IPv6 address", helm_core::py::repr(text)));
    if let Some((addr, scope)) = text.split_once('%') {
        if scope.is_empty() || scope.contains('%') || scope.contains('/') {
            return Err(bad());
        }
        return match parse_ip(addr) {
            Some(std::net::IpAddr::V6(a)) => Ok(format!("{a}%{scope}")),
            _ => Err(bad()),
        };
    }
    parse_ip(text).map(|a| a.to_string()).ok_or_else(bad)
}

/// Python `re.escape` for the characters an address can hold.
fn py_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len() * 2);
    for c in text.chars() {
        if "()[]{}?*+-|^$\\.&~# \t\n\r\x0b\x0c".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// A JSON value as Python's `str()` would print it in an f-string.
fn field(e: &Map<String, Value>, key: &str) -> String {
    e.get(key).map(py_str).unwrap_or_default()
}

/// One access-log line as `ip_detail` shows it, or None when it is not this address's request.
fn web_line(s: &AppState, line: &[u8], ip: &str) -> Option<String> {
    let Ok(Value::Object(e)) = serde_json::from_slice::<Value>(line) else { return None };
    if helm_core::accesslog::real_ip(s, &e) != ip {
        return None;
    }
    let host = field(&e, "RequestHost");
    static ADDRESS: crate::util::Re = std::sync::LazyLock::new(|| crate::util::re(r"^[\d.:]+$"));
    let host = if ADDRESS.as_ref().is_some_and(|re| re.is_match(&host)) { String::new() } else { host };
    let time: String = field(&e, "time").chars().skip(5).take(11).collect::<String>().replace('T', " ");
    let path: String = field(&e, "RequestPath").chars().take(60).collect();
    Some(format!("{time}  {} {host}{path}  {}", field(&e, "RequestMethod"), field(&e, "DownstreamStatus")))
}

/// The requests of `ip` in the last 20 MB of the access log (Python's loop in `ip_detail`).
fn web_requests(s: &AppState, ip: &str) -> Vec<String> {
    let Some(path) = helm_core::accesslog::access_log(&s.config.paths.access_logs) else { return Vec::new() };
    let Ok(mut file) = std::fs::File::open(&path) else { return Vec::new() };
    let size = file.metadata().map(|m| m.len()).unwrap_or(0);
    if file.seek(SeekFrom::Start(size.saturating_sub(WEB_TAIL))).is_err() {
        return Vec::new();
    }
    let needle = format!("\"{ip}\"");
    let mut reader = std::io::BufReader::new(file.take(WEB_TAIL));
    let mut found = Vec::new();
    let mut line = Vec::new();
    loop {
        line.clear();
        match reader.by_ref().take(MAX_LINE as u64 + 1).read_until(b'\n', &mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        if line.len() > MAX_LINE && !line.ends_with(b"\n") {
            // A giant line: skip the rest of it.
            let mut rest = Vec::new();
            if reader.read_until(b'\n', &mut rest).is_err() {
                break;
            }
            continue;
        }
        if memchr(&line, needle.as_bytes())
            && let Some(text) = web_line(s, &line, ip)
        {
            found.push(text);
        }
    }
    found
}

fn memchr(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

/// Python `ip_detail(ip)`: what Helm knows about one address (`ip` already canonical).
pub async fn ip_detail(s: &AppState, ip: &str) -> ApiResult<dto::IpDetail> {
    let mut rows: Vec<dto::Ban> = manual_bans(s).await?.into_iter().filter(|b| b.ip == ip).collect();
    rows.extend(f2b_bans(s, None, Some(ip), true).await?);
    rows.extend(stalwart_bans(s).await.into_iter().filter(|b| b.ip == ip));
    let st = s.clone();
    let target = ip.to_owned();
    let web = tokio::task::spawn_blocking(move || web_requests(&st, &target)).await?;
    let pattern = format!("(^|[^0-9A-Fa-f:.]){}($|[^0-9A-Fa-f:.])", py_escape(ip));
    let journal = s
        .runner
        .run_text(&["journalctl", "-u", "ssh", "--since", "-7d", "--no-pager", "-q", "-o", "short-iso", "--grep", &pattern], 60)
        .await;
    let ssh: Vec<String> = journal.lines().map(str::to_owned).collect();
    let ssh = ssh[ssh.len().saturating_sub(15)..].to_vec();
    let country = s.geo.country(&s.config, &s.http, s.now(), ip).await;
    let banned = !rows.is_empty() || firewall_has(s, ip).await;
    let web_count = i64::try_from(web.len()).unwrap_or(i64::MAX);
    let mut out = dto::IpDetail {
        ip: ip.to_owned(),
        country,
        banned,
        allowed: is_allowed(s, ip).await?,
        probably_you: near_owner(s, ip).await?,
        web_requests: web[web.len().saturating_sub(15)..].to_vec(),
        web_request_count: web_count,
        ssh_lines: ssh,
        evidence: Vec::new(),
        source: None,
        reason: None,
        reason_fr: None,
        banned_at: None,
    };
    if let Some(b) = rows.into_iter().next() {
        out.source = Some(b.source);
        out.reason = Some(b.reason);
        out.reason_fr = Some(b.reason_fr);
        out.banned_at = Some(b.banned_at);
        out.evidence = b.evidence.unwrap_or_default();
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_addresses() {
        assert_eq!(canonical_ip("45.33.2.3").unwrap(), "45.33.2.3");
        assert_eq!(canonical_ip("2001:DB8:0::1").unwrap(), "2001:db8::1");
        assert_eq!(canonical_ip("fe80::1%eth0").unwrap(), "fe80::1%eth0");
        for bad in ["not-an-ip", "", "1.2.3.4%2f8", "1.2.3.256", "..%2f..%2fetc", "999999999999", "fe80::1%", "fe80::1%a%b", " 1.2.3.4"] {
            assert!(canonical_ip(bad).is_err(), "{bad}");
        }
        assert_eq!(canonical_ip("x").unwrap_err().to_string(), "'x' does not appear to be an IPv4 or IPv6 address");
    }

    #[test]
    fn escapes_like_python() {
        assert_eq!(py_escape("1.2.3.4"), r"1\.2\.3\.4");
        assert_eq!(py_escape("2a01::1"), "2a01::1");
        assert!(memchr(b"abc", b"bc"));
        assert!(!memchr(b"abc", b""));
    }
}
