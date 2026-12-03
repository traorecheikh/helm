//! Python `real_recent(minutes)`: real visitors in the access log of the last minutes, without scanners, banned
//! addresses, blocklisted ranges and addresses that mostly hit 404s. A private copy of web's `count_real` and
//! shield's `banned_ips` / `blocklist_ranges` (maint may not depend on shield); see the core request in the report.

use helm_core::prelude::*;
use helm_core::runner::RunnerExt;
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::LazyLock;

static SCANNER: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"(?i)/\.env|/\.git|wp-|xmlrpc|\.php|cgi-bin|actuator|server-status|phpmyadmin|boaform|HNAP1|/owa/|\.aws|\.ssh").ok()
});
static QUOTED: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"'([^']+)'").ok());

/// Python `banned_ips()`: addresses fail2ban holds.
pub(crate) fn parse_banned(out: &str) -> HashSet<String> {
    let Some(re) = QUOTED.as_ref() else { return HashSet::new() };
    re.captures_iter(out).filter_map(|c| c.get(1)).filter_map(|m| m.as_str().parse::<IpAddr>().ok()).map(|ip| ip.to_string()).collect()
}

fn ip_value(v: &Value) -> Option<u32> {
    v.as_str().and_then(|s| s.parse::<std::net::Ipv4Addr>().ok()).map(u32::from)
}

/// Python `blocklist_ranges()`: merged IPv4 spans of the `blocklist` nft set.
pub(crate) fn parse_blocklist(text: &str) -> Vec<(u32, u32)> {
    let Ok(Value::Object(data)) = serde_json::from_str::<Value>(text) else { return Vec::new() };
    let mut spans = Vec::new();
    for block in data.get("nftables").and_then(Value::as_array).into_iter().flatten() {
        let elems = block.get("set").and_then(|s| s.get("elem")).and_then(Value::as_array);
        for e in elems.into_iter().flatten() {
            let e = match e.get("elem").and_then(|x| x.get("val")) {
                Some(inner) if e.is_object() => inner,
                _ => e,
            };
            let span = if e.is_string() {
                ip_value(e).map(|a| (a, a))
            } else if let Some(p) = e.get("prefix") {
                let net = p.get("addr").and_then(Value::as_str).zip(p.get("len").and_then(Value::as_u64)).and_then(|(a, l)| {
                    let len = u8::try_from(l).ok()?;
                    ipnet::Ipv4Net::new(a.parse().ok()?, len).ok()
                });
                net.map(|n| (u32::from(n.network()), u32::from(n.broadcast())))
            } else {
                e.get("range").and_then(Value::as_array).and_then(|r| Some((ip_value(r.first()?)?, ip_value(r.get(1)?)?)))
            };
            if let Some(s) = span {
                spans.push(s);
            }
        }
    }
    spans.sort_unstable();
    let mut merged: Vec<(u32, u32)> = Vec::new();
    for (a, b) in spans {
        match merged.last_mut() {
            Some(last) if u64::from(a) <= u64::from(last.1) + 1 => last.1 = last.1.max(b),
            _ => merged.push((a, b)),
        }
    }
    merged
}

fn blocked(ip: &str, spans: &[(u32, u32)]) -> bool {
    let Ok(addr) = ip.parse::<std::net::Ipv4Addr>() else { return false };
    let n = u32::from(addr);
    let i = spans.partition_point(|s| s.0 <= n);
    i > 0 && spans.get(i - 1).is_some_and(|s| s.1 >= n)
}

/// The real (clean) request count of `lines` (Python `sum(c[0] for c in count_real(...).values())`).
pub(crate) fn count_real(state: &AppState, lines: impl Iterator<Item = Vec<u8>>, banned: &HashSet<String>, spans: &[(u32, u32)]) -> i64 {
    // ip -> (requests, 404s, clean requests)
    let mut per_ip: HashMap<String, (i64, i64, i64)> = HashMap::new();
    for line in lines {
        let Ok(Value::Object(e)) = serde_json::from_slice::<Value>(&line) else { continue };
        let ip = helm_core::accesslog::real_ip(state, &e);
        let path = e.get("RequestPath").map(crate::util::py_str).unwrap_or_default();
        let clean = SCANNER.as_ref().is_some_and(|re| !re.is_match(&path));
        let seen = per_ip.entry(ip).or_default();
        seen.0 += 1;
        seen.1 += i64::from(e.get("DownstreamStatus").and_then(Value::as_i64) == Some(404));
        seen.2 += i64::from(clean);
    }
    per_ip
        .into_iter()
        .filter(|(ip, (n, n404, _))| !((*n >= 20 && *n404 as f64 / *n as f64 >= 0.5) || banned.contains(ip) || blocked(ip, spans)))
        .map(|(_, (_, _, clean))| clean)
        .sum()
}

/// Python `real_recent(minutes)`.
pub(crate) async fn real_recent(state: &AppState, minutes: u64) -> ApiResult<i64> {
    let spans = parse_blocklist(&state.runner.run_text(&["nft", "-j", "list", "set", "inet", "blocklist", "v4"], 30).await);
    let banned = parse_banned(&state.runner.run_text(&["fail2ban-client", "banned"], 20).await);
    let s = state.clone();
    tokio::task::spawn_blocking(move || {
        let lines = helm_core::accesslog::access_lines(&s, (minutes * 60) as f64, helm_core::accesslog::DEFAULT_SCAN_CAP);
        count_real(&s, lines.map(|(_, l)| l), &banned, &spans)
    })
    .await
    .map_err(ApiError::internal)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn banned_and_blocklist_parsing() {
        let b = parse_banned("[['sshd', ['1.2.3.4', 'nope', '::1']]]");
        assert!(b.contains("1.2.3.4") && b.contains("::1") && b.len() == 2);
        let text = r#"{"nftables": [{"set": {"elem": ["10.0.0.1", {"prefix": {"addr": "10.0.0.0", "len": 30}}, {"range": ["10.0.0.5", "10.0.0.9"]}, {"elem": {"val": "192.168.0.1"}}, {"prefix": {"addr": "x", "len": 8}}]}}]}"#;
        assert_eq!(parse_blocklist(text), vec![(167_772_160, 167_772_163), (167_772_165, 167_772_169), (3_232_235_521, 3_232_235_521)]);
        assert!(parse_blocklist("not json").is_empty());
        let spans = parse_blocklist(text);
        assert!(blocked("10.0.0.7", &spans));
        assert!(!blocked("10.0.0.10", &spans));
        assert!(!blocked("::1", &spans));
    }
}
