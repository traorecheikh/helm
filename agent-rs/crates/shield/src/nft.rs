//! nftables primitives (Python `nft_load`, `nft_table_live`, `nft_drop_table`, `nft_elements`, `nft_count`,
//! `nft_set`, `firewall_banned`, `firewall_has`, `blocklist_ranges`, `ip_blocked`) and the perimeter controls
//! (`perimeter_state`, `perimeter_set`).

use crate::dto;
use crate::util::{py_str, warn};
use helm_core::net::{net_strict, parse_ip};
use helm_core::prelude::*;
use helm_core::py::truncate_chars;
use helm_core::runner::{Cmd, RunnerExt};
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::time::Duration;

/// Python `NDP`: IPv6 neighbour discovery must pass a lockdown or the server drops off IPv6.
pub const NDP: &str = "icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, nd-router-advert } accept";
/// Python `BAN_TABLE`.
pub const BAN_TABLE: &str = "helm-ban";

fn argv(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|s| (*s).to_owned()).collect()
}

/// Python `nft_load(rules, what)`: `nft -f -` with the rules on stdin (60 s). Refused: 400 `Firewall refused the
/// <what> rules: <stderr, 200 chars>`. nft missing or hung: 500 (Python let the exception through).
pub async fn nft_load(s: &AppState, rules: &str, what: &str) -> ApiResult<()> {
    let cmd = Cmd::new(argv(&["nft", "-f", "-"]), Duration::from_secs(60)).stdin(rules.as_bytes().to_vec());
    let out = s.runner.run(cmd).await.map_err(|e| ApiError::internal(format!("nft -f -: {e}")))?;
    if out.success() {
        Ok(())
    } else {
        Err(ApiError::bad(format!("Firewall refused the {what} rules: {}", truncate_chars(out.stderr.trim(), 200))))
    }
}

/// Python `nft_table_live(table)`: `nft list table inet <table>` exits 0 (10 s; missing nft is "not live").
pub async fn nft_table_live(s: &AppState, table: &str) -> bool {
    let cmd = Cmd::new(argv(&["nft", "list", "table", "inet", table]), Duration::from_secs(10));
    s.runner.run(cmd).await.is_ok_and(|o| o.success())
}

/// Python `nft_drop_table(table)` (errors ignored).
pub async fn nft_drop_table(s: &AppState, table: &str) {
    s.runner.run_text(&["nft", "delete", "table", "inet", table], 10).await;
}

/// Elements of every set block in an `nft -j` answer; None when the JSON is not nftables' shape.
fn count_elements(text: &str) -> Option<i64> {
    let v: Value = serde_json::from_str(text).ok()?;
    let mut total = 0i64;
    for x in v.get("nftables")?.as_array()? {
        if let Some(set) = x.get("set") {
            let n = match set.get("elem") {
                None => 0,
                Some(Value::Array(a)) => a.len(),
                Some(_) => return None,
            };
            total = total.saturating_add(i64::try_from(n).unwrap_or(i64::MAX));
        }
    }
    Some(total)
}

/// Python `nft_elements(table, name)`: number of elements in `inet <table> <name>`, None when the set (or nft) is
/// missing or the answer is not JSON (30 s).
pub async fn nft_elements(s: &AppState, table: &str, name: &str) -> Option<i64> {
    let cmd = Cmd::new(argv(&["nft", "-j", "list", "set", "inet", table, name]), Duration::from_secs(30));
    let out = s.runner.run(cmd).await.ok()?;
    if !out.success() {
        return None;
    }
    count_elements(&out.stdout)
}

/// Python `nft_count(table, *sets)`: total elements of the sets; unreadable sets count 0.
pub async fn nft_count(s: &AppState, table: &str, sets: &[&str]) -> i64 {
    let mut total = 0i64;
    for set in sets {
        let out = s.runner.run_text(&["nft", "-j", "list", "set", "inet", table, set], 20).await;
        total = total.saturating_add(count_elements(&out).unwrap_or(0));
    }
    total
}

/// Python `nft_set(name, family, elements, flags)`.
pub fn nft_set(name: &str, family: u8, elements: &[String], flags: &str) -> String {
    let mut body = format!("type {}; flags {flags};", if family == 4 { "ipv4_addr" } else { "ipv6_addr" });
    if !elements.is_empty() {
        body.push_str(&format!(" elements = {{ {} }}", elements.join(", ")));
    }
    format!(" set {name} {{ {body} }}")
}

/// Default flags of [`nft_set`].
pub const INTERVAL: &str = "interval; auto-merge";

/// Python `ban_table_rules()`.
pub fn ban_table_rules() -> String {
    [
        format!("table inet {BAN_TABLE} {{"),
        " set ban4 { type ipv4_addr; flags timeout; }".to_owned(),
        " set ban6 { type ipv6_addr; flags timeout; }".to_owned(),
        " chain input { type filter hook input priority filter - 10; policy accept; ip saddr @ban4 drop; ip6 saddr @ban6 drop; }"
            .to_owned(),
        // Traefik's ports are published by Docker: that traffic is DNATed and goes through forward, never input.
        " chain forward { type filter hook forward priority filter - 10; policy accept; ip saddr @ban4 drop; ip6 saddr @ban6 drop; }"
            .to_owned(),
        "}".to_owned(),
    ]
    .join("\n")
}

/// Python `firewall_banned()`: every address in fail2ban's tables (`f2b*`, any family) and Helm's `helm-ban`.
/// Timed elements come back as objects (`{"elem": {"val": ...}}`); intervals are skipped. 400 when nft fails or
/// answers something that is not nftables JSON.
pub async fn firewall_banned(s: &AppState) -> ApiResult<BTreeSet<String>> {
    banned_in_tables(s, false).await
}

/// Addresses in Helm's own ban table only: bans made on purpose (app, perimeter script, judge), never fail2ban's.
pub async fn helm_banned(s: &AppState) -> ApiResult<BTreeSet<String>> {
    banned_in_tables(s, true).await
}

async fn banned_in_tables(s: &AppState, helm_only: bool) -> ApiResult<BTreeSet<String>> {
    let bad_json = |e: serde_json::Error| ApiError::bad(e.to_string());
    let listing: Value = serde_json::from_str(&s.runner.must(&["nft", "-j", "list", "tables"], 30).await?).map_err(bad_json)?;
    let items = listing.get("nftables").and_then(Value::as_array).ok_or_else(|| ApiError::bad("'nftables'"))?;
    let mut tables = Vec::new();
    for t in items {
        if let Some(table) = t.get("table") {
            let name = table.get("name").and_then(Value::as_str).unwrap_or_default();
            let family = table.get("family").and_then(Value::as_str).unwrap_or_default();
            if name == BAN_TABLE || (!helm_only && name.starts_with("f2b")) {
                tables.push((family.to_owned(), name.to_owned()));
            }
        }
    }
    let mut found = BTreeSet::new();
    for (family, table) in tables {
        let text = s.runner.must(&["nft", "-j", "list", "table", &family, &table], 30).await?;
        let v: Value = serde_json::from_str(&text).map_err(bad_json)?;
        let blocks = v.get("nftables").and_then(Value::as_array).ok_or_else(|| ApiError::bad("'nftables'"))?;
        for block in blocks {
            let Some(elems) = block.get("set").and_then(|x| x.get("elem")).and_then(Value::as_array) else { continue };
            for e in elems {
                let value = match e {
                    Value::String(v) => Some(v.as_str()),
                    Value::Object(o) => o.get("elem").and_then(|x| x.get("val")).and_then(Value::as_str),
                    _ => None,
                };
                if let Some(v) = value {
                    found.insert(v.to_owned());
                }
            }
        }
    }
    Ok(found)
}

/// Python `firewall_has(ip)`: false when nft cannot be read.
pub async fn firewall_has(s: &AppState, ip: &str) -> bool {
    match firewall_banned(s).await {
        Ok(set) => set.contains(ip),
        Err(e) => {
            tracing::debug!("firewall_has: {e}");
            false
        }
    }
}

fn span_of(e: &Value) -> Option<(u128, u128)> {
    let to_int = |text: &str| -> Option<u128> {
        match parse_ip(text)? {
            std::net::IpAddr::V4(a) => Some(u128::from(u32::from(a))),
            std::net::IpAddr::V6(a) => Some(u128::from(a)),
        }
    };
    match e {
        Value::String(text) => to_int(text).map(|a| (a, a)),
        Value::Object(o) => {
            if let Some(prefix) = o.get("prefix") {
                let addr = prefix.get("addr")?;
                let len = prefix.get("len")?;
                let net = net_strict(&format!("{}/{}", py_str(addr), py_str(len)))?;
                let a = to_int(&net.network().to_string())?;
                let b = to_int(&net.broadcast().to_string())?;
                Some((a, b))
            } else {
                let range = o.get("range")?.as_array()?;
                let [x, y] = range.as_slice() else { return None };
                Some((to_int(x.as_str()?)?, to_int(y.as_str()?)?))
            }
        }
        _ => None,
    }
}

/// Python `blocklist_ranges()`: the perimeter's `inet blocklist v4` set as merged, sorted (starts, ends).
pub async fn blocklist_ranges(s: &AppState) -> (Vec<u128>, Vec<u128>) {
    let out = s.runner.run_text(&["nft", "-j", "list", "set", "inet", "blocklist", "v4"], 30).await;
    let Ok(data) = serde_json::from_str::<Value>(&out) else { return (Vec::new(), Vec::new()) };
    let mut spans = Vec::new();
    for block in data.get("nftables").and_then(Value::as_array).into_iter().flatten() {
        for e in block.get("set").and_then(|x| x.get("elem")).and_then(Value::as_array).into_iter().flatten() {
            let e = match e.get("elem") {
                Some(inner) if e.is_object() => match inner.get("val") {
                    Some(v) => v,
                    None => continue,
                },
                _ => e,
            };
            if let Some(span) = span_of(e) {
                spans.push(span);
            }
        }
    }
    spans.sort_unstable();
    let mut merged: Vec<(u128, u128)> = Vec::new();
    for (a, b) in spans {
        match merged.last_mut() {
            Some(last) if a <= last.1.saturating_add(1) => last.1 = last.1.max(b),
            _ => merged.push((a, b)),
        }
    }
    (merged.iter().map(|m| m.0).collect(), merged.iter().map(|m| m.1).collect())
}

/// Python `ip_blocked(ip, starts, ends)`: an IPv4 address inside one of the merged ranges.
pub fn ip_blocked(ip: &str, starts: &[u128], ends: &[u128]) -> bool {
    let Some(std::net::IpAddr::V4(addr)) = parse_ip(ip) else { return false };
    let n = u128::from(u32::from(addr));
    let i = starts.partition_point(|s| *s <= n);
    i.checked_sub(1).and_then(|i| ends.get(i)).is_some_and(|end| *end >= n)
}

/// Python `banned_ips()`: every address `fail2ban-client banned` lists (empty without fail2ban).
pub async fn banned_ips(s: &AppState) -> BTreeSet<String> {
    let out = s.runner.run_text(&["fail2ban-client", "banned"], 20).await;
    quoted(&out).filter_map(|x| parse_ip(x).map(|a| a.to_string())).collect()
}

/// Python `re.findall(r"'([^']+)'", text)`.
pub fn quoted(text: &str) -> impl Iterator<Item = &str> {
    static QUOTED: crate::util::Re = std::sync::LazyLock::new(|| crate::util::re("'([^']+)'"));
    QUOTED.as_ref().into_iter().flat_map(move |re| re.captures_iter(text).filter_map(|c| c.get(1)).map(|m| m.as_str()))
}

// ------------------------------------------------------------------------------------------- perimeter controls

/// Python `PERIMETER_TABLES`: (table, chain, rules file, flag file, the flag means "on").
fn perimeter_paths(s: &AppState, name: &str) -> ApiResult<(&'static str, &'static str, PathBuf, PathBuf, bool)> {
    let p = &s.config.paths;
    match name {
        "lowtrust" => Ok(("web-limit", "low_trust", p.perimeter_file("web-limit.nft"), p.perimeter_file("web-limit.off"), false)),
        "originlock" => Ok(("origin-lock", "gate", p.perimeter_file("origin-lock.nft"), p.perimeter_file("origin-lock.on"), true)),
        other => Err(ApiError::internal(format!("unknown perimeter control {other}"))),
    }
}

/// Python `perimeter_state(name)`: wanted (the flag file) and active (`nft list chain inet <table> <chain>`).
pub async fn perimeter_state(s: &AppState, name: &str) -> ApiResult<dto::PerimeterState> {
    let (table, chain, _, flag, flag_means_on) = perimeter_paths(s, name)?;
    let cmd = Cmd::new(argv(&["nft", "list", "chain", "inet", table, chain]), Duration::from_secs(10));
    let live = s.runner.run(cmd).await.is_ok_and(|o| o.success());
    Ok(dto::PerimeterState { wanted: flag.exists() == flag_means_on, active: live })
}

/// Python `perimeter_set(name, enabled, host)`.
pub async fn perimeter_set(s: &AppState, name: &str, enabled: bool, host: &str) -> ApiResult<dto::PerimeterState> {
    let (table, _, rules, flag, flag_means_on) = perimeter_paths(s, name)?;
    if !rules.exists() {
        return Err(ApiError::bad(format!("Missing on the server: {}", rules.display())));
    }
    if name == "originlock" && enabled {
        // Origin lock only lets Cloudflare reach port 443. If this phone reaches the agent directly, it would be cut off.
        let reached = host.split(':').next().unwrap_or_default().to_lowercase();
        let rows = helm_watch::dns_cached(s).await?;
        let status = rows.iter().rev().find(|d| d.host == reached).map(|d| d.status.as_str());
        if status != Some("proxied") {
            let shown = if reached.is_empty() { "an address" } else { reached.as_str() };
            return Err(ApiError::bad(format!(
                "This phone reaches the server through {shown} without Cloudflare: origin lock would cut it off. \
                 Turn on the Cloudflare proxy for it first."
            )));
        }
    }
    if enabled == flag_means_on {
        std::fs::OpenOptions::new().create(true).append(true).open(&flag)?;
    } else if flag.exists() {
        std::fs::remove_file(&flag)?;
    }
    if enabled {
        let path = rules.to_string_lossy().into_owned();
        s.runner.must(&["nft", "-f", &path], 30).await?;
    } else {
        nft_drop_table(s, table).await;
    }
    let state = perimeter_state(s, name).await?;
    if state.active != enabled {
        warn("perimeter", &format!("{name}: wanted {enabled}, nft says {}", state.active));
        return Err(ApiError::bad("The firewall did not take the change, check the agent log"));
    }
    Ok(state)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sets_and_ban_table() {
        assert_eq!(nft_set("a", 4, &[], INTERVAL), " set a { type ipv4_addr; flags interval; auto-merge; }");
        assert_eq!(
            nft_set("b", 6, &["::1/128".into(), "fc00::/7".into()], "timeout"),
            " set b { type ipv6_addr; flags timeout; elements = { ::1/128, fc00::/7 } }"
        );
        let rules = ban_table_rules();
        assert!(rules.starts_with("table inet helm-ban {\n set ban4 { type ipv4_addr; flags timeout; }"));
        assert_eq!(rules.matches("ip saddr @ban4 drop").count(), 2);
        assert!(rules.ends_with("\n}"));
    }

    #[test]
    fn counting_elements() {
        assert_eq!(count_elements(r#"{"nftables": [{"metainfo": {}}, {"set": {"elem": ["a", "b"]}}, {"set": {}}]}"#), Some(2));
        assert_eq!(count_elements("nope"), None);
        assert_eq!(count_elements(r#"{"error": 1}"#), None);
        assert_eq!(count_elements(r#"{"nftables": [{"set": {"elem": "x"}}]}"#), None);
    }

    #[test]
    fn quoted_items() {
        let v: Vec<&str> = quoted("[{'sshd': ['1.2.3.4', '']}, 'x']").collect();
        assert_eq!(v, ["sshd", "1.2.3.4", "]}, "]);
        let v: Vec<&str> = quoted("x''y'z'").collect();
        assert_eq!(v, ["y"]);
        assert_eq!(quoted("1").count(), 0);
    }

    #[test]
    fn spans() {
        assert_eq!(span_of(&json!("0.0.0.1")), Some((1, 1)));
        assert_eq!(span_of(&json!({"prefix": {"addr": "0.0.0.0", "len": 30}})), Some((0, 3)));
        assert_eq!(span_of(&json!({"prefix": {"addr": "0.0.0.1", "len": 30}})), None, "strict network");
        assert_eq!(span_of(&json!({"range": ["0.0.0.2", "0.0.0.9"]})), Some((2, 9)));
        assert_eq!(span_of(&json!({"range": ["0.0.0.2"]})), None);
        assert_eq!(span_of(&json!(7)), None);
    }
}
