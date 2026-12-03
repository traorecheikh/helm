//! Bans: fail2ban (its SQLite history and `fail2ban-client`), Helm's own `helm-ban` nft table backed by
//! `manual_bans`, the perimeter scripts, CrowdSec and Stalwart (Python `f2b_bans`, `stalwart_bans`, `manual_bans`,
//! `f2b_available`, `f2b_jails`, `f2b_jails_of`, `ban_element`, `ban_reconcile`, `ban_protected`, `ban_state`,
//! `ban`, `unban`, `add_ignoreip`, `allow`).

use crate::crowdsec::{crowdsec_decisions, cscli_resolve};
use crate::nft::{BAN_TABLE, ban_table_rules, firewall_has, nft_load, nft_table_live, quoted};
use crate::region::never_block;
use crate::util::{parse_utc, py_str};
use crate::{ShieldState, dto};
use helm_core::hostinfo::{host_ips, ignore_list, is_allowed, phone_ips, server_ip};
use helm_core::net::{in_networks, ip_or_none, is_private, is_public, net_or_none};
use helm_core::prelude::*;
use helm_core::runner::{Cmd, RunnerExt};
use rusqlite::types::Value as Sql;
use std::time::Duration;

/// Python `JAIL_SOURCE`.
fn jail_source(jail: &str) -> String {
    let base = jail.strip_suffix("-sn").unwrap_or(jail);
    match base {
        "sshd" => "ssh",
        "traefik-scan" | "http-404-flood" => "web",
        "identity-abuse" => "login",
        "recidive" => "repeat",
        other => other,
    }
    .to_owned()
}

fn sql_text(v: &Sql) -> String {
    match v {
        Sql::Text(t) => t.clone(),
        Sql::Integer(i) => i.to_string(),
        Sql::Real(f) => f.to_string(),
        Sql::Blob(b) => String::from_utf8_lossy(b).into_owned(),
        Sql::Null => String::new(),
    }
}

fn sql_int(v: &Sql) -> i64 {
    match v {
        Sql::Integer(i) => *i,
        Sql::Real(f) => f.trunc() as i64,
        Sql::Text(t) => helm_core::py::int(t).unwrap_or(0),
        _ => 0,
    }
}

/// One fail2ban row turned into a ban (Python's loop body of `f2b_bans`).
fn f2b_row(jail: &str, ip: String, at: i64, data: &str) -> dto::Ban {
    let details: Value = serde_json::from_str(if data.is_empty() { "{}" } else { data }).ok().filter(Value::is_object).unwrap_or_default();
    let source = jail_source(jail);
    let failures = details.get("failures").map_or_else(|| "1".to_owned(), py_str);
    let (reason, reason_fr) = match source.as_str() {
        "ssh" => (format!("{failures} SSH attempts"), format!("{failures} tentatives SSH")),
        "repeat" => ("Banned again after earlier bans".to_owned(), "Rebanni après des bans précédents".to_owned()),
        _ => ("Probed a known attack path".to_owned(), "A sondé un chemin d’attaque connu".to_owned()),
    };
    let matches: Vec<String> = match details.get("matches") {
        Some(Value::Array(items)) => items
            .iter()
            .map(|m| match m {
                Value::Array(parts) => parts.iter().map(py_str).collect::<Vec<_>>().join(" "),
                other => py_str(other),
            })
            .collect(),
        Some(Value::String(text)) => text.chars().map(String::from).collect(),
        _ => Vec::new(),
    };
    let evidence = matches[matches.len().saturating_sub(10)..].to_vec();
    dto::Ban {
        ip,
        jail: Some(jail.to_owned()),
        source,
        reason,
        reason_fr,
        banned_at: at,
        until: None,
        evidence: Some(evidence),
        stalwart_id: None,
        country: None,
    }
}

/// Python `f2b_bans(limit, ip, active)`: fail2ban's ban history (read-only, newest first). `active` keeps the bans
/// still running when the schema has `bantime`. Empty without the database.
pub async fn f2b_bans(s: &AppState, limit: Option<usize>, ip: Option<&str>, active: bool) -> ApiResult<Vec<dto::Ban>> {
    let path = s.config.paths.f2b_db.clone();
    if !path.exists() {
        return Ok(Vec::new());
    }
    let ip = ip.filter(|x| !x.is_empty()).map(str::to_owned);
    let now = s.unix();
    let rows = tokio::task::spawn_blocking(move || -> rusqlite::Result<Vec<(String, String, i64, String)>> {
        let con = rusqlite::Connection::open_with_flags(&path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        con.busy_timeout(Duration::from_secs(5))?;
        let mut columns = Vec::new();
        {
            let mut stmt = con.prepare("PRAGMA table_info(bans)")?;
            for c in stmt.query_map([], |r| r.get::<_, String>(1))? {
                columns.push(c?);
            }
        }
        let mut wheres = Vec::new();
        let mut args: Vec<Sql> = Vec::new();
        if let Some(ip) = ip {
            wheres.push("ip = ?");
            args.push(Sql::Text(ip));
        }
        if active && columns.iter().any(|c| c == "bantime") {
            // fail2ban keeps every ban it ever made; only the ones still running are bans.
            wheres.push("(bantime < 0 OR timeofban + bantime > ?)");
            args.push(Sql::Integer(now));
        }
        let mut sql = "SELECT jail, ip, timeofban, data FROM bans".to_owned();
        if !wheres.is_empty() {
            sql.push_str(" WHERE ");
            sql.push_str(&wheres.join(" AND "));
        }
        sql.push_str(" ORDER BY timeofban DESC");
        if let Some(n) = limit.filter(|n| *n > 0) {
            sql.push_str(&format!(" LIMIT {n}"));
        }
        let mut stmt = con.prepare(&sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(args), |r| {
            Ok((
                sql_text(&r.get::<_, Sql>(0)?),
                sql_text(&r.get::<_, Sql>(1)?),
                sql_int(&r.get::<_, Sql>(2)?),
                sql_text(&r.get::<_, Sql>(3)?),
            ))
        })?;
        rows.collect()
    })
    .await??;
    Ok(rows.into_iter().map(|(jail, ip, at, data)| f2b_row(&jail, ip, at, &data)).collect())
}

/// Python `ipaddress.ip_network(text, strict=False).is_global` (3.11 network semantics: both ends private, or the
/// whole network inside 100.64.0.0/10, is not global).
fn network_is_global(text: &str) -> Option<bool> {
    if text.trim() != text {
        return None;
    }
    let net = net_or_none(text)?;
    let (first, last) = (net.network(), net.broadcast());
    let shared = |a: std::net::IpAddr| matches!(a, std::net::IpAddr::V4(v4) if (u32::from(v4) >> 22) == (0x6440_0000u32 >> 22));
    let private = is_private(first) && is_private(last);
    Some(!(shared(first) && shared(last)) && !private)
}

/// Python `stalwart_bans()`: Stalwart's blocked addresses (public only). Empty when Stalwart is not configured or
/// does not answer.
pub async fn stalwart_bans(s: &AppState) -> Vec<dto::Ban> {
    let mut args = Map::new();
    args.insert("ids".into(), Value::Null);
    let rows = match helm_core::clients::stalwart_call(s, "x:BlockedIp/get", args).await {
        Ok(Value::Object(m)) => m.get("list").and_then(Value::as_array).cloned().unwrap_or_default(),
        Ok(_) | Err(_) => return Vec::new(),
    };
    let mut bans = Vec::new();
    for b in rows {
        let Some(address) = b.get("address").and_then(Value::as_str) else { continue };
        if network_is_global(address) != Some(true) {
            continue;
        }
        let Some(at) = b.get("createdAt").and_then(Value::as_str).and_then(parse_utc) else { continue };
        let Some(id) = b.get("id") else { continue };
        let port_scan = b.get("reason").and_then(Value::as_str) == Some("portScanning");
        bans.push(dto::Ban {
            ip: address.to_owned(),
            jail: None,
            source: "mail".into(),
            reason: if port_scan { "Port scan on mail" } else { "Failed mail logins" }.into(),
            reason_fr: if port_scan { "Scan de ports sur le mail" } else { "Connexions mail échouées" }.into(),
            banned_at: at,
            until: None,
            evidence: Some(Vec::new()),
            stalwart_id: Some(py_str(id)),
            country: None,
        });
    }
    bans
}

/// Python `manual_bans()`: Helm's own bans still running, newest first.
pub async fn manual_bans(s: &AppState) -> ApiResult<Vec<dto::Ban>> {
    let now = s.unix();
    let rows: Vec<(String, i64, String, i64)> =
        s.db.call(move |con| {
            let mut stmt = con.prepare("SELECT ip, until, by, at FROM manual_bans WHERE until = 0 OR until > ? ORDER BY at DESC")?;
            let rows = stmt.query_map([now], |r| {
                Ok((
                    r.get::<_, Option<String>>(0)?.unwrap_or_default(),
                    r.get::<_, Option<i64>>(1)?.unwrap_or(0),
                    r.get::<_, Option<String>>(2)?.unwrap_or_else(|| "None".into()),
                    r.get::<_, Option<i64>>(3)?.unwrap_or(0),
                ))
            })?;
            rows.collect()
        })
        .await?;
    Ok(rows
        .into_iter()
        .map(|(ip, until, by, at)| dto::Ban {
            ip,
            jail: Some(BAN_TABLE.into()),
            source: "manual".into(),
            reason: format!("Banned by {by}"),
            reason_fr: format!("Banni par {by}"),
            banned_at: at,
            until: Some((until != 0).then_some(until)),
            evidence: Some(Vec::new()),
            stalwart_id: None,
            country: None,
        })
        .collect())
}

/// Python `f2b_available()`: `fail2ban-client` is on PATH.
pub fn f2b_available(s: &AppState) -> bool {
    s.runner.which("fail2ban-client").is_some()
}

fn number(text: &str, label: &str) -> i64 {
    let re = crate::util::re(&format!(r"{}:\s*(\d+)", regex::escape(label)));
    re.and_then(|re| re.captures(text)).and_then(|c| c.get(1)).and_then(|m| m.as_str().parse().ok()).unwrap_or(0)
}

/// Python `f2b_jails()`: every jail with its counters and up to 300 banned addresses.
pub async fn f2b_jails(s: &AppState) -> ApiResult<Vec<dto::F2bJail>> {
    static JAIL_LIST: crate::util::Re = std::sync::LazyLock::new(|| crate::util::re(r"Jail list:\s*(.*)"));
    static BANNED_LIST: crate::util::Re = std::sync::LazyLock::new(|| crate::util::re(r"Banned IP list:\s*(.*)"));
    let status = s.runner.must(&["fail2ban-client", "status"], 30).await?;
    let names = JAIL_LIST.as_ref().and_then(|re| re.captures(&status)).and_then(|c| c.get(1)).map(|m| m.as_str()).unwrap_or_default();
    let mut jails = Vec::new();
    for name in names.split(',').map(str::trim).filter(|j| !j.is_empty()) {
        let text = s.runner.must(&["fail2ban-client", "status", name], 30).await?;
        let listed = BANNED_LIST.as_ref().and_then(|re| re.captures(&text)).and_then(|c| c.get(1)).map(|m| m.as_str());
        jails.push(dto::F2bJail {
            name: name.to_owned(),
            banned: number(&text, "Currently banned"),
            total_banned: number(&text, "Total banned"),
            failing: number(&text, "Currently failed"),
            ips: listed.map(|l| l.split_whitespace().take(300).map(str::to_owned).collect()).unwrap_or_default(),
        });
    }
    Ok(jails)
}

/// Python `f2b_jails_of(ip)`: the jails holding `ip`, sorted.
pub async fn f2b_jails_of(s: &AppState, ip: &str) -> ApiResult<Vec<String>> {
    let out = s.runner.must(&["fail2ban-client", "banned", ip], 30).await?;
    let set: std::collections::BTreeSet<String> = quoted(&out).map(str::to_owned).collect();
    Ok(set.into_iter().collect())
}

/// Python `ban_element(ip, until)`: replaces the element in `helm-ban` (`until` 0: no timeout); a deadline already
/// past adds nothing.
pub async fn ban_element(s: &AppState, ip: &str, until: i64) -> ApiResult<()> {
    let family = if ip.contains(':') { "ban6" } else { "ban4" };
    s.runner.run_text(&["nft", "delete", "element", "inet", BAN_TABLE, family, "{", ip, "}"], 10).await;
    let left = if until != 0 { (until as f64 - s.now()).trunc() as i64 } else { 0 };
    if until != 0 && left <= 0 {
        return Ok(());
    }
    let timeout = format!("{left}s");
    let mut argv = vec!["nft", "add", "element", "inet", BAN_TABLE, family, "{", ip];
    if until != 0 {
        argv.extend(["timeout", timeout.as_str()]);
    }
    argv.push("}");
    s.runner.must(&argv, 10).await?;
    Ok(())
}

/// Python `ban_reconcile()`: drops expired rows, then rebuilds `helm-ban` from the database when the table is gone
/// (reboot, ruleset flush) and some ban is still running.
pub async fn ban_reconcile(s: &AppState) -> ApiResult<()> {
    let now = s.unix();
    let rows: Vec<(String, i64)> =
        s.db.call(move |con| {
            con.execute("DELETE FROM manual_bans WHERE until > 0 AND until <= ?", [now])?;
            let mut stmt = con.prepare("SELECT ip, until FROM manual_bans")?;
            let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<i64>>(1)?.unwrap_or(0))))?;
            rows.collect()
        })
        .await?;
    let shield = s.module::<ShieldState>();
    let _guard = shield.firewall.lock().await;
    if nft_table_live(s, BAN_TABLE).await || rows.is_empty() {
        return Ok(());
    }
    nft_load(s, &ban_table_rules(), "ban").await?;
    for (ip, until) in rows {
        ban_element(s, &ip, until).await?;
    }
    Ok(())
}

/// Python `ban_protected(target, requester)`: why an address must not be banned from the app, or None.
pub async fn ban_protected(s: &AppState, target: &str, requester: &str) -> ApiResult<Option<&'static str>> {
    if !is_public(target) {
        return Ok(Some("a private or reserved address"));
    }
    if target == requester || phone_ips(s).await?.iter().any(|p| p == target) {
        return Ok(Some("one of your phones"));
    }
    if host_ips(s).await.contains(target) || server_ip(s).await == target {
        return Ok(Some("this server"));
    }
    if in_networks(target, &helm_core::app::cloudflare(s)) {
        return Ok(Some("Cloudflare, which carries your sites"));
    }
    if is_allowed(s, target).await? {
        return Ok(Some("on the allowed list"));
    }
    if never_block(s).contains(&s.geo.local_country(target)) {
        return Ok(Some("in an always-allowed country"));
    }
    Ok(None)
}

/// Python `ban_state(ip)`: where the address is banned now. `crowdsec` is null without CrowdSec or when its
/// decisions could not be read.
pub async fn ban_state(s: &AppState, ip: &str) -> ApiResult<dto::BanState> {
    let jails = if f2b_available(s) { f2b_jails_of(s, ip).await? } else { Vec::new() };
    let firewall = firewall_has(s, ip).await;
    let crowdsec = if cscli_resolve(s).await.is_some() { crowdsec_decisions(s, Some(ip)).await.ok().map(|d| !d.is_empty()) } else { None };
    Ok(dto::BanState { ip: ip.to_owned(), jails, firewall, crowdsec })
}

/// Python `BAN_SECONDS`.
fn ban_seconds(duration: &str) -> Option<i64> {
    match duration {
        "24h" => Some(86400),
        "permanent" => Some(0),
        _ => None,
    }
}

/// Python `ban(ip, by, duration)`: through the perimeter script when installed, else Helm's table (and a CrowdSec
/// decision where CrowdSec runs). 400 `Choose 24h or permanent`, `Not applied by the firewall: <ip>`.
pub async fn ban(s: &AppState, ip: &str, by: &str, duration: &str) -> ApiResult<dto::BanState> {
    let Some(seconds) = ban_seconds(duration) else { return Err(ApiError::bad("Choose 24h or permanent")) };
    let script = &s.config.paths.perimeter_ban;
    if script.exists() {
        let script = script.to_string_lossy().into_owned();
        let how = if duration == "permanent" { "perm" } else { duration };
        s.runner.must(&[&script, ip, how], 60).await?;
    } else {
        let now = s.unix();
        let until = if seconds != 0 { now + seconds } else { 0 };
        let row = (ip.to_owned(), by.to_owned());
        s.db.call(move |con| {
            con.execute("INSERT OR REPLACE INTO manual_bans VALUES(?,?,?,?)", rusqlite::params![row.0, until, row.1, now])?;
            Ok(())
        })
        .await?;
        {
            let shield = s.module::<ShieldState>();
            let _guard = shield.firewall.lock().await;
            if !nft_table_live(s, BAN_TABLE).await {
                nft_load(s, &ban_table_rules(), "ban").await?;
            }
            ban_element(s, ip, until).await?;
        }
        if let Some(cscli) = cscli_resolve(s).await {
            // Extra enforcement where a CrowdSec bouncer is set up; Helm's own table already blocks.
            let mut argv = cscli;
            let how = if until != 0 { "24h" } else { "876000h" };
            argv.extend(["decisions", "add", "--ip", ip, "--duration", how, "--reason", "helm"].map(str::to_owned));
            let _ = s.runner.run(Cmd::new(argv, Duration::from_secs(30))).await;
        }
    }
    let state = ban_state(s, ip).await?;
    if !state.firewall {
        return Err(ApiError::bad(format!("Not applied by the firewall: {ip}")));
    }
    Ok(state)
}

/// Python `unban(ip)`: every place a ban can live (perimeter script, Helm's table, fail2ban jails, CrowdSec,
/// Stalwart). 400 `Still banned after unban: <ip> (<jails or firewall>)`.
pub async fn unban(s: &AppState, ip: &str) -> ApiResult<dto::BanState> {
    let script = &s.config.paths.perimeter_unban;
    if script.exists() {
        let script = script.to_string_lossy().into_owned();
        s.runner.must(&[&script, ip], 60).await?;
    }
    let target = ip.to_owned();
    s.db.call(move |con| {
        con.execute("DELETE FROM manual_bans WHERE ip=?", [target])?;
        Ok(())
    })
    .await?;
    {
        let shield = s.module::<ShieldState>();
        let _guard = shield.firewall.lock().await;
        if nft_table_live(s, BAN_TABLE).await {
            let family = if ip.contains(':') { "ban6" } else { "ban4" };
            s.runner.run_text(&["nft", "delete", "element", "inet", BAN_TABLE, family, "{", ip, "}"], 10).await;
        }
    }
    if f2b_available(s) {
        for jail in f2b_jails_of(s, ip).await? {
            s.runner.must(&["fail2ban-client", "set", &jail, "unbanip", ip], 30).await?;
        }
    }
    if let Some(mut argv) = cscli_resolve(s).await {
        argv.extend(["decisions", "delete", "--ip", ip].map(str::to_owned));
        let _ = s.runner.run(Cmd::new(argv, Duration::from_secs(30))).await;
    }
    for b in stalwart_bans(s).await {
        if b.ip == ip {
            let mut args = Map::new();
            args.insert("destroy".into(), json!([b.stalwart_id]));
            // Python let the URLError through: a 500, not the 503 core gives an unreachable Stalwart.
            helm_core::clients::stalwart_call(s, "x:BlockedIp/set", args).await.map_err(|e| match e {
                ApiError::Unavailable(m) => ApiError::internal(m),
                other => other,
            })?;
        }
    }
    let sync = &s.config.paths.stalwart_ban_sync;
    if sync.exists() {
        let sync = sync.to_string_lossy().into_owned();
        s.runner.run_text(&[&sync], 30).await;
    }
    let state = ban_state(s, ip).await?;
    if !state.jails.is_empty() || state.firewall {
        let place = if state.jails.is_empty() { "firewall".to_owned() } else { state.jails.join(", ") };
        return Err(ApiError::bad(format!("Still banned after unban: {ip} ({place})")));
    }
    Ok(state)
}

/// Python `add_ignoreip(ip)`: appends to `[DEFAULT] ignoreip` of jail.local (creating what is missing), written to a
/// temp file then renamed so fail2ban never reads half a file; the file mode is kept.
pub fn add_ignoreip(s: &AppState, ip: &str) -> std::io::Result<()> {
    static HEADER: crate::util::Re = std::sync::LazyLock::new(|| crate::util::re(r"^\s*\[([^\]]+)\]"));
    static IGNORE: crate::util::Re = std::sync::LazyLock::new(|| crate::util::re(r"^ignoreip\s*="));
    let path = &s.config.paths.jail_local;
    let mut lines: Vec<String> = match std::fs::read_to_string(path) {
        Ok(text) => text.lines().map(str::to_owned).collect(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(e),
    };
    let (mut section, mut start, mut at) = (None::<String>, None, None);
    for (i, line) in lines.iter().enumerate() {
        if let Some(c) = HEADER.as_ref().and_then(|re| re.captures(line)) {
            let name = c.get(1).map(|m| m.as_str().trim().to_owned()).unwrap_or_default();
            if name == "DEFAULT" {
                start = Some(i);
            }
            section = Some(name);
            continue;
        }
        if section.as_deref() == Some("DEFAULT") && IGNORE.as_ref().is_some_and(|re| re.is_match(line)) {
            at = Some(i);
            break;
        }
    }
    if let Some(line) = at.and_then(|i| lines.get_mut(i)) {
        *line = format!("{} {ip}", line.trim_end());
    } else if let Some(i) = start {
        lines.insert(i + 1, format!("ignoreip = 127.0.0.1/8 ::1 {ip}"));
    } else {
        let mut head = vec!["[DEFAULT]".to_owned(), format!("ignoreip = 127.0.0.1/8 ::1 {ip}"), String::new()];
        head.append(&mut lines);
        lines = head;
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".helm.tmp");
    std::fs::write(&tmp, format!("{}\n", lines.join("\n")))?;
    if let Ok(meta) = std::fs::metadata(path) {
        let _ = std::fs::set_permissions(&tmp, meta.permissions());
    }
    std::fs::rename(&tmp, path)
}

/// Python `allow(ip, by)`: never banned again (allowed list, fail2ban's ignore lists), unbanned now, and the
/// firewall rule sets rebuilt in the background. 400 `Only a public IP address can be allowed`.
pub async fn allow(s: &AppState, ip: &str, by: &str) -> ApiResult<dto::BanState> {
    let Some(addr) = ip_or_none(ip).filter(|a| is_public(a)) else {
        return Err(ApiError::bad("Only a public IP address can be allowed"));
    };
    let row = (addr.clone(), by.to_owned(), s.unix());
    s.db.call(move |con| {
        con.execute("INSERT OR REPLACE INTO allowed_ips VALUES(?,?,?)", rusqlite::params![row.0, row.1, row.2])?;
        Ok(())
    })
    .await?;
    if f2b_available(s) {
        if !ignore_list(s).contains(&addr) {
            add_ignoreip(s, &addr)?;
        }
        for jail in f2b_jails(s).await? {
            s.runner.run_text(&["fail2ban-client", "set", &jail.name, "addignoreip", &addr], 20).await;
        }
    }
    let state = unban(s, &addr).await?;
    s.spawn_firewall_refresh();
    Ok(state)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jail_sources() {
        assert_eq!(jail_source("sshd"), "ssh");
        assert_eq!(jail_source("sshd-sn"), "ssh");
        assert_eq!(jail_source("traefik-scan"), "web");
        assert_eq!(jail_source("http-404-flood"), "web");
        assert_eq!(jail_source("identity-abuse"), "login");
        assert_eq!(jail_source("recidive"), "repeat");
        assert_eq!(jail_source("traefik-probe"), "traefik-probe");
    }

    #[test]
    fn rows_from_fail2ban() {
        let b = f2b_row("sshd", "1.2.3.4".into(), 5, r#"{"failures": 4, "matches": [["a", "b"], "c", 7]}"#);
        assert_eq!((b.reason.as_str(), b.evidence.unwrap()), ("4 SSH attempts", vec!["a b".to_owned(), "c".into(), "7".into()]));
        let b = f2b_row("sshd", "1.2.3.4".into(), 5, "not json");
        assert_eq!(b.reason, "1 SSH attempts");
        let b = f2b_row("sshd", "x".into(), 5, "[1]");
        assert_eq!(b.reason, "1 SSH attempts", "a JSON value that is not an object counts as {{}}");
        let matches: Vec<String> = (0..12).map(|i| format!("\"m{i}\"")).collect();
        let b = f2b_row("x", "x".into(), 5, &format!(r#"{{"matches": [{}]}}"#, matches.join(",")));
        assert_eq!(b.evidence.as_ref().map(Vec::len), Some(10));
        assert_eq!(b.evidence.unwrap()[0], "m2");
        assert_eq!(b.reason, "Probed a known attack path");
        let b = f2b_row("recidive", "x".into(), 5, "");
        assert_eq!(b.reason_fr, "Rebanni après des bans précédents");
        assert_eq!(sql_int(&Sql::Real(3.7)), 3);
        assert_eq!(sql_int(&Sql::Text("12".into())), 12);
        assert_eq!(sql_int(&Sql::Null), 0);
        assert_eq!(sql_text(&Sql::Integer(3)), "3");
        assert_eq!(sql_text(&Sql::Real(1.5)), "1.5");
        assert_eq!(sql_text(&Sql::Blob(b"ab".to_vec())), "ab");
        assert_eq!(sql_text(&Sql::Null), "");
    }

    #[test]
    fn global_networks() {
        assert_eq!(network_is_global("81.2.69.16"), Some(true));
        assert_eq!(network_is_global("36.1.0.0/16"), Some(true));
        assert_eq!(network_is_global("192.168.1.9"), Some(false));
        assert_eq!(network_is_global("100.64.0.0/10"), Some(false));
        assert_eq!(network_is_global("nope"), None);
        assert_eq!(network_is_global(" 1.2.3.4"), None);
        assert_eq!(ban_seconds("1y"), None);
    }
}
