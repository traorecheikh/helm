//! Lists several modules read: fail2ban's global ignore list, allowed IPs, the phones' addresses, the owner's
//! networks and this server's own addresses (Python `ignore_list`, `allowed_ips`, `phone_ips`, `is_allowed`,
//! `owner_networks`, `near_owner`, `host_ips`, `server_ip`). Writers (`add_ignoreip`, bans, allow) live in
//! `helm-shield`.

use crate::error::ApiError;
use crate::net::{in_networks, ip_or_none, is_global, net_or_none, parse_ip};
use crate::runner::RunnerExt;
use crate::state::AppState;
use ipnet::IpNet;
use std::collections::{BTreeSet, HashMap};

/// Python `configparser.RawConfigParser(strict=False, inline_comment_prefixes=("#", ";"),
/// empty_lines_in_values=False)`: returns sections (option names lower-cased, continuation lines joined with `\n`),
/// or None when Python would raise (a line before any section, a line that is not an option).
pub fn parse_ini(text: &str) -> Option<HashMap<String, HashMap<String, String>>> {
    let mut sections: HashMap<String, HashMap<String, String>> = HashMap::new();
    let mut current: Option<String> = None;
    let mut option: Option<String> = None;
    let mut indent_level = usize::MAX;
    let mut broken = false;
    for raw in text.split('\n') {
        let raw = raw.strip_suffix('\r').unwrap_or(raw);
        // Inline comments: a prefix preceded by whitespace; full-line comments: the stripped line starts with one.
        let mut cut = raw.len();
        let bytes = raw.as_bytes();
        for (i, b) in bytes.iter().enumerate() {
            if (*b == b'#' || *b == b';') && i > 0 && bytes[i - 1].is_ascii_whitespace() {
                cut = i;
                break;
            }
        }
        let trimmed_full = raw.trim();
        if trimmed_full.starts_with('#') || trimmed_full.starts_with(';') {
            continue;
        }
        let value = raw[..cut].trim();
        if value.is_empty() {
            // empty_lines_in_values=False: a blank line ends the value.
            indent_level = usize::MAX;
            continue;
        }
        let cur_indent = raw.len() - raw.trim_start().len();
        if let (Some(sec), Some(opt)) = (&current, &option)
            && cur_indent > indent_level
        {
            if let Some(v) = sections.get_mut(sec).and_then(|s| s.get_mut(opt)) {
                v.push('\n');
                v.push_str(value);
            }
            continue;
        }
        indent_level = cur_indent;
        // Python SECTCRE `\[(?P<header>.+)\]` with `match`: text after the last `]` is ignored.
        if let Some(end) = value.rfind(']').filter(|e| value.starts_with('[') && *e > 1) {
            let name = value[1..end].to_owned();
            sections.entry(name.clone()).or_default();
            current = Some(name);
            option = None;
            continue;
        }
        let Some(sec) = &current else { return None };
        let pos = value.find(['=', ':']);
        match pos {
            Some(p) => {
                let name = value[..p].trim_end().to_lowercase();
                let v = value[p + 1..].trim_start().to_owned();
                if name.is_empty() {
                    broken = true;
                    continue;
                }
                sections.entry(sec.clone()).or_default().insert(name.clone(), v);
                option = Some(name);
            }
            None => broken = true,
        }
    }
    if broken { None } else { Some(sections) }
}

/// Python `ignore_list()`: `[DEFAULT] ignoreip` of jail.local, split on spaces and commas, networks only (host bits
/// cleared, single addresses without a prefix). A missing or broken file gives an empty list.
pub fn ignore_list(state: &AppState) -> Vec<String> {
    let Ok(text) = std::fs::read_to_string(&state.config.paths.jail_local) else { return Vec::new() };
    ignore_list_from(&text)
}

/// [`ignore_list`] on given text.
pub fn ignore_list_from(text: &str) -> Vec<String> {
    let Some(sections) = parse_ini(text) else { return Vec::new() };
    let raw = sections.get("DEFAULT").and_then(|s| s.get("ignoreip")).cloned().unwrap_or_default();
    raw.split(|c: char| c.is_whitespace() || c == ',')
        .filter(|x| !x.is_empty())
        .filter_map(net_or_none)
        .map(|n| if n.prefix_len() != n.max_prefix_len() { n.to_string() } else { n.network().to_string() })
        .collect()
}

/// Python `allowed_ips()`.
pub async fn allowed_ips(state: &AppState) -> Result<Vec<String>, ApiError> {
    state
        .db
        .call(|con| {
            let mut stmt = con.prepare("SELECT ip FROM allowed_ips")?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
            rows.collect()
        })
        .await
}

/// Python `phone_ips()`: addresses the paired phones used in the last 7 days plus their last addresses, sorted.
pub async fn phone_ips(state: &AppState) -> Result<Vec<String>, ApiError> {
    let since = state.unix() - 7 * 86400;
    let found: Vec<String> = state
        .db
        .call(move |con| {
            let mut out = Vec::new();
            let mut stmt =
                con.prepare("SELECT d.ip FROM device_ips d JOIN devices v ON v.id = d.device_id WHERE v.revoked=0 AND d.seen_at >= ?")?;
            for ip in stmt.query_map([since], |r| r.get::<_, Option<String>>(0))? {
                out.extend(ip?);
            }
            let mut stmt = con.prepare("SELECT last_ip FROM devices WHERE revoked=0 AND role='owner' AND last_ip IS NOT NULL")?;
            for ip in stmt.query_map([], |r| r.get::<_, Option<String>>(0))? {
                out.extend(ip?);
            }
            Ok(out)
        })
        .await?;
    let set: BTreeSet<String> = found.into_iter().filter(|ip| ip_or_none(ip).as_deref() == Some(ip.as_str())).collect();
    Ok(set.into_iter().collect())
}

/// The people running this server, never to be banned: each paired phone's current address (`last_ip`, not its
/// 7-day history) and `PERIMETER/operators.txt` (one address per line, recent SSH key logins, written by the
/// perimeter's systemd timer). A missing file adds nothing.
pub async fn operator_ips(state: &AppState) -> Result<BTreeSet<String>, ApiError> {
    // A phone silent for an hour no longer vouches for its last address (it may now belong to someone else).
    let since = state.unix() - 3_600;
    let phones: Vec<String> = state
        .db
        .call(move |con| {
            let mut stmt =
                con.prepare("SELECT last_ip FROM devices WHERE revoked=0 AND role='owner' AND last_ip IS NOT NULL AND last_seen_at > ?")?;
            let rows = stmt.query_map([since], |r| r.get::<_, String>(0))?;
            rows.collect()
        })
        .await?;
    let text = std::fs::read_to_string(state.config.paths.perimeter_file("operators.txt")).unwrap_or_default();
    Ok(phones.iter().map(String::as_str).chain(text.lines()).filter_map(ip_or_none).collect())
}

/// Python `is_allowed(ip)`: inside the ignore list or an allowed network.
pub async fn is_allowed(state: &AppState, ip: &str) -> Result<bool, ApiError> {
    let mut all = ignore_list(state);
    all.extend(allowed_ips(state).await?);
    let nets: Vec<IpNet> = all.iter().filter_map(|x| net_or_none(x)).collect();
    Ok(in_networks(ip, &nets))
}

/// Python `owner_networks()`: the /24 or /64 around the owner phones' last public addresses and the single
/// addresses of the ignore list.
pub async fn owner_networks(state: &AppState) -> Result<Vec<IpNet>, ApiError> {
    let mut ips: Vec<String> = state
        .db
        .call(|con| {
            let mut stmt = con.prepare("SELECT last_ip FROM devices WHERE revoked=0 AND role='owner' AND last_ip IS NOT NULL")?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
            rows.collect()
        })
        .await?;
    ips.extend(ignore_list(state).into_iter().filter(|a| !a.contains('/')));
    Ok(ips.iter().filter_map(|ip| crate::net::neighbourhood(ip)).collect())
}

/// Python `near_owner(ip)`.
pub async fn near_owner(state: &AppState, ip: &str) -> Result<bool, ApiError> {
    Ok(in_networks(ip, &owner_networks(state).await?))
}

/// Python `host_ips()`: `HELM_SERVER_IPS` plus the global addresses of `ip -o addr`.
pub async fn host_ips(state: &AppState) -> BTreeSet<String> {
    let mut out: BTreeSet<String> = state.config.server_ips.iter().cloned().collect();
    let text = state.runner.run_text(&["ip", "-o", "addr"], 20).await;
    out.extend(host_ips_from(&text));
    out
}

/// The addresses in `ip -o addr` output with `scope global`.
pub fn host_ips_from(text: &str) -> Vec<String> {
    static RE: std::sync::LazyLock<Option<regex::Regex>> =
        std::sync::LazyLock::new(|| regex::Regex::new(r"inet6? ([0-9a-fA-F.:]+)/\d+ .*?scope global").ok());
    let Some(re) = RE.as_ref() else { return Vec::new() };
    re.captures_iter(text).filter_map(|c| c.get(1)).map(|m| m.as_str().to_owned()).collect()
}

/// Python `server_ip()`: the source address of the default route when it is global, else `HELM_PUBLIC_IP`.
pub async fn server_ip(state: &AppState) -> String {
    let text = state.runner.run_text(&["ip", "route", "get", "1.1.1.1"], 20).await;
    server_ip_from(&text).unwrap_or_else(|| state.config.public_ip.clone())
}

/// The global `src` address of `ip route get` output.
pub fn server_ip_from(text: &str) -> Option<String> {
    let mut words = text.split_whitespace();
    while let Some(w) = words.next() {
        if w == "src" {
            let ip = words.next()?;
            return parse_ip(ip).filter(|a| is_global(*a)).map(|_| ip.to_owned());
        }
    }
    None
}

/// Python `socket.gethostname()`.
pub fn hostname() -> String {
    nix::unistd::gethostname().ok().and_then(|h| h.into_string().ok()).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_default_section_with_commas_continuations_and_comments() {
        let text = "[DEFAULT]\nignoreip = 127.0.0.1/8 ::1, 45.33.9.9 # office\n    10.1.0.0/16,host.example.com\nbantime = 1h\n\n[sshd]\nignoreip = 45.33.8.8\n";
        assert_eq!(ignore_list_from(text), ["127.0.0.0/8", "::1", "45.33.9.9", "10.1.0.0/16"]);
    }

    #[test]
    fn missing_or_broken_file() {
        assert!(ignore_list_from("").is_empty());
        assert!(ignore_list_from("ignoreip = 1.2.3.4\n").is_empty(), "a line before any section is a broken file");
        assert!(ignore_list_from("[DEFAULT]\nignoreip = 1.2.3.4\njunk line\n").is_empty());
        assert_eq!(ignore_list_from("; comment\n[DEFAULT]\n# c\nignoreip = 1.2.3.4\n"), ["1.2.3.4"]);
    }

    #[test]
    fn blank_line_ends_a_value() {
        assert!(ignore_list_from("[DEFAULT]\nignoreip = 1.2.3.4\n\n   5.6.7.8\n").is_empty(), "indented line after a blank is no option");
    }

    #[test]
    fn route_and_addr_parsing() {
        assert_eq!(server_ip_from("1.1.1.1 via 10.0.0.1 dev eth0 src 81.2.3.4 uid 0"), Some("81.2.3.4".into()));
        assert_eq!(server_ip_from("1.1.1.1 via 10.0.0.1 dev eth0 src 10.0.0.5 uid 0"), None);
        let out = "2: eth0    inet 81.2.3.4/24 brd 81.2.3.255 scope global eth0\n3: lo inet 127.0.0.1/8 scope host lo\n2: eth0    inet6 2a01::1/64 scope global\n";
        assert_eq!(host_ips_from(out), ["81.2.3.4", "2a01::1"]);
    }
}
