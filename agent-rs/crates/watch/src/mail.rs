//! Mail: Python `dns_query`, `mail_domain`, `mail_queue`, `mail_health` (Stalwart over JMAP, DNS through dig),
//! and the Stalwart log reader `mail_field`, `mail_kind`, `mail_pass`, `mail_activity`, `mail_alerts`.

use crate::certs::server_ip_cached;
use crate::dto;
use crate::probe::{Family, probe};
use crate::pyfmt::is_domain;
use chrono::NaiveDateTime;
use helm_core::clients::stalwart_call;
use helm_core::jsonfile::{load_json, save_json};
use helm_core::prelude::*;
use helm_core::runner::{Cmd, RunError};
use regex::Regex;
use std::collections::{HashMap, VecDeque};
use std::io::{BufRead, Read, Seek, SeekFrom};
use std::sync::{LazyLock, Mutex};
use std::time::Duration;

// ------------------------------------------------------------------ DNS through dig / host

static QUOTED: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r#""([^"]*)""#).ok());
static HOST_PREFIX: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"^.*?(?:descriptive text|handled by) ").ok());

/// Python `dns_query(rtype, name)`: `dig +short +time=3 +tries=1 <type> <name>`, or `host -t <type> <name>` when dig
/// is missing; TXT strings joined, resolver comments (`;;`) dropped. 400 `Install dig or host on the server to check
/// DNS` when neither exists. A timeout or a name that would read as an option gives no record.
pub async fn dns_query(state: &AppState, rtype: &str, name: &str) -> ApiResult<Vec<String>> {
    if name.starts_with('-') || name.starts_with('+') || rtype.starts_with('-') {
        return Ok(Vec::new());
    }
    let dig = Cmd::new(["dig", "+short", "+time=3", "+tries=1", rtype, name], Duration::from_secs(15));
    let out = match state.runner.run(dig).await {
        Ok(o) => o.stdout,
        Err(RunError::NotFound(_)) => {
            let host = Cmd::new(["host", "-t", rtype, name], Duration::from_secs(15));
            match state.runner.run(host).await {
                Ok(o) => {
                    let strip = |l: &str| HOST_PREFIX.as_ref().map_or_else(|| l.to_owned(), |re| re.replace(l, "").into_owned());
                    o.stdout
                        .lines()
                        .filter(|l| l.contains("descriptive text") || l.contains("handled by"))
                        .map(strip)
                        .collect::<Vec<_>>()
                        .join("\n")
                }
                Err(RunError::NotFound(_)) => return Err(ApiError::bad("Install dig or host on the server to check DNS")),
                Err(_) => String::new(),
            }
        }
        Err(_) => String::new(),
    };
    Ok(out
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with(';'))
        .map(|l| {
            let joined: String =
                QUOTED.as_ref().map(|re| re.captures_iter(l).filter_map(|c| c.get(1)).map(|m| m.as_str()).collect()).unwrap_or_default();
            if joined.is_empty() { l.trim().to_owned() } else { joined }
        })
        .collect())
}

static POLICY: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"\bp=(\w+)").ok());
static SELECTOR: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"(?m)^\s*([A-Za-z0-9_-]+)\._domainkey").ok());

fn fix(ok: bool, en: String, fr: String) -> (Option<String>, Option<String>) {
    if ok { (None, None) } else { (Some(en), Some(fr)) }
}

/// Python `ipaddress.ip_address(ip) in ipaddress.ip_network(net, strict=False)` (False on any parse error).
fn ip_in(ip: &str, net: &str) -> bool {
    let (Some(addr), Some(net)) = (helm_core::net::parse_ip(ip), helm_core::net::net_or_none(net)) else { return false };
    net.contains(&addr)
}

/// Python `mail_domain(name, zone, ip)`: MX, SPF, DMARC and DKIM of one domain, with the fix when a check fails.
pub async fn mail_domain(state: &AppState, name: &str, zone: &str, ip: &str) -> ApiResult<dto::MailDomain> {
    let net = probe(state);
    let mx = dns_query(state, "MX", name).await?;
    let mut mx_ok = false;
    for m in &mx {
        let target = m.split_whitespace().last().unwrap_or("").trim_end_matches('.');
        if net.resolve(target, Family::V4).await.iter().any(|a| a == ip) {
            mx_ok = true;
            break;
        }
    }
    let spf = dns_query(state, "TXT", name).await?.into_iter().find(|t| t.to_lowercase().starts_with("v=spf1"));
    let mut spf_ok = false;
    for token in spf.as_deref().unwrap_or("").split_whitespace().skip(1) {
        let t = token.trim_start_matches('+');
        if t == "mx" || t == "a" || t.starts_with("include:") {
            spf_ok = true;
        } else if let Some(range) = t.strip_prefix("ip4:") {
            spf_ok = spf_ok || ip_in(ip, range);
        }
    }
    let dmarc = dns_query(state, "TXT", &format!("_dmarc.{name}")).await?.into_iter().find(|t| t.to_lowercase().starts_with("v=dmarc1"));
    let policy =
        dmarc.as_deref().and_then(|d| POLICY.as_ref().and_then(|re| re.captures(d))).and_then(|c| c.get(1)).map(|m| m.as_str().to_owned());
    let selectors: Vec<String> = SELECTOR
        .as_ref()
        .map(|re| re.captures_iter(zone).filter_map(|c| c.get(1)).map(|m| m.as_str().to_owned()).take(4).collect())
        .unwrap_or_default();
    let mut published = Vec::new();
    for s in &selectors {
        if dns_query(state, "TXT", &format!("{s}._domainkey.{name}")).await?.iter().any(|t| t.contains("p=")) {
            published.push(s.clone());
        }
    }
    let (mx_fix, mx_fix_fr) = fix(
        mx_ok,
        format!("Point the MX record of {name} to a host that resolves to {ip}."),
        format!("Faites pointer l’enregistrement MX de {name} vers un hôte qui résout vers {ip}."),
    );
    let (spf_fix, spf_fix_fr) = fix(
        spf_ok,
        format!("Add a TXT record on {name}: v=spf1 ip4:{ip} -all"),
        format!("Ajoutez un enregistrement TXT sur {name} : v=spf1 ip4:{ip} -all"),
    );
    let dmarc_ok = matches!(policy.as_deref(), Some("quarantine" | "reject"));
    let (dmarc_fix, dmarc_fix_fr) = if dmarc.is_none() {
        fix(
            dmarc_ok,
            format!("Add a TXT record on _dmarc.{name}: v=DMARC1; p=quarantine"),
            format!("Ajoutez un enregistrement TXT sur _dmarc.{name} : v=DMARC1; p=quarantine"),
        )
    } else {
        fix(
            dmarc_ok,
            "The policy is none, so spoofed mail is not blocked. Move to quarantine once reports look clean.".into(),
            "La politique est none, le courrier usurpé n’est pas bloqué. Passez à quarantine quand les rapports sont propres.".into(),
        )
    };
    let dkim_ok = !published.is_empty();
    let (dkim_fix, dkim_fix_fr) = if selectors.is_empty() {
        fix(
            dkim_ok,
            format!("Stalwart has no DKIM key for {name} yet. Create one in Stalwart, then publish it."),
            format!("Stalwart n’a pas encore de clé DKIM pour {name}. Créez-en une dans Stalwart, puis publiez-la."),
        )
    } else {
        fix(
            dkim_ok,
            format!("Publish the DKIM TXT records of {name} shown in Stalwart's DNS zone file."),
            format!("Publiez les enregistrements TXT DKIM de {name} indiqués dans la zone DNS de Stalwart."),
        )
    };
    let joined = |v: &[String]| (!v.is_empty()).then(|| v.join(", "));
    Ok(dto::MailDomain {
        name: name.to_owned(),
        mx: dto::MailCheck { ok: mx_ok, value: joined(&mx), fix: mx_fix, fix_fr: mx_fix_fr },
        spf: dto::MailCheck { ok: spf_ok, value: spf, fix: spf_fix, fix_fr: spf_fix_fr },
        dmarc: dto::MailDmarcCheck { ok: dmarc_ok, value: dmarc, fix: dmarc_fix, fix_fr: dmarc_fix_fr, policy },
        dkim: dto::MailDkimCheck { ok: dkim_ok, value: joined(&published), fix: dkim_fix, fix_fr: dkim_fix_fr, selectors },
    })
}

// ------------------------------------------------------------------ Stalwart queue and domains

fn args(v: Value) -> Map<String, Value> {
    match v {
        Value::Object(m) => m,
        _ => Map::new(),
    }
}

/// Python `mail_queue()`: queue size and deferred messages among the first 200; None when Stalwart is not
/// configured, unreachable or answers something unexpected.
pub async fn mail_queue(state: &AppState) -> Option<dto::MailQueue> {
    let q = match stalwart_call(state, "x:QueuedMessage/query", args(json!({"calculateTotal": true, "limit": 200}))).await {
        Ok(q) => q,
        Err(e) => {
            tracing::debug!("mail queue: {e}");
            return None;
        }
    };
    let Some(ids) = q.get("ids") else {
        tracing::info!("mail queue: {}", q.get("type").map(|v| v.to_string()).unwrap_or_else(|| "None".into()));
        return None;
    };
    let ids = ids.as_array()?;
    let mut deferred = 0;
    if !ids.is_empty() {
        let got =
            stalwart_call(state, "x:QueuedMessage/get", args(json!({"ids": ids, "properties": ["recipients", "nextRetry"]}))).await.ok()?;
        let list = match got.as_object()?.get("list") {
            None => Vec::new(),
            Some(v) => v.as_array()?.clone(),
        };
        for m in &list {
            let m = m.as_object()?;
            let recipients = match m.get("recipients") {
                Some(Value::Object(r)) => r.values().cloned().collect::<Vec<_>>(),
                Some(v) if helm_core::py::truthy(v) => return None,
                _ => Vec::new(),
            };
            // Python `any(...)`: stops at the first retried recipient (a later malformed one is never looked at).
            let mut retried = false;
            for r in &recipients {
                let r = r.as_object()?;
                if r.get("retryCount").and_then(Value::as_f64).is_some_and(|n| n > 0.0) {
                    retried = true;
                    break;
                }
            }
            if retried {
                deferred += 1;
            }
        }
    }
    let sampled = i64::try_from(ids.len()).unwrap_or(i64::MAX);
    let size = match q.get("total") {
        None => sampled,
        Some(v) => v.as_i64().unwrap_or(sampled),
    };
    Some(dto::MailQueue { size, deferred, sampled })
}

/// Python `mail_health()`: Stalwart's domains (the first 20 with a domain name) checked in DNS, and the queue.
pub async fn mail_health(state: &AppState) -> ApiResult<dto::MailHealth> {
    let ip = server_ip_cached(state).await?;
    let domains: Vec<Value> = match stalwart_call(state, "x:Domain/get", args(json!({"ids": null}))).await {
        Ok(Value::Object(m)) => m.get("list").and_then(Value::as_array).cloned().unwrap_or_default(),
        _ => Vec::new(),
    };
    let queue = mail_queue(state).await;
    let mut out = Vec::new();
    for d in domains.iter().take(20) {
        let Some(d) = d.as_object() else { continue };
        let Some(name) = d.get("name").and_then(Value::as_str) else { continue };
        if !is_domain(name) {
            continue;
        }
        let zone = d.get("dnsZoneFile").and_then(Value::as_str).unwrap_or("");
        out.push(mail_domain(state, name, zone, &ip).await?);
    }
    Ok(dto::MailHealth { queue, domains: out })
}

/// Python `cached("mail", 300, mail_health)`.
pub async fn mail_cached(state: &AppState) -> ApiResult<dto::MailHealth> {
    let s = state.clone();
    state.cached("mail", 300.0, move || async move { mail_health(&s).await }).await
}

// ------------------------------------------------------------------ the Stalwart log

static MAIL_LINE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)Z \w+ .*? \(([a-z0-9-]+\.[a-z0-9.-]+)\) ?(.*)$").ok());
static MAIL_REJECT: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"^smtp\.(mailbox-does-not-exist|relay-not-allowed|too-many-[a-z-]+|rate-limit[a-z-]*|[a-z-]*reject[a-z-]*|invalid-ehlo|dmarc-fail)$").ok()
});

static FIELDS: LazyLock<Mutex<HashMap<String, Option<Regex>>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

/// Python `mail_field(rest, key)`: the value of `key = value` (quoted or up to a comma or space), "" when absent.
pub fn mail_field(rest: &str, key: &str) -> String {
    let re = {
        let Ok(mut map) = FIELDS.lock() else { return String::new() };
        map.entry(key.to_owned()).or_insert_with(|| Regex::new(&format!(r#"\b{} = ("[^"]*"|[^,\s]+)"#, regex::escape(key))).ok()).clone()
    };
    re.and_then(|re| re.captures(rest).and_then(|c| c.get(1)).map(|m| m.as_str().trim_matches('"').to_owned())).unwrap_or_default()
}

/// Python `mail_kind(event, rest)`.
pub fn mail_kind(event: &str, rest: &str) -> Option<&'static str> {
    let inbound = mail_field(rest, "localPort") == "25";
    if event == "queue.message-queued" && inbound {
        return Some("accepted");
    }
    if event == "smtp.ehlo" && inbound {
        return Some("attempt");
    }
    if MAIL_REJECT.as_ref().is_some_and(|re| re.is_match(event)) && inbound {
        return Some("rejected");
    }
    if event.starts_with("delivery.") && event.contains("fail") {
        return Some("outbound_failed");
    }
    if event == "delivery.delivered" {
        return Some("delivered");
    }
    if matches!(event, "security.authentication-ban" | "security.scan-ban") || (event.starts_with("auth.") && event != "auth.success") {
        return Some(if event.starts_with("security.") { "auth_ban" } else { "auth_failed" });
    }
    None
}

/// One mail event: Python's `(at, kind, event, ip, domain, detail)` tuple (stored as a list in `mail_events.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailRow(pub i64, pub String, pub String, pub String, pub String, pub String);

/// Python `mail_events = deque(maxlen=20000)`.
pub const MAIL_EVENTS_MAX: usize = 20000;
/// Python: at most the last 16 MiB of the log are read in one pass.
pub const MAIL_SCAN: u64 = 16 << 20;

/// The in-memory events of the last 24 hours.
#[derive(Default)]
pub struct MailEvents(pub Mutex<VecDeque<MailRow>>);

impl MailEvents {
    /// A copy of the events, oldest first.
    pub fn rows(&self) -> Vec<MailRow> {
        self.0.lock().map(|g| g.iter().cloned().collect()).unwrap_or_default()
    }

    /// Appends, dropping the oldest past 20000 (Python `deque.extend`).
    pub fn extend(&self, rows: impl IntoIterator<Item = MailRow>) {
        if let Ok(mut g) = self.0.lock() {
            for r in rows {
                if g.len() == MAIL_EVENTS_MAX {
                    g.pop_front();
                }
                g.push_back(r);
            }
        }
    }
}

/// The mail events of this agent.
pub fn mail_events(state: &AppState) -> std::sync::Arc<MailEvents> {
    state.module::<MailEvents>()
}

fn row_from(v: &Value) -> Option<MailRow> {
    let a = v.as_array()?;
    let s = |i: usize| a.get(i).and_then(Value::as_str).map(str::to_owned);
    let at = a.first().and_then(|x| x.as_i64().or_else(|| x.as_f64().map(|f| f as i64)))?;
    Some(MailRow(at, s(1)?, s(2)?, s(3)?, s(4)?, s(5)?))
}

/// What one pass read from the log.
struct Scan {
    offset: u64,
    fresh: Vec<MailRow>,
    senders: Map<String, Value>,
}

fn parse_at(at: &str) -> Option<i64> {
    NaiveDateTime::parse_from_str(at, "%Y-%m-%dT%H:%M:%S").ok().map(|d| d.and_utc().timestamp())
}

fn scan_log(path: &std::path::Path, start: u64, end: u64, mut senders: Map<String, Value>) -> std::io::Result<Scan> {
    let mut f = std::fs::File::open(path)?;
    f.seek(SeekFrom::Start(start))?;
    let mut reader = std::io::BufReader::new(f.take(end.saturating_sub(start)));
    let (mut offset, mut fresh, mut raw) = (start, Vec::new(), Vec::new());
    let Some(line_re) = MAIL_LINE.as_ref() else { return Ok(Scan { offset, fresh, senders }) };
    loop {
        raw.clear();
        let n = reader.read_until(b'\n', &mut raw)?;
        if n == 0 || raw.last() != Some(&b'\n') {
            break;
        }
        offset += n as u64;
        let text = String::from_utf8_lossy(&raw);
        let text = text.trim_end_matches('\n');
        let Some(m) = line_re.captures(text) else { continue };
        let (at, event, rest) =
            (m.get(1).map_or("", |x| x.as_str()), m.get(2).map_or("", |x| x.as_str()), m.get(3).map_or("", |x| x.as_str()));
        let session = format!("{}:{}", mail_field(rest, "remoteIp"), mail_field(rest, "remotePort"));
        if event == "smtp.mail-from" {
            let from = mail_field(rest, "from");
            let domain = from.rsplit_once('@').map_or(from.as_str(), |(_, d)| d).to_lowercase();
            senders.insert(session.clone(), Value::String(domain));
        }
        let Some(kind) = mail_kind(event, rest) else { continue };
        // A date the log cannot hold (month 13) is skipped; Python stopped the whole pass on it.
        let Some(ts) = parse_at(at) else { continue };
        let sender = senders.get(&session).and_then(Value::as_str).unwrap_or("").to_owned();
        let domain = if !sender.is_empty() {
            sender
        } else {
            let d = mail_field(rest, "domain");
            if !d.is_empty() {
                d
            } else {
                let to = mail_field(rest, "to");
                let to = to.trim_matches(|c| c == '[' || c == ']' || c == '"');
                to.rsplit_once('@').map_or(to, |(_, d)| d).to_owned()
            }
        };
        let reason = mail_field(rest, "reason");
        let detail = if reason.is_empty() { mail_field(rest, "details") } else { reason };
        fresh.push(MailRow(
            ts,
            kind.to_owned(),
            event.to_owned(),
            mail_field(rest, "remoteIp"),
            domain.chars().take(80).collect(),
            detail.chars().take(120).collect(),
        ));
    }
    Ok(Scan { offset, fresh, senders })
}

/// Python `mail_pass()`: reads the new complete lines of the Stalwart log (from the saved offset, again from the
/// top after a rotation or truncation, never more than the last 16 MiB), keeps 24 hours of events, saves
/// `mail_events.json` and `mail_pos.json`, then raises the mail alerts.
pub async fn mail_pass(state: AppState) -> ApiResult<()> {
    use std::os::unix::fs::MetadataExt;
    let dir = state.config.paths.state.clone();
    let log = state.config.paths.stalwart_log.clone();
    let pos: Map<String, Value> = load_json(&dir, "mail_pos.json", Map::new());
    let Ok(meta) = std::fs::metadata(&log) else { return Ok(()) };
    let (inode, size) = (meta.ino(), meta.len());
    let events = mail_events(&state);
    if events.0.lock().map(|g| g.is_empty()).unwrap_or(false) {
        let saved: Vec<Value> = load_json(&dir, "mail_events.json", Vec::new());
        events.extend(saved.iter().filter_map(row_from));
    }
    let saved_offset = pos.get("offset").and_then(Value::as_u64).unwrap_or(0);
    let same = pos.get("inode").and_then(Value::as_u64) == Some(inode);
    let offset = if same && saved_offset <= size { saved_offset } else { 0 };
    let offset = offset.max(size.saturating_sub(MAIL_SCAN));
    let senders = pos.get("senders").and_then(Value::as_object).cloned().unwrap_or_default();
    let path = log.clone();
    let scan = tokio::task::spawn_blocking(move || scan_log(&path, offset, size, senders)).await??;
    let cutoff = state.now() - 86400.0;
    events.extend(scan.fresh.iter().cloned());
    let rows: Vec<MailRow> = match events.0.lock() {
        Ok(mut g) => {
            while g.front().is_some_and(|e| (e.0 as f64) < cutoff) {
                g.pop_front();
            }
            g.iter().cloned().collect()
        }
        Err(_) => Vec::new(),
    };
    let before = pos.get("lastInboundAt").and_then(Value::as_i64).filter(|v| *v != 0).unwrap_or(0);
    let last = scan.fresh.iter().filter(|e| e.1 == "accepted").map(|e| e.0).fold(before, i64::max);
    let keep = scan.senders.len().saturating_sub(500);
    let senders: Map<String, Value> = scan.senders.into_iter().skip(keep).collect();
    let new_pos = json!({"inode": inode, "offset": scan.offset, "lastInboundAt": (last != 0).then_some(last), "senders": senders});
    let rows_json: Vec<Value> = rows.iter().map(|r| json!([r.0, r.1, r.2, r.3, r.4, r.5])).collect();
    tokio::task::spawn_blocking(move || -> std::io::Result<()> {
        save_json(&dir, "mail_events.json", &rows_json)?;
        save_json(&dir, "mail_pos.json", &new_pos)
    })
    .await??;
    mail_alerts(&state).await
}

fn pick(rows: &[MailRow], kinds: &[&str]) -> Vec<dto::MailEvent> {
    rows.iter()
        .rev()
        .filter(|e| kinds.contains(&e.1.as_str()))
        .take(15)
        .map(|e| dto::MailEvent { at: e.0, event: e.2.clone(), ip: e.3.clone(), domain: e.4.clone(), detail: e.5.clone() })
        .collect()
}

/// Python `mail_activity()`: the 24-hour summary of `GET /mail/activity`.
pub async fn mail_activity(state: &AppState) -> ApiResult<dto::MailActivity> {
    let rows = mail_events(state).rows();
    let count = |kind: &str| i64::try_from(rows.iter().filter(|e| e.1 == kind).count()).unwrap_or(i64::MAX);
    let mut reasons: Vec<((String, String, String), i64)> = Vec::new();
    for e in rows.iter().filter(|e| e.1 == "rejected") {
        let key = (e.2.clone(), e.4.clone(), e.3.clone());
        match reasons.iter_mut().find(|(k, _)| *k == key) {
            Some((_, n)) => *n += 1,
            None => reasons.push((key, 1)),
        }
    }
    reasons.sort_by_key(|r| std::cmp::Reverse(r.1));
    let pos: Map<String, Value> = load_json(&state.config.paths.state, "mail_pos.json", Map::new());
    Ok(dto::MailActivity {
        log_found: state.config.paths.stalwart_log.exists(),
        last_inbound_at: pos.get("lastInboundAt").and_then(Value::as_i64),
        accepted_24h: count("accepted"),
        rejected_24h: count("rejected"),
        attempts_24h: count("attempt"),
        delivered_24h: count("delivered"),
        outbound_failed_24h: count("outbound_failed"),
        auth_bans_24h: count("auth_ban"),
        auth_failures_24h: count("auth_failed"),
        top_rejections: reasons
            .into_iter()
            .take(8)
            .map(|((event, domain, ip), count)| dto::MailRejection { event, domain, ip, count })
            .collect(),
        recent_rejections: pick(&rows, &["rejected"]),
        recent_failures: pick(&rows, &["outbound_failed", "auth_ban"]),
    })
}

/// Python `mail_alerts()`: `mail_silent` (3 inbound attempts in 6 h and nothing accepted for 6 h, every 6 h at
/// most) and `mail_rejects` (10 rejections in 15 min, every 30 min at most).
pub async fn mail_alerts(state: &AppState) -> ApiResult<()> {
    let now = state.now();
    let rows = mail_events(state).rows();
    let last_accepted = rows.iter().filter(|e| e.1 == "accepted").map(|e| e.0).max();
    let attempts = rows.iter().filter(|e| e.1 == "attempt" && e.0 as f64 >= now - 6.0 * 3600.0).count();
    if attempts >= 3 && last_accepted.is_none_or(|t| (t as f64) < now - 6.0 * 3600.0) {
        state
            .notice_once(
                "mail:silent",
                6 * 3600,
                "system",
                ev(
                    "mail_silent",
                    "No inbound mail accepted for 6 hours",
                    &format!("{attempts} senders connected but nothing was queued. Check the firewall and Stalwart."),
                    "Aucun mail entrant accepté depuis 6 heures",
                    &format!("{attempts} expéditeurs se sont connectés mais rien n’a été accepté. Vérifiez le pare-feu et Stalwart."),
                    Value::Null,
                ),
            )
            .await?;
    }
    let rejected: Vec<&MailRow> = rows.iter().filter(|e| e.1 == "rejected" && e.0 as f64 >= now - 900.0).collect();
    if rejected.len() >= 10 {
        let source = |e: &MailRow| if e.4.is_empty() { e.3.clone() } else { e.4.clone() };
        let mut counts: Vec<(String, usize)> = Vec::new();
        for e in &rejected {
            let k = source(e);
            match counts.iter_mut().find(|(s, _)| *s == k) {
                Some((_, n)) => *n += 1,
                None => counts.push((k, 1)),
            }
        }
        let top = counts.iter().fold(None::<&(String, usize)>, |best, c| if best.is_none_or(|b| c.1 > b.1) { Some(c) } else { best });
        let top = top.map(|t| t.0.clone()).unwrap_or_default();
        let n = rejected.len();
        state
            .notice_once(
                "mail:rejects",
                1800,
                "system",
                ev(
                    "mail_rejects",
                    &format!("{n} inbound mails rejected in 15 min"),
                    &format!("Mostly from {top}"),
                    &format!("{n} mails entrants rejetés en 15 min"),
                    &format!("Surtout depuis {top}"),
                    Value::Null,
                ),
            )
            .await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rows_from_python_files() {
        assert_eq!(
            row_from(&json!([5, "accepted", "queue.message-queued", "1.1.1.1", "old.org", ""])),
            Some(MailRow(5, "accepted".into(), "queue.message-queued".into(), "1.1.1.1".into(), "old.org".into(), String::new()))
        );
        assert_eq!(row_from(&json!([5.7, "a", "b", "c", "d", "e"])).map(|r| r.0), Some(5));
        assert_eq!(row_from(&json!([5, "a"])), None);
        assert_eq!(row_from(&json!({"at": 5})), None);
    }

    #[test]
    fn log_dates() {
        assert_eq!(parse_at("2026-12-02T10:00:00"), Some(1_796_205_600));
        assert_eq!(parse_at("2026-13-02T10:00:00"), None);
    }
}
