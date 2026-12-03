//! The security overview and log (Python `security`, `exposure`, `unproxied_hosts`, `security_log`,
//! `SECURITY_ACTIONS`).

use crate::dto;
use crate::logline;
use crate::patterns::DOCKER_PORT;
use helm_core::prelude::*;
use helm_core::runner::RunnerExt;
use std::collections::BTreeMap;

/// Python `SECURITY_ACTIONS`: audit actions shown in the security log.
pub const SECURITY_ACTIONS: &[&str] = &[
    "manual_ban",
    "unban",
    "allow",
    "geo_block",
    "geo_block_failed",
    "lowtrust",
    "lowtrust_failed",
    "originlock",
    "originlock_failed",
    "panic_on",
    "panic_off",
    "claimed",
    "claim_failed",
    "code_rotated",
    "pair_requested",
    "device_approved",
    "device_denied",
    "device_revoked",
    "auth_failed",
    "reset",
];

/// Error messages are cut to this many characters (Python `str(e)[:200]`).
const ERROR_CHARS: usize = 200;

fn cut_error(e: &impl std::fmt::Display) -> String {
    logline::cut(&e.to_string(), ERROR_CHARS)
}

/// Python `safe(fn, fallback)`: the section's failure as its `error` text (200 characters). An internal failure (a
/// database or task error, which Python would have answered with a 500) is logged and shown as the generic message:
/// its detail never reaches the phone.
pub fn section<T>(r: ApiResult<T>) -> Result<T, String> {
    r.map_err(|e| match e {
        ApiError::Internal(detail) => {
            tracing::warn!("security section: {detail}");
            helm_core::error::INTERNAL_MESSAGE.to_owned()
        }
        other => cut_error(&other),
    })
}

fn is_local_bind(bind: &str) -> bool {
    bind.starts_with("127.") || bind.starts_with("[::1]")
}

/// Python `exposure()` on the outputs of `docker ps`, `docker service ls` (both `--format {{json .}}`) and
/// `ss -tulnpH`: published container and service ports (not bound to loopback), then host sockets that no
/// published range covers, consecutive ports of one process merged; by port then protocol. A line of docker output
/// that is not JSON is an error (Python `ValueError`).
pub fn exposure_from(containers: &str, services: &str, ss: &str) -> Result<Vec<dto::OpenPort>, String> {
    let Some(re) = DOCKER_PORT.as_ref() else { return Err("port pattern unavailable".into()) };
    // (port, proto) -> port, first insertion position kept, last value wins (Python dict).
    let mut published: Vec<dto::OpenPort> = Vec::new();
    for (via, text) in [("container", containers), ("service", services)] {
        for line in text.lines() {
            let row: Value = serde_json::from_str(line).map_err(|e| line_error(&e))?;
            let ports = row.get("Ports").map(logline::py_str).unwrap_or_default();
            let names = row.get("Names").filter(|v| helm_core::py::truthy(v)).or_else(|| row.get("Name"));
            let owner = names.map(logline::py_str).unwrap_or_default();
            for c in re.captures_iter(&ports) {
                let bind = c.get(1).map_or("", |m| m.as_str());
                if is_local_bind(bind) {
                    continue;
                }
                let Some(first) = c.get(2).and_then(|m| m.as_str().parse::<i64>().ok()) else { continue };
                let last = c.get(3).and_then(|m| m.as_str().parse::<i64>().ok()).unwrap_or(first);
                let proto = c.get(4).map_or("", |m| m.as_str()).to_owned();
                let p = dto::OpenPort {
                    port: first,
                    port_end: last,
                    proto,
                    bind: if bind.is_empty() { "*".to_owned() } else { bind.to_owned() },
                    owner: owner.clone(),
                    via: via.to_owned(),
                    restricted: false,
                };
                match published.iter_mut().find(|x| x.port == p.port && x.proto == p.proto) {
                    Some(x) => *x = p,
                    None => published.push(p),
                }
            }
        }
    }
    static PROC: std::sync::LazyLock<Option<regex::Regex>> = std::sync::LazyLock::new(|| regex::Regex::new(r#""([^"]+)""#).ok());
    let mut listening: Vec<(String, i64, String, String)> = Vec::new();
    for line in ss.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        let Some(local) = parts.get(4) else { continue };
        let (bind, port) = local.rsplit_once(':').unwrap_or(("", local));
        if parts.len() < 5 || !helm_core::py::is_ascii_digits(port) || is_local_bind(bind) {
            continue;
        }
        let Ok(port) = port.parse::<i64>() else { continue };
        let owner = PROC.as_ref().and_then(|re| re.captures(line)).and_then(|c| c.get(1)).map_or("", |m| m.as_str()).to_owned();
        let proto = parts.first().copied().unwrap_or("").to_owned();
        let entry = (proto, port, bind.to_owned(), owner);
        if !listening.contains(&entry) {
            listening.push(entry);
        }
    }
    listening.sort();
    let mut host: Vec<dto::OpenPort> = Vec::new();
    for (proto, port, bind, owner) in listening {
        if published.iter().any(|p| p.proto == proto && p.port <= port && port <= p.port_end) {
            continue;
        }
        if let Some(last) = host.last_mut()
            && last.proto == proto
        {
            if last.port <= port && port <= last.port_end {
                continue;
            }
            if last.owner == owner && last.port_end + 1 == port {
                last.port_end = port;
                continue;
            }
        }
        host.push(dto::OpenPort { port, port_end: port, proto, bind, owner, via: "host".to_owned(), restricted: false });
    }
    let mut all = published;
    all.extend(host);
    all.sort_by(|a, b| (a.port, &a.proto).cmp(&(b.port, &b.proto)));
    Ok(all)
}

/// Python `exposure()`: runs the three commands (20 s each).
pub async fn exposure(state: &AppState) -> Result<Vec<dto::OpenPort>, String> {
    let (containers, services, ss) = tokio::join!(
        state.runner.run_text(&["docker", "ps", "--format", "{{json .}}"], 20),
        state.runner.run_text(&["docker", "service", "ls", "--format", "{{json .}}"], 20),
        state.runner.run_text(&["ss", "-tulnpH"], 20),
    );
    exposure_from(&containers, &services, &ss)
}

/// Python `unproxied_hosts()`: routed hosts whose DNS does not go through Cloudflare, sorted.
pub async fn unproxied_hosts(state: &AppState) -> ApiResult<Vec<String>> {
    let mut hosts: Vec<String> =
        helm_watch::dns_cached(state).await?.into_iter().filter(|d| d.status != "proxied").map(|d| d.host).collect();
    hosts.sort();
    Ok(hosts)
}

/// Everything `/security` reads, each part with its own failure (Python `safe(fn, fallback)`).
#[derive(Debug, Clone)]
pub struct SecurityParts {
    /// Shield `geo_applied()`.
    pub geo: Result<helm_shield::dto::GeoApplied, String>,
    /// Shield `perimeter_state("lowtrust")`.
    pub low_trust: Result<helm_shield::dto::PerimeterState, String>,
    /// Shield `panic_state()`.
    pub panic: helm_shield::dto::PanicState,
    /// Shield `perimeter_state("originlock")` and the unproxied hosts.
    pub origin_lock: Result<(helm_shield::dto::PerimeterState, Vec<String>), String>,
    /// Entries of the SSH lock set, `None` when it is not loaded.
    pub ssh: Option<i64>,
    /// Shield `agent_port_state()`.
    pub agent_port: Result<helm_shield::dto::AgentPort, String>,
    /// Shield `f2b_jails()`.
    pub jails: Result<Vec<helm_shield::dto::F2bJail>, String>,
    /// Shield `crowdsec_state()`.
    pub crowdsec: Result<helm_shield::dto::CrowdsecState, String>,
    /// [`exposure`].
    pub exposure: Result<Vec<dto::OpenPort>, String>,
    /// The access log in use, as a host path.
    pub access_log: String,
}

/// Python `security()` once its parts are read: failures become `{"error": ...}` per section (with the
/// fallbacks `{}`, `{"jails": []}`, `{"installed": false}`, `{"ports": []}`); port 22 is restricted when the SSH
/// lock is loaded and 9311 when the agent firewall is active.
pub fn assemble(p: SecurityParts) -> dto::Security {
    let agent_port = match p.agent_port {
        Ok(a) => dto::SecurityAgentPort { allowed: Some(a.allowed), active: Some(a.active), error: a.error },
        Err(e) => dto::SecurityAgentPort { error: Some(e), ..Default::default() },
    };
    let port_active = agent_port.active.unwrap_or(false);
    let exposure = match p.exposure {
        Ok(mut ports) => {
            for port in &mut ports {
                port.restricted = (port.port == 22 && p.ssh.is_some()) || (port.port == 9311 && port_active);
            }
            dto::Exposure { ports, error: None }
        }
        Err(e) => dto::Exposure { ports: Vec::new(), error: Some(e) },
    };
    let control = |r: Result<helm_shield::dto::PerimeterState, String>| match r {
        Ok(s) => dto::Control { wanted: Some(s.wanted), active: Some(s.active), unproxied: None, error: None },
        Err(e) => dto::Control { error: Some(e), ..Default::default() },
    };
    dto::Security {
        geo: match p.geo {
            Ok(g) => dto::GeoSection {
                active: Some(g.active),
                ranges: Some(g.ranges),
                requested: Some(g.requested),
                ipv6: Some(g.ipv6),
                open_ports: Some(g.open_ports),
                error: None,
            },
            Err(e) => dto::GeoSection { error: Some(e), ..Default::default() },
        },
        low_trust: control(p.low_trust),
        panic: p.panic,
        origin_lock: match p.origin_lock {
            Ok((s, unproxied)) => dto::Control { wanted: Some(s.wanted), active: Some(s.active), unproxied: Some(unproxied), error: None },
            Err(e) => dto::Control { error: Some(e), ..Default::default() },
        },
        ssh_lock: dto::SshLock { active: p.ssh.is_some(), entries: p.ssh.unwrap_or(0) },
        agent_port,
        fail2ban: match p.jails {
            Ok(jails) => dto::Fail2banSection { jails, error: None },
            Err(e) => dto::Fail2banSection { jails: Vec::new(), error: Some(e) },
        },
        crowdsec: match p.crowdsec {
            Ok(c) => c,
            Err(e) => helm_shield::dto::CrowdsecState { installed: false, error: Some(e), ..Default::default() },
        },
        exposure,
        access_log: p.access_log,
    }
}

/// A host path as the server sees it: `HELM_ROOT` removed.
pub fn host_path(config: &helm_core::config::Config, path: &std::path::Path) -> String {
    match path.strip_prefix(&config.root) {
        Ok(rest) if config.root != std::path::Path::new("/") => format!("/{}", rest.display()),
        _ => path.display().to_string(),
    }
}

/// Python `security()`: reads every part concurrently.
pub async fn security(state: &AppState) -> ApiResult<dto::Security> {
    let sh = crate::shield_io::shield(state);
    let origin = async {
        let s = sh.perimeter_state(state, "originlock").await?;
        let unproxied = unproxied_hosts(state).await?;
        Ok::<_, ApiError>((s, unproxied))
    };
    let (geo, low_trust, panic, origin_lock, ssh, agent_port, jails, crowdsec, exposure) = tokio::join!(
        sh.geo_applied(state),
        sh.perimeter_state(state, "lowtrust"),
        sh.panic_state(state),
        origin,
        sh.ssh_lock_entries(state),
        sh.agent_port_state(state),
        sh.f2b_jails(state),
        sh.crowdsec_state(state),
        exposure(state),
    );
    let log = helm_core::accesslog::access_log(&state.config.paths.access_logs).unwrap_or_default();
    Ok(assemble(SecurityParts {
        geo: section(geo),
        low_trust: section(low_trust),
        panic: panic?,
        origin_lock: section(origin_lock),
        ssh: ssh.ok().flatten(),
        agent_port: section(agent_port),
        jails: section(jails),
        crowdsec: section(crowdsec),
        exposure: exposure.map_err(|e| logline::cut(&e, ERROR_CHARS)),
        access_log: host_path(&state.config, &log),
    }))
}

// ---------------------------------------------------------------- the log

/// Python `security_log()` CrowdSec part: one event per alert (a bad date skips that alert), or one entry saying
/// why the alerts could not be read.
pub fn crowdsec_events(alerts: Result<Vec<Value>, String>, now: i64) -> Vec<dto::SecurityEvent> {
    let alerts = match alerts {
        Ok(a) => a,
        Err(e) => {
            return vec![dto::SecurityEvent {
                at: now,
                source: "crowdsec".into(),
                ip: String::new(),
                country: String::new(),
                what: logline::cut(&format!("CrowdSec alerts unavailable: {e}"), ERROR_CHARS),
                count: 0,
                count_429: None,
                by: None,
            }];
        }
    };
    let mut out = Vec::new();
    for a in alerts.iter().filter(|a| a.is_object()) {
        let created = a.get("created_at").map(logline::py_str).unwrap_or_default();
        let Some(at) = helm_core::util::iso_time(&created) else { continue };
        let src = a.get("source").filter(|s| helm_core::py::truthy(s));
        let ip = src.and_then(|s| s.get("ip")).filter(|v| helm_core::py::truthy(v)).map(logline::py_str);
        let ip = ip.or_else(|| src.and_then(|s| s.get("value")).map(logline::py_str)).unwrap_or_default();
        let country = src.and_then(|s| s.get("cn")).map(logline::py_str).unwrap_or_default();
        let count = a
            .get("events_count")
            .filter(|v| helm_core::py::truthy(v))
            .and_then(|v| {
                v.as_i64().or_else(|| v.as_f64().map(|f| f.trunc() as i64)).or_else(|| v.as_str().and_then(|s| helm_core::py::int(s).ok()))
            })
            .unwrap_or(1);
        out.push(dto::SecurityEvent {
            at: at.timestamp(),
            source: "crowdsec".into(),
            ip,
            country,
            what: a.get("scenario").map(logline::py_str).unwrap_or_default(),
            count,
            count_429: None,
            by: None,
        });
    }
    out
}

/// An audit row of the security log: (at, device, action, detail, ip).
pub type AuditRow = (i64, Option<String>, String, Option<String>, Option<String>);

/// Python `security_log()` once its parts are read: fail2ban bans, CrowdSec alerts, Helm's own security actions
/// and the web refusals of the last hour, newest first, at most 200.
pub fn merge_log(
    geo: &helm_core::geo::GeoDb,
    bans: &[helm_shield::dto::Ban],
    crowdsec: Vec<dto::SecurityEvent>,
    audit: Vec<AuditRow>,
    web: Vec<dto::SecurityEvent>,
) -> Vec<dto::SecurityEvent> {
    let mut events: Vec<dto::SecurityEvent> = bans
        .iter()
        .map(|b| dto::SecurityEvent {
            at: b.banned_at,
            source: "fail2ban".into(),
            ip: b.ip.clone(),
            country: geo.local_country(&b.ip),
            what: format!("{}: {}", b.jail.as_deref().unwrap_or(""), b.reason),
            count: 1,
            count_429: None,
            by: None,
        })
        .collect();
    events.extend(crowdsec);
    events.extend(audit.into_iter().map(|(at, device, action, detail, ip)| dto::SecurityEvent {
        at,
        source: "helm".into(),
        ip: ip.unwrap_or_default(),
        country: String::new(),
        what: format!("{action} {}", detail.unwrap_or_default()).trim().to_owned(),
        count: 1,
        count_429: None,
        by: Some(device.unwrap_or_default()),
    }));
    events.extend(web);
    events.sort_by_key(|e| std::cmp::Reverse(e.at));
    events.truncate(200);
    events
}

/// The 60 newest security audit rows.
pub async fn security_audit(state: &AppState) -> ApiResult<Vec<AuditRow>> {
    state
        .db
        .call(|con| {
            let mut actions: Vec<&str> = SECURITY_ACTIONS.to_vec();
            actions.sort_unstable();
            let marks = vec!["?"; actions.len()].join(",");
            let sql = format!("SELECT at, device, action, detail, ip FROM audit WHERE action IN ({marks}) ORDER BY at DESC LIMIT 60");
            let mut stmt = con.prepare(&sql)?;
            let rows = stmt.query_map(rusqlite::params_from_iter(actions), |r| {
                Ok((
                    r.get::<_, Option<i64>>(0)?.unwrap_or(0),
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, Option<String>>(4)?,
                ))
            })?;
            rows.collect()
        })
        .await
}

/// Python `security_log()`.
pub async fn security_log(state: &AppState) -> ApiResult<Vec<dto::SecurityEvent>> {
    let bans = crate::attackers::f2b_bans_or_empty(state, 60).await;
    let sh = crate::shield_io::shield(state);
    let crowdsec = if sh.crowdsec_installed(state) {
        crowdsec_events(sh.crowdsec_alerts(state, "24h", 60).await.map_err(|e| e.to_string()), state.unix())
    } else {
        Vec::new()
    };
    let audit = security_audit(state).await?;
    let web = crate::attackers::web_rejections_now(state, 60).await?;
    Ok(merge_log(&state.geo, &bans, crowdsec, audit, web))
}

/// Groups the per-section errors of a [`dto::Security`] (tests and logs).
pub fn errors(s: &dto::Security) -> BTreeMap<&'static str, String> {
    let mut out = BTreeMap::new();
    for (name, e) in [
        ("geo", &s.geo.error),
        ("lowTrust", &s.low_trust.error),
        ("originLock", &s.origin_lock.error),
        ("agentPort", &s.agent_port.error),
        ("fail2ban", &s.fail2ban.error),
        ("crowdsec", &s.crowdsec.error),
        ("exposure", &s.exposure.error),
    ] {
        if let Some(e) = e {
            out.insert(name, e.clone());
        }
    }
    out
}

/// Python's `json.loads` message for one line of docker output: `Expecting value: line 1 column C (char N)`.
fn line_error(e: &serde_json::Error) -> String {
    format!("{} (char {})", helm_core::extract::json_error_message(e), e.column().saturating_sub(1))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn summary(ports: &[dto::OpenPort]) -> Vec<(i64, i64, &str, &str, &str, &str)> {
        ports.iter().map(|p| (p.port, p.port_end, p.proto.as_str(), p.bind.as_str(), p.owner.as_str(), p.via.as_str())).collect()
    }

    #[test]
    fn a_later_publication_of_the_same_port_wins_in_place() {
        let containers = concat!(
            r#"{"Names": "old", "Ports": "0.0.0.0:8080->80/tcp, 0.0.0.0:53->53/udp"}"#,
            "\n",
            r#"{"Names": "", "Name": "fallback", "Ports": "0.0.0.0:8080->8080/tcp"}"#,
            "\n"
        );
        let services = r#"{"Name": "svc", "Ports": "*:7000-7002->7000-7002/tcp"}"#;
        let ss = "tcp LISTEN 0 1 0.0.0.0:7001 0.0.0.0:* users:((\"x\",pid=1,fd=1))\n\
                  tcp LISTEN 0 1 0.0.0.0:7003 0.0.0.0:* users:((\"a\",pid=1,fd=1))\n\
                  tcp LISTEN 0 1 0.0.0.0:7004 0.0.0.0:* users:((\"b\",pid=1,fd=1))\n\
                  tcp LISTEN 0 1 [::]:7004 [::]:* users:((\"b\",pid=1,fd=1))\n\
                  udp UNCONN 0 0 0.0.0.0:53 0.0.0.0:*\n\
                  tcp LISTEN 0 1 0.0.0.0:abc 0.0.0.0:*\n\
                  tcp LISTEN\n";
        let ports = exposure_from(containers, services, ss).unwrap();
        assert_eq!(
            summary(&ports),
            [
                (53, 53, "udp", "0.0.0.0", "old", "container"),
                (7000, 7002, "tcp", "*", "svc", "service"),
                (7003, 7003, "tcp", "0.0.0.0", "a", "host"),
                (7004, 7004, "tcp", "0.0.0.0", "b", "host"),
                (8080, 8080, "tcp", "0.0.0.0", "fallback", "container"),
            ]
        );
    }

    #[test]
    fn bad_docker_lines_are_errors_like_python() {
        assert_eq!(exposure_from("oops\n", "", "").unwrap_err(), "Expecting value: line 1 column 1 (char 0)");
        assert!(exposure_from("", "{\"Ports\": \n", "").is_err());
        assert_eq!(exposure_from("", "", "").unwrap(), []);
    }

    #[test]
    fn host_paths_drop_the_root() {
        let config = helm_core::config::Config::for_root(std::path::Path::new("/tmp/helm-root"));
        assert_eq!(host_path(&config, std::path::Path::new("/tmp/helm-root/var/log/x.log")), "/var/log/x.log");
        assert_eq!(host_path(&config, std::path::Path::new("/elsewhere/x.log")), "/elsewhere/x.log");
        let real = helm_core::config::Config::for_root(std::path::Path::new("/"));
        assert_eq!(host_path(&real, std::path::Path::new("/var/log/x.log")), "/var/log/x.log");
    }

    #[test]
    fn crowdsec_alert_counts_and_sources() {
        let alerts = vec![
            json!({"created_at": "2026-12-02T10:00:00Z", "scenario": "a", "events_count": "12", "source": {"ip": "", "value": "1.2.3.0/24", "cn": "FR"}}),
            json!({"created_at": "2026-12-02T10:00:00+01:00", "scenario": "b", "events_count": 0}),
            json!(["not", "an", "alert"]),
        ];
        let out = crowdsec_events(Ok(alerts), 0);
        let got: Vec<(i64, &str, &str, &str, i64)> =
            out.iter().map(|e| (e.at, e.ip.as_str(), e.country.as_str(), e.what.as_str(), e.count)).collect();
        assert_eq!(got, [(1_796_205_600, "1.2.3.0/24", "FR", "a", 12), (1_796_202_000, "", "", "b", 1)]);
        let long = crowdsec_events(Err("e".repeat(400)), 7);
        assert_eq!((long[0].at, long[0].what.chars().count(), long[0].count), (7, 200, 0));
    }
}
