//! SSH and app logins (`GET /logins`) and the new-country SSH login watcher.
//!
//! Python sources: `SSH_ACCEPTED`, `ssh_logins`, `logins`, `login_watcher`.

use crate::dto::Login;
use helm_core::net::is_public;
use helm_core::prelude::*;
use helm_core::runner::RunnerExt;
use regex::Regex;
use std::collections::{BTreeSet, HashMap};
use std::sync::LazyLock;
use std::time::Duration;

/// Python `SSH_ACCEPTED`.
static SSH_ACCEPTED: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"Accepted (\S+) for (\S+) from ([0-9a-fA-F.:]+)").ok());

/// State file of the countries SSH logins already came from.
pub const LOGIN_COUNTRIES: &str = "login_countries.json";
/// Python `login_watcher`: `time.sleep(30)` between journal reads.
pub const WATCH_EVERY: Duration = Duration::from_secs(30);
/// Rows of `GET /logins`.
pub const MAX_LOGINS: usize = 100;

/// One accepted SSH login from the journal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshLogin {
    /// Unix seconds (the journal stamp, truncated).
    pub at: i64,
    /// Account.
    pub user: String,
    /// `publickey`, `password`, ...
    pub method: String,
    /// Source address.
    pub ip: String,
}

/// Python `int(float(token))` of a `short-unix` journal stamp; None when it is not a finite number (Python raised and
/// failed the whole call).
fn stamp(token: &str) -> Option<i64> {
    let f: f64 = token.parse().ok()?;
    (f.is_finite() && f.abs() < 9.0e18).then(|| f.trunc() as i64)
}

/// Parses `journalctl -o short-unix` lines (Python `ssh_logins` body).
pub fn parse_ssh_logins(text: &str) -> Vec<SshLogin> {
    let Some(re) = SSH_ACCEPTED.as_ref() else { return Vec::new() };
    text.lines()
        .filter_map(|line| {
            let caps = re.captures(line)?;
            let at = stamp(line.split_whitespace().next()?)?;
            Some(SshLogin {
                at,
                method: caps.get(1)?.as_str().to_owned(),
                user: caps.get(2)?.as_str().to_owned(),
                ip: caps.get(3)?.as_str().to_owned(),
            })
        })
        .collect()
}

/// Python `ssh_logins(since)`: accepted SSH logins from the `ssh` unit since `since` (`-30d`, `@<unix>`).
pub async fn ssh_logins(state: &AppState, since: &str) -> Vec<SshLogin> {
    let out = state
        .runner
        .run_text(&["journalctl", "-u", "ssh", "--since", since, "--no-pager", "-q", "-o", "short-unix", "--grep", "Accepted"], 60)
        .await;
    parse_ssh_logins(&out)
}

async fn country_or_lan(state: &AppState, ip: &str) -> String {
    if is_public(ip) { state.geo.country(&state.config, &state.http, state.now(), ip).await } else { "LAN".into() }
}

/// Python `logins()`: SSH logins of the last 30 days grouped by (user, ip), plus every paired phone's last
/// request; newest first, at most 100.
pub async fn logins(state: AppState) -> ApiResult<Vec<Login>> {
    let mut rows: Vec<Login> = Vec::new();
    let mut index: HashMap<(String, String), usize> = HashMap::new();
    for l in ssh_logins(&state, "-30d").await {
        let key = (l.user.clone(), l.ip.clone());
        match index.get(&key).and_then(|i| rows.get_mut(*i)) {
            Some(g) => {
                g.count += 1;
                g.at = Some(g.at.map_or(l.at, |a| a.max(l.at)));
            }
            None => {
                index.insert(key, rows.len());
                rows.push(Login {
                    at: Some(l.at),
                    kind: "ssh".into(),
                    user: Some(l.user),
                    method: l.method,
                    ip: Some(l.ip),
                    count: 1,
                    first_at: Some(l.at),
                    country: String::new(),
                });
            }
        }
    }
    let phones = state
        .db
        .call(|con| {
            let mut stmt = con.prepare("SELECT name, last_ip, last_seen_at FROM devices WHERE revoked=0 AND last_ip IS NOT NULL")?;
            let it =
                stmt.query_map([], |r| Ok((r.get::<_, Option<String>>(0)?, r.get::<_, Option<String>>(1)?, r.get::<_, Option<i64>>(2)?)))?;
            it.collect::<rusqlite::Result<Vec<_>>>()
        })
        .await?;
    for (name, ip, seen) in phones {
        rows.push(Login {
            at: seen,
            kind: "app".into(),
            user: name,
            method: "device key".into(),
            ip,
            count: 1,
            first_at: seen,
            country: String::new(),
        });
    }
    for r in &mut rows {
        r.country = country_or_lan(&state, r.ip.as_deref().unwrap_or("")).await;
    }
    // Stable, newest first. A phone approved but never seen has no time: it goes last (Python crashed on it).
    rows.sort_by_key(|r| std::cmp::Reverse(r.at.unwrap_or(i64::MIN)));
    rows.truncate(MAX_LOGINS);
    Ok(rows)
}

/// The login watcher's memory (Python locals `seen` and `last`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginWatch {
    /// Countries SSH logins already came from.
    pub seen: BTreeSet<String>,
    /// Journal position: the next read starts here (unix seconds).
    pub last: i64,
}

fn save_seen(state: &AppState, seen: &BTreeSet<String>) {
    let list: Vec<&String> = seen.iter().collect();
    if let Err(e) = helm_core::jsonfile::save_json(&state.config.paths.state, LOGIN_COUNTRIES, &list) {
        tracing::warn!("login watcher: {LOGIN_COUNTRIES}: {e}");
    }
}

impl LoginWatch {
    /// Python `login_watcher()` before its loop: the saved countries, or (first run) the countries of the last 30
    /// days of logins, saved.
    pub async fn start(state: &AppState) -> Self {
        let saved: Vec<String> = helm_core::jsonfile::load_json(&state.config.paths.state, LOGIN_COUNTRIES, Vec::new());
        let mut seen: BTreeSet<String> = saved.into_iter().collect();
        if seen.is_empty() {
            for l in ssh_logins(state, "-30d").await {
                if is_public(&l.ip) {
                    seen.insert(state.geo.country(&state.config, &state.http, state.now(), &l.ip).await);
                }
            }
            seen.remove("");
            save_seen(state, &seen);
        }
        Self { seen, last: state.unix() }
    }

    /// One pass of the loop: logins since `last`; a public address from a country never seen raises
    /// `system/new_login_place` once.
    pub async fn round(&mut self, state: &AppState) {
        for l in ssh_logins(state, &format!("@{}", self.last)).await {
            self.last = self.last.max(l.at.saturating_add(1));
            if !is_public(&l.ip) {
                continue;
            }
            let c = state.geo.country(&state.config, &state.http, state.now(), &l.ip).await;
            if c.is_empty() || self.seen.contains(&c) {
                continue;
            }
            self.seen.insert(c.clone());
            save_seen(state, &self.seen);
            let (user, ip, method) = (&l.user, &l.ip, &l.method);
            state.publish(
                "system",
                ev(
                    "new_login_place",
                    &format!("SSH login from a new country: {c}"),
                    &format!("{user} from {ip} by {method}. If this was not you, revoke the key now."),
                    &format!("Connexion SSH depuis un nouveau pays : {c}"),
                    &format!("{user} depuis {ip} par {method}. Si ce n’était pas vous, révoquez la clé maintenant."),
                    Value::Null,
                ),
                false,
            );
        }
    }
}

/// Python `login_watcher()`: runs until the agent stops.
pub async fn login_watcher(state: AppState) -> ApiResult<()> {
    let mut watch = LoginWatch::start(&state).await;
    loop {
        tokio::select! {
            () = tokio::time::sleep(WATCH_EVERY) => {}
            () = state.shutdown.cancelled() => return Ok(()),
        }
        watch.round(&state).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const JOURNAL_UNIX: &str =
        "1764669600.123456 srv sshd[2201]: Accepted publickey for root from 81.2.69.16 port 51122 ssh2: ED25519 SHA256:abc
1764669700.000001 srv sshd[2202]: Accepted password for deploy from 2a01:cb00::5 port 40000 ssh2
1764669800.5 srv sshd[2203]: Accepted keyboard-interactive/pam for ops from 10.0.0.4 port 1 ssh2
1764669900.0 srv sshd[2204]: Received disconnect from 81.2.69.16 port 51122:11: disconnected by user
1764670000.9 srv sshd[2205]: Accepted publickey for root from 81.2.69.16 port 51200 ssh2: ED25519 SHA256:abc
";

    #[test]
    fn journal_lines() {
        let got = parse_ssh_logins(JOURNAL_UNIX);
        let l = |at, user: &str, method: &str, ip: &str| SshLogin { at, user: user.into(), method: method.into(), ip: ip.into() };
        assert_eq!(
            got,
            vec![
                l(1764669600, "root", "publickey", "81.2.69.16"),
                l(1764669700, "deploy", "password", "2a01:cb00::5"),
                l(1764669800, "ops", "keyboard-interactive/pam", "10.0.0.4"),
                l(1764670000, "root", "publickey", "81.2.69.16"),
            ]
        );
        assert!(parse_ssh_logins("").is_empty());
        // A line whose stamp is not a number is skipped instead of failing every login (Python raised ValueError).
        assert!(
            parse_ssh_logins("nan x: Accepted publickey for a from 1.2.3.4 port 1\nx y: Accepted publickey for a from 1.2.3.4\n")
                .is_empty()
        );
        assert_eq!(stamp("-1.9"), Some(-1));
        assert_eq!(stamp("inf"), None);
    }
}
