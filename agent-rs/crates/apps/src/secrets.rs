//! Secrets printed in container logs (Python `SECRET_PATTERNS`, `PLACEHOLDER`, `secrets_pass`, `secret_findings`).

use crate::dto::SecretFinding;
use crate::util::{docker_logs, running_names, rx, secret_sample};
use helm_core::prelude::*;
use regex::Regex;
use std::sync::LazyLock;

/// Findings not seen for this long are deleted (30 days).
pub const KEEP_SECS: i64 = 30 * 86400;
/// Seconds between two alerts of one container and pattern.
pub const ALERT_EVERY: i64 = 86400;
/// Rows returned by `GET /secrets/findings`.
pub const MAX_FINDINGS: i64 = 200;

/// One secret pattern: id, pattern, English label, French label.
pub struct SecretPattern {
    /// Id (`pattern` of the finding and the event).
    pub key: &'static str,
    re: LazyLock<Option<Regex>>,
    /// English label.
    pub label: &'static str,
    /// French label.
    pub label_fr: &'static str,
}

impl SecretPattern {
    /// The compiled pattern.
    pub fn regex(&self) -> Option<&Regex> {
        self.re.as_ref()
    }
}

/// Python `SECRET_PATTERNS`, in Python's order. `generic_secret` reports its `v` group.
pub static SECRET_PATTERNS: [SecretPattern; 7] = [
    SecretPattern {
        key: "aws_key", re: LazyLock::new(|| rx(r"AKIA[0-9A-Z]{16}")), label: "AWS access key", label_fr: "Clé d’accès AWS"
    },
    SecretPattern {
        key: "private_key",
        re: LazyLock::new(|| rx(r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----")),
        label: "Private key",
        label_fr: "Clé privée",
    },
    SecretPattern {
        key: "stripe_live",
        re: LazyLock::new(|| rx(r"sk_live_[0-9A-Za-z]{8,}")),
        label: "Stripe live key",
        label_fr: "Clé Stripe live",
    },
    SecretPattern {
        key: "github_token",
        re: LazyLock::new(|| rx(r"ghp_[0-9A-Za-z]{20,}|github_pat_[0-9A-Za-z_]{20,}")),
        label: "GitHub token",
        label_fr: "Jeton GitHub",
    },
    SecretPattern {
        key: "slack_token",
        re: LazyLock::new(|| rx(r"xox[baprs]-[0-9A-Za-z-]{10,}")),
        label: "Slack token",
        label_fr: "Jeton Slack",
    },
    SecretPattern { key: "jwt", re: LazyLock::new(|| rx(r"eyJ[\w-]+\.[\w-]+\.[\w-]+")), label: "JWT", label_fr: "JWT" },
    SecretPattern {
        key: "generic_secret",
        re: LazyLock::new(|| rx(r#"(?i)(?:password|secret|api[_-]?key|token)["']?\s*[=:]\s*["']?(?P<v>[^\s"',;]{8,})"#)),
        label: "Password or key in plain text",
        label_fr: "Mot de passe ou clé en clair",
    },
];

/// Python `PLACEHOLDER`: values that only look like secrets (`********`, `${VAR}`, `<your-key>`, `undefined`...).
static PLACEHOLDER: LazyLock<Option<Regex>> =
    LazyLock::new(|| rx(r"(?i)^(?:\*|x{4}|•|<|\[|\{|\$|%|null$|none$|true$|false$|undefined$|redacted|hidden|masked)"));

/// The secret values `pattern` finds in `text`, placeholders left out.
pub fn values(pattern: &SecretPattern, text: &str) -> Vec<String> {
    let Some(re) = pattern.regex() else { return Vec::new() };
    let found = re.captures_iter(text).filter_map(|c| c.name("v").or_else(|| c.get(0)).map(|m| m.as_str().to_owned()));
    if pattern.key == "generic_secret" {
        found.filter(|v| !PLACEHOLDER.as_ref().is_some_and(|p| p.is_match(v))).collect()
    } else {
        found.collect()
    }
}

/// Python `secrets_pass()`: the last 30 minutes (2000 lines) of every running container's logs; one finding per
/// container and pattern (counts add up, the first sample stays), one `secret_leak` alert a day each.
pub async fn secrets_pass(state: &AppState) -> ApiResult<()> {
    let now = state.unix();
    for name in running_names(state).await {
        let text = docker_logs(state, &name, &["--tail", "2000", "--since", "30m"]).await;
        for pattern in &SECRET_PATTERNS {
            let found = values(pattern, &text);
            let Some(first) = found.first() else { continue };
            let row = (name.clone(), pattern.key, secret_sample(first), i64::try_from(found.len()).unwrap_or(i64::MAX));
            state
                .db
                .call(move |con| {
                    con.execute(
                        "INSERT INTO secret_findings VALUES(?,?,?,?,?,?) ON CONFLICT(container, pattern) DO UPDATE SET count=count+excluded.count, last_seen=excluded.last_seen",
                        rusqlite::params![row.0, row.1, row.2, now, now, row.3],
                    )?;
                    Ok(())
                })
                .await?;
            let data = ev(
                "secret_leak",
                &format!("{} in {name} logs", pattern.label),
                "A secret is printed in the logs. Rotate it, then stop logging it.",
                &format!("{} dans les logs de {name}", pattern.label_fr),
                "Un secret apparaît dans les logs. Changez-le, puis arrêtez de le journaliser.",
                json!({"container": name, "pattern": pattern.key}),
            );
            state.notice_once(&format!("secret:{name}:{}", pattern.key), ALERT_EVERY, "system", data).await?;
        }
    }
    state
        .db
        .call(move |con| {
            con.execute("DELETE FROM secret_findings WHERE last_seen < ?", [now - KEEP_SECS])?;
            Ok(())
        })
        .await
}

/// Python `secret_findings()`: last seen first, at most 200.
pub async fn secret_findings(state: &AppState) -> ApiResult<Vec<SecretFinding>> {
    state
        .db
        .call(|con| {
            let mut stmt = con.prepare(
                "SELECT container, pattern, sample, first_seen firstSeen, last_seen lastSeen, count FROM secret_findings ORDER BY last_seen DESC LIMIT ?",
            )?;
            let rows = stmt.query_map([MAX_FINDINGS], |r| {
                Ok(SecretFinding {
                    container: r.get::<_, Option<String>>(0)?.unwrap_or_default(),
                    pattern: r.get::<_, Option<String>>(1)?.unwrap_or_default(),
                    sample: r.get(2)?,
                    first_seen: r.get(3)?,
                    last_seen: r.get(4)?,
                    count: r.get(5)?,
                })
            })?;
            rows.collect()
        })
        .await
}
