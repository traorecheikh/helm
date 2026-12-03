//! CLI `helm-agent selftest` (Python `selftest()`): the generated region and lockdown rules are checked with
//! `nft -c` before they ever touch a live server.

use crate::lockdown::panic_rules;
use crate::region::geo_rules;
use crate::util::py_list;
use helm_core::geo::CONTINENTS;
use helm_core::net::net_or_none;
use helm_core::prelude::*;
use helm_core::runner::Cmd;
use ipnet::IpNet;
use std::time::Duration;

/// What the checks found in one rule set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checks {
    /// Cloudflare ranges no allow set covers.
    pub missing: Vec<String>,
    /// Every hooked chain accepts both allow sets before its first `drop`.
    pub ordered: bool,
    /// Every hooked chain accepts port 25 before its first `drop` (only when `needs_smtp`).
    pub smtp_open: bool,
}

/// Python `str.find(x)` when present, else the length (character-agnostic: byte offsets compare the same way).
fn first(line: &str, x: &str) -> usize {
    line.find(x).unwrap_or(line.len())
}

/// The static checks of Python `selftest()` on one rule set.
pub fn check_rules(rules: &str, cloudflare: &[IpNet], needs_smtp: bool) -> Checks {
    static ALLOW: crate::util::Re = std::sync::LazyLock::new(|| crate::util::re(r"set allow[46] \{[^}]*elements = \{ ([^}]*) \}"));
    static SMTP: crate::util::Re = std::sync::LazyLock::new(|| crate::util::re(r"tcp dport (?:25|\{[^}]*\b25\b[^}]*\}) accept"));
    let allowed: Vec<IpNet> = ALLOW
        .as_ref()
        .into_iter()
        .flat_map(|re| re.captures_iter(rules))
        .filter_map(|c| c.get(1))
        .flat_map(|m| m.as_str().split(','))
        .map(str::trim)
        .filter(|x| !x.is_empty())
        .filter_map(net_or_none)
        .collect();
    let missing = cloudflare.iter().filter(|n| !allowed.iter().any(|a| a.contains(*n))).map(ToString::to_string).collect();
    let chains: Vec<&str> = rules.lines().filter(|l| l.contains("hook")).collect();
    let ordered = !chains.is_empty()
        && chains.iter().all(|l| first(l, "saddr @allow4 accept").max(first(l, "saddr @allow6 accept")) < first(l, "drop"));
    let smtp_open = !needs_smtp
        || chains.iter().all(|l| {
            let found = SMTP.as_ref().and_then(|re| re.find(l));
            match (found, l.find("drop")) {
                (Some(m), Some(drop)) => m.start() < drop,
                _ => false,
            }
        });
    Checks { missing, ordered, smtp_open }
}

fn py_bool(b: bool) -> &'static str {
    if b { "True" } else { "False" }
}

/// Runs the self test: returns the exit code and the lines Python printed.
pub async fn selftest(s: &AppState) -> (i32, Vec<String>) {
    s.geo.reload(&s.config.paths.state);
    let cloudflare = helm_core::app::cloudflare(s);
    let mut failed = false;
    let mut lines = Vec::new();
    let every_continent = json!({"countries": [], "continents": CONTINENTS});
    let builders: [(&str, bool); 2] = [("geo, every continent blocked", true), ("panic", false)];
    for (label, needs_smtp) in builders {
        let built = if needs_smtp { geo_rules(s, &every_continent, &[]).await.map(|r| r.0) } else { panic_rules(s, None).await };
        let rules = match built {
            Ok(rules) => rules,
            Err(e) => {
                failed = true;
                lines.push(format!("FAIL {label}: {e}"));
                continue;
            }
        };
        let cmd = Cmd::new(["nft", "-c", "-f", "-"], Duration::from_secs(120)).stdin(rules.clone().into_bytes());
        let (rc, stderr) = match s.runner.run(cmd).await {
            Ok(out) => (out.code.unwrap_or(-1), out.stderr),
            Err(e) => {
                failed = true;
                lines.push(format!("FAIL {label}: {e}"));
                continue;
            }
        };
        let c = check_rules(&rules, &cloudflare, needs_smtp);
        let ok = rc == 0 && c.missing.is_empty() && c.ordered && c.smtp_open;
        failed |= !ok;
        let missing = if c.missing.is_empty() { "none".to_owned() } else { py_list(&c.missing) };
        lines.push(format!(
            "{} {label}: nft -c rc={rc} {}; {} Cloudflare ranges, missing from allow sets: {missing}; allow before drop: {}; \
             port 25 accepted first: {}",
            if ok { "PASS" } else { "FAIL" },
            helm_core::py::truncate_chars(stderr.trim(), 200),
            cloudflare.len(),
            py_bool(c.ordered),
            py_bool(c.smtp_open),
        ));
    }
    (i32::from(failed), lines)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nets(list: &[&str]) -> Vec<IpNet> {
        list.iter().filter_map(|n| net_or_none(n)).collect()
    }

    #[test]
    fn rule_checks() {
        let rules = " set allow4 { type ipv4_addr; flags interval; elements = { 10.0.0.0/8, 173.245.48.0/20 } }\n \
                     chain input { type filter hook input priority 0; tcp dport { 25, 80 } accept; ip saddr @allow4 accept; ip6 saddr @allow6 accept; drop; }";
        let c = check_rules(rules, &nets(&["173.245.48.0/21", "2400:cb00::/32"]), true);
        assert_eq!(c.missing, ["2400:cb00::/32"]);
        assert!(c.ordered && c.smtp_open);
        let c = check_rules(&rules.replace("ip6 saddr @allow6 accept; ", ""), &[], true);
        assert!(!c.ordered, "a chain without allow6 is not ordered");
        let c = check_rules(&rules.replace("tcp dport { 25, 80 } accept; ", ""), &[], true);
        assert!(!c.smtp_open);
        assert!(check_rules(&rules.replace("tcp dport { 25, 80 } accept; ", ""), &[], false).smtp_open);
        let c = check_rules("no chains", &[], true);
        assert!(!c.ordered);
        assert!(c.smtp_open, "Python's all() over no chains");
        assert!(!check_rules("chain x { hook input; tcp dport 25 accept; }", &[], true).smtp_open, "no drop at all");
        assert!(check_rules("chain x { hook input; tcp dport 25 accept; drop; }", &[], true).smtp_open);
        assert_eq!(py_bool(true), "True");
    }
}
