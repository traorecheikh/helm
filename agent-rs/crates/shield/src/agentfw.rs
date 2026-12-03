//! The agent port firewall: only Traefik, Dokploy and the host reach port 9311 (Python `gwbridge_ips`,
//! `bridge_ips`, `agent_firewall_pass`, `agent_port_state`).

use crate::dto;
use crate::util::warn;
use helm_core::net::ip_or_none;
use helm_core::prelude::*;
use helm_core::runner::{Cmd, RunnerExt};
use std::collections::BTreeSet;
use std::time::Duration;

/// Python `gwbridge_ips(*filters)`: the `docker_gwbridge` addresses of the containers matching any filter.
pub async fn gwbridge_ips(s: &AppState, filters: &[&str]) -> Vec<String> {
    let mut ids = BTreeSet::new();
    for f in filters {
        let out = s.runner.run_text(&["docker", "ps", "-q", "--no-trunc", "--filter", f], 20).await;
        ids.extend(out.split_whitespace().map(str::to_owned));
    }
    let out = s.runner.run_text(&["docker", "network", "inspect", "docker_gwbridge"], 20).await;
    let parsed: Value = match serde_json::from_str(if out.is_empty() { "[]" } else { &out }) {
        Ok(v) => v,
        Err(_) => return Vec::new(),
    };
    let first = match parsed {
        Value::Array(items) if !items.is_empty() => items.into_iter().next().unwrap_or_default(),
        _ => json!({}),
    };
    let Some(members) = first.get("Containers").and_then(Value::as_object) else { return Vec::new() };
    let mut found: Vec<String> = members
        .iter()
        .filter(|(cid, _)| ids.contains(*cid))
        .filter_map(|(_, m)| m.get("IPv4Address").and_then(Value::as_str).filter(|a| !a.is_empty()))
        .map(|a| a.split('/').next().unwrap_or_default().to_owned())
        .collect();
    found.sort();
    found
}

/// Python `bridge_ips(name)`: addresses of a plain (non-swarm) container on its Docker networks, e.g. Coolify's
/// Traefik.
pub async fn bridge_ips(s: &AppState, name: &str) -> Vec<String> {
    let out = s.runner.run_text(&["docker", "inspect", "--format", "{{json .NetworkSettings.Networks}}", name], 20).await;
    let Ok(nets) = serde_json::from_str::<Value>(if out.is_empty() { "null" } else { &out }) else { return Vec::new() };
    let Some(nets) = nets.as_object() else { return Vec::new() };
    let found: BTreeSet<String> = nets
        .values()
        .filter_map(|n| n.get("IPAddress").and_then(Value::as_str))
        .filter(|a| ip_or_none(a).is_some())
        .map(str::to_owned)
        .collect();
    found.into_iter().collect()
}

/// The `inet helm-agent` rules for these allowed sources.
pub fn agent_rules(allowed: &[String]) -> String {
    [
        "table inet helm-agent".to_owned(),
        "delete table inet helm-agent".to_owned(),
        "table inet helm-agent {".to_owned(),
        "  chain input {".to_owned(),
        "    type filter hook input priority filter - 3; policy accept;".to_owned(),
        format!("    tcp dport 9311 ip saddr {{ {} }} accept", allowed.join(", ")),
        "    tcp dport 9311 ip6 saddr ::1 accept".to_owned(),
        "    tcp dport 9311 drop".to_owned(),
        "  }".to_owned(),
        "}".to_owned(),
        String::new(),
    ]
    .join("\n")
}

/// Python `agent_firewall_pass()`: learns the Traefik and Dokploy addresses (`state.net`) and keeps the
/// `inet helm-agent` table, rewritten only when the rules changed or the table is gone. Without Traefik nothing is
/// enforced.
pub async fn agent_firewall_pass(s: &AppState) -> ApiResult<()> {
    let mut traefik = gwbridge_ips(s, &["name=dokploy-traefik"]).await;
    if traefik.is_empty() {
        traefik = bridge_ips(s, "coolify-proxy").await;
    }
    let dokploy = gwbridge_ips(s, &["label=com.docker.swarm.service.name=dokploy"]).await;
    s.net.set_dokploy_ips(dokploy.clone());
    if traefik.is_empty() {
        return Ok(());
    }
    s.net.set_proxy_ips(traefik.clone());
    let mut allowed = vec!["127.0.0.0/8".to_owned()];
    allowed.extend(traefik);
    allowed.extend(dokploy);
    let rules = agent_rules(&allowed);
    let path = &s.config.paths.agent_firewall;
    if std::fs::read_to_string(path).is_ok_and(|t| t == rules) && agent_port_state(s).await.active {
        return Ok(());
    }
    let out = s
        .runner
        .run(Cmd::new(["nft", "-f", "-"], Duration::from_secs(20)).stdin(rules.clone().into_bytes()))
        .await
        .map_err(|e| ApiError::internal(format!("agent firewall: {e}")))?;
    if !out.success() {
        warn("agent firewall", &helm_core::py::truncate_chars(out.stderr.trim(), 200));
        return Ok(());
    }
    let dir = path.parent().map(std::path::Path::to_path_buf).unwrap_or_default();
    std::fs::create_dir_all(&dir)?;
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    helm_core::jsonfile::write_atomic(&dir, &name, rules.as_bytes())?;
    Ok(())
}

/// Python `agent_port_state()`: the sources the saved rules allow, and whether the table is loaded.
pub async fn agent_port_state(s: &AppState) -> dto::AgentPort {
    static ALLOWED: crate::util::Re = std::sync::LazyLock::new(|| crate::util::re(r"tcp dport 9311 ip saddr \{ ([^}]*) \} accept"));
    let text = std::fs::read_to_string(&s.config.paths.agent_firewall).unwrap_or_default();
    let allowed = ALLOWED
        .as_ref()
        .and_then(|re| re.captures(&text))
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().split(',').map(|a| a.trim().to_owned()).collect())
        .unwrap_or_default();
    let active = match s.runner.run(Cmd::new(["nft", "list", "table", "inet", "helm-agent"], Duration::from_secs(10))).await {
        Ok(out) => out.success() && out.stdout.contains("9311"),
        Err(_) => false,
    };
    dto::AgentPort { allowed, active, error: None }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_text() {
        let rules = agent_rules(&["127.0.0.0/8".into(), "172.18.0.3".into()]);
        assert!(rules.contains("tcp dport 9311 ip saddr { 127.0.0.0/8, 172.18.0.3 } accept\n"));
        assert!(rules.ends_with("}\n"));
        assert!(rules.starts_with("table inet helm-agent\ndelete table inet helm-agent\n"));
    }
}
