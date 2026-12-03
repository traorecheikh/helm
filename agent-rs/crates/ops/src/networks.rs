//! Docker network address usage (Python `networks()`), computed by the warmer only: an overlay network more than
//! 85 % full raises `network_exhausting` once a day.

use crate::dto::NetworkUsage;
use crate::py;
use helm_core::prelude::*;
use helm_core::runner::RunnerExt;
use std::collections::HashSet;

/// `str(x or "").split("/")[0]`.
fn address(v: Option<&Value>) -> String {
    let text = match v {
        Some(v) if helm_core::py::truthy(v) => py::py_str(v),
        _ => String::new(),
    };
    text.split('/').next().unwrap_or("").to_owned()
}

/// Python `networks()`.
pub async fn networks(state: AppState) -> ApiResult<Vec<NetworkUsage>> {
    let listing = state.runner.run_text(&["docker", "network", "ls", "--format", "{{json .}}"], 20).await;
    let mut ids: Vec<String> = Vec::new();
    for line in py::splitlines(&listing) {
        let n = py::json_loads(line)?;
        let driver = n.get("Driver").ok_or_else(|| ApiError::internal("docker network ls: no Driver"))?;
        if matches!(driver.as_str(), Some("overlay" | "bridge")) {
            ids.push(n.get("ID").map(py::py_str).ok_or_else(|| ApiError::internal("docker network ls: no ID"))?);
        }
    }
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let mut argv = vec!["docker", "network", "inspect", "-v"];
    argv.extend(ids.iter().map(String::as_str));
    let text = state.runner.run_text(&argv, 60).await;
    let inspected = py::json_loads(if text.is_empty() { "[]" } else { &text })?;
    let mut out = Vec::new();
    for n in inspected.as_array().into_iter().flatten() {
        let configs = n.get("IPAM").filter(|v| helm_core::py::truthy(v)).and_then(|i| i.get("Config")).and_then(Value::as_array);
        let subnet = configs
            .into_iter()
            .flatten()
            .filter_map(|c| c.get("Subnet"))
            .filter(|s| helm_core::py::truthy(s))
            .map(py::py_str)
            .find(|s| !s.contains(':'));
        let Some(subnet) = subnet else { continue };
        let net = helm_core::net::net_or_none(&subnet)
            .ok_or_else(|| ApiError::bad(format!("{} does not appear to be an IPv4 or IPv6 network", helm_core::py::repr(&subnet))))?;
        let mut ips: HashSet<String> = HashSet::new();
        for c in n.get("Containers").and_then(Value::as_object).into_iter().flat_map(|m| m.values()) {
            if let Some(v4) = c.get("IPv4Address").filter(|v| helm_core::py::truthy(v)) {
                ips.insert(address(Some(v4)));
            }
        }
        for s in n.get("Services").and_then(Value::as_object).into_iter().flat_map(|m| m.values()) {
            ips.insert(address(s.get("VIP")));
            for t in s.get("Tasks").and_then(Value::as_array).into_iter().flatten() {
                ips.insert(address(t.get("EndpointIP")));
            }
        }
        let used = ips.iter().filter(|ip| helm_core::net::in_networks(ip, &[net])).count() as i64;
        let host_bits = u32::from(net.max_prefix_len() - net.prefix_len());
        let addresses: i64 = if host_bits >= 62 { i64::MAX } else { 1i64 << host_bits };
        let capacity = (addresses - 2).max(1);
        let percent = py::round_to(100.0 * used as f64 / capacity as f64, 1);
        let name = n.get("Name").map(py::py_str).unwrap_or_default();
        let driver = n.get("Driver").map(py::py_str).unwrap_or_default();
        let scope = n.get("Scope").map(py::py_str).unwrap_or_default();
        if driver == "overlay" && percent > 85.0 {
            state
                .notice_once(
                    &format!("net:{name}"),
                    86400,
                    "system",
                    ev(
                        "network_exhausting",
                        &format!("Network {name} is {percent:.0}% full"),
                        &format!("{used} of {capacity} addresses are used. New services may fail to start."),
                        &format!("Le réseau {name} est plein à {percent:.0}\u{202f}%"),
                        &format!("{used} adresses sur {capacity} sont utilisées. De nouveaux services risquent de ne pas démarrer."),
                        json!({"network": name}),
                    ),
                )
                .await?;
        }
        out.push(NetworkUsage { name, driver, scope, subnet: net.to_string(), capacity, used, percent_used: percent });
    }
    out.sort_by(|a, b| b.percent_used.total_cmp(&a.percent_used));
    Ok(out)
}

/// The cached usage (60 s under `networks`), as the warmer keeps it.
pub async fn networks_cached(state: &AppState) -> ApiResult<Vec<NetworkUsage>> {
    let st = state.clone();
    state.cached("networks", 60.0, move || networks(st)).await
}
