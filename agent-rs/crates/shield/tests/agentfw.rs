//! The agent port firewall (Python `test_api.py` / `test_edges.py` AgentFirewallTest, `test_platform.py`
//! GwbridgeTest and AgentPortStateTest).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::*;
use helm_core::runner::RunError;
use helm_core::testing::TestApp;
use helm_shield::agentfw::{agent_firewall_pass, agent_port_state, bridge_ips, gwbridge_ips};
use serde_json::{Value, json};

/// Sets up one fake answer.
type Setup = Box<dyn Fn(&TestApp)>;

const ID1: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const ID2: &str = "2222222222222222222222222222222222222222222222222222222222222222";
const ID3: &str = "3333333333333333333333333333333333333333333333333333333333333333";
const RULES: &str = "table inet helm-agent {\n  chain input {\n    type filter hook input priority filter - 3; policy accept;\n    \
                     tcp dport 9311 ip saddr { 127.0.0.0/8, 172.18.0.3, 172.18.0.5 } accept\n    tcp dport 9311 ip6 saddr ::1 accept\n    \
                     tcp dport 9311 drop\n  }\n}\n";

fn gwbridge(members: Value) -> String {
    json!([{"Name": "docker_gwbridge", "Containers": members}]).to_string()
}

/// `docker ps --filter <f>` answers per filter, `docker network inspect docker_gwbridge` answers `network`.
fn docker(t: &TestApp, network: &str) {
    t.runner.on_fn(&["docker", "ps"], |cmd| {
        ok(match cmd.argv.last().unwrap().as_str() {
            "name=dokploy-traefik" => "1111111111111111111111111111111111111111111111111111111111111111\n",
            "label=com.docker.swarm.service.name=dokploy" => {
                "2222222222222222222222222222222222222222222222222222222222222222\n3333333333333333333333333333333333333333333333333333333333333333\n"
            }
            _ => "",
        })
    });
    t.runner.on(&["docker", "network", "inspect", "docker_gwbridge"], network);
}

fn members() -> Value {
    json!({
        ID1: {"Name": "gateway_1", "EndpointID": "e1", "MacAddress": "02:42:ac:12:00:03", "IPv4Address": "172.18.0.3/16", "IPv6Address": ""},
        "ingress-sbox": {"Name": "gateway_ingress-sbox", "IPv4Address": "172.18.0.2/16"},
        ID2: {"Name": "gateway_2", "IPv4Address": "172.18.0.5/16"},
        ID3: {"Name": "gateway_3", "IPv4Address": ""}
    })
}

#[tokio::test]
async fn gwbridge_addresses_of_matching_containers() {
    let t = plain_app();
    docker(&t, &gwbridge(members()));
    assert_eq!(gwbridge_ips(&t.state, &["name=dokploy-traefik"]).await, ["172.18.0.3"]);
    assert_eq!(gwbridge_ips(&t.state, &["label=com.docker.swarm.service.name=dokploy"]).await, ["172.18.0.5"]);
    assert_eq!(
        gwbridge_ips(&t.state, &["name=dokploy-traefik", "label=com.docker.swarm.service.name=dokploy"]).await,
        ["172.18.0.3", "172.18.0.5"]
    );
    assert!(gwbridge_ips(&t.state, &[]).await.is_empty());
    assert!(t.runner.called(&["docker", "ps", "-q", "--no-trunc", "--filter", "name=dokploy-traefik"]));
}

#[tokio::test]
async fn gwbridge_odd_answers() {
    let odd = [
        String::new(),
        "[]".into(),
        "null".into(),
        "not json".into(),
        json!([{"Name": "docker_gwbridge", "Containers": null}]).to_string(),
        json!([{}]).to_string(),
        json!({"Containers": {}}).to_string(),
    ];
    for network in odd {
        let t = plain_app();
        docker(&t, &network);
        assert!(gwbridge_ips(&t.state, &["name=dokploy-traefik"]).await.is_empty(), "{network}");
    }
}

#[tokio::test]
async fn bridge_ips_of_a_plain_container() {
    let t = plain_app();
    t.runner.on(
        &["docker", "inspect"],
        &json!({"coolify": {"IPAddress": "10.0.1.5"}, "bad": {"IPAddress": ""}, "v6": {"IPAddress": "fd00::5"}, "x": 3}).to_string(),
    );
    assert_eq!(bridge_ips(&t.state, "coolify-proxy").await, ["10.0.1.5", "fd00::5"]);
    for odd in ["", "null", "[1]", "nope"] {
        t.runner.on(&["docker", "inspect"], odd);
        assert!(bridge_ips(&t.state, "coolify-proxy").await.is_empty(), "{odd}");
    }
}

#[tokio::test]
async fn reloads_when_the_live_table_is_gone() {
    let t = plain_app();
    let nft = fake_nft(&t);
    docker(&t, &gwbridge(members()));
    let loads = |nft: &std::sync::Arc<std::sync::Mutex<Ruleset>>| nft.lock().unwrap().loads.len();
    agent_firewall_pass(&t.state).await.unwrap();
    assert_eq!(loads(&nft), 1);
    agent_firewall_pass(&t.state).await.unwrap();
    assert_eq!(loads(&nft), 1, "same rules, table live: nothing to do");
    nft.lock().unwrap().tables.clear();
    agent_firewall_pass(&t.state).await.unwrap();
    assert_eq!(loads(&nft), 2, "a flushed ruleset is restored");
    assert!(t.state.net.is_proxy("172.18.0.3"));
    assert_eq!(t.state.net.dokploy_ips(), ["172.18.0.5"]);
    let saved = std::fs::read_to_string(&t.state.config.paths.agent_firewall).unwrap();
    assert!(saved.contains("tcp dport 9311 ip saddr { 127.0.0.0/8, 172.18.0.3, 172.18.0.5 } accept"));
    assert_eq!(saved, nft.lock().unwrap().loads[1]);
    let state = agent_port_state(&t.state).await;
    assert_eq!((state.allowed, state.active), (vec!["127.0.0.0/8".to_owned(), "172.18.0.3".into(), "172.18.0.5".into()], true));
    helm_shield::startup(&t.state).await.unwrap();
    helm_shield::agent_firewall_pass(t.state.clone()).await.unwrap();
    assert_eq!(loads(&nft), 2);
}

#[tokio::test]
async fn coolify_proxy_is_trusted() {
    let t = plain_app();
    fake_nft(&t);
    t.runner.on(&["docker", "ps"], "");
    t.runner.on(&["docker", "network"], "");
    t.runner.on(&["docker", "inspect"], &json!({"coolify": {"IPAddress": "10.0.1.5"}, "bad": {"IPAddress": ""}}).to_string());
    agent_firewall_pass(&t.state).await.unwrap();
    assert!(t.state.net.is_proxy("10.0.1.5"));
    assert!(std::fs::read_to_string(&t.state.config.paths.agent_firewall).unwrap().contains("10.0.1.5"));
}

#[tokio::test]
async fn no_proxy_found_changes_nothing() {
    let t = plain_app();
    let nft = fake_nft(&t);
    t.runner.on(&["docker"], "not json");
    agent_firewall_pass(&t.state).await.unwrap();
    assert!(!t.state.config.paths.agent_firewall.exists());
    assert!(nft.lock().unwrap().loads.is_empty());
}

#[tokio::test]
async fn rules_nft_refuses_are_not_saved() {
    let t = plain_app();
    let nft = fake_nft(&t);
    docker(&t, &gwbridge(members()));
    nft.lock().unwrap().refuse = Some((String::new(), "Error: syntax error".into()));
    agent_firewall_pass(&t.state).await.unwrap();
    assert!(!t.state.config.paths.agent_firewall.exists(), "the next pass tries again");
    t.runner.on_missing(&["nft", "-f"]);
    assert!(agent_firewall_pass(&t.state).await.is_err(), "nft missing is an error, logged by the job runner");
}

#[tokio::test]
async fn port_state_live_and_written() {
    let t = plain_app();
    write(&t.state.config.paths.agent_firewall, RULES);
    t.runner.on(&["nft"], RULES);
    let s = serde_json::to_value(agent_port_state(&t.state).await).unwrap();
    assert_eq!(s, json!({"allowed": ["127.0.0.0/8", "172.18.0.3", "172.18.0.5"], "active": true}));
    assert_eq!(t.runner.calls()[0].argv, ["nft", "list", "table", "inet", "helm-agent"]);
    let s = serde_json::to_value(helm_shield::agent_port_state(&t.state).await.unwrap()).unwrap();
    assert_eq!(s["active"], true);
}

#[tokio::test]
async fn port_state_not_loaded() {
    let answers: [Setup; 4] = [
        Box::new(|t| t.runner.on_fail(&["nft"], 1, "Error: No such file or directory")),
        Box::new(|t| t.runner.on(&["nft"], "table inet helm-agent {\n}\n")),
        Box::new(|t| t.runner.on_missing(&["nft"])),
        Box::new(|t| t.runner.on_fn(&["nft"], |_| Err(RunError::Timeout("nft".into(), 10)))),
    ];
    for (i, set) in answers.iter().enumerate() {
        let t = plain_app();
        set(&t);
        assert_eq!(serde_json::to_value(agent_port_state(&t.state).await).unwrap(), json!({"allowed": [], "active": false}), "{i}");
    }
}

#[tokio::test]
async fn port_state_file_without_the_rule() {
    let t = plain_app();
    write(&t.state.config.paths.agent_firewall, "# emptied by hand\n");
    t.runner.on(&["nft"], RULES);
    assert_eq!(serde_json::to_value(agent_port_state(&t.state).await).unwrap(), json!({"allowed": [], "active": true}));
}
