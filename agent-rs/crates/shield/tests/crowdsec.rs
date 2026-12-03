//! CrowdSec through `cscli` (Python `test_web_threats.py` CrowdSec and `test_shield.py` EdgeTest cscli lookup).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::*;
use helm_shield::crowdsec::{crowdsec_alerts, crowdsec_decisions, crowdsec_state, cscli_cmd, cscli_json, cscli_resolve};
use serde_json::{Value, json};

fn decisions() -> Value {
    json!([
        {"id": 12, "capacity": 5, "created_at": "2026-12-02T09:00:00Z", "scenario": "crowdsecurity/ssh-bf",
         "decisions": [{"duration": "3h59m", "id": 101, "origin": "crowdsec", "scenario": "crowdsecurity/ssh-bf", "scope": "Ip",
                        "type": "ban", "value": "81.2.69.16"}],
         "source": {"as_name": "ORANGE", "cn": "FR", "ip": "81.2.69.16", "scope": "Ip", "value": "81.2.69.16"}},
        {"id": 13, "decisions": null, "source": null},
        {"id": 14, "decisions": [{"id": 102, "value": "36.1.1.1", "type": "ban", "origin": "CAPI", "scenario": "http:scan", "duration": "100h"},
                                 {"id": 103}]}
    ])
}

/// An app where the host has `cscli`.
fn with_cscli() -> helm_core::testing::TestApp {
    let t = plain_app();
    write(&t.state.config.paths.cscli_bins[0], "");
    t
}

#[tokio::test]
async fn cscli_lookup() {
    let t = plain_app();
    assert_eq!(cscli_resolve(&t.state).await, None);
    assert_eq!(cscli_cmd(&t.state), None);
    t.runner.on(&["docker", "ps", "-q", "--filter", "name=^crowdsec$"], "4f1c2b3a9d8e\n");
    let docker = Some(vec!["docker".to_owned(), "exec".to_owned(), "4f1c2b3a9d8e".to_owned(), "cscli".to_owned()]);
    assert_eq!(cscli_resolve(&t.state).await, docker);
    assert_eq!(cscli_cmd(&t.state), docker, "the last lookup is remembered for synchronous callers");
    assert_eq!(helm_shield::cscli_cmd(&t.state), docker);
    t.runner.on(&["docker", "ps"], "");
    assert_eq!(cscli_resolve(&t.state).await, None);
    assert_eq!(cscli_cmd(&t.state), None, "a container that went away is forgotten");
    for bin in [0, 1] {
        let t = plain_app();
        write(&t.state.config.paths.cscli_bins[bin], "");
        assert_eq!(cscli_resolve(&t.state).await, Some(vec!["cscli".to_owned()]));
        assert_eq!(cscli_cmd(&t.state), Some(vec!["cscli".to_owned()]));
        assert!(!t.runner.called(&["docker"]), "the host binary wins");
    }
}

#[tokio::test]
async fn cscli_json_runs_through_docker_or_the_host() {
    let t = plain_app();
    t.runner.on(&["docker", "ps"], "abc\n");
    t.runner.on(&["docker", "exec"], r#"[{"name": "x"}]"#);
    assert_eq!(cscli_json(&t.state, &["bouncers", "list"]).await.unwrap(), json!([{"name": "x"}]));
    assert_eq!(
        t.runner.calls_to(&["docker", "exec"]).last().unwrap().argv,
        ["docker", "exec", "abc", "cscli", "bouncers", "list", "-o", "json"]
    );
    let t = with_cscli();
    t.runner.on(&["cscli"], "");
    assert_eq!(cscli_json(&t.state, &["alerts", "list"]).await.unwrap(), Value::Null);
    t.runner.on_fail(&["cscli"], 1, "boom");
    assert_eq!(cscli_json(&t.state, &["decisions", "list"]).await.unwrap_err().to_string(), "Command failed: cscli: boom");
    t.runner.on(&["cscli"], "not json");
    assert!(cscli_json(&t.state, &["decisions", "list"]).await.unwrap_err().to_string().starts_with("Expecting value: line 1 column"));
    let t = plain_app();
    assert_eq!(cscli_json(&t.state, &["decisions", "list"]).await.unwrap_err().to_string(), "'NoneType' object is not iterable");
}

#[tokio::test]
async fn decisions_are_flattened() {
    let t = with_cscli();
    t.runner.on(&["cscli", "decisions", "list"], &decisions().to_string());
    let got = crowdsec_decisions(&t.state, None).await.unwrap();
    assert_eq!(
        Value::Array(got),
        json!([
            {"id": 101, "ip": "81.2.69.16", "type": "ban", "origin": "crowdsec", "reason": "crowdsecurity/ssh-bf", "duration": "3h59m", "country": "FR"},
            {"id": 102, "ip": "36.1.1.1", "type": "ban", "origin": "CAPI", "reason": "http:scan", "duration": "100h", "country": ""},
            {"id": 103, "ip": "", "type": "", "origin": "", "reason": "", "duration": "", "country": ""}
        ])
    );
    crowdsec_decisions(&t.state, Some("81.2.69.16")).await.unwrap();
    assert_eq!(t.runner.calls_to(&["cscli"]).last().unwrap().argv, ["cscli", "decisions", "list", "--ip", "81.2.69.16", "-o", "json"]);
    crowdsec_decisions(&t.state, Some("")).await.unwrap();
    assert_eq!(t.runner.calls_to(&["cscli"]).last().unwrap().argv, ["cscli", "decisions", "list", "-o", "json"]);
    t.runner.on(&["cscli"], "null");
    assert!(crowdsec_decisions(&t.state, None).await.unwrap().is_empty());
    let many = json!([{"decisions": (0..400).map(|i| json!({"id": i, "value": "1.1.1.1"})).collect::<Vec<_>>()}]);
    t.runner.on(&["cscli"], &many.to_string());
    assert_eq!(crowdsec_decisions(&t.state, None).await.unwrap().len(), 300);
}

#[tokio::test]
async fn decisions_of_an_odd_shape_are_bad_requests() {
    let t = with_cscli();
    for (answer, error) in [
        ("5", "'int' object is not iterable"),
        (r#"[5]"#, "'int' object has no attribute 'get'"),
        (r#"[{"decisions": 7}]"#, "'int' object is not iterable"),
        (r#"[{"decisions": [1]}]"#, "'int' object has no attribute 'get'"),
        (r#"[{"decisions": [{}], "source": 3}]"#, "'int' object has no attribute 'get'"),
    ] {
        t.runner.on(&["cscli"], answer);
        assert_eq!(crowdsec_decisions(&t.state, None).await.unwrap_err().to_string(), error, "{answer}");
    }
    t.runner.on(&["cscli"], r#"{"a": 1}"#);
    assert_eq!(crowdsec_decisions(&t.state, None).await.unwrap_err().to_string(), "'str' object has no attribute 'get'");
}

#[tokio::test]
async fn alerts_are_listed() {
    let t = with_cscli();
    t.runner.on(&["cscli", "alerts"], r#"[{"id": 1}]"#);
    assert_eq!(crowdsec_alerts(&t.state, "24h", 50).await.unwrap(), [json!({"id": 1})]);
    assert_eq!(t.runner.calls().last().unwrap().argv, ["cscli", "alerts", "list", "--since", "24h", "-l", "50", "-o", "json"]);
    t.runner.on(&["cscli", "alerts"], "[]");
    assert!(helm_shield::crowdsec_alerts(&t.state, "1h", 1).await.unwrap().is_empty());
    t.runner.on(&["cscli", "alerts"], "3");
    assert!(crowdsec_alerts(&t.state, "1h", 1).await.is_err());
}

#[tokio::test]
async fn state_without_crowdsec() {
    let t = plain_app();
    assert_eq!(serde_json::to_value(crowdsec_state(&t.state).await.unwrap()).unwrap(), json!({"installed": false}));
}

#[tokio::test]
async fn state_with_every_section() {
    let t = with_cscli();
    t.runner.on(&["cscli", "decisions"], &json!([decisions()[0]]).to_string());
    t.runner.on(
        &["cscli", "bouncers"],
        &json!([{"name": "cs-firewall-bouncer-1712", "ip_address": "127.0.0.1", "valid": true, "last_pull": "2026-12-02T09:59:00Z",
                 "type": "crowdsec-firewall-bouncer", "revoked": false}, {}])
        .to_string(),
    );
    t.runner.on(
        &["cscli", "metrics"],
        &json!({"acquisition": {"file:/var/log/auth.log": {"reads": 1200, "parsed": 300, "unparsed": 900},
                                "file:/var/log/traefik/access.log": {"reads": 50}, "bogus": 5}, "lapi": {}})
        .to_string(),
    );
    let s = serde_json::to_value(crowdsec_state(&t.state).await.unwrap()).unwrap();
    assert_eq!(s["errors"], json!([]));
    assert_eq!(s["installed"], true);
    assert_eq!(s["decisions"].as_array().unwrap().iter().map(|d| d["ip"].clone()).collect::<Vec<_>>(), [json!("81.2.69.16")]);
    assert_eq!(
        s["bouncers"],
        json!([{"name": "cs-firewall-bouncer-1712", "type": "crowdsec-firewall-bouncer", "lastPull": "2026-12-02T09:59:00Z", "revoked": false},
               {"name": "", "type": "", "lastPull": "", "revoked": false}])
    );
    assert_eq!(
        s["sources"],
        json!([{"source": "file:/var/log/auth.log", "read": 1200, "parsed": 300, "unparsed": 900},
               {"source": "file:/var/log/traefik/access.log", "read": 50, "parsed": 0, "unparsed": 0}])
    );
    assert_eq!(t.runner.calls_to(&["cscli", "metrics"])[0].argv, ["cscli", "metrics", "show", "acquisition", "-o", "json"]);
}

#[tokio::test]
async fn state_errors_per_section() {
    let t = with_cscli();
    t.runner.on_fail(&["cscli", "decisions"], 1, "LAPI unreachable");
    t.runner.on(&["cscli", "bouncers"], r#"{"message": "forbidden"}"#);
    t.runner.on(&["cscli", "metrics"], r#"{"acquisition": {"file:/x": {"reads": null}}}"#);
    let s = crowdsec_state(&t.state).await.unwrap();
    assert_eq!((s.decisions.clone().unwrap().len(), s.bouncers.clone().unwrap().len(), s.sources.clone().unwrap().len()), (0, 0, 0));
    let errors = s.errors.unwrap();
    assert_eq!(errors.len(), 3);
    assert_eq!(errors[0], "decisions: Command failed: cscli: LAPI unreachable");
    assert_eq!(errors[1], "bouncers: 'str' object has no attribute 'get'");
    assert!(errors[2].starts_with("sources: int() argument must be"), "{}", errors[2]);
    t.runner.on(&["cscli", "metrics"], r#"{"acquisition": [1]}"#);
    let s = crowdsec_state(&t.state).await.unwrap();
    assert_eq!(s.errors.unwrap()[2], "sources: 'list' object has no attribute 'items'");
    t.runner.on(&["cscli"], "null");
    assert_eq!(
        serde_json::to_value(crowdsec_state(&t.state).await.unwrap()).unwrap(),
        json!({"installed": true, "errors": [], "decisions": [], "bouncers": [], "sources": []})
    );
    t.runner.on(&["cscli"], &format!("\"{}\"", "x".repeat(500)));
    let errors = crowdsec_state(&t.state).await.unwrap().errors.unwrap();
    assert!(errors.iter().all(|e| e.chars().count() <= 200));
}
