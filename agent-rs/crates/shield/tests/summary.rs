//! The shield summary and the per-address view (Python `test_web_threats.py` Shield and IpDetail).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::*;
use helm_core::testing::TestApp;
use helm_shield::summary::{ip_detail, shield};
use serde_json::{Map, Value, json};

const CF_EDGE: &str = "173.245.48.10";
const FR_IP: &str = "81.2.69.16";
const DE_IP: &str = "85.214.1.1";
const BR_IP: &str = "177.10.0.1";
const CN_IP: &str = "36.1.1.1";

/// The web-threats `Case`: no zone lists but the ones given, nothing always allowed unless asked.
fn case(never: &[&str], zones: &[(&str, &str)]) -> TestApp {
    let never: Vec<String> = never.iter().map(|s| (*s).to_owned()).collect();
    let t = TestApp::with_config(helm_shield::router(), |c| c.ssh_allow_countries = never);
    for (cc, net) in zones {
        let path = helm_core::geo::zone_path(&t.state.config.paths.state, cc, if net.contains(':') { 6 } else { 4 });
        let old = std::fs::read_to_string(&path).unwrap_or_default();
        write(&path, &format!("{old}{net}\n"));
    }
    t.state.geo.reload(&t.state.config.paths.state);
    t
}

fn iso(t: &TestApp, ago: i64) -> String {
    chrono::DateTime::from_timestamp(t.state.unix() - ago, 0).unwrap().format("%Y-%m-%dT%H:%M:%S").to_string()
}

/// One Traefik access-log entry (Python `hit()`).
#[allow(clippy::too_many_arguments)] // the fields of one log entry, as Python `hit()` takes them
fn hit(t: &TestApp, ip: &str, path: &str, status: i64, host: &str, ago: i64, method: &str, cf_ip: Option<&str>) -> Value {
    let mut e = Map::new();
    e.insert("ClientAddr".into(), json!(format!("{ip}:51234")));
    e.insert("ClientHost".into(), json!(ip));
    e.insert("DownstreamStatus".into(), json!(status));
    e.insert("RequestHost".into(), json!(host));
    e.insert("RequestMethod".into(), json!(method));
    e.insert("RequestPath".into(), json!(path));
    e.insert("StartUTC".into(), json!(format!("{}.123456789Z", iso(t, ago))));
    e.insert("time".into(), json!(format!("{}Z", iso(t, ago))));
    if let Some(cf) = cf_ip {
        e.insert("request_Cf-Connecting-Ip".into(), json!(cf));
    }
    Value::Object(e)
}

fn write_log(t: &TestApp, lines: &[String]) {
    write(&t.state.config.paths.access_logs[0], &lines.iter().map(|l| format!("{l}\n")).collect::<String>());
}

// ----------------------------------------------------------------------------------------------------- summary

#[tokio::test]
async fn summary_counts_sources_and_lists_what_is_allowed() {
    let (url, jmap) = stalwart_server().await;
    let t = TestApp::with_config(helm_shield::router(), |c| {
        c.ssh_allow_countries = vec!["SN".into()];
        c.stalwart_url = url;
        c.stalwart_env = Some(c.root.join("etc/stalwart.env"));
    });
    write(&t.state.config.stalwart_env.clone().unwrap(), "STALWART_ADMIN_KEY=k\n");
    for (cc, net) in [("fr", "81.2.0.0/16"), ("sn", "41.82.0.0/16"), ("sn", "41.83.0.0/16")] {
        let path = helm_core::geo::zone_path(&t.state.config.paths.state, cc, 4);
        let old = std::fs::read_to_string(&path).unwrap_or_default();
        write(&path, &format!("{old}{net}\n"));
    }
    t.state.geo.reload(&t.state.config.paths.state);
    let now = t.state.unix();
    f2b_db(
        &t,
        &[
            ("sshd", FR_IP, now - 300, 3600, r#"{"failures": 4, "matches": ["a", "b"]}"#),
            ("traefik-scan", "10.0.0.9", now - 200, 3600, "{}"),
            ("http-404-flood", DE_IP, now - 100, -1, "not json"),
            ("sshd", "81.2.69.99", now - 99999, 600, "{}"),
        ],
    );
    sql(
        &t,
        "INSERT INTO manual_bans VALUES(?,?,?,?)",
        vec![CN_IP.to_owned().into(), 0.into(), "owner".to_owned().into(), (now - 50).into()],
    );
    sql(
        &t,
        "INSERT INTO manual_bans VALUES(?,?,?,?)",
        vec!["36.9.9.9".to_owned().into(), (now - 1).into(), "owner".to_owned().into(), (now - 40).into()],
    );
    for ip in ["85.214.3.3", "2a01:cb00::7"] {
        sql(&t, "INSERT INTO allowed_ips VALUES(?,?,?)", vec![ip.to_owned().into(), "owner".to_owned().into(), now.into()]);
    }
    write(&t.state.config.paths.jail_local, "[DEFAULT]\nignoreip = 127.0.0.1/8 ::1 85.214.3.3 192.168.1.4 45.9.0.0/16\n");
    let created = chrono::DateTime::from_timestamp(now - 10, 0).unwrap().format("%Y-%m-%dT%H:%M:%SZ").to_string();
    jmap.lock().unwrap().answers.insert(
        "x:BlockedIp/get".into(),
        jmap_reply("x:BlockedIp/get", json!({"list": [{"id": "b9", "address": BR_IP, "createdAt": created}]})),
    );
    let s = serde_json::to_value(shield(&t.state).await.unwrap()).unwrap();
    assert_eq!(s["bySource"], json!({"ssh": 1, "web": 1, "mail": 1, "manual": 1}));
    assert_eq!(s["total"], 4);
    let recent: Vec<(String, String, String)> = s["recent"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| (b["ip"].as_str().unwrap().into(), b["source"].as_str().unwrap().into(), b["country"].as_str().unwrap().into()))
        .collect();
    let want = [(BR_IP, "mail", ""), (CN_IP, "manual", ""), (DE_IP, "web", ""), (FR_IP, "ssh", "FR")];
    assert_eq!(recent, want.map(|(a, b, c)| (a.to_owned(), b.to_owned(), c.to_owned())));
    assert!(s["recent"].as_array().unwrap().iter().all(|b| b.get("evidence").is_none() && b.get("stalwartId").is_none()));
    assert_eq!(
        s["allowed"],
        json!([{"label": "Senegal", "detail": "2 ranges"}, {"label": "Cloudflare", "detail": "Proxies your sites"},
               {"label": "Docker networks", "detail": "Internal traffic"}, {"label": "Allowed IP", "detail": "2a01:cb00::7"},
               {"label": "Allowed IP", "detail": "85.214.3.3"}])
    );
}

#[tokio::test]
async fn summary_keeps_the_30_most_recent() {
    let t = case(&[], &[]);
    let now = t.state.unix();
    for i in 0..40 {
        sql(
            &t,
            "INSERT INTO manual_bans VALUES(?,?,?,?)",
            vec![format!("81.2.3.{i}").into(), 0.into(), "owner".to_owned().into(), (now - i).into()],
        );
    }
    let s = shield(&t.state).await.unwrap();
    assert_eq!((s.total, s.recent.len(), s.recent[0].ip.as_str()), (40, 30, "81.2.3.0"));
    assert_eq!(s.allowed[0].label, "Cloudflare");
}

#[tokio::test]
async fn summary_counts_other_jails_by_their_name() {
    let t = case(&[], &[]);
    let now = t.state.unix();
    f2b_db(&t, &[("identity-abuse", DE_IP, now, 600, "{}"), ("recidive", FR_IP, now, -1, "{}"), ("recidive", BR_IP, now, -1, "{}")]);
    let s = serde_json::to_value(shield(&t.state).await.unwrap()).unwrap();
    assert_eq!(s["bySource"], json!({"ssh": 0, "web": 0, "mail": 0, "manual": 0, "login": 1, "repeat": 2}));
    assert_eq!(s["total"], 3);
    let t = case(&[], &[]);
    write(&t.state.config.paths.f2b_db, "not sqlite");
    assert!(shield(&t.state).await.is_err(), "an unreadable database is an error");
}

// ------------------------------------------------------------------------------------------------- ip detail

const SSH: [&str; 4] = [
    "2026-12-01T10:00:01+0000 srv sshd[1201]: Failed password for root from 81.2.69.16 port 52314 ssh2",
    "2026-12-01T10:00:05+0000 srv sshd[1203]: Failed password for root from 81.2.69.160 port 40022 ssh2",
    "2026-12-01T10:00:09+0000 srv sshd[1205]: Invalid user admin from 81.2.69.16 port 52320",
    "2026-12-01T10:01:00+0000 srv sshd[1207]: Accepted publickey for deploy from 36.1.1.1 port 51000 ssh2: ED25519 SHA256:abc",
];

fn detail_case() -> TestApp {
    let t = case(&[], &[("fr", "81.2.0.0/16")]);
    t.runner.on_fn(&["journalctl"], |cmd| {
        let i = cmd.argv.iter().position(|a| a == "--grep").unwrap();
        let re = regex::Regex::new(&cmd.argv[i + 1]).unwrap();
        ok(&SSH.iter().filter(|l| re.is_match(l)).map(|l| format!("{l}\n")).collect::<String>())
    });
    t
}

#[tokio::test]
async fn ip_detail_manual_ban_with_web_and_ssh_history() {
    let t = detail_case();
    let now = t.state.unix();
    sql(
        &t,
        "INSERT INTO manual_bans VALUES(?,?,?,?)",
        vec![CN_IP.to_owned().into(), 0.into(), "owner".to_owned().into(), (now - 60).into()],
    );
    let rows = [
        hit(&t, CN_IP, "/login", 401, "shop.example.com", 50, "POST", None),
        hit(&t, CF_EDGE, &format!("/.env{}", "x".repeat(100)), 404, "203.0.113.5", 40, "GET", Some(CN_IP)),
        hit(&t, DE_IP, "/spoofed", 200, "shop.example.com", 30, "GET", Some(CN_IP)),
        hit(&t, FR_IP, "/other", 200, "shop.example.com", 20, "GET", None),
    ];
    let mut lines: Vec<String> = rows.iter().map(Value::to_string).collect();
    lines.push(r#"{"ClientHost": "36.1.1.1", oops"#.to_owned());
    lines.push(r#"["36.1.1.1"]"#.to_owned());
    write_log(&t, &lines);
    let d = serde_json::to_value(ip_detail(&t.state, CN_IP).await.unwrap()).unwrap();
    let stamp = |e: &Value| e["time"].as_str().unwrap()[5..16].replace('T', " ");
    assert_eq!(
        d["webRequests"],
        json!([
            format!("{}  POST shop.example.com/login  401", stamp(&rows[0])),
            format!("{}  GET /.env{}  404", stamp(&rows[1]), "x".repeat(55))
        ])
    );
    assert_eq!(d["webRequestCount"], 2);
    assert_eq!(d["sshLines"], json!([SSH[3]]));
    assert_eq!(
        (&d["banned"], &d["source"], &d["reason"], &d["reasonFr"], &d["bannedAt"], &d["evidence"]),
        (&json!(true), &json!("manual"), &json!("Banned by owner"), &json!("Banni par owner"), &json!(now - 60), &json!([]))
    );
    assert_eq!((&d["country"], &d["allowed"], &d["probablyYou"]), (&json!(""), &json!(false), &json!(false)));
    let cmd = &t.runner.calls_to(&["journalctl"])[0].argv;
    assert_eq!(cmd[..6], ["journalctl", "-u", "ssh", "--since", "-7d", "--no-pager"]);
}

#[tokio::test]
async fn ip_detail_fail2ban_ban_evidence_and_firewall() {
    let t = detail_case();
    let now = t.state.unix();
    let matches = json!({"failures": 3, "matches": vec![json!(["Dec", "1", "Failed password"]); 12]}).to_string();
    f2b_db(&t, &[("sshd", FR_IP, now - 100, 3600, matches.as_str())]);
    sql(&t, "UPDATE devices SET last_ip='81.2.69.200' WHERE id='owner'", vec![]);
    write(&t.state.config.paths.jail_local, "[DEFAULT]\nignoreip = 127.0.0.1/8 81.2.69.0/24\n");
    let d = ip_detail(&t.state, FR_IP).await.unwrap();
    assert_eq!((d.source.as_deref(), d.reason.as_deref(), d.evidence.len()), (Some("ssh"), Some("3 SSH attempts"), 10));
    assert_eq!((d.country.as_str(), d.allowed, d.probably_you), ("FR", true, true));
    assert!(d.web_requests.is_empty(), "no access log at all");
    let nft = fake_nft(&t);
    nft.lock()
        .unwrap()
        .apply(&format!("table inet f2b-table {{ set addr-set-sshd {{ type ipv4_addr; elements = {{ {DE_IP} }}; }}; }}"))
        .unwrap();
    assert!(ip_detail(&t.state, DE_IP).await.unwrap().banned);
    t.runner.on_fail(&["nft"], 1, "nft broke");
    let clean = ip_detail(&t.state, DE_IP).await.unwrap();
    assert!(!clean.banned);
    assert!(clean.evidence.is_empty() && clean.web_requests.is_empty() && clean.ssh_lines.is_empty());
    let v = serde_json::to_value(clean).unwrap();
    for key in ["source", "reason", "reasonFr", "bannedAt"] {
        assert!(v.get(key).is_none(), "{key}");
    }
}

#[tokio::test]
async fn ip_detail_keeps_the_last_15_web_requests() {
    let t = detail_case();
    let lines: Vec<String> =
        (0..20).map(|i| hit(&t, DE_IP, &format!("/p{i}"), 200, "shop.example.com", 100 - i, "GET", None).to_string()).collect();
    write_log(&t, &lines);
    let d = ip_detail(&t.state, DE_IP).await.unwrap();
    assert_eq!(d.web_request_count, 20);
    assert_eq!(d.web_requests.len(), 15);
    assert!(d.web_requests.last().unwrap().contains("/p19"));
    assert!(d.web_requests[0].contains("/p5"));
}

#[tokio::test]
async fn ip_detail_ssh_lines_match_the_whole_address() {
    let t = detail_case();
    assert_eq!(ip_detail(&t.state, FR_IP).await.unwrap().ssh_lines, [SSH[0], SSH[2]]);
}

#[tokio::test]
async fn ip_detail_skips_giant_lines_and_odd_fields() {
    let t = detail_case();
    let giant = format!("{{\"ClientHost\": \"{DE_IP}\", \"pad\": \"{}\"}}", "x".repeat(2 << 20));
    let odd = json!({"ClientHost": DE_IP, "time": 5, "RequestMethod": null, "RequestPath": "/x", "DownstreamStatus": 200}).to_string();
    write_log(&t, &[giant, odd, hit(&t, DE_IP, "/ok", 200, "1.2.3.4", 1, "GET", None).to_string()]);
    let d = ip_detail(&t.state, DE_IP).await.unwrap();
    assert_eq!(d.web_request_count, 2, "the giant line is skipped");
    assert_eq!(d.web_requests[0], "  None /x  200", "Python crashed on a non-string time");
    assert!(d.web_requests[1].ends_with("  GET /ok  200"), "an address as host is not shown");
}

#[tokio::test]
async fn ip_detail_of_a_scoped_ipv6_address() {
    let t = detail_case();
    let d = ip_detail(&t.state, "fe80::1%eth0").await.unwrap();
    assert_eq!(d.ip, "fe80::1%eth0");
    assert!(!d.banned);
    let grep = &t.runner.calls_to(&["journalctl"])[0].argv;
    assert!(grep.last().unwrap().contains(r"fe80::1%eth0"));
}
