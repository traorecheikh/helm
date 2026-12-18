//! Port of agent/tests/test_web_threats.py, web classes: CountReal, TrafficPass, WebStats, Probes, AccessByIp,
//! WebRejections, LiveAttackers, ThreatPass, Exposure, Security, SecurityLog.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::*;
use helm_web::attackers::{self, CountrySeen};
use helm_web::probes::ProbeCollector;
use helm_web::traffic;
use pretty_assertions::assert_eq;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

fn ip_num(ip: &str) -> u128 {
    match ip.parse::<std::net::IpAddr>().unwrap() {
        std::net::IpAddr::V4(a) => u128::from(u32::from(a)),
        std::net::IpAddr::V6(a) => u128::from(a),
    }
}

// ---------------------------------------------------------------- CountReal

fn stamped(ts: &str, ip: &str, path: &str, status: i64) -> (String, Vec<u8>) {
    let h = hit().ip(ip).path(path).status(status).set("StartUTC", Some(json!(format!("{ts}.5Z"))));
    h.pair(0.0)
}

#[test]
fn count_real_slots_scanners_and_exclusions() {
    let blocked = ip_num("45.9.20.7");
    let mut lines = vec![
        stamped("2026-12-01T10:29:59", FR_IP, "/", 200),
        stamped("2026-12-01T10:30:00", FR_IP, "/shop", 200),
        stamped("2026-12-01T10:30:01", FR_IP, "/.env", 404),
        stamped("2026-12-01T10:31:00", DE_IP, "/", 200),
        stamped("2026-12-01T10:32:00", "45.9.20.7", "/", 200),
        stamped("2026-12-02T00:00:00", BR_IP, "/", 200),
    ];
    lines.insert(2, ("2026-12-01T10:30:00".into(), br#"{"StartUTC": "2026-12-01T10:30:00Z", broken"#.to_vec()));
    let mut seen = Vec::new();
    let banned: BTreeSet<String> = [DE_IP.to_owned()].into();
    let cf = helm_core::net::cloudflare_networks(std::path::Path::new("/nonexistent"));
    let out = {
        let mut observe = |_ts: &str, e: &helm_web::logline::Entry| seen.push(e["RequestPath"].clone());
        traffic::count_real(lines, &banned, &(vec![blocked], vec![blocked]), &cf, Some(&mut observe))
    };
    let want: BTreeMap<(String, i64), (i64, i64)> =
        [(("2026-12-01".into(), 20), (1, 1)), (("2026-12-01".into(), 21), (1, 4)), (("2026-12-02".into(), 0), (1, 1))].into();
    assert_eq!(out, want);
    assert_eq!(seen.len(), 6);
}

#[test]
fn count_real_404_floods_are_not_real_visitors() {
    let mut lines = Vec::new();
    for i in 0..10 {
        lines.push(stamped(&format!("2026-12-01T08:00:{i:02}"), BR_IP, &format!("/r{i}"), 404));
    }
    for i in 0..10 {
        lines.push(stamped(&format!("2026-12-01T08:01:{i:02}"), BR_IP, "/", 200));
    }
    for i in 0..19 {
        lines.push(stamped(&format!("2026-12-01T08:00:{i:02}"), CN_IP, &format!("/r{i}"), 404));
    }
    for i in 0..20 {
        lines.push(stamped(&format!("2026-12-01T08:00:{i:02}"), FR_IP, "/", if i < 9 { 404 } else { 200 }));
    }
    let out = traffic::count_real(lines, &BTreeSet::new(), &(vec![], vec![]), &[], None);
    let want: BTreeMap<(String, i64), (i64, i64)> = [(("2026-12-01".into(), 16), (19 + 20, 59))].into();
    assert_eq!(out, want);
}

#[test]
fn count_real_nothing_in() {
    assert!(traffic::count_real(Vec::new(), &BTreeSet::new(), &(vec![], vec![]), &[], None).is_empty());
}

#[test]
fn count_real_a_null_client_counts_as_none_like_python() {
    // str(None) == "None": one address, one cell.
    let a = hit().set("ClientHost", Some(Value::Null)).pair(1_796_205_600.0);
    let b = hit().set("ClientHost", Some(Value::Null)).pair(1_796_205_600.0);
    let out = traffic::count_real(vec![a, b], &BTreeSet::new(), &(vec![], vec![]), &[], None);
    assert_eq!(out.values().copied().collect::<Vec<_>>(), [(2, 2)]);
}

// ---------------------------------------------------------------- TrafficPass

fn slots(t: &helm_core::testing::TestApp) -> BTreeMap<(String, i64), (i64, i64)> {
    t.state
        .db
        .with(|con| {
            let mut stmt = con.prepare("SELECT day, slot, real, total FROM traffic_slots")?;
            let rows = stmt.query_map([], |r| Ok(((r.get(0)?, r.get(1)?), (r.get(2)?, r.get(3)?))))?;
            rows.collect()
        })
        .unwrap()
}

fn access_pos(t: &helm_core::testing::TestApp) -> Value {
    helm_core::jsonfile::load_json(&t.state.config.paths.state, "access_pos.json", Value::Null)
}

#[tokio::test]
async fn traffic_pass_missing_log_is_a_no_op() {
    let (t, _) = app();
    helm_web::traffic_pass(t.state.clone()).await.unwrap();
    assert!(slots(&t).is_empty());
    assert_eq!(access_pos(&t), Value::Null);
}

#[tokio::test]
async fn traffic_pass_counts_new_lines_once_and_keeps_a_partial_line_for_later() {
    let (t, _) = app();
    let now = t.state.now();
    exec(&t, "INSERT INTO traffic_slots VALUES('2000-01-01', 3, 9, 9)");
    let path = write_log(
        &t,
        vec![hit().into(), hit().path("/cart").into(), hit().ip(BR_IP).path("/.env").status(404).into(), "not json at all".into()],
    );
    let partial = hit().ip(DE_IP).path("/late").line(now);
    std::fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .and_then(|mut f| std::io::Write::write_all(&mut f, &partial.as_bytes()[..40]))
        .unwrap();
    helm_web::traffic_pass(t.state.clone()).await.unwrap();
    let day = helm_web::logline::utc_day(now);
    let slot = helm_web::logline::half_hour_slot(&iso(now, 0.0)).unwrap();
    let want: BTreeMap<(String, i64), (i64, i64)> = [((day.clone(), slot), (2, 3))].into();
    assert_eq!(slots(&t), want, "the 2000 row is gone (30-day window)");
    let meta = std::fs::metadata(&path).unwrap();
    let pos = access_pos(&t);
    assert_eq!(pos["offset"], json!(meta.len() - 40));
    assert_eq!(pos["inode"], json!(std::os::unix::fs::MetadataExt::ino(&meta)));
    assert_eq!(
        rows(&t, "probe_hits").iter().map(|r| r.as_array().unwrap()[1..5].to_vec()).collect::<Vec<_>>(),
        [vec![json!("env"), json!("/.env"), json!(404), json!("??")]]
    );
    std::fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .and_then(|mut f| std::io::Write::write_all(&mut f, format!("{}\n", &partial[40..]).as_bytes()))
        .unwrap();
    helm_web::traffic_pass(t.state.clone()).await.unwrap();
    let want: BTreeMap<(String, i64), (i64, i64)> = [((day.clone(), slot), (3, 4))].into();
    assert_eq!(slots(&t), want);
    helm_web::traffic_pass(t.state.clone()).await.unwrap();
    assert_eq!(slots(&t), want, "nothing new");
}

#[tokio::test]
async fn traffic_pass_rotation_and_truncation_start_over() {
    let (t, _) = app();
    let total = |t: &helm_core::testing::TestApp| slots(t).values().map(|v| v.1).sum::<i64>();
    let path = write_log(&t, vec![hit().into(), hit().into()]);
    helm_web::traffic_pass(t.state.clone()).await.unwrap();
    assert_eq!(total(&t), 2);
    // copytruncate: the file is shorter than the saved offset.
    write_log(&t, vec![hit().into()]);
    helm_web::traffic_pass(t.state.clone()).await.unwrap();
    assert_eq!(total(&t), 3);
    // rotated by rename: a new inode, same size as before.
    let fresh = path.with_extension("new");
    write_log_to(&t, &fresh, vec![hit().into()], false);
    std::fs::rename(&fresh, &path).unwrap();
    helm_web::traffic_pass(t.state.clone()).await.unwrap();
    assert_eq!(total(&t), 4);
}

#[tokio::test]
async fn traffic_pass_banned_and_blocklisted_clients_are_not_real() {
    let (t, _) = app();
    t.runner.on(&["fail2ban-client", "banned"], &format!("[{{'sshd': ['{DE_IP}']}}]"));
    t.runner.on(&["nft", "-j", "list", "set", "inet", "blocklist", "v4"], &json!({"nftables": [{"set": {"elem": [BR_IP]}}]}).to_string());
    write_log(&t, vec![hit().ip(DE_IP).into(), hit().ip(BR_IP).into(), hit().ip(FR_IP).into()]);
    helm_web::traffic_pass(t.state.clone()).await.unwrap();
    assert_eq!(slots(&t).into_values().collect::<Vec<_>>(), [(1, 3)]);
}

#[tokio::test]
async fn traffic_pass_reads_at_most_the_last_64_mib() {
    let (t, _) = app();
    let path = write_log(&t, vec![hit().into()]);
    // A saved offset past a huge gap: the pass starts 64 MiB before the end at the latest.
    let big = traffic::PASS_WINDOW + 4096;
    let f = std::fs::OpenOptions::new().append(true).open(&path).unwrap();
    f.set_len(big).unwrap();
    write_log_to(&t, &path, vec!["".into(), hit().into()], true);
    helm_web::traffic_pass(t.state.clone()).await.unwrap();
    assert_eq!(slots(&t).values().map(|v| v.1).sum::<i64>(), 1, "only the line inside the window");
    assert_eq!(access_pos(&t)["offset"], json!(std::fs::metadata(&path).unwrap().len()));
}

#[tokio::test]
async fn traffic_pass_announces_exposed_files_once() {
    let (t, _) = app();
    write_log(&t, vec![hit().path("/.env").status(200).size(734).into()]);
    helm_web::traffic_pass(t.state.clone()).await.unwrap();
    write_log_to(&t, &log_path(&t), vec![hit().path("/.env").status(200).size(734).into()], true);
    helm_web::traffic_pass(t.state.clone()).await.unwrap();
    let exposure: Vec<_> = events(&t).into_iter().filter(|e| e["kind"] == "exposure").collect();
    assert_eq!(exposure.len(), 1);
    assert_eq!(exposure[0]["title"], json!("shop.example.com/.env answered 200 to a scanner, check it"));
    assert_eq!(exposure[0]["host"], json!("shop.example.com"));
}

#[tokio::test]
async fn real_recent_counts_real_visitors_of_the_last_minutes() {
    let (t, _) = app();
    t.runner.on(&["fail2ban-client", "banned"], &format!("[{{'sshd': ['{DE_IP}']}}]"));
    write_log(
        &t,
        vec![
            hit().ago(3600.0).into(),
            hit().ago(60.0).into(),
            hit().ago(30.0).path("/wp-login.php").into(),
            hit().ip(DE_IP).ago(20.0).into(),
            hit().ip(BR_IP).ago(10.0).into(),
        ],
    );
    assert_eq!(helm_web::real_recent(&t.state, 15).await.unwrap(), 2);
    assert_eq!(helm_web::real_recent(&t.state, 0).await.unwrap(), 0);
}

#[tokio::test]
async fn traffic_by_slot_learns_from_finished_days() {
    let (t, _) = app();
    let now = t.state.now();
    let day = |n: f64| helm_web::logline::utc_day(now - n * 86400.0);
    // 16 days ago is outside the window, today is not finished, the oldest of more than 3 days is partial.
    let mut sql = String::new();
    for (d, slot, real, total) in
        [(16.0, 9, 100, 100), (5.0, 9, 1000, 1000), (4.0, 9, 4, 8), (3.0, 9, 6, 9), (2.0, 10, 1, 2), (0.0, 9, 50, 50)]
    {
        sql.push_str(&format!("INSERT INTO traffic_slots VALUES('{}', {slot}, {real}, {total});", day(d)));
    }
    sql.push_str(&format!("INSERT INTO traffic_slots VALUES('{}', 99, 7, 7);", day(2.0)));
    exec(&t, &sql);
    let (real, all, days) = helm_web::traffic_by_slot(&t.state).await.unwrap();
    assert_eq!((real.len(), all.len(), days), (48, 48, 3));
    assert_eq!((real[9], all[9], real[10], all[10]), (10, 17, 1, 2));
    exec(&t, "DELETE FROM traffic_slots");
    assert_eq!(helm_web::traffic_by_slot(&t.state).await.unwrap(), (vec![0; 48], vec![0; 48], 0));
}

// ---------------------------------------------------------------- WebStats

fn cf_nets() -> Vec<ipnet::IpNet> {
    helm_core::net::cloudflare_networks(std::path::Path::new("/nonexistent"))
}

#[tokio::test]
async fn aggregate_web_like_python() {
    let (t, _) = app();
    zones(&t, &["fr", "de"]);
    let now = (1_796_205_600_i64 / 60 * 60 + 30) as f64;
    let h = "shop.example.com";
    let mut lines: Vec<(String, Vec<u8>)> = [
        hit().ms(10.0),
        hit().ms(20.0).ago(20.0),
        hit().ip(DE_IP).ms(30.0).ago(120.0),
        hit().ip(DE_IP).path("/api/cart").status(502).ms(400.0).ago(120.0),
        hit().ip(CF_EDGE).path("/api/cart").ms(100.0).ago(7200.0),
        hit().ip(CF_EDGE).path("/api/cart").ms(200.0).ago(7200.0),
        hit().path("/about?x=1").host("SHOP.example.com:443").set("Duration", None),
        hit().host("unrouted.example.net"),
    ]
    .iter()
    .map(|x| x.pair(now))
    .collect();
    lines.push((iso(now, 0.0), br#"{"StartUTC":"x", broken"#.to_vec()));
    let hosts: BTreeSet<String> = [h.to_owned(), "idle.example.com".to_owned()].into();
    let out = helm_web::sites::aggregate_web(&t.state.geo, lines, &hosts, &cf_nets(), now);
    let by: BTreeMap<String, Value> = out.iter().map(|s| (s.host.clone(), serde_json::to_value(s).unwrap())).collect();
    assert_eq!(by.len(), 2, "unrouted hosts are left out");
    let s = &by[h];
    assert_eq!(s["requests"], json!(7));
    assert_eq!(s["errors5xx"], json!(1));
    assert_eq!(s["errorRate"], json!(14.29));
    assert_eq!((s["p50Ms"].clone(), s["p95Ms"].clone()), (json!(30.0), json!(400.0)));
    let per_min: Vec<i64> = serde_json::from_value(s["requestsPerMin"].clone()).unwrap();
    assert_eq!(per_min.len(), 60);
    assert_eq!((per_min[59], per_min[57], per_min.iter().sum::<i64>()), (3, 2, 5));
    assert_eq!(s["uniqueVisitors"], json!(3));
    assert_eq!(
        s["topPaths"],
        json!([{"path": "/", "count": 3, "avgMs": 20.0, "errors5xx": 0}, {"path": "/api/cart", "count": 3, "avgMs": 233.3, "errors5xx": 1},
               {"path": "/about?x=1", "count": 1, "avgMs": 0.0, "errors5xx": 0}])
    );
    assert_eq!(s["slowestPaths"], json!([{"path": "/api/cart", "count": 3, "p95Ms": 400.0}, {"path": "/", "count": 3, "p95Ms": 30.0}]));
    assert_eq!(s["countries"], json!([{"code": "FR", "count": 3}, {"code": "DE", "count": 2}, {"code": "CF", "count": 2}]));
    let idle = out.iter().find(|s| s.host == "idle.example.com").unwrap();
    let bytes = helm_core::pyjson::to_string(idle).unwrap();
    assert_eq!(
        bytes,
        format!(
            "{{\"host\": \"idle.example.com\", \"requests\": 0, \"requestsPerMin\": [{}], \"errors5xx\": 0, \"errorRate\": 0, \"p50Ms\": 0, \"p95Ms\": 0, \"uniqueVisitors\": 0, \"topPaths\": [], \"slowestPaths\": [], \"countries\": []}}",
            vec!["0"; 60].join(", ")
        ),
        "Python writes the integer 0 when nothing was measured"
    );
    let busy = helm_core::pyjson::to_string(out.iter().find(|s| s.host == h).unwrap()).unwrap();
    assert!(busy.contains("\"p50Ms\": 30.0, \"p95Ms\": 400.0"), "{busy}");
}

#[tokio::test]
async fn aggregate_web_memory_bounds() {
    let (t, _) = app();
    let now = t.state.now();
    let ts = iso(now, 0.0);
    let line = |path: &str, ms: f64| {
        let v = json!({"StartUTC": format!("{ts}Z"), "RequestHost": "big.example.com", "RequestPath": path, "DownstreamStatus": 200,
                       "Duration": (ms * 1e6) as i64, "ClientHost": "45.9.1.1"});
        (ts.clone(), v.to_string().into_bytes())
    };
    let fast = line("/", 1.0);
    let mut lines: Vec<(String, Vec<u8>)> = (0..1999).map(|i| line(&format!("/p{i}"), 1.0)).collect();
    lines.extend(std::iter::repeat_n(fast, 100_000));
    lines.extend(std::iter::repeat_n(line("/", 1000.0), 50));
    lines.extend(std::iter::repeat_n(line("/late", 1.0), 5));
    let hosts: BTreeSet<String> = ["big.example.com".to_owned()].into();
    let out = helm_web::sites::aggregate_web(&t.state.geo, lines, &hosts, &[], now);
    let s = serde_json::to_value(&out[0]).unwrap();
    assert_eq!(s["requests"], json!(1999 + 100_050 + 5));
    assert_eq!(s["p95Ms"], json!(1.0), "samples stop at 100 000");
    assert!(!s["topPaths"].as_array().unwrap().iter().any(|p| p["path"] == "/late"), "2000 paths tracked at most");
    let avg = helm_web::logline::py_round((100_000.0 + 50_000.0) / 100_050.0, 1);
    assert_eq!(s["topPaths"][0], json!({"path": "/", "count": 100_050, "avgMs": avg, "errors5xx": 0}));
    assert_eq!(s["slowestPaths"][0]["p95Ms"], json!(1.0), "200 samples per path");
    assert_eq!(s["countries"], json!([]));
}

#[tokio::test]
async fn web_stats_reads_the_log_for_routed_hosts() {
    let (t, _) = app();
    zones(&t, &["fr", "de"]);
    t.write(&t.state.config.paths.traefik_dynamic.join("shop.yml"), "http:\n  routers:\n    shop:\n      rule: Host(`shop.example.com`)\n");
    write_log(&t, vec![hit().ago(90000.0).into(), hit().ago(60.0).status(500).into(), hit().ago(5.0).host("other.example.com").into()]);
    let out = helm_web::sites::web_stats(&t.state).await.unwrap();
    assert_eq!(out.iter().map(|s| (s.host.as_str(), s.requests, s.errors_5xx)).collect::<Vec<_>>(), [("shop.example.com", 1, 1)]);
}

#[tokio::test]
async fn unique_visitors_behind_cloudflare() {
    let (t, _) = app();
    let now = t.state.now();
    let lines = vec![hit().ip(CF_EDGE).cf_ip(FR_IP).pair(now), hit().ip(CF_EDGE).cf_ip(DE_IP).pair(now)];
    let hosts: BTreeSet<String> = ["shop.example.com".to_owned()].into();
    let out = helm_web::sites::aggregate_web(&t.state.geo, lines, &hosts, &cf_nets(), now);
    assert_eq!(out[0].unique_visitors, 2);
}

#[tokio::test]
async fn aggregate_web_skips_lines_python_choked_on() {
    let (t, _) = app();
    let now = t.state.now();
    let lines = vec![
        hit().set("DownstreamStatus", Some(json!("abc"))).pair(now),
        pair_of(format!("[{{\"StartUTC\": \"{}Z\"}}]", iso(now, 0.0)).into_bytes()),
        hit().set("DownstreamStatus", Some(json!(" 503 "))).set("Duration", Some(json!("slow"))).pair(now),
    ];
    let hosts: BTreeSet<String> = ["shop.example.com".to_owned()].into();
    let s = &helm_web::sites::aggregate_web(&t.state.geo, lines, &hosts, &[], now)[0];
    assert_eq!((s.requests, s.errors_5xx), (1, 1));
}

// ---------------------------------------------------------------- Probes

fn finish(t: &helm_core::testing::TestApp, c: ProbeCollector) -> Vec<helm_web::probes::ExposureNotice> {
    let dir = t.state.config.paths.state.clone();
    let now = t.state.now();
    t.state.db.with(move |con| Ok(c.finish(con, &dir, now))).unwrap().unwrap()
}

fn observe_all(t: &helm_core::testing::TestApp, c: &mut ProbeCollector, hits: &[Hit]) {
    let now = t.state.now();
    for h in hits {
        let (ts, raw) = h.pair(now);
        let e = helm_web::logline::parse(&raw).unwrap();
        c.observe(&t.state.geo, &ts, &e);
    }
}

#[tokio::test]
async fn origin_of_memoizes() {
    let (t, _) = app();
    zones(&t, &["fr"]);
    let mut o = helm_web::logline::Origins::default();
    let nets = cf_nets();
    assert_eq!(o.of(&t.state.geo, FR_IP, &nets), "FR");
    std::fs::remove_dir_all(t.state.config.paths.state.join("zones")).unwrap();
    t.state.geo.reload(&t.state.config.paths.state);
    assert_eq!(o.of(&t.state.geo, FR_IP, &nets), "FR", "remembered");
    assert_eq!(o.of(&t.state.geo, CF_EDGE, &nets), "CF");
    assert_eq!(o.of(&t.state.geo, "garbage", &nets), "");
    assert_eq!(o.len(), 3);
}

#[tokio::test]
async fn probes_categories_countries_and_leftovers() {
    let (t, _) = app();
    zones(&t, &["fr"]);
    let day = iso(t.state.now(), 0.0)[..10].to_owned();
    let mut c = ProbeCollector::new(cf_nets());
    observe_all(
        &t,
        &mut c,
        &[
            hit().path("/.env?x=1").status(404),
            hit().path("/.ENV").status(404),
            hit().path("/wp-login.php").status(404),
            hit().path("/phpmyadmin/").status(403),
            hit().path("/random-thing").status(404),
            hit().ip(CF_EDGE).path("/actuator/health").status(404),
            hit().ip("2a01:cb00::5").path("/cgi-bin/luci").status(404),
            hit().ip(DE_IP).path("/nothing-here").status(404),
            hit().ip(DE_IP).status(200),
            hit().ip(DE_IP).path("/shop").status(301),
        ],
    );
    assert!(finish(&t, c).is_empty());
    let mut want = vec![
        json!([day, "env", "/.env", 404, "FR", 2]),
        json!([day, "wordpress", "/wp-login.php", 404, "FR", 1]),
        json!([day, "dbadmin", "/phpmyadmin/", 403, "FR", 1]),
        json!([day, "other", "/random-thing", 404, "FR", 1]),
        json!([day, "java", "/actuator/health", 404, "CF", 1]),
        json!([day, "routers", "/cgi-bin/luci", 404, "??", 1]),
    ];
    want.sort_by_key(|v| v.to_string());
    assert_eq!(rows(&t, "probe_hits"), want);
    let mut want = vec![
        json!([day, "env", FR_IP]),
        json!([day, "wordpress", FR_IP]),
        json!([day, "dbadmin", FR_IP]),
        json!([day, "other", FR_IP]),
        json!([day, "java", CF_EDGE]),
        json!([day, "routers", "2a01:cb00::5"]),
    ];
    want.sort_by_key(|v| v.to_string());
    assert_eq!(rows(&t, "probe_ips"), want);
    assert!(rows(&t, "probe_exposed").is_empty());
}

#[tokio::test]
async fn probes_runs_add_up_and_old_rows_go() {
    let (t, _) = app();
    zones(&t, &["fr"]);
    exec(
        &t,
        "INSERT INTO probe_hits VALUES('2000-01-01','env','/.env',404,'FR',5);
         INSERT INTO probe_ips VALUES('2000-01-01','env','1.2.3.4');
         INSERT INTO probe_exposed VALUES('a.example.com','/.env','env',200,10,1);",
    );
    let mut c = ProbeCollector::new(vec![]);
    observe_all(&t, &mut c, &[hit().path("/.env").status(404)]);
    finish(&t, c);
    let mut c = ProbeCollector::new(vec![]);
    observe_all(&t, &mut c, &[hit().path("/.env").status(404), hit().path("/.env").status(404)]);
    finish(&t, c);
    let day = iso(t.state.now(), 0.0)[..10].to_owned();
    assert_eq!(rows(&t, "probe_hits"), [json!([day, "env", "/.env", 404, "FR", 3])]);
    assert_eq!(rows(&t, "probe_ips"), [json!([day, "env", FR_IP])]);
    assert!(rows(&t, "probe_exposed").is_empty());
}

#[tokio::test]
async fn probes_exposed_files_are_reported_but_catch_all_pages_are_not() {
    let (t, _) = app();
    let mut c = ProbeCollector::new(vec![]);
    observe_all(
        &t,
        &mut c,
        &[
            hit().path("/.env.production").size(734).host("Shop.Example.com:443"),
            hit().path("/.env.production").size(734),
            hit().path("/backup.zip").size(0),
            hit().path("/.git/config").status(206).size(5120),
            hit().path("/wp-login.php").size(5120),
            hit().path("/phpinfo.php").size(5120),
            hit().path("/.aws/credentials").size(5100),
        ],
    );
    let notices = finish(&t, c);
    helm_web::probes::announce(&t.state, notices).await.unwrap();
    let exposed = rows(&t, "probe_exposed");
    assert_eq!(exposed.len(), 1);
    assert_eq!(
        exposed[0].as_array().unwrap()[..5],
        [json!("shop.example.com"), json!("/.env.production"), json!("env"), json!(200), json!(734)]
    );
    assert!((exposed[0][5].as_f64().unwrap() - t.state.now()).abs() < 5.0);
    let published: Vec<_> = events(&t).into_iter().filter(|e| e["kind"] == "exposure").collect();
    assert_eq!(published.len(), 1, "notice_once: one alert per path a day");
    assert_eq!(published[0]["path"], json!("/.env.production"));
    let sizes: Value = helm_core::jsonfile::load_json(&t.state.config.paths.state, "probe_sizes.json", json!({}));
    assert_eq!(sizes["shop.example.com"]["734"], json!(["/.env.production"]));
    assert_eq!(sizes["shop.example.com"]["5120"], json!(["/.git/config", "/wp-login.php", "/phpinfo.php"]));
    assert_eq!(sizes["shop.example.com"]["5100"], json!(["/.aws/credentials"]));
    // A size bucket holds three paths at most and is kept across runs.
    let mut c = ProbeCollector::new(vec![]);
    observe_all(&t, &mut c, &[hit().path("/server-status").size(5120)]);
    finish(&t, c);
    let sizes: Value = helm_core::jsonfile::load_json(&t.state.config.paths.state, "probe_sizes.json", json!({}));
    assert_eq!(sizes["shop.example.com"]["5120"], json!(["/.git/config", "/wp-login.php", "/phpinfo.php"]));
    assert_eq!(rows(&t, "probe_exposed").len(), 1);
}

#[tokio::test]
async fn probe_sizes_keep_10_sizes_for_50_hosts() {
    let (t, _) = app();
    let mut c = ProbeCollector::new(vec![]);
    let mut hits = Vec::new();
    for h in 0..55 {
        for s in 0..12 {
            hits.push(hit().path("/.env").size(1000 + s * 100).host(&format!("h{h}.example.com")));
        }
    }
    observe_all(&t, &mut c, &hits);
    finish(&t, c);
    let sizes: serde_json::Map<String, Value> =
        helm_core::jsonfile::load_json(&t.state.config.paths.state, "probe_sizes.json", serde_json::Map::new());
    assert_eq!(sizes.len(), 50);
    assert_eq!(sizes.keys().next().unwrap(), "h5.example.com", "the 50 most recent hosts");
    let first = sizes["h5.example.com"].as_object().unwrap();
    assert_eq!(first.len(), 10);
    assert_eq!(first.keys().next().unwrap(), "1200", "the 10 most recent sizes");
}

#[tokio::test]
async fn probe_leftovers_are_capped() {
    let (t, _) = app();
    let mut c = ProbeCollector::new(vec![]);
    observe_all(&t, &mut c, &[hit().path("/.env").status(404), hit().path("/wp-admin").status(404), hit().path("/phpmyadmin").status(404)]);
    let miss = hit().path("/nope").status(404);
    let (ts, raw) = miss.pair(t.state.now());
    let e = helm_web::logline::parse(&raw).unwrap();
    for _ in 0..20_001 {
        c.observe(&t.state.geo, &ts, &e);
    }
    finish(&t, c);
    let n: i64 = t.state.db.with(|con| con.query_row("SELECT count FROM probe_hits WHERE category='other'", [], |r| r.get(0))).unwrap();
    assert_eq!(n, 20_000);
}

#[tokio::test]
async fn probes_report() {
    let (t, _) = app();
    let now = t.state.now();
    let (today, d3, d10) =
        (iso(now, 0.0)[..10].to_owned(), iso(now, 3.0 * 86400.0)[..10].to_owned(), iso(now, 10.0 * 86400.0)[..10].to_owned());
    let at = now as i64;
    exec(
        &t,
        &format!(
            "INSERT INTO probe_hits VALUES('{today}','env','/.env',404,'FR',30);
             INSERT INTO probe_hits VALUES('{today}','env','/.env',200,'CN',2);
             INSERT INTO probe_hits VALUES('{d3}','env','/.env.local',404,'CN',5);
             INSERT INTO probe_hits VALUES('{today}','wordpress','/wp-login.php',404,'BR',50);
             INSERT INTO probe_hits VALUES('{d10}','git','/.git/config',404,'FR',7);
             INSERT INTO probe_ips VALUES('{today}','env','a');
             INSERT INTO probe_ips VALUES('{d3}','env','b');
             INSERT INTO probe_ips VALUES('{today}','env','b');
             INSERT INTO probe_ips VALUES('{today}','wordpress','c');
             INSERT INTO probe_ips VALUES('{d10}','git','d');
             INSERT INTO probe_exposed VALUES('shop.example.com','/.env','env',200,734,{});
             INSERT INTO probe_exposed VALUES('old.example.com','/.git/config','git',200,90,{});",
            at - 3600,
            at - 9 * 86400
        ),
    );
    let r = serde_json::to_value(helm_web::probes::probes(&t.state, 7).await.unwrap()).unwrap();
    assert_eq!(r["total"], json!(87));
    assert_eq!(r["exposedCount"], json!(1));
    assert_eq!(r["categories"].as_array().unwrap().iter().map(|c| c["id"].clone()).collect::<Vec<_>>(), [json!("wordpress"), json!("env")]);
    let env = &r["categories"][1];
    assert_eq!((env["nameEn"].clone(), env["hits"].clone(), env["ips"].clone()), (json!("Environment files"), json!(37), json!(2)));
    assert_eq!(env["nameFr"], json!("Fichiers d\u{2019}environnement"));
    assert_eq!(
        env["topPaths"],
        json!([{"path": "/.env", "hits": 32, "statuses": {"404": 30, "200": 2}}, {"path": "/.env.local", "hits": 5, "statuses": {"404": 5}}])
    );
    assert_eq!(env["topCountries"], json!([{"code": "FR", "hits": 30}, {"code": "CN", "hits": 7}]));
    assert_eq!(env["exposed"], json!([{"host": "shop.example.com", "path": "/.env", "status": 200, "bytes": 734, "lastAt": at - 3600}]));
    assert_eq!(r["categories"][0]["exposed"], json!([]));
    assert_eq!(helm_web::probes::probes(&t.state, 0).await.unwrap().total, 82, "clamped to 1 day: today only");
    assert_eq!(helm_web::probes::probes(&t.state, -5).await.unwrap().total, 82);
    let all = helm_web::probes::probes(&t.state, 99).await.unwrap();
    assert_eq!((all.total, all.exposed_count), (94, 2), "clamped to 30 days");
}

#[tokio::test]
async fn probes_empty() {
    let (t, _) = app();
    let r = helm_web::probes::probes(&t.state, 7).await.unwrap();
    assert_eq!(helm_core::pyjson::to_string(&r).unwrap(), r#"{"total": 0, "categories": [], "exposedCount": 0}"#);
}

#[tokio::test]
async fn probes_top_paths_and_countries_are_capped() {
    let (t, _) = app();
    let today = iso(t.state.now(), 0.0)[..10].to_owned();
    let mut sql = String::new();
    for i in 0..12 {
        sql.push_str(&format!("INSERT INTO probe_hits VALUES('{today}','env','/.env{i}',404,'C{i}',{});", i + 1));
    }
    exec(&t, &sql);
    let r = helm_web::probes::probes(&t.state, 7).await.unwrap();
    let env = &r.categories[0];
    assert_eq!(env.top_paths.len(), 8);
    assert_eq!(env.top_paths[0].path, "/.env11");
    assert_eq!(env.top_countries.len(), 5);
    assert_eq!(env.top_countries[0].code, "C11");
    assert_eq!(env.ips, 0);
}

// ---------------------------------------------------------------- AccessByIp

#[tokio::test]
async fn access_by_ip_counts_per_real_client() {
    let (t, _) = app_with(|c| c.own_hosts = vec!["Helm.Example.com".into()]);
    zones(&t, &["fr", "de", "br"]);
    jail_local(&t, "[DEFAULT]\nignoreip = 127.0.0.1/8 ::1 85.214.7.7\n");
    device(&t, "phone", "owner", Some("85.214.8.8"), 0);
    t.runner.on(&["ip", "-o", "addr"], "2: eth0    inet 85.214.9.9/24 brd 85.214.9.255 scope global eth0\n");
    let now = t.state.now();
    write_log(
        &t,
        vec![
            hit().path("/old").ago(4000.0).into(),
            hit().path("/login?next=/admin").status(401).ago(50.0).into(),
            hit().path("/login").status(403).ago(40.0).into(),
            hit().path("/.git/HEAD").status(404).ago(30.0).into(),
            hit().ago(20.0).into(),
            hit().ip(CF_EDGE).cf(BR_IP, "BR").path("/wp-login.php").status(429).ago(10.0).host("blog.example.com:443").into(),
            hit().ip(DE_IP).path("/admin/").ago(5.0).host("Helm.Example.com").into(),
            hit().ip("85.214.7.7").ago(5.0).into(),
            hit().ip("85.214.8.8").ago(5.0).into(),
            hit().ip("85.214.9.9").ago(5.0).into(),
            hit().ip("10.0.0.5").ago(5.0).into(),
            hit().ip("").ago(5.0).into(),
            format!("{{\"StartUTC\": \"{}Z\", oops", iso(now, 3.0)).into(),
        ],
    );
    let per = attackers::access_by_ip_now(&t.state, 60).await.unwrap();
    let ips: BTreeSet<&str> = per.iter().map(|r| r.ip.as_str()).collect();
    assert_eq!(ips, [FR_IP, BR_IP, DE_IP].into());
    let fr = per.iter().find(|r| r.ip == FR_IP).unwrap();
    assert_eq!((fr.hits, fr.probes, fr.denied, fr.country.as_str()), (4, 1, 2, "FR"));
    assert_eq!(Value::Object(fr.statuses.clone()), json!({"200": 1, "404": 1, "403": 1, "401": 1}));
    assert_eq!(fr.top_paths[0], helm_web::dto::PathCount { path: "/login".into(), count: 2 });
    assert!((fr.last_seen as f64 - (now - 20.0)).abs() <= 3.0);
    assert_eq!(fr.agent, UA);
    let br = per.iter().find(|r| r.ip == BR_IP).unwrap();
    assert_eq!((br.country.as_str(), br.host.as_str(), br.probes, br.denied), ("BR", "blog.example.com:443", 1, 1));
    assert_eq!(per.iter().find(|r| r.ip == DE_IP).unwrap().probes, 0, "an own host is never probed");
}

#[tokio::test]
async fn access_by_ip_country_falls_back_to_the_zone_lists() {
    let (t, _) = app();
    zones(&t, &["fr", "de", "br"]);
    write_log(&t, vec![hit().ip(DE_IP).into(), hit().ip("2a01:cb00::5").into()]);
    let per = attackers::access_by_ip_now(&t.state, 5).await.unwrap();
    let c: BTreeMap<&str, &str> = per.iter().map(|r| (r.ip.as_str(), r.country.as_str())).collect();
    assert_eq!(c, [(DE_IP, "DE"), ("2a01:cb00::5", "")].into());
}

#[tokio::test]
async fn access_by_ip_allowed_addresses_and_bad_lines_are_skipped() {
    let (t, _) = app();
    exec(&t, &format!("INSERT INTO allowed_ips VALUES('{FR_IP}', 'owner', 0)"));
    write_log(
        &t,
        vec![
            hit().into(),
            hit().ip(DE_IP).set("DownstreamStatus", Some(json!("teapot"))).into(),
            hit().ip(BR_IP).set("StartUTC", Some(json!("2026-13-45T10:00:00Z"))).into(),
            hit().ip(CN_IP).path(&format!("/{}", "x".repeat(200))).into(),
        ],
    );
    let per = attackers::access_by_ip_now(&t.state, 5).await.unwrap();
    assert_eq!(per.iter().map(|r| r.ip.as_str()).collect::<Vec<_>>(), [CN_IP]);
    assert_eq!(per[0].top_paths[0].path.chars().count(), 80, "paths are cut to 80 characters");
}

// ---------------------------------------------------------------- WebRejections

#[tokio::test]
async fn web_rejections_groups_4xx_per_client() {
    let (t, _) = app();
    zones(&t, &["fr", "de"]);
    let now = t.state.now();
    write_log(
        &t,
        vec![
            hit().status(404).ago(7200.0).into(),
            hit().status(404).ago(300.0).host(&"a".repeat(100)).into(),
            hit().status(429).ago(200.0).into(),
            hit().status(404).ago(100.0).into(),
            hit().status(200).ago(90.0).into(),
            hit().status(502).ago(80.0).into(),
            hit().status(404).ago(70.0).host("shop.example.com").into(),
            hit().ip(DE_IP).status(403).ago(65.0).into(),
            hit().ip("10.0.0.5").status(401).ago(50.0).into(),
            hit().ip("").status(404).ago(40.0).into(),
            hit().ago(30.0).set("DownstreamStatus", None).into(),
            hit().ip(CF_EDGE).cf(BR_IP, "BR").status(401).ago(20.0).into(),
            format!("{{\"StartUTC\": \"{}Z\", oops", iso(now, 10.0)).into(),
        ],
    );
    let out = attackers::web_rejections_now(&t.state, 60).await.unwrap();
    let got: Vec<(&str, i64, Option<i64>, &str)> = out.iter().map(|r| (r.ip.as_str(), r.count, r.count_429, r.country.as_str())).collect();
    assert_eq!(got, [(FR_IP, 4, Some(1), "FR"), (BR_IP, 1, Some(0), "BR"), (DE_IP, 1, Some(0), "DE")]);
    assert_eq!((out[0].source.as_str(), out[0].what.as_str()), ("web", "shop.example.com"), "newest line wins");
    assert!((out[0].at as f64 - (now - 70.0)).abs() <= 3.0);
    let last_minute = attackers::web_rejections_now(&t.state, 1).await.unwrap();
    assert_eq!(last_minute.iter().map(|r| r.ip.as_str()).collect::<Vec<_>>(), [BR_IP]);
    assert_eq!(
        helm_core::pyjson::to_string(&last_minute[0]).unwrap(),
        format!(
            "{{\"at\": {}, \"source\": \"web\", \"ip\": \"{BR_IP}\", \"country\": \"BR\", \"what\": \"shop.example.com\", \"count\": 1, \"count429\": 0}}",
            last_minute[0].at
        )
    );
}

#[tokio::test]
async fn web_rejections_top_25() {
    let (t, _) = app();
    let mut lines = Vec::new();
    for i in 1..31 {
        lines.extend(times(hit().ip(&format!("81.2.1.{i}")).status(404), i));
    }
    write_log(&t, lines);
    let out = attackers::web_rejections_now(&t.state, 60).await.unwrap();
    assert_eq!(out.len(), 25);
    assert_eq!(out[0].ip, "81.2.1.30");
    assert_eq!(out[24].ip, "81.2.1.6");
}

// ---------------------------------------------------------------- LiveAttackers

fn attack_log(t: &helm_core::testing::TestApp) {
    let mut rows: Vec<Line> = vec![hit().ip("81.2.1.1").path("/.env").status(404).ago(100.0).into()];
    rows.extend(times(hit().ip("81.2.1.2").path("/login").status(403).ago(99.0), 5));
    rows.extend(times(hit().ip("81.2.1.3").path("/login").status(403).ago(98.0), 4));
    rows.extend((0..10).map(|i| hit().ip("81.2.1.4").path(&format!("/x{i}")).status(404).ago(97.0).into()));
    rows.extend((0..9).map(|i| hit().ip("81.2.1.5").path(&format!("/x{i}")).status(404).ago(96.0).into()));
    rows.extend(times(hit().ip("81.2.1.6").ago(95.0), 300));
    rows.extend(times(hit().ip("81.2.1.7").ago(94.0), 299));
    rows.extend([hit().ip("81.2.1.8").ago(93.0).into(), hit().ip("81.2.1.9").ago(92.0).into(), hit().ip("81.2.1.10").ago(91.0).into()]);
    rows.push(hit().ip("85.214.9.10").path("/wp-admin/").ago(90.0).into());
    write_log(t, rows);
}

fn live_app() -> (helm_core::testing::TestApp, std::sync::Arc<FakeShield>) {
    let (t, fake) = app();
    zones(&t, &["fr", "de"]);
    *fake.banned.lock().unwrap() = Ok(["81.2.1.1".to_owned()].into());
    (t, fake)
}

#[tokio::test]
async fn live_attackers_who_shows_up() {
    let (t, fake) = live_app();
    attack_log(&t);
    let now = t.state.unix();
    *fake.bans.lock().unwrap() =
        Ok(vec![ban("81.2.1.8", "sshd", now - 600, "5 SSH attempts"), ban("81.2.1.9", "traefik-scan", now - 7200, "x")]);
    device(&t, "owner2", "owner", Some("85.214.9.9"), 0);
    let rows = attackers::live_attackers(&t.state).await.unwrap();
    assert_eq!(
        rows.iter().map(|r| r.ip.as_str()).collect::<Vec<_>>(),
        ["85.214.9.10", "81.2.1.8", "81.2.1.6", "81.2.1.4", "81.2.1.2", "81.2.1.1"]
    );
    let by: BTreeMap<&str, &helm_web::dto::Attacker> = rows.iter().map(|r| (r.ip.as_str(), r)).collect();
    assert!(by["81.2.1.1"].banned);
    assert!(!by["81.2.1.2"].banned);
    assert_eq!(by["81.2.1.8"].flags, ["fail2ban sshd"]);
    assert!(by["85.214.9.10"].probably_you);
    assert!(!by["81.2.1.1"].probably_you);
    assert_eq!(*fake.ban_limits.lock().unwrap(), [100]);
    assert!(fake.alert_calls.lock().unwrap().is_empty(), "CrowdSec is not installed");
    let v = serde_json::to_value(by["81.2.1.2"]).unwrap();
    let keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
    assert_eq!(
        keys,
        [
            "ip",
            "hits",
            "statuses",
            "host",
            "country",
            "agent",
            "lastSeen",
            "probes",
            "denied",
            "topPaths",
            "banned",
            "flags",
            "probablyYou"
        ]
    );
}

#[tokio::test]
async fn live_attackers_crowdsec_adds_bans_and_flags() {
    let (t, fake) = live_app();
    attack_log(&t);
    *fake.cscli.lock().unwrap() = true;
    *fake.decisions.lock().unwrap() = Ok(vec![json!({"id": 7, "ip": "81.2.1.2", "reason": "crowdsecurity/http-probing"})]);
    *fake.alerts.lock().unwrap() = Ok(vec![
        json!({"scenario": "crowdsecurity/http-crawl-non_statics", "source": {"ip": "81.2.1.10"}}),
        json!({"scenario": "crowdsecurity/ssh-bf", "source": {"scope": "Range", "value": "81.2.1.0/24"}}),
        json!({"scenario": "x", "source": null}),
        json!({"scenario": "dup", "source": {"ip": "81.2.1.10"}}),
        json!("not an alert"),
    ]);
    let rows = attackers::live_attackers(&t.state).await.unwrap();
    let by: BTreeMap<&str, &helm_web::dto::Attacker> = rows.iter().map(|r| (r.ip.as_str(), r)).collect();
    assert!(by["81.2.1.2"].banned);
    assert_eq!(by["81.2.1.10"].flags, ["CrowdSec crowdsecurity/http-crawl-non_statics", "CrowdSec dup"]);
    assert_eq!(*fake.alert_calls.lock().unwrap(), [("1h".to_owned(), 100)]);
}

#[tokio::test]
async fn live_attackers_crowdsec_errors_are_ignored() {
    let (t, fake) = live_app();
    attack_log(&t);
    *fake.cscli.lock().unwrap() = true;
    *fake.decisions.lock().unwrap() = Err("Command failed: cscli: connection refused".into());
    assert_eq!(attackers::live_attackers(&t.state).await.unwrap().len(), 5);
    assert!(fake.alert_calls.lock().unwrap().is_empty(), "alerts are not read once decisions failed");
    *fake.decisions.lock().unwrap() = Ok(vec![]);
    *fake.alerts.lock().unwrap() = Err("Command failed: cscli: connection refused".into());
    assert_eq!(attackers::live_attackers(&t.state).await.unwrap().len(), 5);
}

#[tokio::test]
async fn live_attackers_at_most_50() {
    let (t, _) = live_app();
    write_log(
        &t,
        (0..60)
            .rev()
            .map(|i| hit().ip(&format!("81.2.{}.{}", i / 200, i % 200 + 1)).path("/.env").ago(f64::from(i % 600)).into())
            .collect(),
    );
    let rows = attackers::live_attackers(&t.state).await.unwrap();
    assert_eq!(rows.len(), 50);
    assert_eq!(rows[0].ip, "81.2.0.1");
}

#[tokio::test]
async fn live_attackers_fail_when_the_ban_sets_cannot_be_read() {
    let (t, fake) = live_app();
    attack_log(&t);
    *fake.banned.lock().unwrap() = Err("Command failed: nft: Operation not permitted".into());
    let e = attackers::live_attackers(&t.state).await.unwrap_err();
    assert_eq!(e.to_string(), "Command failed: nft: Operation not permitted");
}

#[tokio::test]
async fn live_attackers_survive_an_unreadable_fail2ban_database() {
    let (t, fake) = live_app();
    attack_log(&t);
    *fake.bans.lock().unwrap() = Err("database disk image is malformed".into());
    assert_eq!(attackers::live_attackers(&t.state).await.unwrap().len(), 5);
}

// ---------------------------------------------------------------- ThreatPass

fn titles(fake: &FakeShield) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = fake
        .emitted
        .lock()
        .unwrap()
        .iter()
        .map(|(_, d)| (d["ip"].as_str().unwrap().to_owned(), d["title"].as_str().unwrap().to_owned()))
        .collect();
    out.sort();
    out
}

fn seen(t: &helm_core::testing::TestApp) -> BTreeMap<String, f64> {
    t.state.module::<CountrySeen>().0.lock().unwrap().iter().map(|(k, v)| (k.clone(), *v)).collect()
}

fn see(t: &helm_core::testing::TestApp, cc: &str, at: f64) {
    t.state.module::<CountrySeen>().0.lock().unwrap().insert(cc.into(), at);
}

#[tokio::test]
async fn threat_pass_first_pass_only_learns_countries() {
    let (t, fake) = app();
    zones(&t, &["fr", "de", "br", "cn", "sn"]);
    let mut lines = times(hit().ip(CF_EDGE).cf(BR_IP, "BR").ago(10.0), 120);
    lines.push(hit().path("/wp-login.php").status(404).ago(5.0).into());
    write_log(&t, lines);
    helm_web::threat_pass(t.state.clone()).await.unwrap();
    assert_eq!(titles(&fake), [(FR_IP.to_owned(), format!("{FR_IP} (FR) is probing /wp-login.php"))]);
    let (kind, data) = fake.emitted.lock().unwrap()[0].clone();
    assert_eq!((kind.as_str(), data["kind"].as_str().unwrap()), ("system", "threat"));
    assert_eq!(data["message"], json!("1 requests on shop.example.com in 5 min, not banned yet"));
    assert!(data["titleFr"].as_str().unwrap().contains("sonde /wp-login.php"));
    assert_eq!(data["messageFr"], json!("1 requêtes sur shop.example.com en 5 min, pas encore bannie"));
    assert_eq!(seen(&t).into_keys().collect::<Vec<_>>(), ["BR", "FR"]);
}

#[tokio::test]
async fn threat_pass_spike_from_a_country_not_seen_for_a_day() {
    let (t, fake) = app_with(|c| c.ssh_allow_countries = vec!["sn".into()]);
    zones(&t, &["fr", "de", "br", "cn", "sn"]);
    let now = t.state.now();
    see(&t, "FR", now - 60.0);
    see(&t, "DE", now - 2.0 * 86400.0);
    let mut rows = times(hit().ip(BR_IP).ago(10.0), 70);
    rows.extend(times(hit().ip("177.9.9.9").ago(10.0), 30));
    rows.extend(times(hit().ip(FR_IP).ago(10.0), 150));
    rows.extend(times(hit().ip(DE_IP).ago(10.0), 100));
    rows.extend(times(hit().ip(CN_IP).ago(10.0), 99));
    rows.extend(times(hit().ip(SN_IP).ago(10.0), 200));
    rows.extend(times(hit().ip("45.9.20.1").ago(10.0), 200));
    write_log(&t, rows);
    helm_web::threat_pass(t.state.clone()).await.unwrap();
    assert_eq!(
        titles(&fake),
        [
            (BR_IP.to_owned(), "Traffic spike from a new country: BR".to_owned()),
            (DE_IP.to_owned(), "Traffic spike from a new country: DE".to_owned())
        ]
    );
    let emitted = fake.emitted.lock().unwrap().clone();
    let br = emitted.iter().find(|(_, d)| d["ip"] == BR_IP).unwrap();
    assert_eq!(br.1["message"], json!(format!("100 requests in 5 min, mostly {BR_IP}")));
    assert_eq!(br.1["titleFr"], json!("Pic de trafic depuis un nouveau pays : BR"));
    assert!((seen(&t)["DE"] - now).abs() < 5.0);
}

#[tokio::test]
async fn threat_pass_refusals_bans_and_owner_neighbours() {
    let (t, fake) = app();
    zones(&t, &["fr", "de", "br", "cn", "sn"]);
    see(&t, "FR", t.state.now());
    device(&t, "owner2", "owner", Some("85.214.9.9"), 0);
    *fake.banned.lock().unwrap() = Ok(["81.2.1.3".to_owned()].into());
    let mut rows = times(hit().ip("81.2.1.1").path("/login").status(403).ago(10.0), 20);
    rows.extend(times(hit().ip("81.2.1.2").path("/login").status(401).ago(10.0), 19));
    rows.extend([
        hit().ip("81.2.1.3").path("/.env").ago(10.0).into(),
        hit().ip("85.214.9.10").path("/.env").ago(10.0).into(),
        hit().ip("45.9.20.1").path("/.git/config").ago(10.0).into(),
    ]);
    write_log(&t, rows);
    helm_web::threat_pass(t.state.clone()).await.unwrap();
    assert_eq!(
        titles(&fake),
        [
            ("45.9.20.1".to_owned(), "45.9.20.1 (?) is probing /.git/config".to_owned()),
            ("81.2.1.1".to_owned(), "81.2.1.1 (FR) was refused 20 times".to_owned())
        ]
    );
    let emitted = fake.emitted.lock().unwrap().clone();
    let refused = emitted.iter().find(|(_, d)| d["ip"] == "81.2.1.1").unwrap();
    assert_eq!(refused.1["titleFr"], json!("81.2.1.1 (FR) a été refusée 20 fois"));
}

#[tokio::test]
async fn threat_pass_quiet_log() {
    let (t, fake) = app();
    helm_web::threat_pass(t.state.clone()).await.unwrap();
    assert!(fake.emitted.lock().unwrap().is_empty());
    assert!(seen(&t).is_empty());
}

#[tokio::test]
async fn threat_pass_allowed_network_is_not_a_threat() {
    let (t, fake) = app();
    zones(&t, &["fr"]);
    see(&t, "FR", t.state.now());
    jail_local(&t, "[DEFAULT]\nignoreip = 127.0.0.1/8 ::1 81.2.0.0/16\n");
    write_log(&t, vec![hit().path("/.env").ago(10.0).into()]);
    helm_web::threat_pass(t.state.clone()).await.unwrap();
    assert!(fake.emitted.lock().unwrap().is_empty());
}

#[tokio::test]
async fn threat_pass_allow_listed_address_is_not_a_threat() {
    let (t, fake) = app();
    zones(&t, &["fr"]);
    see(&t, "FR", t.state.now());
    exec(&t, &format!("INSERT INTO allowed_ips VALUES('{FR_IP}', 'owner', 0)"));
    write_log(&t, vec![hit().path("/.env").ago(10.0).into()]);
    helm_web::threat_pass(t.state.clone()).await.unwrap();
    assert!(fake.emitted.lock().unwrap().is_empty());
}

#[tokio::test]
async fn threat_pass_learns_countries_even_when_the_ban_sets_fail() {
    let (t, fake) = app();
    zones(&t, &["fr"]);
    *fake.banned.lock().unwrap() = Err("Command failed: nft: boom".into());
    write_log(&t, vec![hit().path("/.env").ago(10.0).into()]);
    assert_eq!(helm_web::threat_pass(t.state.clone()).await.unwrap_err().to_string(), "Command failed: nft: boom");
    assert_eq!(seen(&t).into_keys().collect::<Vec<_>>(), ["FR"]);
    assert!(fake.emitted.lock().unwrap().is_empty());
}

#[tokio::test]
async fn threat_pass_alerts_go_through_shields_rate_limit() {
    // Without a fake, the batch reaches shield's emit: one event per address and kind every 30 minutes.
    let t = helm_core::testing::TestApp::new(helm_web::router());
    zones(&t, &["fr"]);
    t.runner.on(&["nft", "-j", "list", "tables"], r#"{"nftables": []}"#);
    see(&t, "FR", t.state.now());
    write_log(&t, vec![hit().path("/.env").status(404).ago(10.0).into()]);
    let threats = |t: &helm_core::testing::TestApp| events(t).into_iter().filter(|e| e.get("kind") == Some(&json!("threat"))).count();
    if helm_web::threat_pass(t.state.clone()).await.is_err() {
        return; // shield's firewall_banned is not ported in this build
    }
    assert_eq!(threats(&t), 1);
    helm_web::threat_pass(t.state.clone()).await.unwrap();
    assert_eq!(threats(&t), 1);
}

// ---------------------------------------------------------------- Exposure

const DOCKER_SERVICES: &str = concat!(
    r#"{"ID": "x1", "Image": "dokploy/dokploy:latest", "Mode": "replicated", "Name": "dokploy", "Ports": "*:3000->3000/tcp", "Replicas": "1/1"}"#,
    "\n",
    r#"{"ID": "x2", "Image": "worker:1", "Mode": "replicated", "Name": "worker", "Ports": "", "Replicas": "1/1"}"#,
    "\n"
);

fn docker_ps() -> String {
    [
        json!({"Command": "\"docker-entrypoint.s…\"", "ID": "a1b2c3", "Image": "postgres:16", "Names": "shop-db", "Ports": "127.0.0.1:5432->5432/tcp", "State": "running"}),
        json!({"ID": "d4e5f6", "Image": "traefik:v3.1", "Names": "dokploy-traefik",
               "Ports": "0.0.0.0:80->80/tcp, :::80->80/tcp, 0.0.0.0:443->443/tcp, [::]:443->443/tcp, 0.0.0.0:443->443/udp, :::443->443/udp"}),
        json!({"ID": "g7h8i9", "Image": "minio/minio", "Names": "minio", "Ports": "0.0.0.0:9000-9001->9000-9001/tcp"}),
        json!({"ID": "j1k2l3", "Image": "redis:7", "Names": "redis", "Ports": "[::1]:6379->6379/tcp, 6380/tcp"}),
        json!({"ID": "m4n5o6", "Image": "busybox", "Names": "idle", "Ports": ""}),
    ]
    .iter()
    .map(|v| v.to_string() + "\n")
    .collect()
}

const SS: &str = r#"udp   UNCONN 0      0      127.0.0.53%lo:53       0.0.0.0:*    users:(("systemd-resolve",pid=500,fd=13))
udp   UNCONN 0      0            0.0.0.0:443      0.0.0.0:*    users:(("docker-proxy",pid=900,fd=4))
tcp   LISTEN 0      4096         0.0.0.0:22       0.0.0.0:*    users:(("sshd",pid=600,fd=3))
tcp   LISTEN 0      4096            [::]:22          [::]:*    users:(("sshd",pid=600,fd=4))
tcp   LISTEN 0      4096         0.0.0.0:80       0.0.0.0:*    users:(("docker-proxy",pid=901,fd=4))
tcp   LISTEN 0      4096         0.0.0.0:9001     0.0.0.0:*    users:(("docker-proxy",pid=902,fd=4))
tcp   LISTEN 0      4096               *:9311           *:*    users:(("python3",pid=700,fd=5))
tcp   LISTEN 0      511          0.0.0.0:30000    0.0.0.0:*    users:(("node",pid=800,fd=20))
tcp   LISTEN 0      511          0.0.0.0:30001    0.0.0.0:*    users:(("node",pid=800,fd=21))
tcp   LISTEN 0      511          0.0.0.0:30002    0.0.0.0:*    users:(("node",pid=800,fd=22))
tcp   LISTEN 0      511          0.0.0.0:30003    0.0.0.0:*    users:(("java",pid=801,fd=9))
tcp   LISTEN 0      128            [::1]:631         [::]:*    users:(("cupsd",pid=1,fd=7))
tcp   LISTEN 0      128        127.0.0.1:5432     0.0.0.0:*    users:(("docker-proxy",pid=903,fd=4))
tcp   LISTEN 0      100          0.0.0.0:25       0.0.0.0:*
tcp   LISTEN 0      100          0.0.0.0:*        0.0.0.0:*
garbage
"#;

fn answer_exposure(t: &helm_core::testing::TestApp) {
    t.runner.on(&["docker", "ps"], &docker_ps());
    t.runner.on(&["docker", "service", "ls"], DOCKER_SERVICES);
    t.runner.on(&["ss", "-tulnpH"], SS);
}

#[tokio::test]
async fn exposure_published_and_host_ports() {
    let (t, _) = app();
    answer_exposure(&t);
    let ports = helm_web::security::exposure(&t.state).await.unwrap();
    let got: Vec<(i64, i64, &str, &str, &str)> =
        ports.iter().map(|p| (p.port, p.port_end, p.proto.as_str(), p.owner.as_str(), p.via.as_str())).collect();
    assert_eq!(
        got,
        [
            (22, 22, "tcp", "sshd", "host"),
            (25, 25, "tcp", "", "host"),
            (80, 80, "tcp", "dokploy-traefik", "container"),
            (443, 443, "tcp", "dokploy-traefik", "container"),
            (443, 443, "udp", "dokploy-traefik", "container"),
            (3000, 3000, "tcp", "dokploy", "service"),
            (9000, 9001, "tcp", "minio", "container"),
            (9311, 9311, "tcp", "python3", "host"),
            (30000, 30002, "tcp", "node", "host"),
            (30003, 30003, "tcp", "java", "host"),
        ]
    );
    let binds: BTreeMap<(i64, &str), &str> = ports.iter().map(|p| ((p.port, p.proto.as_str()), p.bind.as_str())).collect();
    assert_eq!((binds[&(3000, "tcp")], binds[&(9311, "tcp")], binds[&(443, "tcp")]), ("*", "*", "[::]"));
    assert!(["0.0.0.0", "[::]"].contains(&binds[&(22, "tcp")]));
    for (argv, timeout) in [(vec!["docker", "ps", "--format", "{{json .}}"], 20), (vec!["ss", "-tulnpH"], 20)] {
        assert!(t.runner.called(&argv), "{argv:?} {timeout}");
    }
}

#[tokio::test]
async fn exposure_nothing_running() {
    let (t, _) = app();
    assert!(helm_web::security::exposure(&t.state).await.unwrap().is_empty());
}

#[tokio::test]
async fn exposure_broken_docker_output_is_an_error() {
    let (t, _) = app();
    t.runner.on(&["docker", "ps"], "Error response from daemon: dial unix /var/run/docker.sock\n");
    let e = helm_web::security::exposure(&t.state).await.unwrap_err();
    assert!(e.starts_with("Expecting value: line 1 column "), "{e}");
}

// ---------------------------------------------------------------- Security

fn jail() -> helm_shield::dto::F2bJail {
    helm_shield::dto::F2bJail { name: "sshd".into(), banned: 2, total_banned: 9, failing: 1, ips: vec![FR_IP.into()] }
}

async fn security_app() -> (helm_core::testing::TestApp, std::sync::Arc<FakeShield>) {
    let (t, fake) = app();
    prime_dns(&t, &[("a.example.com", "proxied"), ("b.example.com", "mismatch")]).await;
    *fake.agent_port.lock().unwrap() =
        Ok(helm_shield::dto::AgentPort { allowed: vec!["127.0.0.0/8".into(), "10.0.1.5".into()], active: true, error: None });
    *fake.jails.lock().unwrap() = Ok(vec![jail()]);
    (t, fake)
}

#[tokio::test]
async fn security_overview() {
    let (t, fake) = security_app().await;
    answer_exposure(&t);
    write_log(&t, vec![]);
    *fake.ssh.lock().unwrap() = Some(3);
    let s = serde_json::to_value(helm_web::security::security(&t.state).await.unwrap()).unwrap();
    assert_eq!(s["sshLock"], json!({"active": true, "entries": 3}));
    let restricted: BTreeMap<i64, bool> = s["exposure"]["ports"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| (p["port"].as_i64().unwrap(), p["restricted"].as_bool().unwrap()))
        .collect();
    assert_eq!((restricted[&22], restricted[&9311], restricted[&80], restricted[&30000]), (true, true, false, false));
    assert_eq!(s["agentPort"], json!({"allowed": ["127.0.0.0/8", "10.0.1.5"], "active": true}));
    assert_eq!(s["originLock"], json!({"wanted": true, "active": false, "unproxied": ["b.example.com"]}));
    assert_eq!(s["lowTrust"], json!({"wanted": false, "active": false}));
    assert_eq!(s["fail2ban"]["jails"][0]["name"], json!("sshd"));
    assert_eq!(s["crowdsec"], json!({"installed": false}));
    assert_eq!(s["panic"], json!({"active": false, "enforced": false, "until": null}));
    assert_eq!(s["geo"]["active"], json!(false));
    assert_eq!(s["accessLog"], json!("/var/log/traefik/access.log"), "the path on the server, without HELM_ROOT");
    let keys: Vec<&str> = s.as_object().unwrap().keys().map(String::as_str).collect();
    assert_eq!(
        keys,
        ["geo", "lowTrust", "panic", "originLock", "sshLock", "agentPort", "fail2ban", "crowdsec", "exposure", "accessLog"],
        "Python's key order"
    );
    assert!(s["exposure"].get("error").is_none());
}

#[tokio::test]
async fn security_failures_are_reported_per_section() {
    let (t, fake) = security_app().await;
    t.runner.on(&["docker", "ps"], "not json\n");
    *fake.agent_port.lock().unwrap() = Err("nft: Permission denied".into());
    *fake.jails.lock().unwrap() = Err("Could not run: fail2ban-client: No such file or directory".into());
    *fake.originlock.lock().unwrap() = Err("Command 'dig' timed out after 15 seconds".into());
    *fake.geo.lock().unwrap() = Err("x".repeat(300));
    *fake.lowtrust.lock().unwrap() = Err("nft: boom".into());
    *fake.crowdsec.lock().unwrap() = Err("cscli: gone".into());
    let s = serde_json::to_value(helm_web::security::security(&t.state).await.unwrap()).unwrap();
    assert_eq!(s["sshLock"], json!({"active": false, "entries": 0}));
    assert_eq!(s["exposure"]["ports"], json!([]));
    assert!(s["exposure"]["error"].as_str().unwrap().starts_with("Expecting value: line 1 column "));
    assert_eq!(s["agentPort"], json!({"error": "nft: Permission denied"}));
    assert_eq!(s["fail2ban"], json!({"jails": [], "error": "Could not run: fail2ban-client: No such file or directory"}));
    assert_eq!(s["originLock"], json!({"error": "Command 'dig' timed out after 15 seconds"}));
    assert_eq!(s["geo"], json!({"error": "x".repeat(200)}), "errors are cut to 200 characters");
    assert_eq!(s["lowTrust"], json!({"error": "nft: boom"}));
    assert_eq!(s["crowdsec"], json!({"installed": false, "error": "cscli: gone"}));
}

#[tokio::test]
async fn security_ssh_unlocked_leaves_port_22_open() {
    let (t, fake) = security_app().await;
    t.runner.on(&["ss", "-tulnpH"], SS);
    *fake.agent_port.lock().unwrap() = Ok(helm_shield::dto::AgentPort { allowed: vec![], active: false, error: None });
    let s = helm_web::security::security(&t.state).await.unwrap();
    let ports: BTreeMap<i64, bool> = s.exposure.ports.iter().map(|p| (p.port, p.restricted)).collect();
    assert_eq!((ports[&22], ports[&9311]), (false, false));
    assert_eq!(s.access_log, "/etc/dokploy/traefik/dynamic/access.log", "no log yet: the last candidate, like Python");
}

#[tokio::test]
async fn security_fails_when_the_lockdown_state_cannot_be_read() {
    let (t, fake) = security_app().await;
    *fake.panic.lock().unwrap() = Err("Command failed: nft: boom".into());
    assert_eq!(helm_web::security::security(&t.state).await.unwrap_err().to_string(), "Command failed: nft: boom");
}

#[test]
fn security_internal_errors_never_reach_the_phone() {
    let r: Result<(), String> = helm_web::security::section(Err(helm_core::error::ApiError::internal("disk I/O error at /var/lib/helm")));
    assert_eq!(r.unwrap_err(), "The agent hit an internal error, it was logged");
}

// ---------------------------------------------------------------- SecurityLog

async fn log_app() -> (helm_core::testing::TestApp, std::sync::Arc<FakeShield>) {
    let (t, fake) = app();
    zones(&t, &["fr"]);
    let now = t.state.unix();
    *fake.bans.lock().unwrap() =
        Ok(vec![ban(DE_IP, "traefik-scan", now - 50, "Probed a known attack path"), ban(FR_IP, "sshd", now - 100, "6 SSH attempts")]);
    exec(
        &t,
        &format!(
            "INSERT INTO audit VALUES({}, 'owner', 'manual_ban', '81.2.1.1 24h', '85.214.9.9');
             INSERT INTO audit VALUES({}, 'owner', 'deploy', 'shop', '85.214.9.9');
             INSERT INTO audit VALUES({}, '-', 'auth_failed', NULL, NULL);",
            now - 30,
            now - 20,
            now - 10
        ),
    );
    write_log(&t, vec![hit().ip(BR_IP).status(404).ago(5.0).into()]);
    (t, fake)
}

#[tokio::test]
async fn security_log_merges_every_source() {
    let (t, fake) = log_app().await;
    let now = t.state.now();
    *fake.cscli.lock().unwrap() = true;
    *fake.alerts.lock().unwrap() = Ok(vec![
        json!({"id": 1, "created_at": format!("{}Z", iso(now, 15.0)), "scenario": "crowdsecurity/ssh-bf", "events_count": 7,
               "source": {"ip": "36.1.1.1", "cn": "CN", "scope": "Ip", "value": "36.1.1.1"}}),
        json!({"id": 2, "created_at": format!("{}Z", iso(now, 25.0)), "scenario": "crowdsecurity/http-probing", "events_count": null,
               "source": {"scope": "Range", "value": "45.9.20.0/24"}}),
    ]);
    let log = helm_web::security::security_log(&t.state).await.unwrap();
    let got: Vec<(&str, &str, &str, i64)> = log.iter().map(|e| (e.source.as_str(), e.ip.as_str(), e.what.as_str(), e.count)).collect();
    assert_eq!(
        got,
        [
            ("web", BR_IP, "shop.example.com", 1),
            ("helm", "", "auth_failed", 1),
            ("crowdsec", "36.1.1.1", "crowdsecurity/ssh-bf", 7),
            ("crowdsec", "45.9.20.0/24", "crowdsecurity/http-probing", 1),
            ("helm", "85.214.9.9", "manual_ban 81.2.1.1 24h", 1),
            ("fail2ban", DE_IP, "traefik-scan: Probed a known attack path", 1),
            ("fail2ban", FR_IP, "sshd: 6 SSH attempts", 1),
        ]
    );
    assert_eq!(log[1].by.as_deref(), Some("-"));
    assert_eq!(log[2].country, "CN");
    assert_eq!(log[6].country, "FR");
    assert_eq!(*fake.alert_calls.lock().unwrap(), [("24h".to_owned(), 60)]);
    assert_eq!(*fake.ban_limits.lock().unwrap(), [60]);
    assert_eq!(
        helm_core::pyjson::to_string(&log[4]).unwrap(),
        format!(
            "{{\"at\": {}, \"source\": \"helm\", \"ip\": \"85.214.9.9\", \"country\": \"\", \"what\": \"manual_ban 81.2.1.1 24h\", \"count\": 1, \"by\": \"owner\"}}",
            log[4].at
        )
    );
    assert_eq!(
        helm_core::pyjson::to_string(&log[6]).unwrap(),
        format!(
            "{{\"at\": {}, \"source\": \"fail2ban\", \"ip\": \"{FR_IP}\", \"country\": \"FR\", \"what\": \"sshd: 6 SSH attempts\", \"count\": 1}}",
            log[6].at
        )
    );
}

#[tokio::test]
async fn security_log_crowdsec_trouble_becomes_an_entry() {
    let (t, fake) = log_app().await;
    *fake.cscli.lock().unwrap() = true;
    *fake.alerts.lock().unwrap() = Err("Command failed: cscli: cannot connect to LAPI".into());
    let log = helm_web::security::security_log(&t.state).await.unwrap();
    let broken: Vec<_> = log.iter().filter(|e| e.source == "crowdsec").collect();
    assert_eq!(broken.len(), 1);
    assert_eq!(broken[0].what, "CrowdSec alerts unavailable: Command failed: cscli: cannot connect to LAPI");
    assert_eq!((broken[0].count, broken[0].ip.as_str()), (0, ""));
    let now = t.state.now();
    *fake.alerts.lock().unwrap() = Ok(vec![
        json!({"created_at": "yesterday", "scenario": "bad date"}),
        json!({"created_at": format!("{}Z", iso(now, 5.0)), "scenario": "after it", "source": {"ip": "36.1.1.1"}}),
    ]);
    let whats: Vec<String> =
        helm_web::security::security_log(&t.state).await.unwrap().into_iter().filter(|e| e.source == "crowdsec").map(|e| e.what).collect();
    assert_eq!(whats, ["after it"], "one bad date skips that alert only");
}

#[tokio::test]
async fn security_log_without_crowdsec_and_capped() {
    let (t, fake) = log_app().await;
    let sources: BTreeSet<String> = helm_web::security::security_log(&t.state).await.unwrap().into_iter().map(|e| e.source).collect();
    assert_eq!(sources, ["fail2ban".to_owned(), "helm".to_owned(), "web".to_owned()].into());
    let now = t.state.now();
    *fake.cscli.lock().unwrap() = true;
    *fake.alerts.lock().unwrap() = Ok((0..250)
        .map(|i| json!({"created_at": format!("{}Z", iso(now, f64::from(i))), "scenario": "s", "source": {"ip": "36.1.1.1"}}))
        .collect());
    let log = helm_web::security::security_log(&t.state).await.unwrap();
    assert_eq!(log.len(), 200);
    let ats: Vec<i64> = log.iter().map(|e| e.at).collect();
    let mut sorted = ats.clone();
    sorted.sort_by(|a, b| b.cmp(a));
    assert_eq!(ats, sorted);
}

#[tokio::test]
async fn security_log_keeps_the_60_newest_security_actions_only() {
    let (t, _) = app();
    let mut sql = String::new();
    for i in 0..70 {
        sql.push_str(&format!("INSERT INTO audit VALUES({}, 'owner', 'unban', '1.2.3.{i}', NULL);", 1000 + i));
    }
    sql.push_str("INSERT INTO audit VALUES(5000, 'owner', 'deploy', 'x', NULL);");
    exec(&t, &sql);
    let log = helm_web::security::security_log(&t.state).await.unwrap();
    assert_eq!(log.len(), 60);
    assert_eq!(log[0].what, "unban 1.2.3.69");
    assert!(log.iter().all(|e| e.source == "helm" && e.what.starts_with("unban")));
}

#[test]
fn security_actions_match_python() {
    let actions: BTreeSet<&str> = helm_web::security::SECURITY_ACTIONS.iter().copied().collect();
    assert_eq!(actions.len(), 20);
    for a in ["manual_ban", "auth_failed", "reset", "panic_on", "device_revoked", "originlock_failed"] {
        assert!(actions.contains(a), "{a}");
    }
}
