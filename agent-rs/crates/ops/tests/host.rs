//! Host numbers (Python test_platform `HostTest`, test_core `HostCountersTest`, test_edges `TopTest`, test_threads
//! `TopTest`, `SamplerTest`, test_routes `AuthedGetTest.test_stats`, `test_cached_reads` for `/host`) and the network
//! usage pass (test_uptime_mail `NetworksTest`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::{app, events, events_of, ok, put};
use helm_core::runner::Output;
use helm_core::testing::TestApp;
use helm_ops::OpsState;
use helm_ops::dto::{DiskPoint, MemPoint, TopProcess};
use helm_ops::host::{self, DiskStat};
use helm_ops::networks;
use helm_ops::state::Samples;
use pretty_assertions::assert_eq;
use serde_json::{Value, json};

const SSH_JOURNAL: &str = "Dec 02 10:00:01 vps sshd[1234]: Invalid user admin from 203.0.113.5 port 51234
Dec 02 10:00:03 vps sshd[1234]: Failed password for invalid user admin from 203.0.113.5 port 51234 ssh2
Dec 02 10:00:05 vps sshd[1240]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=203.0.113.5
Dec 02 10:01:00 vps sshd[1250]: Accepted publickey for root from 198.51.100.7 port 50000 ssh2: ED25519 SHA256:abc
Dec 02 10:02:00 vps sshd[1260]: Connection closed by 203.0.113.9 port 4444 [preauth]
";

fn docker_df() -> String {
    [
        json!({"Active": "3", "Reclaimable": "570MB (31%)", "Size": "1.5GB", "TotalCount": "6", "Type": "Images"}),
        json!({"Active": "2", "Reclaimable": "12.5MB (40%)", "Size": "31.25MB", "TotalCount": "4", "Type": "Containers"}),
        json!({"Active": "1", "Reclaimable": "0B (0%)", "Size": "220MB", "TotalCount": "1", "Type": "Local Volumes"}),
        json!({"Active": "4", "Reclaimable": "2GB", "Size": "2.5GB", "TotalCount": "130", "Type": "Build Cache"}),
        json!({"Active": "0", "Reclaimable": "0B", "Size": "1kB", "TotalCount": "0", "Type": "Swarm Things"}),
    ]
    .iter()
    .map(|r| format!("{r}\n"))
    .collect()
}

/// Python HostTest.setUp: loadavg, a cached top, journal and docker df answers, net rates 1234.7 / 99.2.
fn host_app() -> TestApp {
    let t = app();
    put(&t, "/proc/loadavg", "0.52 0.48 0.40 2/345 12345\n");
    t.state.cache.set("top", vec![TopProcess { name: "web".into(), cpu_percent: 12.5, mem_bytes: 1 << 20 }]);
    t.runner.on(&["journalctl"], SSH_JOURNAL);
    t.runner.on(&["docker", "system", "df"], &docker_df());
    let ops = t.state.module::<OpsState>();
    let mut s = ops.samples.lock().unwrap();
    s.net_rx = 1234.7;
    s.net_tx = 99.2;
    drop(s);
    t
}

/// `apt list --upgradable` with openssl and libssl3 (security), curl and the held docker-ce.
fn apt_listing(t: &TestApp) {
    t.runner.on(
        &["apt", "list", "--upgradable"],
        "Listing...\nopenssl/noble-security 3.0.13-0ubuntu3.5 amd64 [upgradable from: 3.0.13-0ubuntu3.4]\n\
         curl/noble-updates 8.5.0-2ubuntu10.6 amd64 [upgradable from: 8.5.0-2ubuntu10.5]\n\
         docker-ce/noble 5:27.4.0-1 amd64 [upgradable from: 5:27.3.1-1]\n\
         libssl3t64/noble-security,noble-updates 3.0.13-0ubuntu3.5 amd64 [upgradable from: 3.0.13-0ubuntu3.4]\n",
    );
    t.runner.on(&["apt-mark", "showhold"], "docker-ce\n");
}

#[tokio::test]
async fn numbers_without_apt_check() {
    let t = host_app();
    apt_listing(&t);
    let out = serde_json::to_value(host::host(t.state.clone()).await.unwrap()).unwrap();
    assert_eq!(out["load"], json!([0.52, 0.48, 0.40]));
    assert_eq!((&out["netRxBytesPerSec"], &out["netTxBytesPerSec"]), (&json!(1234), &json!(99)));
    assert_eq!(out["topProcesses"], json!([{"name": "web", "cpuPercent": 12.5, "memBytes": 1 << 20}]));
    assert_eq!((&out["pendingUpdates"], &out["securityUpdates"]), (&json!(3), &json!(2)), "held packages are not pending");
    assert_eq!(out["rebootRequired"], json!(false));
    assert_eq!(out["failedSshLogins24h"], json!(3));
    assert_eq!(
        out["dockerDisk"],
        json!({"imagesBytes": 1500000000, "containersBytes": 31250000, "volumesBytes": 220000000, "buildCacheBytes": 2500000000i64, "Swarm Things": 1000})
    );
    let journal = t.runner.calls_to(&["journalctl"]).remove(0).argv;
    assert_eq!(journal[..5], ["journalctl", "-u", "ssh", "--since", "-24h"]);
    let apt = t.runner.calls_to(&["apt"]);
    assert_eq!(apt.len(), 1);
}

#[tokio::test]
async fn apt_check_and_reboot_flag() {
    let t = host_app();
    let apt_check = t.state.config.paths.apt_check.clone();
    put(&t, "/usr/lib/update-notifier/apt-check", "#!/bin/sh\n");
    put(&t, "/var/run/reboot-required", "");
    let program = apt_check.to_string_lossy().into_owned();
    t.runner.on_output(&[program.as_str()], Output { code: Some(0), stdout: String::new(), stderr: "14;5".into() });
    let out = host::host(t.state.clone()).await.unwrap();
    assert_eq!((out.pending_updates, out.security_updates), (14, 5));
    assert!(out.reboot_required);
    assert_eq!(t.runner.calls_to(&[program.as_str()]).remove(0).argv, std::slice::from_ref(&program));
    assert!(!t.runner.called(&["apt"]), "apt-check answers first");
}

#[tokio::test]
async fn apt_check_without_output() {
    let t = host_app();
    put(&t, "/usr/lib/update-notifier/apt-check", "");
    let program = t.state.config.paths.apt_check.to_string_lossy().into_owned();
    t.runner.on_output(&[program.as_str()], Output { code: Some(0), stdout: String::new(), stderr: String::new() });
    let out = host::host(t.state.clone()).await.unwrap();
    assert_eq!((out.pending_updates, out.security_updates), (0, 0));
    assert!(!out.reboot_required);
}

#[tokio::test]
async fn apt_check_error_does_not_break_the_host_card() {
    let t = host_app();
    put(&t, "/usr/lib/update-notifier/apt-check", "");
    let program = t.state.config.paths.apt_check.to_string_lossy().into_owned();
    t.runner.on_output(&[program.as_str()], Output { code: Some(255), stdout: String::new(), stderr: "E: Error: BrokenCount > 0".into() });
    let out = host::host(t.state.clone()).await.unwrap();
    assert_eq!(out.load, [0.52, 0.48, 0.40]);
    assert_eq!((out.pending_updates, out.security_updates), (0, 0));
    t.state.cache.clear();
    t.state.cache.set("top", Vec::<TopProcess>::new());
    t.runner.on_output(&[program.as_str()], Output { code: Some(0), stdout: String::new(), stderr: "7;".into() });
    let out = host::host(t.state.clone()).await.unwrap();
    assert_eq!((out.pending_updates, out.security_updates), (7, 0), "an empty count is 0");
}

#[tokio::test]
async fn no_docker_no_journal() {
    let t = app();
    put(&t, "/proc/loadavg", "0.52 0.48 0.40 2/345 12345\n");
    t.runner.on(&["apt", "list"], "");
    let out = serde_json::to_value(host::host(t.state.clone()).await.unwrap()).unwrap();
    assert_eq!((&out["failedSshLogins24h"], &out["dockerDisk"], &out["pendingUpdates"]), (&json!(0), &json!({}), &json!(0)));
    assert_eq!(out["topProcesses"], json!([]));
}

#[tokio::test]
async fn cached_values_are_reused() {
    let t = host_app();
    apt_listing(&t);
    host::host(t.state.clone()).await.unwrap();
    host::host(t.state.clone()).await.unwrap();
    assert_eq!(t.runner.calls_to(&["apt", "list"]).len(), 1);
    assert_eq!(t.runner.calls_to(&["docker"]).len(), 1);
}

#[tokio::test]
async fn host_errors() {
    let t = app();
    assert_eq!(host::host(t.state.clone()).await.unwrap_err().status().as_u16(), 500, "no /proc/loadavg");
    put(&t, "/proc/loadavg", "x y z\n");
    assert_eq!(host::host(t.state.clone()).await.unwrap_err().to_string(), "could not convert string to float: 'x'");
    put(&t, "/proc/loadavg", "1 2 3\n");
    assert_eq!(host::host(t.state.clone()).await.unwrap_err().status().as_u16(), 500, "apt is missing: Python raises too");
    t.runner.on(&["apt", "list"], "");
    t.runner.on(&["docker", "system", "df"], "garbage\n");
    assert_eq!(host::host(t.state.clone()).await.unwrap_err().status().as_u16(), 400, "Python: json.loads raises ValueError");
}

#[tokio::test]
async fn host_route_is_cached_for_every_phone() {
    let t = host_app();
    apt_listing(&t);
    let r = t.get(&t.member, "/host").await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json()["failedSshLogins24h"], json!(3));
    let r = t.get(&t.owner, "/host").await;
    assert_eq!(r.status, 200);
    assert_eq!(t.runner.calls_to(&["journalctl"]).len(), 1, "served from the cache the second time");
    let r = t.request(http::Method::GET, "/host").send().await;
    assert_eq!(r.status, 401);
}

#[tokio::test]
async fn warm_keeps_host_and_networks() {
    let t = host_app();
    apt_listing(&t);
    helm_ops::warm(t.state.clone()).await.unwrap();
    assert!(t.state.cache.contains("host"));
    assert!(t.state.cache.contains("networks"));
    let t = app();
    helm_ops::warm(t.state.clone()).await.unwrap();
    assert!(!t.state.cache.contains("host"), "a failing entry is not cached and does not stop the pass");
    assert!(t.state.cache.contains("networks"));
}

// ------------------------------------------------------------------------------------------------ HostCountersTest

#[test]
fn net_bytes_skips_loopback_and_docker_links() {
    let dev = "Inter-|   Receive                                                |  Transmit\n \
               face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n    \
               lo: 999 1 0 0 0 0 0 0 999 1 0 0 0 0 0 0\n  \
               eth0: 1000 10 0 0 0 0 0 0 2000 20 0 0 0 0 0 0\n  \
               ens4: 1 1 0 0 0 0 0 0 2 1 0 0 0 0 0 0\n\
               docker0: 5 1 0 0 0 0 0 0 5 1 0 0 0 0 0 0\n\
               vethab12: 7 1 0 0 0 0 0 0 7 1 0 0 0 0 0 0\n\
               br-1234: 9 1 0 0 0 0 0 0 9 1 0 0 0 0 0 0\n";
    assert_eq!(host::net_bytes(dev).unwrap(), (1001, 2002));
    assert!(host::net_bytes("a\nb\neth0 1 2\n").is_err());
    assert!(host::net_bytes("a\nb\neth0: 1 2\n").is_err(), "a short line");
}

#[test]
fn disk_forecast() {
    let now = 1_800_000_000.0;
    let gib = (1i64 << 30) as f64;
    let mut s = Samples::default();
    assert_eq!(host::disk_full_in_days(&s, now, 100 << 30), None, "no data");
    for i in 0..26 {
        s.push_disk(DiskPoint { t: (now - (25 - i) as f64 * 3600.0) as i64, used_bytes: (50.0 * gib + i as f64 * gib / 24.0) as i64 });
    }
    let days = host::disk_full_in_days(&s, now, 100 << 30).unwrap();
    assert!((days - 51.0).abs() <= 2.0, "{days}");
    let mut s = Samples::default();
    for i in 0..26 {
        s.push_disk(DiskPoint { t: (now - (25 - i) as f64 * 3600.0) as i64, used_bytes: (50 << 30) - i });
    }
    assert_eq!(host::disk_full_in_days(&s, now, 100 << 30), None, "shrinking: never full");
    let mut s = Samples::default();
    for i in 0..12 {
        s.push_disk(DiskPoint { t: (now - i as f64 * 60.0) as i64, used_bytes: i });
    }
    assert_eq!(host::disk_full_in_days(&s, now, 100), None, "less than a day of history");
    let mut s = Samples::default();
    for i in 0..30 {
        s.push_disk(DiskPoint { t: (now - 10.0 * 86400.0) as i64 + i * 3600, used_bytes: i });
    }
    assert_eq!(host::disk_full_in_days(&s, now, 100), None, "older than 7 days");
}

fn proc_files(t: &TestApp) {
    put(
        t,
        "/proc/meminfo",
        "MemTotal:       2048000 kB\nMemFree:          10000 kB\nMemAvailable:    1024000 kB\nHugePages_Total:       0\n",
    );
    put(t, "/proc/uptime", "12345.67 54321.00\n");
}

#[tokio::test]
async fn stats_shape() {
    let t = app();
    proc_files(&t);
    put(&t, "/proc/sys/kernel/hostname", "vps-1\n");
    let r = t.get(&t.member, "/stats").await;
    assert_eq!(r.status, 200);
    let s = r.json();
    assert_eq!((&s["memTotalBytes"], &s["memUsedBytes"]), (&json!(2048000 * 1024), &json!(1024000 * 1024)));
    assert!(s["diskTotalBytes"].as_i64().unwrap() > 0);
    assert!(s["diskUsedBytes"].as_i64().unwrap() >= 0);
    assert!(s["cpuCount"].as_i64().unwrap() >= 1);
    assert_eq!((&s["uptimeSeconds"], &s["hostname"], &s["cpuPercent"]), (&json!(12345), &json!("vps-1"), &json!(0.0)));
    assert_eq!((&s["memHistory"], &s["diskHistory"], &s["diskFullInDays"]), (&json!([]), &json!([]), &Value::Null));
    assert!(r.text().contains("\"cpuPercent\": 0.0"), "a float like Python");
}

#[tokio::test]
async fn stats_reads_the_cpu_count_and_keeps_168_disk_points() {
    let t = app();
    proc_files(&t);
    put(&t, "/sys/devices/system/cpu/online", "0-3,6\n");
    {
        let ops = t.state.module::<OpsState>();
        let mut s = ops.samples.lock().unwrap();
        for i in 0..200 {
            s.push_disk(DiskPoint { t: i, used_bytes: i });
        }
        s.push_mem(MemPoint { t: 1, used_percent: 12.5 });
    }
    let s = t.get(&t.member, "/stats").await.json();
    assert_eq!(s["cpuCount"], json!(5));
    assert_eq!(s["diskHistory"].as_array().unwrap().len(), 168);
    assert_eq!(s["diskHistory"][0], json!({"t": 32, "usedBytes": 32}));
    assert_eq!(s["memHistory"], json!([{"t": 1, "usedPercent": 12.5}]));
}

#[tokio::test]
async fn stats_errors() {
    let t = app();
    assert_eq!(t.get(&t.member, "/stats").await.status, 500, "no /proc");
    proc_files(&t);
    put(&t, "/proc/uptime", "\n");
    assert_eq!(t.get(&t.member, "/stats").await.status, 500, "Python: IndexError");
    put(&t, "/proc/uptime", "abc 1\n");
    assert_eq!(t.get(&t.member, "/stats").await.status, 400, "Python: ValueError");
    put(&t, "/proc/uptime", "1 1\n");
    put(&t, "/proc/meminfo", "MemTotal 1 kB\n");
    let r = t.get(&t.member, "/stats").await;
    assert_eq!((r.status.as_u16(), r.error()), (400, "not enough values to unpack (expected 2, got 1)".to_owned()));
    put(&t, "/proc/meminfo", "MemTotal: 1 kB\n");
    assert_eq!(t.get(&t.member, "/stats").await.status, 500, "Python: KeyError");
    put(&t, "/proc/meminfo", "MemTotal: x kB\n");
    assert_eq!(t.get(&t.member, "/stats").await.status, 400);
}

// --------------------------------------------------------------------------------------------------------- TopTest

#[tokio::test]
async fn container_processes_are_named_after_their_service() {
    let t = app();
    let cid = "ab".repeat(32);
    let top = "PID USER PR NI VIRT RES SHR S %CPU %MEM TIME+ COMMAND\n\
               PID USER PR NI VIRT RES SHR S %CPU %MEM TIME+ COMMAND\n  \
               101 root 20 0 1 1024 1 S 40.0 1.0 1:00 node server.js\n  \
               102 root 20 0 1 1024 1 S 10.0 1.0 1:00 kworker\n";
    t.runner.on(&["top"], top);
    t.runner.on(&["docker", "ps"], &format!("{cid} shop_web.1.xyz\n"));
    put(&t, "/proc/101/cgroup", &format!("0::/system.slice/docker-{cid}.scope\n"));
    put(&t, "/proc/102/cgroup", "0::/\n");
    put(&t, "/proc/102/cmdline", "");
    let rows = host::top_consumers(&t.state, 1).await.unwrap();
    let got: Vec<(String, f64)> = rows.into_iter().map(|r| (r.name, r.cpu_percent)).collect();
    assert_eq!(
        got,
        [(helm_core::util::task_name("shop_web.1.xyz"), 40.0), ("kworker".to_owned(), 10.0)],
        "a kernel thread with no command line keeps its top name"
    );
    assert!(t.runner.called(&["top", "-b", "-n", "2", "-d", "0.5", "-w", "512"]));
    assert!(t.runner.called(&["docker", "ps", "--no-trunc", "--format", "{{.ID}} {{.Names}}"]));
}

const TOP: &str = "top - 10:00:00 up 1 day
PID USER PR NI VIRT RES SHR S %CPU %MEM TIME+ COMMAND
    1 root 20 0 1 1 1 S 0.0 0.0 0:01 init
PID USER PR NI VIRT RES SHR S %CPU %MEM TIME+ COMMAND
  4242 root 20 0 1 2.5g 1 S 150,0 1.0 1:00 java -jar app.jar
  4242 root 20 0 1 1024 1 S 10.0 1.0 1:00 nginx: worker
  4242 root 20 0 1 7k 1 S 1.0 1.0 1:00 tiny
  4242 root 20 0 1 ??? 1 S 1.0 1.0 1:00 broken
  4242 root 20 0 1 1 1 S x 1.0 1:00 broken2
  4242 root 20 0 1 1 1 S 99.0 1.0 1:00 top -b
  999999 root 20 0 1 1 1 S 5.0 1.0 1:00 gone
  ../1 root 20 0 1 1 1 S 5.0 1.0 1:00 sneaky
short line
";

#[tokio::test]
async fn groups_processes() {
    let t = app();
    t.runner.on(&["top"], TOP);
    put(&t, "/proc/4242/cgroup", "0::/user.slice\n");
    std::fs::write(t.host("/proc/4242/cmdline"), b"/usr/bin/java\0-jar\0/opt/app/app.jar\0").unwrap();
    put(&t, "/cgroup", "x");
    let rows = host::top_consumers(&t.state, 2).await.unwrap();
    let names: Vec<&str> = rows.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(names, ["java app.jar"], "argv0 and the script, by basename");
    assert!(!names.contains(&"top") && !names.contains(&"gone"), "a process that ended between top and /proc is skipped");
    let total: f64 = rows.iter().map(|r| r.cpu_percent).sum();
    assert_eq!((total * 10.0).round() / 10.0, ((150.0 + 10.0 + 1.0) / 2.0 * 10.0_f64).round() / 10.0, "odd values are skipped, not fatal");
    assert_eq!(rows.iter().map(|r| r.mem_bytes).sum::<i64>(), (2.5 * (1u64 << 30) as f64) as i64 + 1024 * 1024 + 7 * 1024);
}

#[tokio::test]
async fn top_keeps_eight_groups_sorted() {
    let t = app();
    let mut out = String::from("PID USER PR NI VIRT RES SHR S %CPU %MEM TIME+ COMMAND\n");
    for i in 1..=10 {
        out.push_str(&format!("  {i} root 20 0 1 {i}m 1 S {}.0 1.0 1:00 p{i}\n", i % 3));
        std::fs::create_dir_all(t.host(&format!("/proc/{i}"))).unwrap();
        put(&t, &format!("/proc/{i}/cgroup",), "0::/\n");
        std::fs::write(t.host(&format!("/proc/{i}/cmdline")), format!("/bin/p{i}\0").as_bytes()).unwrap();
    }
    t.runner.on(&["top"], &out);
    let rows = host::top_consumers(&t.state, 0).await.unwrap();
    assert_eq!(rows.len(), 8);
    let order: Vec<&str> = rows.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(order, ["p8", "p5", "p2", "p10", "p7", "p4", "p1", "p9"], "CPU first, then memory");
}

#[tokio::test]
async fn top_with_empty_output() {
    let t = app();
    assert!(host::top_consumers(&t.state, 1).await.unwrap().is_empty());
    t.runner.on(&["top"], "top - 10:00:00 up 1 day\n");
    assert!(host::top_consumers(&t.state, 1).await.unwrap().is_empty(), "no PID header");
}

// ------------------------------------------------------------------------------------------------------ SamplerTest

fn disk(used_percent: u64) -> DiskStat {
    DiskStat { blocks: 1000, bavail: 1000 * (100 - used_percent) / 100, bfree: 0, frsize: 4096 }
}

#[tokio::test]
async fn full_disk_alerts_even_when_history_cannot_be_saved() {
    let t = app();
    for name in ["mem.json", "disk.json"] {
        std::fs::create_dir_all(t.state.config.paths.state_file(name).join("busy")).unwrap();
    }
    host::sample_history(&t.state, t.state.now(), disk(97), (1000, 500)).await.unwrap();
    let kinds: Vec<Value> = events(&t.state).iter().map(|e| e["kind"].clone()).collect();
    assert_eq!(kinds, [json!("disk_high")]);
    let e = events_of(&t.state, "disk_high").remove(0);
    assert_eq!((&e["title"], &e["titleFr"]), (&json!("Disk 97% full"), &json!("Disque plein à 97\u{202f}%")));
    assert_eq!(e["message"], json!("Clean Docker from Maintenance or grow the disk."));
    host::sample_history(&t.state, t.state.now() + 900.0, disk(97), (1000, 500)).await.unwrap();
    assert_eq!(events(&t.state).len(), 1, "once a day");
}

#[tokio::test]
async fn history_points() {
    let t = app();
    let now = t.state.now();
    for at in [now, now + 900.0, now + 3600.0] {
        host::sample_history(&t.state, at, disk(50), (1000, 250)).await.unwrap();
    }
    let ops = t.state.module::<OpsState>();
    let s = ops.samples.lock().unwrap().clone();
    assert_eq!(s.mem_history.iter().map(|p| p.used_percent).collect::<Vec<_>>(), [25.0, 25.0, 25.0]);
    assert_eq!(s.disk_history.len(), 2, "disk points are hourly");
    assert_eq!(s.disk_history[0], DiskPoint { t: now as i64, used_bytes: 500 * 4096 });
    let saved: Vec<Value> = serde_json::from_slice(&std::fs::read(t.state.config.paths.state_file("mem.json")).unwrap()).unwrap();
    assert_eq!(saved.last().unwrap()["usedPercent"], json!(25.0));
    assert!(events(&t.state).is_empty());
}

#[tokio::test]
async fn histories_are_bounded() {
    let mut s = Samples::default();
    for i in 0..100 {
        s.push_mem(MemPoint { t: i, used_percent: 1.0 });
    }
    for i in 0..800 {
        s.push_disk(DiskPoint { t: i, used_bytes: 1 });
    }
    assert_eq!((s.mem_history.len(), s.disk_history.len()), (96, 720));
    assert_eq!((s.mem_history[0].t, s.disk_history[0].t), (4, 80));
}

#[tokio::test]
async fn empty_filesystem_numbers() {
    let t = app();
    host::sample_history(&t.state, t.state.now(), DiskStat { blocks: 0, bavail: 0, bfree: 0, frsize: 4096 }, (0, 0)).await.unwrap();
    let ops = t.state.module::<OpsState>();
    assert_eq!(ops.samples.lock().unwrap().mem_history[0].used_percent, 0.0);
}

fn write_counters(t: &TestApp, stat: &str, rx: i64, tx: i64) {
    put(t, "/proc/stat", stat);
    put(t, "/proc/net/dev", &format!("Inter-|   Receive\n face |bytes\n  eth0: {rx} 1 0 0 0 0 0 0 {tx} 1 0 0 0 0 0 0\n"));
}

#[tokio::test]
async fn sampler_loop_measures_cpu_and_network() {
    let t = app();
    write_counters(&t, "cpu 100 0 100 700 100 0 0 0 0 0\n", 0, 0);
    let mut memo = host::sampler_start(&t.state).unwrap();
    memo.last_point = t.state.now();
    write_counters(&t, "cpu 200 0 200 750 150 0 0 0 0 0\n", 5000, 10000);
    host::sampler_step(&t.state, &mut memo).await.unwrap();
    let ops = t.state.module::<OpsState>();
    let s = ops.samples.lock().unwrap().clone();
    assert_eq!(s.cpu_percent, ((100.0 * (1.0 - 100.0 / 300.0)) * 10.0_f64).round() / 10.0);
    assert_eq!((s.net_rx, s.net_tx), (1000.0, 2000.0));
    assert!(s.mem_history.is_empty(), "no history point before 15 minutes");
    host::sampler_step(&t.state, &mut memo).await.unwrap();
    assert_eq!(ops.samples.lock().unwrap().cpu_percent, s.cpu_percent, "no CPU time passed: the last value stays");
}

#[tokio::test]
async fn sampler_records_a_point_every_15_minutes() {
    let t = app();
    write_counters(&t, "cpu 1 1 1 1 1\n", 0, 0);
    proc_files(&t);
    let mut memo = host::sampler_start(&t.state).unwrap();
    host::sampler_step(&t.state, &mut memo).await.unwrap();
    host::sampler_step(&t.state, &mut memo).await.unwrap();
    t.clock.advance(900.0);
    host::sampler_step(&t.state, &mut memo).await.unwrap();
    let ops = t.state.module::<OpsState>();
    let s = ops.samples.lock().unwrap().clone();
    assert_eq!(s.mem_history.len(), 2);
    assert_eq!(s.mem_history[0].used_percent, 50.0);
    assert!(t.state.config.paths.state_file("disk.json").exists());
}

#[tokio::test]
async fn sampler_run_stops_with_the_agent_and_fails_without_proc() {
    let t = app();
    assert!(helm_ops::sampler(t.state.clone()).await.is_err(), "no /proc/stat: the supervisor restarts it");
    write_counters(&t, "cpu 1 1 1 1 1\n", 0, 0);
    proc_files(&t);
    t.state.module::<OpsState>().set_sample_period(std::time::Duration::from_millis(10));
    let state = t.state.clone();
    let run = tokio::spawn(helm_ops::sampler(state));
    let ops = t.state.module::<OpsState>();
    assert!(common::wait_for(|| !ops.samples.lock().unwrap().mem_history.is_empty(), 5).await);
    t.state.shutdown.cancel();
    assert!(tokio::time::timeout(std::time::Duration::from_secs(5), run).await.unwrap().unwrap().is_ok());
}

#[tokio::test]
async fn saved_histories_are_loaded_at_start() {
    let t = app();
    let dir = &t.state.config.paths.state;
    std::fs::write(dir.join("mem.json"), r#"[{"t": 1, "usedPercent": 10.5}, {"bad": true}]"#).unwrap();
    std::fs::write(dir.join("disk.json"), r#"[{"t": 2, "usedBytes": 99}]"#).unwrap();
    helm_ops::startup(&t.state).await.unwrap();
    let ops = t.state.module::<OpsState>();
    let s = ops.samples.lock().unwrap().clone();
    assert_eq!(s.mem_history.iter().cloned().collect::<Vec<_>>(), [MemPoint { t: 1, used_percent: 10.5 }]);
    assert_eq!(s.disk_history.iter().cloned().collect::<Vec<_>>(), [DiskPoint { t: 2, used_bytes: 99 }]);
    let t = app();
    std::fs::write(t.state.config.paths.state.join("mem.json"), "garbage").unwrap();
    helm_ops::startup(&t.state).await.unwrap();
}

#[test]
fn jobs_are_registered() {
    let names: Vec<&str> = helm_ops::jobs().iter().map(|j| j.name).collect();
    assert_eq!(names, ["sampler", "config_pass", "outbox_pass", "warm_ops"]);
}

// ---------------------------------------------------------------------------------------------------- NetworksTest

const NETWORK_LS: &[&str] = &[
    r#"{"CreatedAt": "2024-05-01 10:00:00.0 +0000 UTC", "Driver": "bridge", "ID": "b1", "IPv6": "false", "Internal": "false", "Labels": "", "Name": "bridge", "Scope": "local"}"#,
    r#"{"Driver": "host", "ID": "h1", "Name": "host", "Scope": "local"}"#,
    r#"{"Driver": "null", "ID": "n1", "Name": "none", "Scope": "local"}"#,
    r#"{"Driver": "overlay", "ID": "o1", "Name": "dokploy-network", "Scope": "swarm"}"#,
    r#"{"Driver": "overlay", "ID": "o2", "Name": "ingress", "Scope": "swarm"}"#,
    r#"{"Driver": "bridge", "ID": "b2", "Name": "docker_gwbridge", "Scope": "local"}"#,
    r#"{"Driver": "overlay", "ID": "o3", "Name": "v6only", "Scope": "swarm"}"#,
    r#"{"Driver": "bridge", "ID": "b3", "Name": "tiny", "Scope": "local"}"#,
];

fn network_inspect() -> Value {
    let mut dokploy = serde_json::Map::new();
    for i in 2..202 {
        dokploy.insert(format!("c{i}"), json!({"Name": format!("app{i}"), "IPv4Address": format!("10.0.1.{i}/24"), "IPv6Address": ""}));
    }
    dokploy.insert("lb-dokploy-network".into(), json!({"Name": "dokploy-network-endpoint", "IPv4Address": "", "IPv6Address": ""}));
    let mut services = serde_json::Map::new();
    for i in 0..20 {
        services
            .insert(format!("svc{i}"), json!({"VIP": format!("10.0.1.{}/24", 210 + i), "Ports": [], "LocalLBIndex": 300 + i, "Tasks": []}));
    }
    services.insert(
        "web".into(),
        json!({"VIP": "10.0.1.230", "Tasks": [{"Name": "web.1.x", "EndpointID": "e1", "EndpointIP": "10.0.1.5"}, {"Name": "web.2.y", "EndpointIP": null}]}),
    );
    let tiny: serde_json::Map<String, Value> =
        (1..7).map(|i| (format!("t{i}"), json!({"IPv4Address": format!("192.168.50.{i}/29")}))).collect();
    json!([
        {"Name": "bridge", "Id": "b1", "Scope": "local", "Driver": "bridge", "IPAM": {"Driver": "default", "Config": [{"Subnet": "172.17.0.0/16", "Gateway": "172.17.0.1"}]},
         "Containers": {"x": {"Name": "legacy", "IPv4Address": "172.17.0.2/16"}}},
        {"Name": "dokploy-network", "Id": "o1", "Scope": "swarm", "Driver": "overlay",
         "IPAM": {"Driver": "default", "Config": [{"Subnet": "fd00:dead::/64"}, {"Subnet": "10.0.1.0/24", "Gateway": "10.0.1.1"}]},
         "Containers": dokploy, "Services": services},
        {"Name": "ingress", "Id": "o2", "Scope": "swarm", "Driver": "overlay", "IPAM": {"Config": [{"Subnet": "10.0.0.0/24", "Gateway": "10.0.0.1"}]},
         "Containers": {"ingress-sbox": {"Name": "ingress-endpoint", "IPv4Address": "10.0.0.2/24"}},
         "Services": {"": {"VIP": null, "Tasks": [{"Name": "ingress-endpoint", "EndpointIP": "10.0.0.2"}]}}},
        {"Name": "docker_gwbridge", "Id": "b2", "Driver": "bridge", "IPAM": {"Driver": "default", "Config": null}, "Containers": null},
        {"Name": "v6only", "Id": "o3", "Driver": "overlay", "IPAM": {"Config": [{"Subnet": "fd01::/64"}]}},
        {"Name": "tiny", "Id": "b3", "Scope": "local", "Driver": "bridge", "IPAM": {"Config": [{"Subnet": "192.168.50.0/29"}]},
         "Containers": tiny},
    ])
}

fn networks_app() -> TestApp {
    let t = app();
    t.runner.on(&["docker", "network", "ls"], &format!("{}\n", NETWORK_LS.join("\n")));
    t.runner.on(&["docker", "network", "inspect"], &network_inspect().to_string());
    t
}

#[tokio::test]
async fn usage_and_alert() {
    let t = networks_app();
    let out = networks::networks(t.state.clone()).await.unwrap();
    assert_eq!(t.runner.calls()[1].argv, ["docker", "network", "inspect", "-v", "b1", "o1", "o2", "b2", "o3", "b3"]);
    assert_eq!(out.iter().map(|n| n.name.as_str()).collect::<Vec<_>>(), ["tiny", "dokploy-network", "ingress", "bridge"]);
    let row = |name: &str| serde_json::to_value(out.iter().find(|n| n.name == name).unwrap()).unwrap();
    assert_eq!(
        row("dokploy-network"),
        json!({"name": "dokploy-network", "driver": "overlay", "scope": "swarm", "subnet": "10.0.1.0/24", "capacity": 254, "used": 221, "percentUsed": 87.0})
    );
    assert_eq!((&row("ingress")["used"], &row("bridge")["used"], &row("bridge")["capacity"]), (&json!(1), &json!(1), &json!(65534)));
    assert_eq!((&row("tiny")["percentUsed"], &row("tiny")["capacity"]), (&json!(100.0), &json!(6)));
    let kinds: Vec<Value> = events(&t.state).iter().map(|e| e["kind"].clone()).collect();
    assert_eq!(kinds, [json!("network_exhausting")], "bridges never alert");
    let note = events(&t.state).remove(0);
    assert_eq!((&note["title"], &note["network"]), (&json!("Network dokploy-network is 87% full"), &json!("dokploy-network")));
    assert!(note["message"].as_str().unwrap().contains("221 of 254"));
    assert_eq!(note["titleFr"], json!("Le réseau dokploy-network est plein à 87\u{202f}%"));
    networks::networks(t.state.clone()).await.unwrap();
    assert_eq!(events(&t.state).len(), 1, "once a day");
}

#[tokio::test]
async fn no_docker_networks() {
    let t = app();
    let ls: Vec<String> = ["host", "null"].iter().map(|d| json!({"Driver": d, "ID": d, "Name": d}).to_string()).collect();
    t.runner.on(&["docker", "network", "ls"], &ls.join("\n"));
    assert!(networks::networks(t.state.clone()).await.unwrap().is_empty());
    assert_eq!(t.runner.calls().len(), 1, "nothing to inspect");
    t.runner.on(&["docker", "network", "ls"], "");
    assert!(networks::networks(t.state.clone()).await.unwrap().is_empty());
}

#[tokio::test]
async fn inspect_failed() {
    let t = networks_app();
    t.runner.on(&["docker", "network", "inspect"], "");
    assert!(networks::networks(t.state.clone()).await.unwrap().is_empty());
}

#[tokio::test]
async fn odd_network_answers() {
    let t = app();
    t.runner.on(&["docker", "network", "ls"], "not json\n");
    assert!(networks::networks(t.state.clone()).await.is_err());
    t.runner.on(&["docker", "network", "ls"], &json!({"Driver": "bridge", "ID": "b1"}).to_string());
    t.runner.on(
        &["docker", "network", "inspect"],
        &json!([{"Name": "x", "Driver": "bridge", "IPAM": {"Config": [{"Subnet": "nope"}]}}]).to_string(),
    );
    let e = networks::networks(t.state.clone()).await.unwrap_err();
    assert_eq!(e.to_string(), "'nope' does not appear to be an IPv4 or IPv6 network");
    t.runner.on(
        &["docker", "network", "inspect"],
        &json!([{"Name": "x", "Driver": "bridge", "IPAM": {"Config": [{"Subnet": "10.1.2.3/24"}]}}]).to_string(),
    );
    let out = networks::networks(t.state.clone()).await.unwrap();
    assert_eq!((out[0].subnet.as_str(), out[0].scope.as_str(), out[0].used), ("10.1.2.0/24", "", 0), "strict=False");
    let _ = ok("");
}
