//! The routes through the real router with signed requests: `test_agent.py::VulnTest` and the maint parts of
//! `test_routes.py` (`ExtraGetTest`, `ExtraWriteTest`).

use super::*;
use crate::seams::MaintState;
use helm_core::error::OWNER_ONLY;
use pretty_assertions::assert_eq;

const BUSY: f64 = QUIET + 7.0 * 3600.0;

fn web_box(id: &str, healthy: bool) -> Value {
    json!({"Id": id, "Name": "/web-app.1.x", "Image": "sha256:aaa", "Config": {"Image": "web:1", "Labels": {"com.docker.swarm.service.name": "web-app"}},
           "Mounts": [], "State": {"Running": healthy, "Restarting": !healthy}})
}

fn db_box() -> Value {
    json!({"Id": "c2", "Name": "/db-stack-postgres-1", "Image": "sha256:bbb", "Config": {"Image": "postgres:16", "Labels": {"com.docker.compose.project": "db-stack"}},
           "Mounts": [{"Type": "volume"}], "State": {"Running": true, "Restarting": false}})
}

/// Python `VulnTest`: a fake Dokploy, docker, apt, needrestart, unattended-upgrades and Trivy.
struct World {
    c: Ctx,
    boxes: Arc<Mutex<Vec<Value>>>,
    deployments: Arc<Mutex<Vec<Value>>>,
    healthy_after: Arc<Mutex<bool>>,
    apt_calls: Arc<Mutex<Vec<Vec<String>>>>,
    trivy_calls: Arc<Mutex<Vec<Cmd>>>,
}

impl World {
    fn new() -> Self {
        Self::with_config(|_| {})
    }

    fn with_config(tweak: impl FnOnce(&mut helm_core::config::Config)) -> Self {
        let c = Ctx::with_config(tweak);
        c.real_autofix();
        let boxes = Arc::new(Mutex::new(vec![web_box("c1", true), db_box()]));
        let b = boxes.clone();
        c.containers(move || b.lock().unwrap().clone());
        c.program("needrestart", |_, _| ok("NEEDRESTART-VER: 3.6\nNEEDRESTART-KSTA: 3\nNEEDRESTART-UCSTA: 1\n"));
        c.runner().install("unattended-upgrade");
        c.program("apt-config", |_, _| ok("APT::Periodic::Unattended-Upgrade \"1\";\n"));
        c.program("apt", |_, _| ok(""));
        c.program("apt-mark", |_, _| ok(""));
        let apt_calls: Arc<Mutex<Vec<Vec<String>>>> = Arc::default();
        let a = apt_calls.clone();
        c.program("apt-get", move |args, _| {
            a.lock().unwrap().push(args.to_vec());
            ok("1 upgraded, 0 newly installed\n")
        });
        let trivy_calls: Arc<Mutex<Vec<Cmd>>> = Arc::default();
        let t = trivy_calls.clone();
        c.runner().install("trivy");
        c.runner().on_fn(&["trivy"], move |cmd| {
            t.lock().unwrap().push(cmd.clone());
            let a = &cmd.argv[1..];
            if a == ["--version"] {
                return ok("Version: 0.0.0-test\n");
            }
            if a.contains(&"--download-db-only".to_owned()) {
                return ok("");
            }
            let name = if a[0] == "rootfs" { "host" } else { a.last().unwrap().as_str() };
            let found = match name {
                "host" => vec![vuln("CVE-H", "openssl", "HIGH", json!("2.0"))],
                "web:1" => vec![crit("CVE-W", "libfoo"), vuln("CVE-X", "libbar", "HIGH", json!(""))],
                "postgres:16" => vec![crit("CVE-P", "libpq")],
                _ => return exit(1, "", "unknown image\n"),
            };
            ok(&json!({"Results": [{"Target": name, "Vulnerabilities": found}]}).to_string())
        });
        c.platform.route(
            "dokploy",
            "GET",
            "project.all",
            200,
            json!([{"name": "p", "environments": [{"applications": [{"applicationId": "app1", "appName": "web-app", "name": "web"}],
                                                   "compose": [{"composeId": "cmp1", "appName": "db-stack", "name": "db"}]}]}]),
        );
        for field in ["applications", "services", "databases"] {
            c.platform.route("coolify", "GET", field, 200, json!([]));
        }
        c.platform.route("dokploy", "GET", "deployment.allCentralized", 200, json!([]));
        let deployments = Arc::new(Mutex::new(vec![
            json!({"deploymentId": "d0", "status": "done", "createdAt": "2026-01-01T00:00:00.000Z", "rollbackId": "rb0"}),
        ]));
        let d = deployments.clone();
        c.platform.route_fn("dokploy", "GET", "deployment.all", move |_, _| (200, Value::Array(d.lock().unwrap().clone())));
        let healthy_after = Arc::new(Mutex::new(true));
        let (d, b, h, state) = (deployments.clone(), boxes.clone(), healthy_after.clone(), c.s().clone());
        c.platform.route_fn("dokploy", "POST", "application.redeploy", move |_, _| {
            d.lock().unwrap().push(json!({"deploymentId": "d1", "status": "done", "createdAt": iso(state.now())}));
            *b.lock().unwrap() = vec![web_box("c1-redeployed", *h.lock().unwrap()), db_box()];
            (200, json!({}))
        });
        let b = boxes.clone();
        c.platform.route_fn("dokploy", "POST", "rollback.rollback", move |_, _| {
            *b.lock().unwrap() = vec![web_box("c1-rolled-back", true), db_box()];
            (200, json!({}))
        });
        Self { c, boxes, deployments, healthy_after, apt_calls, trivy_calls }
    }

    fn posts(&self) -> Vec<String> {
        self.c.platform.paths(Some("dokploy"), Some("POST"))
    }

    fn enable_body(kind: &str, id: &str) -> Value {
        json!({"platform": "dokploy", "kind": kind, "id": id, "enabled": true})
    }

    async fn idle(&self) {
        for _ in 0..400 {
            if self.c.s().module::<MaintState>().audit_lock.try_lock().is_ok()
                && !self.c.s().module::<MaintState>().updates_running.load(Ordering::SeqCst)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// Python `apt_then_rescan`: the call, then the host-only rescan it starts, then the apt-get command without
    /// `-y` / `-o <option>`.
    async fn apt_then_rescan(&self, path: &str) -> (StatusCode, Value, Vec<String>) {
        self.apt_calls.lock().unwrap().clear();
        let r = self.c.t.post(&self.c.t.owner, path, &json!({})).await;
        for _ in 0..400 {
            if self.c.load_json("audit.json").get("trigger").is_some_and(|t| t == "host_patch")
                && self.c.s().module::<MaintState>().audit_lock.try_lock().is_ok()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let targets: Vec<Value> =
            self.c.load_json("audit.json")["targets"].as_array().unwrap().iter().map(|t| t["target"].clone()).collect();
        assert_eq!(targets, [json!("host")]);
        let args = self.apt_calls.lock().unwrap().last().unwrap().clone();
        let command: Vec<String> = args
            .iter()
            .enumerate()
            .filter(|(i, x)| *x != "-y" && *x != "-o" && (*i == 0 || args[i - 1] != "-o"))
            .map(|(_, x)| x.clone())
            .collect();
        (r.status, r.json(), command)
    }
}

// --- VulnTest -----------------------------------------------------------------------------------------------------------

#[tokio::test]
async fn patch_status_in_updates() {
    let w = World::new();
    w.c.write(
        &w.c.s().config.paths.uu_log,
        "2026-11-25 06:10:00,100 INFO Starting unattended upgrades script\n2026-11-25 06:10:05,000 INFO Packages that will be upgraded: libssl3 openssl\n\
2026-11-25 06:10:30,000 INFO All upgrades installed\n",
    );
    let r = w.c.t.get(&w.c.t.member, "/updates").await;
    assert_eq!(r.status, StatusCode::OK);
    let u = r.json();
    assert_eq!(
        (u["unattended"]["enabled"].clone(), u["unattended"]["upgraded"].clone(), u["unattended"]["ok"].clone()),
        (json!(true), json!(["libssl3", "openssl"]), json!(true))
    );
    assert_eq!((u["kernelPending"].clone(), u["microcodePending"].clone()), (json!(true), json!(false)));
    assert_eq!((u["rebootRequired"].clone(), u["quietSlot"].clone(), u["pending"].clone()), (json!(false), json!("04:30"), json!([])));
}

#[tokio::test]
async fn scan_endpoints_and_guards() {
    let bare = Ctx::new();
    assert_eq!(bare.t.get(&bare.t.owner, "/vulns").await.json()["installed"], json!(false));
    let r = bare.t.post(&bare.t.owner, "/vulns/run", &json!({})).await;
    assert_eq!((r.status, r.json()), (StatusCode::BAD_REQUEST, json!({"error": "Trivy is not installed on the server"})));

    let w = World::with_config(|cfg| cfg.no_autofix = true);
    assert_eq!(w.c.t.post(&w.c.t.member, "/vulns/run", &json!({})).await.status, StatusCode::FORBIDDEN);
    let r = w.c.t.post(&w.c.t.owner, "/vulns/run", &json!({})).await;
    assert_eq!((r.status, r.json()), (StatusCode::ACCEPTED, json!({"started": true})));
    assert_eq!(w.c.t.post(&w.c.t.owner, "/vulns/run", &json!({})).await.status, StatusCode::BAD_REQUEST);
    w.idle().await;
    let r = w.c.t.get(&w.c.t.member, "/vulns").await;
    assert_eq!(r.status, StatusCode::OK);
    let report = r.json();
    assert_eq!(
        (report["counts"].clone(), report["fixable"].clone()),
        (json!({"critical": 2, "high": 2}), json!({"critical": 2, "high": 1}))
    );
    assert_eq!(
        (report["installed"].clone(), report["running"].clone(), report["autofixOff"].clone()),
        (json!(true), json!(false), json!(true))
    );
    let find = |t: &str| report["targets"].as_array().unwrap().iter().find(|x| x["target"] == t).unwrap().clone();
    let (web, db) = (find("web:1"), find("postgres:16"));
    assert_eq!(
        (web["service"]["id"].clone(), web["database"].clone(), web["stateful"].clone()),
        (json!("app1"), json!(false), json!(false))
    );
    assert_eq!(
        (db["service"]["kind"].clone(), db["database"].clone(), db["stateful"].clone()),
        (json!("compose"), json!(true), json!(true))
    );
    assert!(w.c.kinds().contains(&"vuln_critical".to_owned()));
    let calls = w.trivy_calls.lock().unwrap().clone();
    assert!(calls.iter().any(|c| c.argv.windows(2).any(|p| p == ["--pkg-types", "os"])));
    assert!(calls.iter().all(|c| c.clear_env && !c.env.iter().any(|(k, _)| k.starts_with("HELM_"))));
    assert_eq!(w.c.audit_rows("vuln_scan_start").len(), 1);
    let r = w.c.t.put(&w.c.t.owner, "/vulns/autofix", &World::enable_body("compose", "cmp1")).await;
    assert_eq!((r.status, r.json()), (StatusCode::BAD_REQUEST, json!({"error": "Databases are never fixed automatically"})));
    assert_eq!(w.c.t.put(&w.c.t.owner, "/vulns/autofix", &World::enable_body("application", "nope")).await.status, StatusCode::BAD_REQUEST);
    assert_eq!(w.c.t.put(&w.c.t.member, "/vulns/autofix", &World::enable_body("application", "app1")).await.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn updates_install_upgrades_everything_then_rescans_host() {
    let w = World::new();
    w.c.deploying(true);
    let r = w.c.t.post(&w.c.t.owner, "/updates/install", &json!({})).await;
    assert_eq!(
        (r.status, r.json()),
        (StatusCode::BAD_REQUEST, json!({"error": "A deployment or update is running, try again after it finishes"}))
    );
    w.c.deploying(false);
    assert_eq!(w.c.t.post(&w.c.t.member, "/updates/install", &json!({})).await.status, StatusCode::FORBIDDEN);
    let (status, out, command) = w.apt_then_rescan("/updates/install").await;
    assert_eq!(
        (status, out, command),
        (StatusCode::ACCEPTED, json!({"started": true}), vec!["--with-new-pkgs".to_owned(), "upgrade".to_owned()])
    );
    assert!(w.c.kinds().contains(&"updates_done".to_owned()));
    assert_eq!(w.c.audit_rows("updates_install").len(), 1);
}

#[tokio::test]
async fn fix_host_upgrades_only_fixable_packages() {
    let w = World::new();
    let r = w.c.t.post(&w.c.t.owner, "/vulns/fix-host", &json!({})).await;
    assert_eq!((r.status, r.json()), (StatusCode::BAD_REQUEST, json!({"error": "Nothing to fix"})));
    let findings: Vec<Value> = [("openssl", true), ("libssl3", true), ("openssl", true), ("bash", false), ("-oAPT::Foo=1", true)]
        .iter()
        .enumerate()
        .map(|(i, (p, f))| json!({"id": format!("CVE-{i}"), "package": p, "severity": "high", "fixable": f}))
        .collect();
    w.c.save_json("audit.json", &json!({"targets": [{"kind": "host", "target": "host", "findings": findings}]}));
    assert_eq!(w.c.t.post(&w.c.t.member, "/vulns/fix-host", &json!({})).await.status, StatusCode::FORBIDDEN);
    w.c.deploying(true);
    assert_eq!(w.c.t.post(&w.c.t.owner, "/vulns/fix-host", &json!({})).await.status, StatusCode::BAD_REQUEST);
    w.c.deploying(false);
    let (status, out, command) = w.apt_then_rescan("/vulns/fix-host").await;
    assert_eq!(
        (status, out["packages"].clone(), command),
        (
            StatusCode::ACCEPTED,
            json!(["libssl3", "openssl"]),
            ["install", "--only-upgrade", "libssl3", "openssl"].iter().map(|s| (*s).to_owned()).collect::<Vec<_>>()
        )
    );
    assert!(out["messageFr"].as_str().unwrap().contains("vérifie après coup"));
    assert_eq!(out["started"], json!(true));
    assert_eq!(w.c.audit_rows("vuln_fix_host").pop().unwrap().2, "libssl3 openssl");
}

#[tokio::test]
async fn redeploy_owner_of_image() {
    let w = World::new();
    let target = |r: &str| json!({"target": r});
    assert_eq!(w.c.t.post(&w.c.t.member, "/vulns/redeploy", &target("web:1")).await.status, StatusCode::FORBIDDEN);
    let r = w.c.t.post(&w.c.t.owner, "/vulns/redeploy", &json!({})).await;
    assert_eq!((r.status, r.json()), (StatusCode::BAD_REQUEST, json!({"error": "Send the image target to redeploy"})));
    let r = w.c.t.post(&w.c.t.owner, "/vulns/redeploy", &target("orphan:1")).await;
    assert_eq!((r.status, r.json()), (StatusCode::BAD_REQUEST, json!({"error": "No owning service found, cannot redeploy"})));
    w.c.deploying(true);
    assert_eq!(w.c.t.post(&w.c.t.owner, "/vulns/redeploy", &target("web:1")).await.status, StatusCode::BAD_REQUEST);
    w.c.deploying(false);
    assert!(w.posts().is_empty());
    let r = w.c.t.post(&w.c.t.owner, "/vulns/redeploy", &target("web:1")).await;
    let out = r.json();
    assert_eq!((r.status, out["requested"].clone(), out["service"]["id"].clone()), (StatusCode::ACCEPTED, json!(true), json!("app1")));
    assert!(out["messageFr"].as_str().unwrap().contains("vérifie après coup"));
    assert_eq!(w.posts(), ["application.redeploy"]);
    assert_eq!(w.c.audit_rows("vuln_redeploy").pop().unwrap().2, "dokploy:application:app1 web:1");
}

#[tokio::test]
async fn autofix_tiers() {
    let w = World::new();
    vulns_run(&w, BUSY).await;
    let r = w.c.t.put(&w.c.t.owner, "/vulns/autofix", &World::enable_body("application", "app1")).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.json()["key"], "dokploy:application:app1");
    let entry = json!({"platform": "dokploy", "kind": "compose", "id": "cmp1", "name": "db", "enabled": true, "allowStateful": true});
    crate::store::autofix_save(w.c.s(), "dokploy:compose:cmp1", entry.as_object().unwrap().clone()).await.unwrap();
    vulns_run(&w, BUSY).await;
    assert!(w.posts().is_empty());
    vulns_run(&w, QUIET).await;
    assert_eq!(w.posts(), ["application.redeploy"]);
    let settings = w.c.load_json("autofix.json");
    assert_eq!(settings["dokploy:application:app1"]["last"]["result"], "done");
    assert_eq!(settings["dokploy:compose:cmp1"]["last"]["result"], "skipped:database");
    assert!(w.c.kinds().contains(&"autofix_done".to_owned()));
    vulns_run(&w, QUIET + 600.0).await;
    assert_eq!(w.posts(), ["application.redeploy"], "at most once a day");
    assert!(w.c.audit_rows("autofix_redeploy").iter().any(|r| r.2.starts_with("dokploy:application:app1 CVE-W")));
    let view = w.c.t.get(&w.c.t.member, "/vulns").await.json();
    let keys: Vec<Value> = view["autofix"].as_array().unwrap().iter().map(|e| e["key"].clone()).collect();
    assert_eq!(keys, [json!("dokploy:application:app1"), json!("dokploy:compose:cmp1")]);
    let _ = (&w.boxes, &w.deployments);
}

#[tokio::test]
async fn autofix_kill_switch_end_to_end() {
    let w = World::with_config(|cfg| cfg.no_autofix = true);
    vulns_run(&w, BUSY).await;
    assert_eq!(w.c.t.put(&w.c.t.owner, "/vulns/autofix", &World::enable_body("application", "app1")).await.status, StatusCode::OK);
    vulns_run(&w, QUIET).await;
    assert!(w.posts().is_empty());
}

#[tokio::test]
async fn autofix_failed_health_rolls_back() {
    let w = World::new();
    *w.healthy_after.lock().unwrap() = false;
    vulns_run(&w, BUSY).await;
    assert_eq!(w.c.t.put(&w.c.t.owner, "/vulns/autofix", &World::enable_body("application", "app1")).await.status, StatusCode::OK);
    vulns_run(&w, QUIET).await;
    assert_eq!(w.posts(), ["application.redeploy", "rollback.rollback"]);
    assert_eq!(w.c.load_json("autofix.json")["dokploy:application:app1"]["last"]["result"], "failed:unhealthy:rolled_back");
    assert!(w.c.event("autofix_failed")["message"].as_str().unwrap().contains("Rolled back"));
}

/// Python `agent.audit_run("test", now=...)`.
async fn vulns_run(w: &World, now: f64) {
    crate::vulns::audit_run(w.c.s(), "test", Some(now), false).await.unwrap().unwrap();
}

// --- ExtraGetTest -------------------------------------------------------------------------------------------------------

#[tokio::test]
async fn updates_is_cached_and_open_to_members() {
    let c = Ctx::new();
    c.program("apt", |_, _| ok("Listing...\ncurl/bookworm 2 amd64 [upgradable from: 1]\n"));
    let a = c.t.get(&c.t.member, "/updates").await;
    let b = c.t.get(&c.t.owner, "/updates").await;
    assert_eq!((a.status, b.status), (StatusCode::OK, StatusCode::OK));
    assert_eq!(a.json(), b.json());
    assert_eq!(c.runner().calls_to(&["apt", "list"]).len(), 1, "updates_center is cached");
    let keys: Vec<String> = a.json().as_object().unwrap().keys().cloned().collect();
    assert_eq!(
        keys[..8],
        ["pending", "held", "rebootReason", "rebootReasonFr", "runningKernel", "unattended", "kernelPending", "microcodePending"]
    );
    assert_eq!(keys[8], "autoReboot");
    assert_eq!(c.t.request(http::Method::GET, "/updates").send().await.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn updates_fails_cleanly_without_apt() {
    let c = Ctx::new();
    let r = c.t.get(&c.t.owner, "/updates").await;
    assert_eq!(r.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(r.error(), helm_core::error::INTERNAL_MESSAGE);
}

#[tokio::test]
async fn vulns_view() {
    let c = Ctx::new();
    c.save_json("audit.json", &json!({"targets": []}));
    c.save_json("autofix.json", &json!({"dokploy:application:a1": {"enabled": true}, "broken": "junk"}));
    let r = c.t.get(&c.t.member, "/vulns").await;
    assert_eq!(r.status, StatusCode::OK);
    let body = r.json();
    assert_eq!(body["autofix"], json!([{"key": "dokploy:application:a1", "enabled": true}, {"key": "broken"}]));
    assert_eq!(
        (body["targets"].clone(), body["running"].clone(), body["installed"].clone(), body["autofixOff"].clone()),
        (json!([]), json!(false), json!(false), json!(false))
    );
    // A report that is not an object reads as empty instead of failing the page.
    c.write(&c.s().config.paths.state_file("audit.json"), "[1]");
    let body = c.t.get(&c.t.member, "/vulns").await.json();
    assert_eq!(body["installed"], json!(false));
    assert!(body.get("targets").is_none());
}

// --- ExtraWriteTest -----------------------------------------------------------------------------------------------------

const OWNER_WRITES: [(&str, &str); 7] = [
    ("POST", "/vulns/run"),
    ("POST", "/vulns/redeploy"),
    ("POST", "/vulns/fix-host"),
    ("POST", "/updates/install"),
    ("POST", "/reboot/schedule"),
    ("POST", "/reboot/cancel"),
    ("PUT", "/updates/settings"),
];

#[tokio::test]
async fn every_write_is_owner_only() {
    let c = Ctx::new();
    c.use_systemd();
    let bodies =
        [json!({}), json!({"target": "img:1"}), json!({}), json!({}), json!({"at": "now"}), json!({}), json!({"autoReboot": true})];
    for ((method, path), body) in OWNER_WRITES.iter().zip(bodies) {
        let r = c.t.request(method.parse().unwrap(), path).signed(&c.t.member).json(&body).send().await;
        assert_eq!((r.status, r.json()), (StatusCode::FORBIDDEN, json!({"error": OWNER_ONLY})), "{path}");
    }
    let r = c.t.put(&c.t.member, "/vulns/autofix", &json!({})).await;
    assert_eq!((r.status, r.json()), (StatusCode::FORBIDDEN, json!({"error": OWNER_ONLY})));
    assert!(c.t.audit_rows().is_empty());
    assert!(c.systemd.calls(&[]).is_empty());
    assert!(!c.s().config.paths.state_file("reboot.json").exists());
    // A body that is not JSON is refused before the role check, as in Python.
    let r = c.t.request(http::Method::POST, "/updates/install").signed(&c.t.member).body(b"{bad".to_vec()).send().await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    // Valid JSON that is not an object counts as {}.
    let r = c.t.request(http::Method::PUT, "/updates/settings").signed(&c.t.owner).body(b"[1, 2]".to_vec()).send().await;
    assert_eq!((r.status, r.json()), (StatusCode::BAD_REQUEST, json!({"error": "Send autoReboot as true or false"})));
}

#[tokio::test]
async fn vulns_run_route() {
    let c = Ctx::new();
    c.program("trivy", |_, _| ok("{}"));
    let r = c.t.post(&c.t.owner, "/vulns/run", &json!({})).await;
    assert_eq!((r.status, r.json()), (StatusCode::ACCEPTED, json!({"started": true})));
    assert_eq!(
        c.audit_rows("vuln_scan_start"),
        [("owner".to_owned(), "vuln_scan_start".to_owned(), String::new(), "127.0.0.1".to_owned())]
    );
    let r = c.t.request(http::Method::POST, "/vulns/run").signed(&c.t.owner).french().json(&json!({})).send().await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn vulns_redeploy_route() {
    let c = Ctx::new();
    c.owners(&[("web-app", app())], &[]);
    c.boxes(vec![spec("n1").image("nginx:1.25").build()]);
    c.platform.route("dokploy", "POST", "application.redeploy", 200, json!({}));
    let r = c.t.post(&c.t.owner, "/vulns/redeploy", &json!({"target": "nginx:1.25"})).await;
    let body = r.json();
    assert_eq!((r.status, body["requested"].clone(), body["service"]["id"].clone()), (StatusCode::ACCEPTED, json!(true), json!("app1")));
    assert_eq!(body["service"], json!({"platform": "dokploy", "kind": "application", "id": "app1", "name": "web"}));
    let details: Vec<String> = c.audit_rows("vuln_redeploy").into_iter().map(|r| r.2).collect();
    assert_eq!(details, ["dokploy:application:app1 nginx:1.25"]);
}

#[tokio::test]
async fn vulns_redeploy_bad_targets() {
    let c = Ctx::new();
    for body in [json!({}), json!({"target": 5}), json!({"target": ""}), json!({"target": "x".repeat(301)}), json!({"target": ["a"]})] {
        let r = c.t.post(&c.t.owner, "/vulns/redeploy", &body).await;
        assert_eq!((r.status, r.json()), (StatusCode::BAD_REQUEST, json!({"error": "Send the image target to redeploy"})), "{body}");
    }
    assert!(c.t.audit_rows().is_empty());
}

#[tokio::test]
async fn vulns_fix_host_route() {
    let c = Ctx::new();
    c.program("apt", |_, _| ok(""));
    c.program("apt-get", |_, _| ok(""));
    c.save_json(
        "audit.json",
        &json!({"targets": [{"kind": "host", "findings": [{"package": "openssl", "fixable": true}, {"package": "libc6", "fixable": true}]}]}),
    );
    let r = c.t.post(&c.t.owner, "/vulns/fix-host", &json!({})).await;
    assert_eq!((r.status, r.json()["packages"].clone()), (StatusCode::ACCEPTED, json!(["libc6", "openssl"])));
    let details: Vec<String> = c.audit_rows("vuln_fix_host").into_iter().map(|r| r.2).collect();
    assert_eq!(details, ["libc6 openssl"]);
}

#[tokio::test]
async fn vulns_fix_host_with_nothing_to_fix() {
    let c = Ctx::new();
    c.save_json("audit.json", &json!({}));
    let r = c.t.request(http::Method::POST, "/vulns/fix-host").signed(&c.t.owner).french().json(&json!({})).send().await;
    assert_eq!((r.status, r.json()), (StatusCode::BAD_REQUEST, json!({"error": "Rien à corriger"})));
}

#[tokio::test]
async fn updates_install_route() {
    let c = Ctx::new();
    c.program("apt", |_, _| ok(""));
    c.program("apt-get", |_, _| ok(""));
    let r = c.t.post(&c.t.owner, "/updates/install", &json!({})).await;
    assert_eq!((r.status, r.json()), (StatusCode::ACCEPTED, json!({"started": true})));
    assert_eq!(c.audit_rows("updates_install").len(), 1);
    for _ in 0..400 {
        if !c.s().module::<MaintState>().updates_running.load(Ordering::SeqCst) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // A job still running (Python mocked updates_install to raise).
    c.s().module::<MaintState>().updates_running.store(true, Ordering::SeqCst);
    let r = c.t.request(http::Method::POST, "/updates/install").signed(&c.t.owner).french().json(&json!({})).send().await;
    assert_eq!((r.status, r.json()), (StatusCode::BAD_REQUEST, json!({"error": "Les mises à jour sont déjà en cours"})));
    assert_eq!(c.audit_rows("updates_install").len(), 1, "a refusal is not audited");
}

#[tokio::test]
async fn reboot_schedule_and_cancel_routes() {
    let c = Ctx::new();
    c.use_systemd();
    let r = c.t.post(&c.t.owner, "/reboot/schedule", &json!({"at": "quiet"})).await;
    assert_eq!(r.status, StatusCode::OK);
    let at = r.json()["scheduledReboot"].as_i64().unwrap();
    assert_eq!(crate::util::gm(at as f64, "%H:%M"), "04:30");
    let r = c.t.post(&c.t.owner, "/reboot/cancel", &json!({"confirm": "postpone"})).await;
    assert_eq!((r.status, r.json()), (StatusCode::OK, json!({"scheduledReboot": null})));
    let r = c.t.post(&c.t.owner, "/reboot/cancel", &json!({})).await;
    assert_eq!((r.status, r.json()), (StatusCode::BAD_REQUEST, json!({"error": "No reboot is scheduled"})));
    let at2 = c.t.post(&c.t.owner, "/reboot/schedule", &json!({"at": NOW as i64 + 3600})).await.json()["scheduledReboot"].as_i64().unwrap();
    assert_eq!(c.t.request(http::Method::POST, "/reboot/cancel").signed(&c.t.owner).send().await.status, StatusCode::OK);
    let mut rows: Vec<(String, String)> = c.t.audit_rows().into_iter().map(|r| (r.1, r.2)).collect();
    rows.reverse();
    assert_eq!(
        rows,
        [
            ("reboot_schedule".to_owned(), at.to_string()),
            ("reboot_cancel".to_owned(), "postpone".to_owned()),
            ("reboot_schedule".to_owned(), at2.to_string()),
            ("reboot_cancel".to_owned(), String::new())
        ]
    );
    assert!(c.event("reboot_cancelled")["title"].is_string());
}

#[tokio::test]
async fn reboot_schedule_bad_times() {
    let c = Ctx::new();
    c.use_systemd();
    for at in [json!("tomorrow"), json!(1.5), json!(true), Value::Null, json!(0), json!([1])] {
        let r = c.t.post(&c.t.owner, "/reboot/schedule", &json!({"at": at})).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{at}");
        assert!(r.error().contains("Choose a reboot time"), "{at}");
    }
    let r = c.t.post(&c.t.owner, "/reboot/schedule", &json!({})).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(c.t.audit_rows().is_empty());
}

#[tokio::test]
async fn reboot_schedule_failure_is_a_400() {
    let c = Ctx::new();
    c.use_systemd();
    c.runner().on_fn(&["systemd-run"], |_| exit(1, "", "Failed to connect to bus\n"));
    let r = c.t.post(&c.t.owner, "/reboot/schedule", &json!({"at": "now"})).await;
    assert_eq!(
        (r.status, r.json()),
        (StatusCode::BAD_REQUEST, json!({"error": "The reboot could not be scheduled: Failed to connect to bus"}))
    );
}

#[tokio::test]
async fn auto_reboot_setting() {
    let c = Ctx::new();
    let r = c.t.put(&c.t.owner, "/updates/settings", &json!({"autoReboot": false})).await;
    assert_eq!((r.status, r.json()), (StatusCode::OK, json!({"autoReboot": false})));
    assert_eq!(c.rb()["autoReboot"], json!(false));
    for body in [json!({}), json!({"autoReboot": "yes"}), json!({"autoReboot": 1}), json!({"autoReboot": null})] {
        let r = c.t.request(http::Method::PUT, "/updates/settings").signed(&c.t.owner).french().json(&body).send().await;
        assert_eq!((r.status, r.json()), (StatusCode::BAD_REQUEST, json!({"error": "Envoyez autoReboot à true ou false"})), "{body}");
    }
    let r = c.t.put(&c.t.owner, "/updates/settings", &json!({"autoReboot": true})).await;
    assert_eq!(r.json(), json!({"autoReboot": true}));
    assert_eq!(c.rb()["autoReboot"], json!(true));
    let details: Vec<String> = c.audit_rows("auto_reboot").into_iter().map(|r| r.2).collect();
    assert_eq!(details, ["False", "True"]);
}

#[tokio::test]
async fn autofix_setting_route() {
    let c = Ctx::new();
    c.owners(&[("web-app", app())], &[]);
    let r = c.t.put(&c.t.owner, "/vulns/autofix", &json!({"platform": "dokploy"})).await;
    assert_eq!(
        (r.status, r.json()),
        (StatusCode::BAD_REQUEST, json!({"error": "Only applications and compose services can be fixed automatically"}))
    );
    let r =
        c.t.put(&c.t.owner, "/vulns/autofix", &json!({"platform": "dokploy", "kind": "application", "id": "app1", "enabled": true})).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(
        r.json(),
        json!({"key": "dokploy:application:app1", "platform": "dokploy", "kind": "application", "id": "app1", "name": "web", "enabled": true, "allowStateful": false})
    );
    assert_eq!(c.audit_rows("autofix_settings").pop().unwrap().3, "127.0.0.1");
}

#[tokio::test]
async fn routes_are_registered_with_their_jobs() {
    let jobs: Vec<String> = crate::jobs().iter().map(|j| j.name.to_string()).collect();
    assert_eq!(jobs, ["reboot_followup", "reboot_plan_pass", "audit_pass", "warm_maint"]);
    let c = Ctx::new();
    for (method, path) in OWNER_WRITES.iter().chain(&[("PUT", "/vulns/autofix"), ("GET", "/updates"), ("GET", "/vulns")]) {
        let item = c.t.openapi.paths.paths.get(*path).unwrap_or_else(|| panic!("{path} not documented"));
        let op = match *method {
            "GET" => item.get.as_ref(),
            "POST" => item.post.as_ref(),
            _ => item.put.as_ref(),
        };
        assert!(op.is_some(), "{method} {path}");
    }
}
