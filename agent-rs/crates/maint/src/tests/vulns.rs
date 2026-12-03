//! `TrivyTest`, `ScanFindingsTest`, `OwnersTest`, `AuditTest`, `AuditTriggersTest`, `AutofixSettingsTest`,
//! `AutofixPassTest`, `DeployStateTest`, `WaitHealthyTest`, `RedeployTest`, `VulnRedeployTest` and `AutofixOneTest` of
//! `test_updates_vulns.py`.

use super::*;
use crate::seams::MaintState;
use crate::vulns::{self, TrivyError};
use pretty_assertions::assert_eq;
use std::collections::HashSet;

fn redis() -> ServiceRef {
    svc("dokploy", "redis", "r1", "kv")
}

fn args(a: &[&str]) -> Vec<String> {
    a.iter().map(|s| (*s).to_owned()).collect()
}

// --- TrivyTest --------------------------------------------------------------------------------------------------------

#[tokio::test]
async fn trivy_subcommand_gets_a_private_cache_and_a_bare_environment() {
    let c = Ctx::new();
    c.program("trivy", |_, _| ok("{\"Results\": []}\n"));
    let out = vulns::trivy_run(c.s(), &args(&["image", "--format", "json", "web:1"]), Duration::from_secs(30)).await.unwrap();
    assert_eq!(out.trim(), "{\"Results\": []}");
    let cache = c.s().config.paths.state_file("trivy").to_string_lossy().into_owned();
    let call = c.runner().calls_to(&["trivy"]).pop().unwrap();
    assert_eq!(call.argv, args(&["trivy", "image", "--cache-dir", &cache, "--quiet", "--format", "json", "web:1"]));
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(std::fs::metadata(&cache).unwrap().permissions().mode() & 0o777, 0o700);
    // The environment is cleared: only PATH, HOME and TMPDIR reach Trivy (no HELM_* keys).
    let seen: Arc<Mutex<Option<Cmd>>> = Arc::default();
    let keep = seen.clone();
    c.runner().on_fn(&["trivy"], move |cmd| {
        *keep.lock().unwrap() = Some(cmd.clone());
        ok("")
    });
    vulns::trivy_run(c.s(), &args(&["--version"]), Duration::from_secs(30)).await.unwrap();
    let cmd = seen.lock().unwrap().clone().unwrap();
    assert!(cmd.clear_env);
    let env: HashMap<String, String> = cmd.env.into_iter().collect();
    let mut keys: Vec<&String> = env.keys().collect();
    keys.sort();
    assert_eq!(keys, ["HOME", "PATH", "TMPDIR"]);
    assert_eq!((env["HOME"].as_str(), env["TMPDIR"].as_str()), (cache.as_str(), cache.as_str()));
}

#[tokio::test]
async fn trivy_global_flags_are_passed_as_is() {
    let c = Ctx::new();
    c.program("trivy", |_, _| ok("Version: 1\n"));
    vulns::trivy_run(c.s(), &args(&["--version"]), Duration::from_secs(30)).await.unwrap();
    assert_eq!(c.runner().calls_to(&["trivy"]).pop().unwrap().argv, ["trivy", "--version"]);
}

#[tokio::test]
async fn trivy_runs_niced_when_possible() {
    let c = Ctx::new();
    c.runner().on(&["nice"], "");
    c.runner().on(&["trivy"], "");
    vulns::trivy_run(c.s(), &args(&["--version"]), Duration::from_secs(30)).await.unwrap();
    assert_eq!(c.runner().calls().pop().unwrap().argv, ["trivy", "--version"]);
    c.runner().install("nice");
    c.runner().install("ionice");
    vulns::trivy_run(c.s(), &args(&["--version"]), Duration::from_secs(30)).await.unwrap();
    assert_eq!(c.runner().calls().pop().unwrap().argv, ["nice", "-n", "19", "ionice", "-c", "3", "trivy", "--version"]);
}

#[tokio::test]
async fn trivy_failures() {
    let c = Ctx::new();
    let a = args(&["image", "nope:1"]);
    c.runner().on_fail(&["trivy"], 1, "2026 INFO x\nFATAL image scan error: unable to find the specified image\n");
    let e = vulns::trivy_run(c.s(), &a, Duration::from_secs(30)).await.unwrap_err();
    assert_eq!(e.to_string(), "FATAL image scan error: unable to find the specified image");
    assert_eq!(e.type_name(), "ValueError");
    c.runner().on_fail(&["trivy"], 2, "");
    assert_eq!(vulns::trivy_run(c.s(), &a, Duration::from_secs(30)).await.unwrap_err().to_string(), "trivy failed");
    c.runner().on_fail(&["trivy"], 1, &format!("{}\n", "E".repeat(500)));
    assert_eq!(vulns::trivy_run(c.s(), &a, Duration::from_secs(30)).await.unwrap_err().to_string().len(), 200);
    c.runner().on_timeout(&["trivy"]);
    let e = vulns::trivy_run(c.s(), &a, Duration::from_millis(500)).await.unwrap_err();
    assert_eq!(e.type_name(), "TimeoutExpired");
    assert!(e.to_string().contains("timed out"), "{e}");
}

#[tokio::test]
async fn trivy_missing_binary_is_an_error_audit_run_handles() {
    let c = Ctx::new();
    let e = vulns::trivy_run(c.s(), &args(&["--version"]), Duration::from_secs(30)).await.unwrap_err();
    assert_eq!(e.type_name(), "FileNotFoundError");
    assert!(e.to_string().contains("trivy"), "{e}");
}

#[test]
fn scan_error_falls_back_to_the_error_type() {
    let out = vulns::scan_error(&TrivyError::Failed(String::new()));
    assert_eq!(
        Value::Object(out),
        json!({"counts": {"critical": 0, "high": 0}, "fixable": {"critical": 0, "high": 0}, "findings": [], "error": "ValueError"})
    );
    let out = vulns::scan_error(&TrivyError::Failed("x".repeat(300)));
    assert_eq!(out["error"].as_str().unwrap().len(), 200);
}

// --- ScanFindingsTest -------------------------------------------------------------------------------------------------

fn raw(results: &[Vec<Value>]) -> String {
    let list: Vec<Value> = results.iter().enumerate().map(|(i, v)| json!({"Target": format!("t{i}"), "Vulnerabilities": v})).collect();
    json!({"Results": list}).to_string()
}

#[test]
fn scan_findings_empty_inputs() {
    let empty = json!({"counts": {"critical": 0, "high": 0}, "fixable": {"critical": 0, "high": 0}, "findings": []});
    for r in [
        "",
        "{}",
        "{\"Results\": null}",
        "{\"Results\": [{\"Vulnerabilities\": null}, {}]}",
        "[]",
        "{\"Results\": [5, {\"Vulnerabilities\": [1, \"x\"]}]}",
    ] {
        assert_eq!(Value::Object(vulns::scan_findings(r, 20).unwrap()), empty, "{r}");
    }
}

#[test]
fn scan_findings_malformed_json_is_an_error() {
    let e = vulns::scan_findings("{\"Results\": [", 20).unwrap_err();
    assert!(matches!(e, TrivyError::Json(_)));
    assert_eq!(e.type_name(), "ValueError");
}

#[test]
fn scan_findings_only_high_and_critical_deduplicated_and_sorted() {
    let r = raw(&[
        vec![
            vuln("CVE-3", "libb", "HIGH", json!("2.0")),
            vuln("CVE-1", "liba", "critical", json!("")),
            vuln("CVE-9", "libz", "MEDIUM", json!("2.0")),
            vuln("CVE-0", "liby", "LOW", json!("2.0")),
            json!({"VulnerabilityID": "CVE-U", "PkgName": "x"}),
        ],
        vec![crit("CVE-2", "libc"), vuln("CVE-3", "libb", "HIGH", json!("2.0")), vuln("CVE-3", "libb2", "HIGH", Value::Null)],
    ]);
    let out = vulns::scan_findings(&r, 20).unwrap();
    let ids: Vec<(String, String)> = out["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| (f["id"].as_str().unwrap().to_owned(), f["package"].as_str().unwrap().to_owned()))
        .collect();
    assert_eq!(
        ids,
        [("CVE-2", "libc"), ("CVE-1", "liba"), ("CVE-3", "libb"), ("CVE-3", "libb2")].map(|(a, b)| (a.to_owned(), b.to_owned()))
    );
    assert_eq!((out["counts"].clone(), out["fixable"].clone()), (json!({"critical": 2, "high": 2}), json!({"critical": 1, "high": 1})));
    assert_eq!(
        out["findings"][1],
        json!({"id": "CVE-1", "package": "liba", "installed": "1.0", "fixed": null, "severity": "critical", "fixable": false})
    );
    assert_eq!(out["findings"][0]["fixed"], "2.0");
}

#[test]
fn scan_findings_limit_keeps_the_totals_and_long_fields_are_cut() {
    let list: Vec<Value> = (0..30).map(|i| vuln(&format!("CVE-{i:03}"), &"p".repeat(200), "HIGH", json!("9".repeat(100)))).collect();
    let out = vulns::scan_findings(&raw(&[list]), 5).unwrap();
    assert_eq!(
        (out["findings"].as_array().unwrap().len(), out["counts"]["high"].clone(), out["fixable"]["high"].clone()),
        (5, json!(30), json!(30))
    );
    assert_eq!((out["findings"][0]["package"].as_str().unwrap().len(), out["findings"][0]["fixed"].as_str().unwrap().len()), (80, 60));
}

// --- OwnersTest -------------------------------------------------------------------------------------------------------

fn owners_platform(c: &Ctx) {
    // What proxy's `projects_with_app_names` returns: an application without appName already got it from
    // application.one ("late-app"), one with nothing stays without.
    c.platform.route(
        "dokploy",
        "GET",
        "project.all",
        200,
        json!([
            {"name": "p", "environments": [{
                "applications": [{"applicationId": "app1", "appName": "web-app", "name": "web"}, {"applicationId": "app2", "appName": "api"},
                                 {"applicationId": "app3", "appName": "late-app"}, {"appName": "no-id"}, {"applicationId": "app4"}],
                "compose": [{"composeId": "cmp1", "appName": "stack", "name": "stack"}],
                "postgres": [{"postgresId": "pg1", "appName": "pg-main", "name": "db"}], "redis": null}]},
            {"name": "empty"}
        ]),
    );
    c.platform.route(
        "coolify",
        "GET",
        "applications",
        200,
        json!([{"uuid": "abc123", "name": "front"}, {"uuid": "bad uuid!"}, "junk", {"uuid": "x".repeat(65)}]),
    );
    c.platform.route("coolify", "GET", "services", 500, json!({"message": "Server error"}));
    c.platform.route("coolify", "GET", "databases", 200, json!([{"uuid": "db9"}]));
}

#[tokio::test]
async fn owners_from_dokploy_and_coolify() {
    let c = Ctx::new();
    owners_platform(&c);
    let o = vulns::service_owners(c.s()).await.unwrap();
    assert_eq!(
        o.by_app,
        [
            ("web-app".to_owned(), app()),
            ("api".to_owned(), svc("dokploy", "application", "app2", "api")),
            ("late-app".to_owned(), svc("dokploy", "application", "app3", "late-app")),
            ("stack".to_owned(), compose()),
            ("pg-main".to_owned(), pg()),
        ]
    );
    assert_eq!(o.by_uuid, [("abc123".to_owned(), cool()), ("db9".to_owned(), svc("coolify", "database", "db9", "db9"))]);
    // Coolify answers are cached 60 s.
    vulns::service_owners(c.s()).await.unwrap();
    assert_eq!(c.platform.paths(Some("coolify"), None).len(), 3);
}

#[tokio::test]
async fn owners_with_platforms_down() {
    let c = Ctx::new();
    c.platform.route("dokploy", "GET", "project.all", 503, json!({"error": "Dokploy is not reachable"}));
    c.platform.route("coolify", "GET", "applications", 401, json!({"message": "Unauthenticated"}));
    c.platform.route("coolify", "GET", "databases", 503, json!({}));
    assert_eq!(vulns::service_owners(c.s()).await.unwrap(), vulns::Owners::default());
    // Not JSON or not a list: nothing either.
    let c = Ctx::new();
    c.platform.route_raw("dokploy", "GET", "project.all", 200, "<html>");
    c.platform.route("coolify", "GET", "applications", 200, json!({"data": []}));
    assert_eq!(vulns::service_owners(c.s()).await.unwrap(), vulns::Owners::default());
}

#[test]
fn owner_of() {
    let o = vulns::Owners {
        by_app: vec![("web-app".into(), app()), ("stack".into(), compose()), ("ns".into(), pg())],
        by_uuid: vec![("abc123".into(), cool())],
    };
    assert_eq!(o.owner_of(&bx("c1")), Some(app()));
    let compose_box = json!({"Name": "/stack-web-1", "Config": {"Labels": {"com.docker.compose.project": "stack"}}});
    assert_eq!(o.owner_of(&compose_box), Some(compose()));
    let stack =
        json!({"Name": "/ns_db.1", "Config": {"Labels": {"com.docker.stack.namespace": "ns", "com.docker.swarm.service.name": "unknown"}}});
    assert_eq!(o.owner_of(&stack), Some(pg()));
    assert_eq!(o.owner_of(&json!({"Name": "/abc123-084512345", "Config": {"Labels": null}})), Some(cool()));
    assert_eq!(o.owner_of(&json!({"Name": "/random"})), None);
    let none = vulns::Owners { by_app: o.by_app.clone(), by_uuid: Vec::new() };
    assert_eq!(none.owner_of(&json!({})), None);
    assert_eq!(o.owner_of(&json!({"Name": 5, "Config": {"Labels": {"com.docker.swarm.service.name": 7}}})), None);
}

#[test]
fn image_repo_and_kinds() {
    assert_eq!(vulns::image_repo("registry.example.com/library/postgres:16@sha256:abcd"), "postgres");
    assert_eq!(vulns::image_repo("redis"), "redis");
    assert_eq!(vulns::image_repo("localhost:5000/app:1"), "app");
    assert!(vulns::autofix_kind("dokploy", "compose") && vulns::autofix_kind("coolify", "service"));
    assert!(
        !vulns::autofix_kind("dokploy", "postgres")
            && !vulns::autofix_kind("coolify", "compose")
            && !vulns::autofix_kind("heroku", "application")
    );
}

#[test]
fn critical_keys_with_a_pipe_in_the_target() {
    let report = json!({"targets": [
        {"target": "a|b:1", "findings": [{"id": "CVE-1", "package": "p", "severity": "critical", "fixable": true},
                                         {"id": "CVE-2", "package": "q", "severity": "critical", "fixable": false},
                                         {"id": "CVE-3", "package": "r", "severity": "high", "fixable": true}]},
        "junk"
    ]});
    let keys: Vec<String> = vulns::critical_keys(report.as_object().unwrap()).into_iter().collect();
    assert_eq!(keys, ["a|b:1|CVE-1|p"]);
}

// --- AuditTest ----------------------------------------------------------------------------------------------------------

/// The scripted Trivy of `AuditTest`: results per target, the version line, a database download error, the time a
/// scan takes on the clock, and every call without the cache flags trivy_run adds.
#[derive(Default)]
struct Trivy {
    calls: Mutex<Vec<Vec<String>>>,
    results: Mutex<HashMap<String, Result<Vec<Value>, Result<Output, RunError>>>>,
    version: Mutex<String>,
    db_error: Mutex<Option<String>>,
    scan_seconds: Mutex<f64>,
}

impl Trivy {
    fn result(&self, target: &str, found: Vec<Value>) {
        self.results.lock().unwrap().insert(target.into(), Ok(found));
    }

    fn fail(&self, target: &str, err: Result<Output, RunError>) {
        self.results.lock().unwrap().insert(target.into(), Err(err));
    }

    fn calls(&self) -> Vec<Vec<String>> {
        self.calls.lock().unwrap().clone()
    }
}

fn audit_ctx() -> (Ctx, Arc<Trivy>) {
    audit_ctx_with(|_| {})
}

fn audit_ctx_with(tweak: impl FnOnce(&mut helm_core::config::Config)) -> (Ctx, Arc<Trivy>) {
    let c = Ctx::with_config(tweak);
    let t = Arc::new(Trivy::default());
    *t.version.lock().unwrap() = "Version: 0.58.1\n".into();
    let x = t.clone();
    let clock = c.t.clock.clone();
    c.program("trivy", move |a, _| {
        let mut a = a.to_vec();
        if a.get(1).map(String::as_str) == Some("--cache-dir") {
            a.drain(1..4);
        }
        x.calls.lock().unwrap().push(a.clone());
        if a == ["--version"] {
            return ok(&x.version.lock().unwrap());
        }
        if a.contains(&"--download-db-only".to_owned()) {
            return match x.db_error.lock().unwrap().clone() {
                Some(e) => exit(1, "", &format!("{e}\n")),
                None => ok(""),
            };
        }
        clock.advance(*x.scan_seconds.lock().unwrap());
        let target = if a[0] == "rootfs" { "host".to_owned() } else { a.last().unwrap().clone() };
        match x.results.lock().unwrap().get(&target).cloned().unwrap_or(Ok(Vec::new())) {
            Ok(found) => ok(&json!({"Results": [{"Target": target, "Vulnerabilities": found}]}).to_string()),
            Err(e) => e,
        }
    });
    c.owners(&[("web-app", app()), ("kv", redis())], &[]);
    (c, t)
}

async fn audit(c: &Ctx, trigger: &str, now: Option<f64>, host_only: bool) -> Map<String, Value> {
    vulns::audit_run(c.s(), trigger, now, host_only).await.unwrap().unwrap()
}

#[tokio::test]
async fn audit_nothing_without_trivy_or_while_another_scan_runs() {
    let c = Ctx::new();
    assert!(vulns::audit_run(c.s(), "manual", None, false).await.unwrap().is_none());
    let (c, t) = audit_ctx();
    let lock = c.s().module::<MaintState>().audit_lock.clone();
    let held = lock.try_lock().unwrap();
    assert!(vulns::audit_run(c.s(), "manual", None, false).await.unwrap().is_none());
    drop(held);
    assert!(t.calls().is_empty());
    assert!(!c.s().config.paths.state_file("audit.json").exists());
}

#[tokio::test]
async fn audit_full_report() {
    let (c, t) = audit_ctx();
    let pg_box = spec("p1").app(None).name("pg").image("registry.example.com/library/postgres:16@sha256:abcd").mounts(&["volume"]).build();
    let mut kv = spec("k1").app(None).name("kv-cache-1").image("myorg/session-store:2").mounts(&["bind"]).build();
    kv["Config"] = json!({"Image": "myorg/session-store:2", "Labels": {"com.docker.compose.project": "kv"}});
    let mut w2 = bx("w1");
    w2["Name"] = json!("/web-app.2.w2");
    c.boxes(vec![bx("w1"), w2, pg_box.clone(), kv]);
    let pg_image = pg_box["Config"]["Image"].as_str().unwrap().to_owned();
    t.result("host", vec![vuln("CVE-H", "openssl", "HIGH", json!("2.0"))]);
    t.result("web-app:1", vec![crit("CVE-W", "libfoo"), vuln("CVE-N", "libbar", "CRITICAL", json!(""))]);
    t.result(&pg_image, vec![crit("CVE-P", "libpq")]);
    let report = audit(&c, "daily", None, false).await;
    assert_eq!(
        (
            report["at"].clone(),
            report["trigger"].clone(),
            report["trivy"].clone(),
            report["dbError"].clone(),
            report["interrupted"].clone()
        ),
        (json!(NOW as i64), json!("daily"), json!("0.58.1"), Value::Null, Value::Null)
    );
    let targets: Vec<&str> = report["targets"].as_array().unwrap().iter().map(|t| t["target"].as_str().unwrap()).collect();
    assert_eq!(targets, ["host", "web-app:1", pg_image.as_str(), "myorg/session-store:2"]);
    let ts = report["targets"].as_array().unwrap();
    let (host, web, db, cache) = (&ts[0], &ts[1], &ts[2], &ts[3]);
    assert_eq!(host["kind"], "host");
    assert_eq!(
        (web["containers"].clone(), web["service"].clone(), web["database"].clone(), web["stateful"].clone(), web["imageId"].clone()),
        (
            json!(["web-app.1.w1", "web-app.2.w2"]),
            vulns::svc_value(&app()),
            json!(false),
            json!(false),
            json!(format!("sha256:w1{}", "0".repeat(10)))
        )
    );
    assert_eq!((db["service"].clone(), db["database"].clone(), db["stateful"].clone()), (Value::Null, json!(true), json!(true)));
    assert_eq!(
        (cache["service"]["kind"].clone(), cache["database"].clone(), cache["stateful"].clone()),
        (json!("redis"), json!(true), json!(false))
    );
    assert_eq!(
        (report["counts"].clone(), report["fixable"].clone()),
        (json!({"critical": 3, "high": 1}), json!({"critical": 2, "high": 1}))
    );
    assert_eq!(report["history"], json!([{"day": "2026-11-25", "critical": 3, "high": 1}]));
    assert_eq!(c.load_json("audit.json"), report);
    let calls = t.calls();
    let host_args = calls.iter().find(|a| a[0] == "rootfs").unwrap();
    assert_eq!(host_args[..8], ["rootfs", "--scanners", "vuln", "--severity", "HIGH,CRITICAL", "--format", "json", "--skip-db-update"]);
    let i = host_args.iter().position(|a| a == "--skip-dirs").unwrap();
    assert!(host_args[i + 1].contains("/var/lib/docker"));
    assert_eq!(
        calls.iter().filter(|a| a[0] == "image" && a.contains(&"web-app:1".to_owned())).count(),
        1,
        "one scan per image, not per container"
    );
    assert_eq!(c.audit_rows("vuln_scan").pop().unwrap().2, "daily critical=3 high=1 db=ok");
    assert_eq!(c.event("vuln_critical")["count"], json!(2));
    let keys: Vec<&String> = report.keys().collect();
    assert_eq!(keys, ["at", "trigger", "trivy", "dbError", "interrupted", "targets", "counts", "fixable", "history"]);
}

#[tokio::test]
async fn audit_database_update_failure_is_reported_but_scans_still_run() {
    let (c, t) = audit_ctx();
    *t.version.lock().unwrap() = "trivy dev build".into();
    *t.db_error.lock().unwrap() = Some("failed to download vulnerability DB".into());
    c.boxes(vec![bx("w1")]);
    let report = audit(&c, "manual", Some(NOW), false).await;
    assert_eq!(
        (report["trivy"].clone(), report["dbError"].clone(), report["targets"].as_array().unwrap().len()),
        (Value::Null, json!("failed to download vulnerability DB"), 2)
    );
    assert!(c.audit_rows("vuln_scan").pop().unwrap().2.ends_with("db=error"));
}

#[tokio::test]
async fn audit_version_failure_skips_the_database_download() {
    let (c, t) = audit_ctx();
    c.runner().on_fn(&["trivy", "--version"], |_| exit(1, "", "boom\n"));
    let report = audit(&c, "manual", Some(NOW), false).await;
    assert_eq!(report["dbError"], "boom");
    assert!(!t.calls().iter().any(|a| a.contains(&"--download-db-only".to_owned())));
}

#[tokio::test]
async fn audit_a_failed_scan_is_recorded_on_its_target() {
    let (c, t) = audit_ctx();
    c.boxes(vec![bx("w1")]);
    t.fail("host", exit(1, "", ""));
    t.fail("web-app:1", Err(RunError::Timeout("trivy".into(), 1000)));
    let report = audit(&c, "manual", Some(NOW), false).await;
    let ts = report["targets"].as_array().unwrap();
    assert_eq!(
        (ts[0]["error"].clone(), ts[0]["counts"].clone(), ts[0]["findings"].clone()),
        (json!("trivy failed"), json!({"critical": 0, "high": 0}), json!([]))
    );
    assert!(ts[1]["error"].as_str().unwrap().contains("timed out"));
    assert_eq!(report["counts"], json!({"critical": 0, "high": 0}));
    // Trivy printing something that is not JSON.
    t.fail("host", ok("not json"));
    let report = audit(&c, "manual", Some(NOW), false).await;
    assert!(report["targets"][0]["error"].as_str().is_some_and(|e| !e.is_empty()));
}

#[tokio::test]
async fn audit_host_only_rescan_keeps_the_previous_image_results() {
    let (c, _) = audit_ctx();
    let image = json!({"kind": "image", "target": "web-app:1", "service": vulns::svc_value(&app()), "counts": {"critical": 1, "high": 0},
                       "fixable": {"critical": 1, "high": 0}, "findings": [{"id": "CVE-W", "package": "libfoo", "severity": "critical", "fixable": true}]});
    c.save_json(
        "audit.json",
        &json!({"targets": [{"kind": "host", "target": "host", "counts": {"critical": 5, "high": 5}, "fixable": {"critical": 5, "high": 5}, "findings": []}, image]}),
    );
    c.save_json("autofix.json", &json!({"dokploy:application:app1": {"enabled": true}}));
    let report = audit(&c, "host_patch", Some(QUIET), true).await;
    let targets: Vec<&str> = report["targets"].as_array().unwrap().iter().map(|t| t["target"].as_str().unwrap()).collect();
    assert_eq!(targets, ["host", "web-app:1"]);
    assert_eq!(report["targets"][1], image);
    assert_eq!(report["counts"], json!({"critical": 1, "high": 0}));
    assert_eq!(c.platform.projects_calls.load(Ordering::SeqCst), 0, "owners are not asked");
    assert!(!c.runner().called(&["docker"]));
    assert!(c.autofix_calls.lock().unwrap().is_empty(), "no autofix after a host-only scan");
    assert!(!c.kinds().contains(&"vuln_critical".to_owned()), "an image finding already known is not news");
}

#[tokio::test]
async fn audit_a_deploy_interrupts_image_scans() {
    let (c, t) = audit_ctx();
    c.boxes(vec![bx("w1")]);
    c.deploying(true);
    let report = audit(&c, "daily", Some(NOW), false).await;
    let targets: Vec<&str> = report["targets"].as_array().unwrap().iter().map(|t| t["target"].as_str().unwrap()).collect();
    assert_eq!((report["interrupted"].clone(), targets), (json!("deploy"), vec!["host"]));
    assert!(!t.calls().iter().any(|a| a[0] == "image" && !a.contains(&"--download-db-only".to_owned())));
}

#[tokio::test]
async fn audit_history_keeps_one_entry_per_day_for_30_days() {
    let (c, _) = audit_ctx();
    let mut old: Vec<Value> = (1..32).map(|d| json!({"day": format!("2026-10-{d:02}"), "critical": d, "high": 0})).collect();
    old.push(json!({"day": "2026-11-25", "critical": 99, "high": 99}));
    c.save_json("audit.json", &json!({"history": old}));
    let report = audit(&c, "daily", Some(NOW), false).await;
    let h = report["history"].as_array().unwrap();
    assert_eq!(h.len(), 30);
    assert_eq!(h[29], json!({"day": "2026-11-25", "critical": 0, "high": 0}));
    assert_eq!(h[0]["day"], "2026-10-03");
    assert_eq!(h.iter().filter(|x| x["day"] == "2026-11-25").count(), 1);
}

#[tokio::test]
async fn audit_critical_alert_only_for_new_fixable_issues() {
    let (c, t) = audit_ctx();
    c.boxes(vec![bx("w1")]);
    t.result("web-app:1", vec![crit("CVE-W", "libfoo"), vuln("CVE-N", "libbar", "CRITICAL", json!(""))]);
    audit(&c, "daily", Some(NOW), false).await;
    audit(&c, "daily", Some(NOW + 86400.0), false).await;
    let counts: Vec<Value> = c.events().iter().filter(|e| e["kind"] == "vuln_critical").map(|e| e["count"].clone()).collect();
    assert_eq!(counts, [json!(1)]);
    t.result("host", vec![crit("CVE-H", "openssl")]);
    audit(&c, "daily", Some(NOW + 2.0 * 86400.0), false).await;
    let alert = c.event("vuln_critical");
    assert_eq!(alert["count"], json!(1));
    assert!(alert["message"].as_str().unwrap().contains("CVE-H in openssl (host)"));
}

#[tokio::test]
async fn audit_report_that_is_not_an_object_is_replaced() {
    let (c, _) = audit_ctx();
    c.write(&c.s().config.paths.state_file("audit.json"), "[1, 2]");
    let report = audit(&c, "daily", Some(NOW), false).await;
    assert_eq!(report["history"].as_array().unwrap().len(), 1);
    c.save_json("audit.json", &json!({"targets": "junk", "history": "junk"}));
    let report = audit(&c, "daily", Some(NOW), true).await;
    assert_eq!(report["targets"].as_array().unwrap().len(), 1);
}

async fn autofix_setup(start: f64) -> Ctx {
    let (c, t) = audit_ctx();
    c.set_now(start);
    c.boxes(vec![bx("w1")]);
    t.result("web-app:1", vec![crit("CVE-W", "libfoo")]);
    *t.scan_seconds.lock().unwrap() = 20.0 * 60.0;
    let mut entry = vulns::svc_value(&app());
    entry["enabled"] = json!(true);
    c.save_json("autofix.json", &json!({"dokploy:application:app1": entry}));
    c
}

#[tokio::test]
async fn autofix_runs_when_the_scan_ends_inside_the_quiet_window() {
    let c = autofix_setup(utc(2026, 11, 26, 5, 0, 0)).await;
    audit(&c, "daily", None, false).await;
    let calls = c.autofix_calls.lock().unwrap().clone();
    assert_eq!(calls.len(), 1);
    assert_eq!(
        (calls[0].0.as_str(), calls[0].1.clone(), calls[0].2.clone()),
        ("dokploy:application:app1", app(), vec!["CVE-W".to_owned()])
    );
    assert_eq!(calls[0].3, utc(2026, 11, 26, 5, 40, 0));
}

#[tokio::test]
async fn autofix_is_judged_when_it_would_redeploy_not_when_the_scan_started() {
    let c = autofix_setup(utc(2026, 11, 26, 6, 20, 0)).await;
    audit(&c, "daily", None, false).await;
    assert_eq!(c.now(), utc(2026, 11, 26, 7, 0, 0));
    assert!(c.autofix_calls.lock().unwrap().is_empty());
}

// --- AuditTriggersTest ------------------------------------------------------------------------------------------------

fn manual_at(c: &Ctx) -> f64 {
    *c.s().module::<MaintState>().manual_at.lock().unwrap()
}

fn set_manual_at(c: &Ctx, t: f64) {
    *c.s().module::<MaintState>().manual_at.lock().unwrap() = t;
}

#[tokio::test]
async fn manual_scan_guards() {
    let c = Ctx::new();
    assert_eq!(vulns::audit_start(c.s()).await.unwrap_err().to_string(), "Trivy is not installed on the server");
    let (c, t) = audit_ctx();
    let lock = c.s().module::<MaintState>().audit_lock.clone();
    let held = lock.try_lock().unwrap();
    assert_eq!(vulns::audit_start(c.s()).await.unwrap_err().to_string(), "A scan is already running");
    drop(held);
    set_manual_at(&c, NOW - 599.0);
    assert_eq!(vulns::audit_start(c.s()).await.unwrap_err().to_string(), "A scan ran less than 10 minutes ago, try again later");
    set_manual_at(&c, NOW - 600.0);
    c.deploying(true);
    assert_eq!(vulns::audit_start(c.s()).await.unwrap_err().to_string(), "A deployment or update is running, try again after it finishes");
    assert_eq!(manual_at(&c), NOW - 600.0, "a refused request does not start the cool-down");
    // dpkg alone does not block a manual scan (reboot_busy(False)).
    c.deploying(false);
    let dpkg = c.hold_apt_lock();
    vulns::audit_start(c.s()).await.unwrap();
    drop(dpkg);
    assert_eq!(manual_at(&c), NOW);
    let _ = t;
}

#[tokio::test]
async fn manual_scan_starts_in_the_background() {
    let (c, _) = audit_ctx();
    vulns::audit_start(c.s()).await.unwrap();
    assert_eq!(manual_at(&c), NOW);
    for _ in 0..200 {
        if c.s().config.paths.state_file("audit.json").exists() && c.s().module::<MaintState>().audit_lock.try_lock().is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(c.load_json("audit.json")["trigger"], "manual");
}

/// One `audit_pass` with the last scan `hours_ago`, inside the quiet window or not; whether it scanned.
async fn daily(hours_ago: f64, quiet: bool, busy: bool, trivy: bool) -> bool {
    let c = Ctx::new();
    if trivy {
        c.program("trivy", |_, _| ok("{}"));
    }
    let now = if quiet { QUIET } else { NOW };
    c.set_now(now);
    c.save_json("audit.json", &json!({"at": now - hours_ago * 3600.0}));
    let lock = busy.then(|| c.hold_apt_lock()); // reboot_busy(True): dpkg counts
    vulns::audit_pass(c.s()).await.unwrap();
    drop(lock);
    let report = c.load_json("audit.json");
    report.get("trigger").is_some_and(|t| t == "daily") && report["at"] == json!(now as i64)
}

#[tokio::test]
async fn daily_scan_schedule() {
    assert!(!daily(25.0, true, false, false).await);
    assert!(!daily(19.0, true, false, true).await, "scanned less than 20 h ago");
    assert!(!daily(21.0, false, false, true).await, "waits for the quiet window");
    assert!(daily(21.0, true, false, true).await);
    assert!(!daily(21.0, true, true, true).await);
    assert!(daily(49.0, false, false, true).await, "after 48 h it runs whatever the hour");
    // Never scanned, or a report without a time: runs.
    let c = Ctx::new();
    c.program("trivy", |_, _| ok("{}"));
    c.save_json("audit.json", &json!({"at": null}));
    vulns::audit_pass(c.s()).await.unwrap();
    assert_eq!(c.load_json("audit.json")["trigger"], "daily");
}

// --- AutofixSettingsTest ------------------------------------------------------------------------------------------------

fn settings_ctx() -> Ctx {
    let c = Ctx::new();
    c.owners(&[("web-app", app()), ("stack", compose()), ("pg-main", pg())], &[("abc123", cool())]);
    c
}

async fn settings(c: &Ctx, data: Value) -> ApiResult<Map<String, Value>> {
    let mut body = json!({"platform": "dokploy", "kind": "application", "id": "app1", "enabled": true});
    for (k, v) in data.as_object().unwrap() {
        body[k] = v.clone();
    }
    vulns::autofix_settings(c.s(), body.as_object().unwrap(), "owner", "10.0.0.5").await
}

#[tokio::test]
async fn autofix_settings_validation() {
    let c = settings_ctx();
    for (data, error) in [
        (json!({"platform": "heroku"}), "Only applications and compose services can be fixed automatically"),
        (json!({"kind": "postgres", "id": "pg1"}), "Only applications and compose"),
        (json!({"platform": "coolify", "kind": "compose"}), "Only applications and compose"),
        (json!({"id": "a/b"}), "Bad service id"),
        (json!({"id": ""}), "Bad service id"),
        (json!({"id": 5}), "Unknown service"),
        (json!({"enabled": "yes"}), "Send enabled and allowStateful as true or false"),
        (json!({"enabled": null}), "true or false"),
        (json!({"allowStateful": 1}), "true or false"),
        (json!({"id": "app9"}), "Unknown service"),
        (json!({"platform": "coolify", "kind": "service", "id": "abc123"}), "Unknown service"),
    ] {
        let e = settings(&c, data.clone()).await.unwrap_err();
        assert!(e.to_string().starts_with(error) || e.to_string().contains(error), "{data}: {e}");
    }
    assert!(!c.s().config.paths.state_file("autofix.json").exists());
    assert!(c.audit_rows("autofix_settings").is_empty());
}

#[tokio::test]
async fn databases_can_be_disabled_never_enabled() {
    let c = settings_ctx();
    c.save_json(
        "audit.json",
        &json!({"targets": [{"kind": "image", "service": vulns::svc_value(&compose()), "database": true}, {"kind": "image", "service": null, "database": true}]}),
    );
    let e = settings(&c, json!({"kind": "compose", "id": "cmp1"})).await.unwrap_err();
    assert_eq!(e.to_string(), "Databases are never fixed automatically");
    assert_eq!(settings(&c, json!({"kind": "compose", "id": "cmp1", "enabled": false})).await.unwrap()["enabled"], json!(false));
    assert_eq!(settings(&c, json!({})).await.unwrap()["enabled"], json!(true), "another service is not affected");
}

#[tokio::test]
async fn autofix_saved_settings() {
    let c = settings_ctx();
    let out = settings(&c, json!({"allowStateful": true})).await.unwrap();
    assert_eq!(
        Value::Object(out.clone()),
        json!({"key": "dokploy:application:app1", "platform": "dokploy", "kind": "application", "id": "app1", "name": "web", "enabled": true, "allowStateful": true})
    );
    assert_eq!(out.keys().next().unwrap(), "key");
    assert_eq!(c.load_json("autofix.json")["dokploy:application:app1"]["allowStateful"], json!(true));
    assert_eq!(
        c.audit_rows("autofix_settings").pop().unwrap(),
        (
            "owner".to_owned(),
            "autofix_settings".to_owned(),
            "dokploy:application:app1 enabled=True allowStateful=True".to_owned(),
            "10.0.0.5".to_owned()
        )
    );
    let mut extra = Map::new();
    extra.insert("lastAttempt".into(), json!(123));
    crate::store::autofix_save(c.s(), "dokploy:application:app1", extra).await.unwrap();
    let out = settings(&c, json!({"enabled": false, "allowStateful": true})).await.unwrap();
    assert_eq!(
        (out["enabled"].clone(), out["allowStateful"].clone(), out["lastAttempt"].clone()),
        (json!(false), json!(false), json!(123))
    );
    let body = json!({"platform": "coolify", "kind": "application", "id": "abc123", "enabled": true});
    let cool_out = vulns::autofix_settings(c.s(), body.as_object().unwrap(), "owner", "x").await.unwrap();
    assert_eq!((cool_out["key"].clone(), cool_out["allowStateful"].clone()), (json!("coolify:application:abc123"), json!(false)));
}

#[tokio::test]
async fn autofix_save_replaces_a_broken_entry() {
    let c = Ctx::new();
    c.save_json("autofix.json", &json!({"k": "junk", "other": {"enabled": true}}));
    let mut changes = Map::new();
    changes.insert("enabled".into(), json!(false));
    let entry = crate::store::autofix_save(c.s(), "k", changes).await.unwrap();
    assert_eq!(Value::Object(entry), json!({"enabled": false}));
    assert_eq!(c.load_json("autofix.json")["other"], json!({"enabled": true}));
}

// --- AutofixPassTest ------------------------------------------------------------------------------------------------------

fn pass_ctx() -> Ctx {
    pass_ctx_with(|_| {})
}

fn pass_ctx_with(tweak: impl FnOnce(&mut helm_core::config::Config)) -> Ctx {
    let c = Ctx::with_config(tweak);
    // Still learning (slot 9), with 50 real visitors on average in 05:00-05:30 UTC, the slot QUIET falls in.
    for back in [1, 2] {
        c.traffic(back, 0, &[(10, 50)], None);
    }
    c
}

fn target(svc: Option<&ServiceRef>, findings: &[(&str, &str, bool)], database: bool, stateful: bool, kind: &str) -> Value {
    let list: Vec<Value> = findings.iter().map(|(cve, sev, fix)| json!({"id": cve, "severity": sev, "fixable": fix})).collect();
    json!({"kind": kind, "service": svc.map_or(Value::Null, vulns::svc_value), "database": database, "stateful": stateful, "findings": list})
}

fn image(svc: &ServiceRef, findings: &[(&str, &str, bool)]) -> Value {
    target(Some(svc), findings, false, false, "image")
}

async fn enable(c: &Ctx, s: &ServiceRef, extra: Value) {
    let Value::Object(mut changes) = vulns::svc_value(s) else { panic!() };
    changes.insert("enabled".into(), json!(true));
    if let Value::Object(more) = extra {
        changes.extend(more);
    }
    crate::store::autofix_save(c.s(), &vulns::svc_key(s), changes).await.unwrap();
}

async fn pass(c: &Ctx, targets: Vec<Value>, now: f64) {
    let report = json!({"targets": targets});
    vulns::autofix_pass(c.s(), report.as_object().unwrap(), now).await.unwrap();
}

fn fixes(c: &Ctx) -> Vec<(String, ServiceRef, Vec<String>, f64)> {
    c.autofix_calls.lock().unwrap().clone()
}

#[tokio::test]
async fn autofix_services_merge_their_images_and_only_fixable_criticals_count() {
    let c = pass_ctx();
    enable(&c, &app(), json!({})).await;
    pass(
        &c,
        vec![
            target(Some(&app()), &[("CVE-H", "critical", true)], false, false, "host"),
            image(&app(), &[("CVE-1", "critical", true), ("CVE-2", "critical", false), ("CVE-3", "high", true)]),
            image(&app(), &[("CVE-4", "critical", true)]),
            target(None, &[("CVE-5", "critical", true)], false, false, "image"),
            json!("junk"),
        ],
        QUIET,
    )
    .await;
    assert_eq!(fixes(&c), [("dokploy:application:app1".to_owned(), app(), vec!["CVE-1".to_owned(), "CVE-4".to_owned()], QUIET)]);
}

#[tokio::test]
async fn autofix_nothing_to_do() {
    let c = pass_ctx();
    let one = || vec![image(&app(), &[("CVE-1", "critical", true)])];
    pass(&c, one(), QUIET).await; // not enabled
    enable(&c, &app(), json!({})).await;
    pass(&c, vec![image(&app(), &[("CVE-1", "critical", false), ("CVE-3", "high", true)])], QUIET).await;
    enable(&c, &app(), json!({"lastAttempt": QUIET - 86399.0})).await;
    pass(&c, one(), QUIET).await;
    assert!(fixes(&c).is_empty());
    pass(&c, one(), QUIET + 1.0).await;
    assert_eq!(fixes(&c).len(), 1);
}

#[tokio::test]
async fn autofix_kill_switch() {
    let c = pass_ctx_with(|cfg| cfg.no_autofix = true);
    enable(&c, &app(), json!({})).await;
    enable(&c, &compose(), json!({})).await;
    pass(
        &c,
        vec![image(&app(), &[("CVE-1", "critical", true)]), target(Some(&compose()), &[("CVE-2", "critical", true)], true, false, "image")],
        QUIET,
    )
    .await;
    assert!(fixes(&c).is_empty());
    assert!(c.load_json("autofix.json")["dokploy:compose:cmp1"].get("last").is_none(), "nothing is judged with the kill switch");
}

#[tokio::test]
async fn autofix_outside_the_quiet_window() {
    let c = pass_ctx();
    enable(&c, &app(), json!({})).await;
    enable(&c, &compose(), json!({})).await;
    let report =
        vec![image(&app(), &[("CVE-1", "critical", true)]), target(Some(&compose()), &[("CVE-2", "critical", true)], true, false, "image")];
    pass(&c, report, QUIET + 2.0 * 3600.0).await; // 07:10 UTC
    assert!(fixes(&c).is_empty());
    assert!(c.load_json("autofix.json")["dokploy:compose:cmp1"].get("last").is_none(), "nothing is judged outside the window");
}

#[tokio::test]
async fn autofix_skips_are_recorded() {
    let c = pass_ctx();
    enable(&c, &compose(), json!({})).await;
    enable(&c, &app(), json!({})).await;
    enable(&c, &cool(), json!({"allowStateful": true})).await;
    pass(
        &c,
        vec![
            target(Some(&compose()), &[("CVE-1", "critical", true)], true, true, "image"),
            target(Some(&app()), &[("CVE-2", "critical", true)], false, true, "image"),
            target(Some(&cool()), &[("CVE-3", "critical", true)], false, true, "image"),
        ],
        QUIET,
    )
    .await;
    let saved = c.load_json("autofix.json");
    assert_eq!(
        (saved["dokploy:compose:cmp1"]["last"].clone(), saved["dokploy:application:app1"]["last"].clone()),
        (json!({"at": QUIET as i64, "result": "skipped:database"}), json!({"at": QUIET as i64, "result": "skipped:stateful"}))
    );
    assert_eq!(fixes(&c), [("coolify:application:abc123".to_owned(), cool(), vec!["CVE-3".to_owned()], QUIET)]);
    let mut details: Vec<String> = c.audit_rows("autofix_skipped").into_iter().map(|r| r.2).collect();
    details.sort();
    assert_eq!(details, ["dokploy:application:app1 stateful", "dokploy:compose:cmp1 database"]);
}

#[tokio::test]
async fn autofix_busy_server_or_visitors_skip() {
    let c = pass_ctx();
    enable(&c, &app(), json!({})).await;
    let report = || vec![image(&app(), &[("CVE-1", "critical", true)])];
    let lock = c.hold_apt_lock(); // reboot_busy(True): dpkg counts
    pass(&c, report(), QUIET).await;
    drop(lock);
    assert_eq!(c.load_json("autofix.json")["dokploy:application:app1"]["last"]["result"], "skipped:busy");
    c.recent.store(51, Ordering::SeqCst);
    pass(&c, report(), QUIET).await;
    assert_eq!(c.load_json("autofix.json")["dokploy:application:app1"]["last"]["result"], "skipped:busy");
    c.recent.store(50, Ordering::SeqCst);
    pass(&c, report(), QUIET).await;
    assert_eq!(fixes(&c).len(), 1);
}

// --- DeployStateTest ------------------------------------------------------------------------------------------------------

fn rows_route(c: &Ctx) -> Arc<Mutex<Value>> {
    let rows = Arc::new(Mutex::new(json!([])));
    for route in ["deployment.all", "deployment.allByCompose"] {
        let r = rows.clone();
        c.platform.route_fn("dokploy", "GET", route, move |_, _| (200, r.lock().unwrap().clone()));
    }
    rows
}

#[tokio::test]
async fn deploy_state_dokploy_application() {
    let c = Ctx::new();
    let rows = rows_route(&c);
    let since = NOW;
    *rows.lock().unwrap() = json!(["junk", {"status": "done", "createdAt": iso(since - 3600.0)}, {"status": "error"}]);
    assert_eq!(vulns::deploy_state(c.s(), &app(), since, None).await, "pending", "only deployments started by this redeploy count");
    let call = c.platform.last_call();
    assert_eq!((call.2.as_str(), call.3.as_str()), ("deployment.all", "applicationId=app1"));
    rows.lock().unwrap().as_array_mut().unwrap().push(json!({"status": "running", "createdAt": iso(since - 30.0)}));
    assert_eq!(vulns::deploy_state(c.s(), &app(), since, None).await, "pending");
    rows.lock().unwrap().as_array_mut().unwrap().push(json!({"status": "done", "createdAt": iso(since + 5.0)}));
    assert_eq!(vulns::deploy_state(c.s(), &app(), since, None).await, "done");
    rows.lock().unwrap().as_array_mut().unwrap().push(json!({"status": "error", "createdAt": iso(since + 90.0)}));
    assert_eq!(vulns::deploy_state(c.s(), &app(), since, None).await, "error");
    c.platform.route("dokploy", "GET", "deployment.all", 500, json!({"error": "boom"}));
    assert_eq!(vulns::deploy_state(c.s(), &app(), since, None).await, "pending");
    c.platform.route_raw("dokploy", "GET", "deployment.all", 200, "<html>");
    assert_eq!(vulns::deploy_state(c.s(), &app(), since, None).await, "pending");
}

#[tokio::test]
async fn deploy_state_dokploy_compose() {
    let c = Ctx::new();
    let rows = rows_route(&c);
    *rows.lock().unwrap() = json!([{"status": "done", "createdAt": iso(NOW + 1.0)}]);
    assert_eq!(vulns::deploy_state(c.s(), &compose(), NOW, None).await, "done");
    let call = c.platform.last_call();
    assert_eq!((call.2.as_str(), call.3.as_str()), ("deployment.allByCompose", "composeId=cmp1"));
}

#[tokio::test]
async fn deploy_state_coolify() {
    let c = Ctx::new();
    assert_eq!(vulns::deploy_state(c.s(), &cool(), NOW, None).await, "pending");
    assert!(c.platform.calls.lock().unwrap().is_empty(), "no deployment handle, nothing to ask");
    for (status, expected) in
        [("finished", "done"), ("failed", "error"), ("cancelled-by-user", "error"), ("in_progress", "pending"), ("queued", "pending")]
    {
        c.platform.route("coolify", "GET", "deployments/dep1", 200, json!({"status": status}));
        assert_eq!(vulns::deploy_state(c.s(), &cool(), NOW, Some("dep1")).await, expected, "{status}");
    }
    c.platform.route("coolify", "GET", "deployments/dep1", 404, json!({"message": "Not found"}));
    assert_eq!(vulns::deploy_state(c.s(), &cool(), NOW, Some("dep1")).await, "pending");
}

// --- WaitHealthyTest ------------------------------------------------------------------------------------------------------

struct Health {
    c: Ctx,
    polls: Arc<Mutex<Vec<f64>>>,
    sequence: Arc<Mutex<Vec<Vec<Value>>>>,
    codes: Arc<Mutex<Vec<u16>>>,
}

impl Health {
    fn new() -> Self {
        let c = Ctx::new();
        c.owners(&[("web-app", app()), ("other", compose())], &[]);
        let polls: Arc<Mutex<Vec<f64>>> = Arc::default();
        let sequence: Arc<Mutex<Vec<Vec<Value>>>> = Arc::default();
        let codes = Arc::new(Mutex::new(vec![200u16]));
        let (p, s, state) = (polls.clone(), sequence.clone(), c.s().clone());
        c.containers(move || {
            p.lock().unwrap().push(state.now());
            let mut seq = s.lock().unwrap();
            if seq.len() > 1 { seq.remove(0) } else { seq[0].clone() }
        });
        let k = codes.clone();
        c.platform.on_http(move |_| {
            let mut list = k.lock().unwrap();
            if list.len() > 1 { list.remove(0) } else { list[0] }
        });
        Self { c, polls, sequence, codes }
    }

    fn reset(&self, sequence: Vec<Vec<Value>>, codes: Vec<u16>) {
        self.c.set_now(NOW);
        self.polls.lock().unwrap().clear();
        *self.sequence.lock().unwrap() = sequence;
        *self.codes.lock().unwrap() = codes;
    }

    async fn wait(&self, host: Option<&str>, before: Option<u16>) -> (bool, Option<&'static str>) {
        vulns::wait_healthy(self.c.s(), &app(), host, before, &HashSet::new()).await.unwrap()
    }
}

#[tokio::test]
async fn wait_healthy_two_healthy_polls_in_a_row() {
    let h = Health::new();
    h.reset(vec![vec![spec("n1").health("healthy").build(), spec("x").app(Some("other")).running(false).build()]], vec![200]);
    assert_eq!(h.wait(None, None).await, (true, None));
    assert_eq!(h.polls.lock().unwrap().len(), 2);
    assert!(h.c.platform.http_calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn wait_healthy_a_restart_resets_the_streak() {
    let h = Health::new();
    h.reset(vec![vec![bx("n1")], vec![spec("n1").restarting(true).build()], vec![bx("n1")], vec![bx("n1")]], vec![200]);
    assert_eq!(h.wait(None, None).await, (true, None));
    assert_eq!(h.polls.lock().unwrap().len(), 4);
}

#[tokio::test]
async fn wait_healthy_unhealthy_until_the_timeout() {
    let h = Health::new();
    for state in [
        vec![spec("n1").health("starting").build()],
        vec![spec("n1").running(false).build()],
        vec![spec("x").app(Some("other")).build()],
        vec![bx("n1"), spec("n2").health("unhealthy").build()],
        vec![],
    ] {
        h.reset(vec![state], vec![200]);
        assert_eq!(h.wait(None, None).await, (false, Some("unhealthy")));
        assert!(h.c.now() >= NOW + 300.0);
    }
}

#[tokio::test]
async fn wait_healthy_old_containers_do_not_count() {
    let h = Health::new();
    h.reset(vec![vec![bx("old1")]], vec![200]);
    let old: HashSet<String> = ["old1".to_owned()].into();
    assert_eq!(vulns::wait_healthy(h.c.s(), &app(), None, None, &old).await.unwrap(), (false, Some("unhealthy")));
}

#[tokio::test]
async fn wait_healthy_site_errors() {
    let h = Health::new();
    h.reset(vec![vec![bx("n1")]], vec![502]);
    assert_eq!(h.wait(Some("web.example.com"), Some(200)).await, (false, Some("http")));
    assert_eq!(h.c.platform.http_calls.lock().unwrap().last().unwrap(), "web.example.com");
    h.reset(vec![vec![bx("n1")]], vec![502]);
    assert_eq!(
        h.wait(Some("web.example.com"), Some(502)).await,
        (true, None),
        "an error that was there before is not the redeploy's fault"
    );
    h.reset(vec![vec![bx("n1")]], vec![0]);
    assert_eq!(h.wait(Some("web.example.com"), Some(200)).await, (false, Some("http")), "unreachable after the redeploy");
    for code in [404, 301] {
        h.reset(vec![vec![bx("n1")]], vec![code]);
        assert_eq!(h.wait(Some("web.example.com"), Some(200)).await, (true, None));
    }
    h.reset(vec![vec![bx("n1")]], vec![503, 503, 200]);
    assert_eq!(h.wait(Some("web.example.com"), Some(200)).await, (true, None), "the site may need a few seconds");
}

// --- RedeployTest ---------------------------------------------------------------------------------------------------------

#[tokio::test]
async fn redeploy_dokploy() {
    let c = Ctx::new();
    c.platform.route("dokploy", "POST", "compose.redeploy", 200, json!({}));
    assert_eq!(vulns::redeploy(c.s(), &compose()).await, (200, None));
    let call = c.platform.last_call();
    assert_eq!(
        (call.1.as_str(), call.2.as_str(), call.3.as_str(), call.4.as_slice()),
        ("POST", "compose.redeploy", "", b"{\"composeId\": \"cmp1\"}".as_slice())
    );
    assert_eq!(vulns::redeploy(c.s(), &app()).await.0, 404);
}

#[tokio::test]
async fn redeploy_coolify_deployment_handle() {
    let c = Ctx::new();
    for (body, handle) in [
        (json!({"deployments": [{"deployment_uuid": "bad uuid"}, {"deployment_uuid": "dep1"}]}), Some("dep1")),
        (json!({"deployments": []}), None),
        (json!({}), None),
        (json!([{"deployment_uuid": "dep1"}]), None),
        (json!({"deployments": ["junk", {"deployment_uuid": "dep1"}]}), None),
    ] {
        c.platform.route("coolify", "GET", "deploy", 200, body.clone());
        assert_eq!(vulns::redeploy(c.s(), &cool()).await, (200, handle.map(str::to_owned)), "{body}");
    }
    c.platform.route_raw("coolify", "GET", "deploy", 200, "<html>");
    assert_eq!(vulns::redeploy(c.s(), &cool()).await, (200, None));
    let call = c.platform.last_call();
    assert_eq!((call.2.as_str(), call.3.as_str()), ("deploy", "uuid=abc123"));
}

// --- VulnRedeployTest -----------------------------------------------------------------------------------------------------

fn redeploy_ctx() -> Ctx {
    let c = Ctx::new();
    c.owners(&[("web-app", app()), ("pg-main", pg())], &[]);
    c.boxes(vec![spec("x1").app(Some("orphan")).build(), bx("w1"), spec("p1").app(Some("pg-main")).image("postgres:16").build()]);
    c.platform.route("dokploy", "POST", "application.redeploy", 200, json!({}));
    c
}

#[tokio::test]
async fn vuln_redeploy_bad_requests() {
    let c = redeploy_ctx();
    for r in [None, Some(json!(5)), Some(json!("")), Some(json!("x".repeat(301))), Some(json!(["a"]))] {
        let e = vulns::vuln_redeploy(c.s(), r.as_ref()).await.unwrap_err();
        assert_eq!(e.to_string(), "Send the image target to redeploy", "{r:?}");
    }
    assert_eq!(
        vulns::vuln_redeploy(c.s(), Some(&json!("orphan:1"))).await.unwrap_err().to_string(),
        "No owning service found, cannot redeploy"
    );
    assert_eq!(
        vulns::vuln_redeploy(c.s(), Some(&json!("nothing:1"))).await.unwrap_err().to_string(),
        "No owning service found, cannot redeploy"
    );
    assert_eq!(
        vulns::vuln_redeploy(c.s(), Some(&json!("postgres:16"))).await.unwrap_err().to_string(),
        "Only applications and compose services can be redeployed"
    );
    c.deploying(true);
    assert_eq!(
        vulns::vuln_redeploy(c.s(), Some(&json!("web-app:1"))).await.unwrap_err().to_string(),
        "A deployment or update is running, try again after it finishes"
    );
    assert!(c.platform.paths(None, Some("POST")).is_empty());
}

#[tokio::test]
async fn vuln_redeploy_refused_and_accepted() {
    let c = redeploy_ctx();
    c.platform.route("dokploy", "POST", "application.redeploy", 504, json!({"error": "Dokploy did not answer in time"}));
    assert_eq!(vulns::vuln_redeploy(c.s(), Some(&json!("web-app:1"))).await.unwrap_err().to_string(), "The platform refused the redeploy");
    c.platform.route("dokploy", "POST", "application.redeploy", 200, json!({}));
    assert_eq!(vulns::vuln_redeploy(c.s(), Some(&json!("web-app:1"))).await.unwrap(), app());
    assert_eq!(c.platform.paths(None, Some("POST")), ["application.redeploy", "application.redeploy"]);
}

// --- AutofixOneTest -------------------------------------------------------------------------------------------------------

#[derive(Clone)]
struct Fix {
    boxes: Vec<Value>,
    after: Vec<Value>,
    rollback_boxes: Vec<Value>,
    deploys: Vec<Value>,
    outcome: String,
    refuse: bool,
    rollback_code: u16,
    codes: HashMap<String, Vec<u16>>,
}

fn fix_ctx() -> (Ctx, Arc<Mutex<Fix>>) {
    let c = Ctx::new();
    c.real_autofix();
    c.owners(&[("web-app", app()), ("stack", compose())], &[("abc123", cool())]);
    let f = Arc::new(Mutex::new(Fix {
        boxes: vec![spec("old1").created(iso(NOW - 86400.0)).build()],
        after: vec![spec("new1").created(iso(NOW + 5.0)).build()],
        rollback_boxes: vec![spec("rb1").created(iso(NOW + 600.0)).build()],
        deploys: vec![
            json!({"deploymentId": "d0", "status": "done", "createdAt": iso(NOW - 7.0 * 86400.0), "rollbackId": "rb-old"}),
            json!({"deploymentId": "d1", "status": "done", "createdAt": iso(NOW - 86400.0), "rollbackId": "rb-new"}),
            json!({"deploymentId": "d2", "status": "error", "createdAt": iso(NOW - 3600.0), "rollbackId": "rb-bad"}),
            json!({"deploymentId": "d3", "status": "done", "createdAt": iso(NOW - 1800.0)}),
        ],
        outcome: "done".into(),
        refuse: false,
        rollback_code: 200,
        codes: HashMap::new(),
    }));
    let x = f.clone();
    c.containers(move || x.lock().unwrap().boxes.clone());
    let x = f.clone();
    c.platform.on_http(move |host| {
        let mut fx = x.lock().unwrap();
        let list = fx.codes.entry(host.to_owned()).or_insert_with(|| vec![200]);
        if list.len() > 1 { list.remove(0) } else { list[0] }
    });
    let p = &c.platform;
    p.route(
        "dokploy",
        "GET",
        "domain.byApplicationId",
        200,
        json!([{"host": "BAD HOST"}, {"host": "web.example.com"}, "junk", {"host": "www.example.com"}]),
    );
    p.route("dokploy", "GET", "domain.byComposeId", 200, json!([]));
    for route in ["deployment.all", "deployment.allByCompose"] {
        let x = f.clone();
        p.route_fn("dokploy", "GET", route, move |_, _| (200, Value::Array(x.lock().unwrap().deploys.clone())));
    }
    for route in ["application.redeploy", "compose.redeploy"] {
        let (x, state) = (f.clone(), c.s().clone());
        p.route_fn("dokploy", "POST", route, move |_, _| {
            let mut fx = x.lock().unwrap();
            if fx.refuse {
                return (500, json!({"error": "Internal Server Error"}));
            }
            let entry = json!({"deploymentId": "dnew", "status": fx.outcome, "createdAt": iso(state.now())});
            fx.deploys.push(entry);
            fx.boxes = fx.after.clone();
            (200, json!({}))
        });
    }
    let x = f.clone();
    p.route_fn("dokploy", "POST", "rollback.rollback", move |_, _| {
        let mut fx = x.lock().unwrap();
        if fx.rollback_code < 300 {
            fx.boxes = fx.rollback_boxes.clone();
            fx.codes.clear();
        }
        (fx.rollback_code, json!({}))
    });
    (c, f)
}

fn result(c: &Ctx, key: &str) -> Value {
    c.load_json("autofix.json")[key].clone()
}

async fn fix_app(c: &Ctx, critical: &[&str]) {
    let critical: Vec<String> = critical.iter().map(|s| (*s).to_owned()).collect();
    vulns::autofix_one(c.s(), "dokploy:application:app1", &app(), &critical, NOW).await.unwrap();
}

#[tokio::test]
async fn autofix_one_success() {
    let (c, _) = fix_ctx();
    fix_app(&c, &["CVE-1", "CVE-2"]).await;
    let saved = result(&c, "dokploy:application:app1");
    assert_eq!((saved["lastAttempt"].clone(), saved["last"]["result"].clone()), (json!(NOW as i64), json!("done")));
    let done = c.event("autofix_done");
    assert_eq!((done["serviceId"].clone(), done["message"].clone()), (json!("app1"), json!("web redeployed and healthy")));
    let hosts: HashSet<String> = c.platform.http_calls.lock().unwrap().iter().cloned().collect();
    assert_eq!(hosts, HashSet::from(["web.example.com".to_owned()]), "the first valid domain is checked");
    assert_eq!(c.audit_rows("autofix_redeploy").pop().unwrap().2, "dokploy:application:app1 CVE-1,CVE-2");
    assert_eq!(c.audit_rows("autofix_done").pop().unwrap().2, "dokploy:application:app1");
    assert!(!c.platform.paths(None, None).contains(&"rollback.rollback".to_owned()));
}

#[tokio::test]
async fn autofix_one_names_at_most_five_cves() {
    let (c, _) = fix_ctx();
    fix_app(&c, &["C1", "C2", "C3", "C4", "C5", "C6"]).await;
    assert_eq!(c.audit_rows("autofix_redeploy").pop().unwrap().2, "dokploy:application:app1 C1,C2,C3,C4,C5");
}

#[tokio::test]
async fn autofix_one_refused_redeploy_is_not_polled_or_rolled_back() {
    let (c, f) = fix_ctx();
    f.lock().unwrap().refuse = true;
    fix_app(&c, &["CVE-1"]).await;
    assert_eq!(result(&c, "dokploy:application:app1")["last"]["result"], "failed:refused");
    let failed = c.event("autofix_failed");
    assert_eq!(failed["message"], "web: the platform refused the redeploy. Nothing was rolled back.");
    assert_eq!(failed["result"], "failed:refused");
    assert_eq!(c.platform.paths(None, Some("POST")), ["application.redeploy"]);
    assert_eq!(c.now(), NOW);
    assert_eq!(c.audit_rows("autofix_failed").pop().unwrap().2, "dokploy:application:app1 failed:refused");
}

#[tokio::test]
async fn autofix_one_failed_deployment_is_not_rolled_back_by_the_agent() {
    let (c, f) = fix_ctx();
    f.lock().unwrap().outcome = "error".into();
    fix_app(&c, &["CVE-1"]).await;
    assert_eq!(result(&c, "dokploy:application:app1")["last"]["result"], "failed:error");
    assert!(c.event("autofix_failed")["message"].as_str().unwrap().contains("the deployment failed"));
    assert!(!c.platform.paths(None, None).contains(&"rollback.rollback".to_owned()));
}

#[tokio::test]
async fn autofix_one_deployment_that_never_finishes() {
    let (c, f) = fix_ctx();
    f.lock().unwrap().outcome = "running".into();
    fix_app(&c, &["CVE-1"]).await;
    assert_eq!(result(&c, "dokploy:application:app1")["last"]["result"], "failed:timeout");
    assert!(c.now() >= NOW + 1800.0);
    assert!(c.event("autofix_failed")["message"].as_str().unwrap().contains("did not finish in 30 min"));
}

#[tokio::test]
async fn autofix_one_unhealthy_redeploy_rolls_back_to_the_last_good_deployment() {
    let (c, f) = fix_ctx();
    f.lock().unwrap().after = vec![spec("new1").created(iso(NOW + 5.0)).restarting(true).build()];
    fix_app(&c, &["CVE-1"]).await;
    assert_eq!(result(&c, "dokploy:application:app1")["last"]["result"], "failed:unhealthy:rolled_back");
    let rollback: Vec<_> = c.platform.calls.lock().unwrap().iter().filter(|x| x.2 == "rollback.rollback").cloned().collect();
    assert_eq!(serde_json::from_slice::<Value>(&rollback[0].4).unwrap(), json!({"rollbackId": "rb-new"}));
    let failed = c.event("autofix_failed");
    assert!(failed["message"].as_str().unwrap().contains("Rolled back to the previous version."));
    assert!(failed["messageFr"].as_str().unwrap().contains("Retour à la version précédente."));
}

#[tokio::test]
async fn autofix_one_failed_rollback_is_reported() {
    let (c, f) = fix_ctx();
    {
        let mut fx = f.lock().unwrap();
        fx.after = vec![spec("new1").created(iso(NOW + 5.0)).running(false).build()];
        fx.rollback_code = 500;
    }
    fix_app(&c, &["CVE-1"]).await;
    assert_eq!(result(&c, "dokploy:application:app1")["last"]["result"], "failed:unhealthy:rollback_failed");
    assert!(c.event("autofix_failed")["message"].as_str().unwrap().contains("Rollback failed, check it now."));
}

#[tokio::test]
async fn autofix_one_rollback_that_stays_unhealthy() {
    let (c, f) = fix_ctx();
    {
        let mut fx = f.lock().unwrap();
        fx.after = vec![spec("new1").created(iso(NOW + 5.0)).running(false).build()];
        fx.rollback_boxes = fx.after.clone();
    }
    fix_app(&c, &["CVE-1"]).await;
    assert_eq!(result(&c, "dokploy:application:app1")["last"]["result"], "failed:unhealthy:rollback_failed");
}

#[tokio::test]
async fn autofix_one_no_good_deployment_to_roll_back_to() {
    let (c, f) = fix_ctx();
    {
        let mut fx = f.lock().unwrap();
        fx.deploys = vec![
            json!({"status": "error", "createdAt": iso(NOW - 60.0), "rollbackId": "rb-bad"}),
            json!("junk"),
            json!({"status": "done", "rollbackId": "rb-x"}),
        ];
        fx.after = vec![spec("new1").created(iso(NOW + 5.0)).running(false).build()];
    }
    fix_app(&c, &["CVE-1"]).await;
    assert_eq!(result(&c, "dokploy:application:app1")["last"]["result"], "failed:unhealthy");
    assert!(c.event("autofix_failed")["message"].as_str().unwrap().contains("Nothing was rolled back."));
}

#[tokio::test]
async fn autofix_one_site_broken_by_the_redeploy() {
    let (c, f) = fix_ctx();
    f.lock().unwrap().codes.insert("web.example.com".into(), vec![200, 502]);
    fix_app(&c, &["CVE-1"]).await;
    assert_eq!(result(&c, "dokploy:application:app1")["last"]["result"], "failed:http:rolled_back");
    assert!(c.event("autofix_failed")["message"].as_str().unwrap().contains("the site answers with an error"));
}

#[tokio::test]
async fn autofix_one_compose_without_domain_has_no_rollback() {
    let (c, f) = fix_ctx();
    f.lock().unwrap().after = vec![spec("new1").app(Some("stack")).created(iso(NOW + 5.0)).running(false).build()];
    vulns::autofix_one(c.s(), "dokploy:compose:cmp1", &compose(), &["CVE-1".to_owned()], NOW).await.unwrap();
    assert!(c.platform.http_calls.lock().unwrap().is_empty());
    assert_eq!(result(&c, "dokploy:compose:cmp1")["last"]["result"], "failed:unhealthy");
    assert_eq!(c.platform.paths(None, Some("POST")), ["compose.redeploy"]);
    assert!(!c.platform.paths(None, None).contains(&"deployment.all".to_owned()));
}

#[tokio::test]
async fn autofix_one_coolify_application() {
    let (c, f) = fix_ctx();
    let cool_box = |cid: &'static str, created: String| spec(cid).app(None).name(&format!("abc123-{cid}")).created(created).build();
    {
        let mut fx = f.lock().unwrap();
        fx.boxes = vec![cool_box("old1", iso(NOW - 86400.0))];
        fx.after = vec![cool_box("new1", iso(NOW + 5.0))];
    }
    c.platform.route(
        "coolify",
        "GET",
        "applications/abc123",
        200,
        json!({"fqdn": "https://App.example.com:8443/x, http://www.example.com"}),
    );
    let x = f.clone();
    c.platform.route_fn("coolify", "GET", "deploy", move |_, _| {
        let mut fx = x.lock().unwrap();
        fx.boxes = fx.after.clone();
        (200, json!({"deployments": [{"deployment_uuid": "dep1"}]}))
    });
    c.platform.route("coolify", "GET", "deployments/dep1", 200, json!({"status": "finished"}));
    vulns::autofix_one(c.s(), "coolify:application:abc123", &cool(), &["CVE-1".to_owned()], NOW).await.unwrap();
    assert_eq!(result(&c, "coolify:application:abc123")["last"]["result"], "done");
    let hosts: HashSet<String> = c.platform.http_calls.lock().unwrap().iter().cloned().collect();
    assert_eq!(hosts, HashSet::from(["app.example.com".to_owned()]));
    assert!(c.platform.paths(Some("dokploy"), None).is_empty());
}

#[tokio::test]
async fn autofix_one_coolify_service_has_no_domain_lookup() {
    let (c, _) = fix_ctx();
    let s = svc("coolify", "service", "svc9", "svc");
    c.platform.route("coolify", "GET", "deploy", 200, json!({"deployments": [{"deployment_uuid": "dep9"}]}));
    c.platform.route("coolify", "GET", "deployments/dep9", 200, json!({"status": "failed"}));
    vulns::autofix_one(c.s(), "coolify:service:svc9", &s, &["CVE-1".to_owned()], NOW).await.unwrap();
    assert_eq!(result(&c, "coolify:service:svc9")["last"]["result"], "failed:error");
    assert!(!c.platform.paths(None, None).contains(&"applications/svc9".to_owned()));
}

#[tokio::test]
async fn autofix_one_the_old_container_does_not_count_as_a_healthy_redeploy() {
    let (c, f) = fix_ctx();
    {
        let mut fx = f.lock().unwrap();
        fx.after = fx.boxes.clone(); // the deployment says done but the new task never replaced the old one
    }
    fix_app(&c, &["CVE-1"]).await;
    assert!(!c.kinds().contains(&"autofix_done".to_owned()));
    assert!(result(&c, "dokploy:application:app1")["last"]["result"].as_str().unwrap().starts_with("failed:unhealthy"));
}

#[tokio::test]
async fn autofix_pass_runs_the_real_fix_through_the_seams() {
    // AuditTest's end to end: an enabled application with a fixable critical in the quiet window is redeployed.
    let (c, _) = fix_ctx();
    enable(&c, &app(), json!({})).await;
    pass(&c, vec![image(&app(), &[("CVE-1", "critical", true)])], QUIET).await;
    assert_eq!(result(&c, "dokploy:application:app1")["last"]["result"], "done");
    assert_eq!(result(&c, "dokploy:application:app1")["lastAttempt"], json!(QUIET as i64));
}
