//! Live logs (Python test_api `LogsTest`, test_routes `StreamContainerTest`, `StreamDeploymentTest`,
//! `AuthedGetTest.test_container_logs_tail_must_be_a_number`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::{ProcApp, app, revoke, running, stream, wait_for};
use helm_apps::logs::LogTiming;
use helm_core::runner::{Cmd, Output};
use helm_core::testing::TestApp;
use http::Method;
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use pretty_assertions::assert_eq;
use serde_json::{Value, json};
use std::time::Duration;

fn quote(path: &str) -> String {
    utf8_percent_encode(path, NON_ALPHANUMERIC).to_string()
}

/// Python LogsTest's fake docker: `inspect` prints the real name, `logs -f` one line per container.
fn docker_names(t: &TestApp) {
    t.runner.on_fn(&["docker", "inspect", "--format", "{{.Name}}"], |cmd: &Cmd| {
        let name = cmd.argv.last().cloned().unwrap_or_default();
        let real = match name.as_str() {
            "abc123" => "/dokploy-postgres.1.x",
            "web" | "def456" => "/web",
            _ => "",
        };
        Ok(Output { code: Some(if real.is_empty() { 1 } else { 0 }), stdout: format!("{real}\n"), stderr: String::new() })
    });
    for name in ["web", "abc123", "def456", "coolify-db", "stalwart", "dokploy-postgres"] {
        for tail in ["200", "5"] {
            t.runner.on_stream(
                &["docker", "logs", "-f", "--timestamps", "--tail", tail, name],
                &[&format!("2026-12-01T10:00:00.000000000Z hello from {name}")],
            );
        }
    }
}

// -------------------------------------------------------------------------------------------------------- LogsTest

#[tokio::test]
async fn member_cannot_read_platform_logs() {
    let t = app();
    docker_names(&t);
    for name in ["dokploy-postgres", "abc123", "coolify-db", "stalwart", "Traefik", "helm-agent", "crowdsec"] {
        let r = t.get(&t.member, &format!("/logs/container/{name}")).await;
        assert_eq!((r.status.as_u16(), r.error()), (403, "Only the owner phone can read this container's logs".to_owned()), "{name}");
    }
    assert!(!t.runner.called(&["docker", "logs"]), "no log was read for a refused member");
    let r = t.request(Method::GET, "/logs/container/abc123").signed(&t.member).french().send().await;
    assert_eq!(r.status, 403);
}

#[tokio::test]
async fn member_reads_app_logs_and_owner_reads_all() {
    let t = app();
    docker_names(&t);
    let r = t.get(&t.member, "/logs/container/web").await;
    assert_eq!(r.status, 200);
    assert_eq!(r.header("content-type"), Some("text/event-stream"));
    assert_eq!(r.header("cache-control"), Some("no-store"));
    assert_eq!(r.header("x-accel-buffering"), Some("no"));
    assert_eq!(r.text(), "event: line\ndata: {\"t\": \"2026-12-01T10:00:00Z\", \"line\": \"hello from web\"}\n\n");
    assert!(t.runner.called(&["docker", "inspect", "--format", "{{.Name}}", "web"]));
    t.runner.clear_calls();
    let r = t.get(&t.owner, "/logs/container/abc123").await;
    assert!(r.text().contains("hello from abc123"));
    assert!(!t.runner.called(&["docker", "inspect"]), "the owner reads every container without an inspect");
    let r = t.get(&t.member, "/logs/container/def456").await;
    assert!(r.text().contains("hello from def456"), "the inspected name decides, not the id");
}

#[tokio::test]
async fn bad_name() {
    let t = app();
    for path in ["/logs/container/..%2fetc", "/logs/container/", "/logs/container/-x", "/logs/container/a;b"] {
        let r = t.get(&t.member, path).await;
        assert_eq!((r.status.as_u16(), r.error()), (400, "Bad container name".to_owned()), "{path}");
    }
    let r = t.request(Method::GET, "/logs/container/..%2fetc").signed(&t.member).french().send().await;
    assert_eq!(r.error(), "Nom de conteneur invalide");
    assert!(t.runner.calls().is_empty(), "nothing runs for a bad name");
}

#[tokio::test]
async fn last_segment_is_the_name() {
    let t = app();
    docker_names(&t);
    let r = t.get(&t.owner, "/logs/container/anything/web").await;
    assert!(r.text().contains("hello from web"), "Python took path.rsplit('/', 1)[1]");
}

#[tokio::test]
async fn tail_must_be_a_number_and_is_clamped() {
    let t = app();
    let r = t.get(&t.owner, "/logs/container/web?tail=abc").await;
    assert_eq!((r.status.as_u16(), r.error()), (400, "invalid literal for int() with base 10: 'abc'".to_owned()));
    assert_eq!(t.get(&t.owner, "/logs/container/web?tail=1e9").await.status, 400);
    let r = t.get(&t.owner, "/logs/container/..bad?tail=abc").await;
    assert_eq!(r.error(), "invalid literal for int() with base 10: 'abc'", "tail is read before the name is checked");
    for (q, used) in [("", "200"), ("?tail=0", "1"), ("?tail=-5", "1"), ("?tail=99999", "2000"), ("?tail=37", "37"), ("?tail=", "200")] {
        t.runner.clear_calls();
        t.runner.on_stream(&["docker", "logs"], &[]);
        assert_eq!(t.get(&t.owner, &format!("/logs/container/web{q}")).await.status, 200, "{q}");
        let calls = t.runner.calls_to(&["docker", "logs"]);
        assert_eq!(calls[0].argv, ["docker", "logs", "-f", "--timestamps", "--tail", used, "web"], "{q}");
    }
}

#[tokio::test]
async fn docker_missing_is_an_internal_error() {
    let t = app();
    let r = t.get(&t.owner, "/logs/container/web").await;
    assert_eq!((r.status.as_u16(), r.error()), (500, "The agent hit an internal error, it was logged".to_owned()));
}

#[tokio::test]
async fn unsigned_is_refused_before_anything_runs() {
    let t = app();
    assert_eq!(t.request(Method::GET, "/logs/container/web").send().await.status, 401);
    assert_eq!(t.request(Method::GET, "/logs/deployment?path=/etc/passwd").send().await.status, 401);
    assert!(t.runner.calls().is_empty());
}

// ------------------------------------------------------------------------------------------- StreamContainerTest

fn many_lines(n: usize) -> Vec<String> {
    (0..n).map(|i| format!("2026-12-01T10:00:00.000000000Z line {i}")).collect()
}

#[tokio::test]
async fn revoked_phone_stops_reading_logs() {
    let t = app();
    docker_names(&t);
    let lines = many_lines(1000);
    let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
    t.runner.on_stream(&["docker", "logs", "-f", "--timestamps", "--tail", "5", "web"], &refs);
    let mut s = stream(&t, &t.member, "/logs/container/web?tail=5").await;
    assert_eq!(s.status, 200);
    revoke(&t.state, "member");
    assert_eq!(s.event().await, Some(("line".into(), json!({"t": "2026-12-01T10:00:00Z", "line": "line 0"}))));
    assert_eq!(s.event().await, None, "the stream ends at the first check");
}

#[tokio::test]
async fn revocation_is_checked_every_200_lines() {
    let t = app();
    docker_names(&t);
    let lines = many_lines(1000);
    let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
    t.runner.on_stream(&["docker", "logs", "-f"], &refs);
    let mut s = stream(&t, &t.member, "/logs/container/web").await;
    for i in 0..150 {
        assert_eq!(s.event().await.unwrap().1["line"], format!("line {i}"));
    }
    revoke(&t.state, "member");
    let rest = s.rest().await;
    assert_eq!(rest.len(), 51, "lines 150..=200, then the check at line 200 ends it");
    assert_eq!(rest.last().unwrap().1["line"], "line 200");
}

#[tokio::test]
async fn a_finished_docker_ends_the_stream() {
    let t = app();
    docker_names(&t);
    let lines = many_lines(450);
    let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
    t.runner.on_stream(&["docker", "logs", "-f"], &refs);
    let mut s = stream(&t, &t.owner, "/logs/container/web").await;
    assert_eq!(s.rest().await.len(), 450);
}

#[tokio::test(flavor = "multi_thread")]
async fn client_that_leaves_stops_docker_logs() {
    let app = ProcApp::new(
        "case \"$1\" in\n inspect) echo /web ;;\n logs) echo $$ > \"$D/logs.pid\"; i=0; while true; do echo \"2026-12-01T10:00:00.000000000Z line $i\"; i=$((i+1)); sleep 0.01; done ;;\nesac",
    );
    let mut s = app.stream(&app.member, "/logs/container/web").await;
    assert_eq!(s.status, 200);
    assert_eq!(s.event().await.unwrap().0, "line");
    let pid = app.pid().unwrap();
    assert!(running(pid));
    s.close();
    assert!(wait_for(|| !running(pid), 10).await, "docker logs is stopped");
}

#[tokio::test(flavor = "multi_thread")]
async fn revoked_phone_kills_docker_logs() {
    let app = ProcApp::new(
        "case \"$1\" in\n inspect) echo /web ;;\n logs) echo $$ > \"$D/logs.pid\"; i=0; while true; do echo \"2026-12-01T10:00:00.000000000Z line $i\"; i=$((i+1)); sleep 0.001; done ;;\nesac",
    );
    let mut s = app.stream(&app.member, "/logs/container/web?tail=5").await;
    assert_eq!(s.event().await.unwrap().1["line"], "line 0");
    revoke(&app.state, "member");
    let rest = s.rest().await;
    assert!(rest.len() <= 200, "{}", rest.len());
    let pid = app.pid().unwrap();
    assert!(wait_for(|| !running(pid), 10).await, "docker logs is stopped");
}

#[tokio::test(flavor = "multi_thread")]
async fn shutdown_ends_the_stream() {
    let app = ProcApp::new(
        "case \"$1\" in\n logs) echo $$ > \"$D/logs.pid\"; while true; do echo \"2026-12-01T10:00:00.000000000Z x\"; sleep 0.01; done ;;\nesac",
    );
    let mut s = app.stream(&app.owner, "/logs/container/web").await;
    assert!(s.event().await.is_some());
    app.state.shutdown.cancel();
    let started = std::time::Instant::now();
    s.rest().await;
    assert!(started.elapsed() < Duration::from_secs(5));
    let pid = app.pid().unwrap();
    assert!(wait_for(|| !running(pid), 10).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn real_docker_stderr_is_merged() {
    let app = ProcApp::new(
        "case \"$1\" in\n logs) printf '2026-12-01T10:00:00.1Z out\\n'; printf '2026-12-01T10:00:01.1Z err é\\n' >&2 ;;\nesac",
    );
    let mut s = app.stream(&app.owner, "/logs/container/web").await;
    let mut lines: Vec<String> = s.rest().await.into_iter().map(|e| e.1["line"].as_str().unwrap().to_owned()).collect();
    lines.sort();
    assert_eq!(lines, ["err é", "out"], "Python stderr=STDOUT: the container's stderr is part of the stream");
}

/// Python decodes `docker logs` with `errors="replace"`. helm-core's `SystemRunner::stream` reads lines with
/// a single merged pipe decoded line by line with replacement.
#[tokio::test(flavor = "multi_thread")]
async fn real_docker_with_stderr_and_invalid_utf8() {
    let app = ProcApp::new(
        "case \"$1\" in\n logs) printf '2026-12-01T10:00:00.1Z out\\n'; printf '2026-12-01T10:00:01.1Z err \\377\\n' >&2 ;;\nesac",
    );
    let mut s = app.stream(&app.owner, "/logs/container/web").await;
    let mut lines: Vec<String> = s.rest().await.into_iter().map(|e| e.1["line"].as_str().unwrap().to_owned()).collect();
    lines.sort();
    assert_eq!(lines, ["err \u{fffd}", "out"], "stderr is merged and decoded with replacement");
}

// --------------------------------------------------------------------------------------- StreamDeploymentTest

fn deploy_app() -> (TestApp, std::path::PathBuf) {
    let t = app();
    t.state.module::<LogTiming>().set_tick(Duration::from_millis(1));
    let log = t.host("/etc/dokploy/logs/app-1.log");
    t.write(&log, "step 1\nstep 2\n");
    (t, log)
}

#[tokio::test]
async fn streams_the_file_then_ends() {
    let (t, log) = deploy_app();
    for path in [log.to_string_lossy().into_owned(), "/etc/dokploy/logs/app-1.log".to_owned()] {
        let mut s = stream(&t, &t.member, &format!("/logs/deployment?path={}", quote(&path))).await;
        assert_eq!(s.status, 200, "{path}");
        assert_eq!(s.headers.get("content-type").unwrap(), "text/event-stream");
        let (name, data) = s.event().await.unwrap();
        assert_eq!((name.as_str(), &data["line"]), ("line", &json!("step 1")));
        let t_field = data["t"].as_str().unwrap();
        assert_eq!(t_field, helm_apps::util::utc_stamp(t.state.unix()));
        assert_eq!(s.event().await.unwrap().1["line"], "step 2");
        assert_eq!(s.event().await, Some(("end".into(), json!({}))));
        assert_eq!(s.event().await, None);
    }
}

#[tokio::test]
async fn nested_folders_and_inner_links_are_logs_too() {
    let (t, log) = deploy_app();
    let nested = t.host("/etc/dokploy/logs/shop-web/deploy-1.log");
    t.write(&nested, "nested\r\nline\rcr\n");
    std::os::unix::fs::symlink(&log, t.host("/etc/dokploy/logs/latest.log")).unwrap();
    let mut s = stream(&t, &t.owner, &format!("/logs/deployment?path={}", quote("/etc/dokploy/logs/shop-web/deploy-1.log"))).await;
    let lines: Vec<Value> = s.rest().await.into_iter().map(|e| e.1.get("line").cloned().unwrap_or(Value::Null)).collect();
    assert_eq!(lines, [json!("nested"), json!("line"), json!("cr"), Value::Null], "\\r\\n and \\r end lines like Python's text mode");
    let mut s = stream(&t, &t.owner, &format!("/logs/deployment?path={}", quote("/etc/dokploy/logs/latest.log"))).await;
    assert_eq!(s.event().await.unwrap().1["line"], "step 1", "a link to a log in the folder is fine");
}

#[tokio::test]
async fn follows_the_file_while_it_grows() {
    let (t, log) = deploy_app();
    t.state.module::<LogTiming>().set_tick(Duration::from_millis(20));
    let mut s = stream(&t, &t.owner, &format!("/logs/deployment?path={}", quote(&log.to_string_lossy()))).await;
    assert_eq!(s.event().await.unwrap().1["line"], "step 1");
    assert_eq!(s.event().await.unwrap().1["line"], "step 2");
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new().append(true).open(&log).unwrap();
    f.write_all(b"step 3\n").unwrap();
    assert_eq!(s.event().await.unwrap().1["line"], "step 3");
    f.write_all(b"partial").unwrap();
    assert_eq!(s.event().await.unwrap().1["line"], "partial", "a line without its end is sent at the end of the file");
    assert_eq!(s.event().await.unwrap().0, "end");
}

#[tokio::test]
async fn revoked_phone_stops_streaming() {
    let (t, log) = deploy_app();
    t.state.module::<LogTiming>().set_tick(Duration::from_millis(50));
    let mut s = stream(&t, &t.member, &format!("/logs/deployment?path={}", quote(&log.to_string_lossy()))).await;
    assert_eq!(s.event().await.unwrap().1["line"], "step 1");
    revoke(&t.state, "member");
    let started = std::time::Instant::now();
    s.event().await;
    assert_eq!(s.event().await, Some(("end".into(), json!({}))));
    assert!(started.elapsed() < Duration::from_secs(3));
}

#[tokio::test]
async fn shutdown_ends_a_deployment_stream() {
    let (t, log) = deploy_app();
    t.state.module::<LogTiming>().set_tick(Duration::from_secs(1));
    let mut s = stream(&t, &t.owner, &format!("/logs/deployment?path={}", quote(&log.to_string_lossy()))).await;
    assert_eq!(s.event().await.unwrap().1["line"], "step 1");
    assert_eq!(s.event().await.unwrap().1["line"], "step 2");
    t.state.shutdown.cancel();
    let started = std::time::Instant::now();
    assert_eq!(s.event().await.unwrap().0, "end");
    assert!(started.elapsed() < Duration::from_secs(3));
}

#[tokio::test]
async fn only_files_under_the_deployment_log_folder() {
    let (t, _log) = deploy_app();
    let logs_dir = t.host("/etc/dokploy/logs");
    let logs = format!("{}/", logs_dir.display());
    let sibling = t.host("/etc/dokploy/logs-evil");
    t.write(&sibling.join("x.log"), "not yours\n");
    t.write(&t.host("/etc/passwd"), "root:x:0:0\n");
    let secret_db = t.state.config.paths.state.join("helm.db");
    std::os::unix::fs::symlink(&secret_db, logs_dir.join("link.log")).unwrap();
    std::os::unix::fs::symlink(t.host("/etc"), logs_dir.join("etc-dir")).unwrap();
    let fifo = logs_dir.join("pipe.log");
    nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR).unwrap();
    let cases = [
        "/etc/passwd".to_owned(),
        t.host("/etc/passwd").display().to_string(),
        format!("{logs}../../../var/lib/helm-agent/helm.db"),
        "/etc/dokploy/logs/../../../var/lib/helm-agent/helm.db".to_owned(),
        format!("{logs}/../../passwd"),
        format!("{}/x.log", sibling.display()),
        "/etc/dokploy/logs-evil/x.log".to_owned(),
        logs_dir.join("link.log").display().to_string(),
        "/etc/dokploy/logs/etc-dir/passwd".to_owned(),
        "/etc/dokploy/logs/pipe.log".to_owned(),
        logs.clone(),
        logs_dir.display().to_string(),
        "/etc/dokploy/logs/".to_owned(),
        format!("{logs}missing.log"),
        String::new(),
        "app-1.log".to_owned(),
        "../app-1.log".to_owned(),
        "/etc/dokploy/logs/app-1.log\0x".to_owned(),
    ];
    for path in &cases {
        let r = t.get(&t.owner, &format!("/logs/deployment?path={}", quote(path))).await;
        assert_eq!((r.status.as_u16(), r.json()), (400, json!({"error": "Unknown deployment log"})), "{path}");
    }
    let r = t.get(&t.owner, "/logs/deployment").await;
    assert_eq!(r.status, 400, "no path at all");
    let r = t.request(Method::GET, "/logs/deployment?path=/etc/shadow").signed(&t.owner).french().send().await;
    assert_eq!((r.status.as_u16(), r.json()), (400, json!({"error": "Log de déploiement inconnu"})));
}

#[tokio::test]
async fn a_missing_logs_folder_refuses_every_path() {
    let t = app();
    std::fs::remove_dir_all(t.host("/etc/dokploy/logs")).unwrap();
    let r = t.get(&t.owner, "/logs/deployment?path=/etc/dokploy/logs/app-1.log").await;
    assert_eq!(r.error(), "Unknown deployment log");
}
