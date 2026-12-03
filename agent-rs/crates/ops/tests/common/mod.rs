//! Helpers shared by the ops integration tests.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use axum::body::Body;
use helm_core::AppState;
use helm_core::runner::{Cmd, Output};
use helm_core::testing::{TestApp, TestDevice};
use http::{HeaderMap, Method, Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Map, Value, json};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tower::ServiceExt;

/// A swarm task id: 25 lowercase letters and digits.
pub const TASK: &str = "q1w2e3r4t5y6u7i8o9p0a1s2d";

pub const OWNER_ONLY: &str = "Only the owner phone can do this";

pub fn app() -> TestApp {
    TestApp::new(helm_ops::router())
}

/// Writes a host file (`/proc/x` -> `<root>/proc/x`).
pub fn put(t: &TestApp, path: &str, text: &str) {
    t.write(&t.host(path), text);
}

/// The published events (history), oldest first.
pub fn events(state: &AppState) -> Vec<Map<String, Value>> {
    state.events.history().iter().map(|e| (**e).clone()).collect()
}

/// The published events of one kind.
pub fn events_of(state: &AppState, kind: &str) -> Vec<Map<String, Value>> {
    events(state).into_iter().filter(|e| e.get("kind") == Some(&json!(kind))).collect()
}

/// Exit 0 with stdout.
pub fn ok(stdout: &str) -> Output {
    Output { code: Some(0), stdout: stdout.into(), stderr: String::new() }
}

/// Runs a SQL statement on the agent database.
pub fn sql(state: &AppState, statement: &str, params: Vec<Value>) {
    let statement = statement.to_owned();
    state
        .db
        .with(move |con| {
            let params: Vec<rusqlite::types::Value> = params
                .iter()
                .map(|v| match v {
                    Value::Number(n) if n.is_i64() => rusqlite::types::Value::Integer(n.as_i64().unwrap()),
                    Value::String(s) => rusqlite::types::Value::Text(s.clone()),
                    Value::Null => rusqlite::types::Value::Null,
                    other => rusqlite::types::Value::Text(other.to_string()),
                })
                .collect();
            con.execute(&statement, rusqlite::params_from_iter(params))
        })
        .unwrap();
}

pub fn revoke(state: &AppState, id: &str) {
    sql(state, "UPDATE devices SET revoked=1 WHERE id=?", vec![json!(id)]);
}

pub async fn wait_for(mut check: impl FnMut() -> bool, secs: u64) -> bool {
    let end = std::time::Instant::now() + Duration::from_secs(secs);
    while std::time::Instant::now() < end {
        if check() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    check()
}

/// A response whose body is read frame by frame.
pub struct SseReader {
    pub status: StatusCode,
    pub headers: HeaderMap,
    body: Option<Body>,
    buf: String,
}

impl SseReader {
    async fn fill(&mut self) -> bool {
        let Some(body) = self.body.as_mut() else { return false };
        match tokio::time::timeout(Duration::from_secs(10), body.frame()).await {
            Ok(Some(Ok(frame))) => {
                if let Ok(bytes) = frame.into_data() {
                    self.buf.push_str(std::str::from_utf8(&bytes).unwrap());
                }
                true
            }
            _ => {
                self.body = None;
                false
            }
        }
    }

    /// The next raw block (up to and including the blank line), keepalives included; None at the end.
    pub async fn block(&mut self) -> Option<String> {
        loop {
            if let Some(end) = self.buf.find("\n\n") {
                return Some(self.buf.drain(..end + 2).collect());
            }
            if !self.fill().await {
                return None;
            }
        }
    }

    /// The next `(event, data)`, skipping keepalives; None at the end of the stream.
    pub async fn event(&mut self) -> Option<(String, Value)> {
        loop {
            let block = self.block().await?;
            if block.starts_with(':') {
                continue;
            }
            let mut name = String::new();
            let mut data = Value::Null;
            for line in block.lines() {
                if let Some(n) = line.strip_prefix("event: ") {
                    name = n.to_owned();
                } else if let Some(d) = line.strip_prefix("data: ") {
                    data = serde_json::from_str(d).unwrap();
                }
            }
            return Some((name, data));
        }
    }

    /// The client leaves.
    pub fn close(&mut self) {
        self.body = None;
    }
}

/// A signed GET opened as a stream.
pub async fn stream(t: &TestApp, device: &TestDevice, target: &str) -> SseReader {
    let req: Request<Body> = t.request(Method::GET, target).signed(device).build();
    let resp = t.router.clone().oneshot(req).await.unwrap();
    let (parts, body) = resp.into_parts();
    SseReader { status: parts.status, headers: parts.headers, body: Some(body), buf: String::new() }
}

// ------------------------------------------------------------------------------------------------ fake Postgres

/// Python test_platform `PG_CONTAINER`.
pub fn pg_container() -> Value {
    json!({"Name": format!("/shop-db.1.{TASK}"), "Config": {"Image": "postgres:16-alpine", "Env": ["POSTGRES_USER=shop", "POSTGRES_DB=shopdb",
        "POSTGRES_PASSWORD=pw", "PGDATA=/var/lib/postgresql/data"]}})
}

/// Python test_platform `PG_ANSWERS`.
pub fn pg_answers() -> Map<String, Value> {
    let v = json!({
        "databases": {"out": "datname\tpg_database_size\nshopdb\t8754399\npostgres\t7631663\n(2 rows)\n"},
        "info": {"out": "pg_database_size\tcount\tcurrent_setting\tsplit_part\n8754399\t3\t100\t16.4\n(1 row)\n"},
        "postgres|info": {"out": "pg_database_size\tcount\tcurrent_setting\tsplit_part\n7631663\t1\t100\t16.4\n(1 row)\n"},
        "tables": {"out": "relname\tpg_total_relation_size\tn_live_tup\norders\t4096000\t12000\ncustomers\t1024000\t800\n(2 rows)\n"},
        "postgres|tables": {"out": "relname\tpg_total_relation_size\tn_live_tup\n(0 rows)\n"},
    });
    v.as_object().unwrap().clone()
}

/// What the fake `docker` knows (Python test_platform `FAKE_PG` reading `pg.json`).
#[derive(Default)]
pub struct PgState {
    pub inspect: Map<String, Value>,
    pub answers: Map<String, Value>,
    pub old_psql: bool,
    /// Every `docker exec` argv, without the leading `docker`.
    pub execs: Vec<Vec<String>>,
}

pub type SharedPg = Arc<Mutex<PgState>>;

/// Python `csv.writer(buf, lineterminator="\n").writerows(...)` (QUOTE_MINIMAL).
fn csv_line(fields: &[&str]) -> String {
    if fields.len() == 1 && fields.first().is_some_and(|f| f.is_empty()) {
        return "\"\"\n".into();
    }
    let cells: Vec<String> = fields
        .iter()
        .map(|f| if f.contains([',', '"', '\n', '\r']) { format!("\"{}\"", f.replace('"', "\"\"")) } else { (*f).to_owned() })
        .collect();
    format!("{}\n", cells.join(","))
}

fn footer(line: &str) -> bool {
    let Some(inner) = line.strip_prefix('(').and_then(|l| l.strip_suffix(')')) else { return false };
    let Some((n, word)) = inner.split_once(' ') else { return false };
    !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) && (word == "row" || word == "rows")
}

fn fake_docker(st: &SharedPg, cmd: &Cmd) -> Output {
    let a: Vec<String> = cmd.argv.iter().skip(1).cloned().collect();
    let mut st = st.lock().unwrap();
    match a.first().map(String::as_str) {
        Some("inspect") => {
            let name = a.last().cloned().unwrap_or_default();
            match st.inspect.get(&name) {
                Some(found) => ok(&format!("{}\n", json!([found]))),
                None => Output { code: Some(1), stdout: "[]\n".into(), stderr: format!("Error: No such object: {name}\n") },
            }
        }
        Some("exec") => {
            st.execs.push(a.clone());
            let as_csv = a.iter().any(|x| x == "--csv");
            if as_csv && st.old_psql {
                return Output {
                    code: Some(1),
                    stdout: String::new(),
                    stderr: "/usr/lib/postgresql/11/bin/psql: unrecognized option '--csv'\nTry \"psql --help\" for more information.\n"
                        .into(),
                };
            }
            let db = a.iter().position(|x| x == "-d").and_then(|i| a.get(i + 1)).cloned().unwrap_or_default();
            let statements: Vec<String> =
                a.iter().enumerate().filter(|(_, x)| *x == "-c").filter_map(|(i, _)| a.get(i + 1).cloned()).collect();
            let (mut stdout, mut stderr) = (String::new(), String::new());
            for s in statements {
                if s.starts_with("BEGIN") {
                    stdout.push_str("BEGIN\n");
                    continue;
                }
                if s == "ROLLBACK" {
                    stdout.push_str("ROLLBACK\n");
                    continue;
                }
                let key = if s.contains("FROM pg_database") {
                    "databases".to_owned()
                } else if s.contains("pg_stat_activity") {
                    "info".to_owned()
                } else if s.contains("pg_stat_user_tables") {
                    "tables".to_owned()
                } else {
                    s.clone()
                };
                let Some(r) = st.answers.get(&format!("{db}|{key}")).or_else(|| st.answers.get(&key)).cloned() else {
                    stderr.push_str("ERROR:  unexpected statement\n");
                    return Output { code: Some(1), stdout, stderr };
                };
                let mut out = r.get("out").and_then(Value::as_str).unwrap_or("").to_owned();
                if as_csv {
                    out = match r.get("csv").and_then(Value::as_str) {
                        Some(csv) => csv.to_owned(),
                        None => out.lines().filter(|l| !footer(l)).map(|l| csv_line(&l.split('\t').collect::<Vec<_>>())).collect(),
                    };
                }
                stdout.push_str(&out);
                stderr.push_str(r.get("err").and_then(Value::as_str).unwrap_or(""));
                if let Some(rc) = r.get("rc").and_then(Value::as_i64).filter(|rc| *rc != 0) {
                    return Output { code: Some(rc as i32), stdout, stderr };
                }
            }
            Output { code: Some(0), stdout, stderr }
        }
        _ => ok(""),
    }
}

/// Installs the fake Postgres `docker` (inspect and exec) on the app's runner.
pub fn fake_pg(t: &TestApp) -> SharedPg {
    let mut inspect = Map::new();
    inspect.insert("shop-db".into(), pg_container());
    inspect.insert("cache".into(), json!({"Name": "/cache", "Config": {"Image": "redis:7", "Env": []}}));
    let st: SharedPg = Arc::new(Mutex::new(PgState { inspect, answers: pg_answers(), old_psql: false, execs: Vec::new() }));
    let shared = st.clone();
    t.runner.on_fn(&["docker"], move |cmd| Ok(fake_docker(&shared, cmd)));
    st
}

/// Python `self.state(answers)`: the default answers plus these.
pub fn answers(st: &SharedPg, more: Value) {
    let mut s = st.lock().unwrap();
    s.answers = pg_answers();
    for (k, v) in more.as_object().unwrap() {
        s.answers.insert(k.clone(), v.clone());
    }
}
