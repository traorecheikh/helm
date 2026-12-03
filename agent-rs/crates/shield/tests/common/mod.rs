//! Shared set-up of the shield integration tests: the Python `NftCase` (isolated state, Senegal always allowed, no
//! outside lookups, seeded zone lists) with stateful stand-ins for `nft`, `fail2ban-client` and Stalwart.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use helm_core::config::Config;
use helm_core::net::{net_or_none, parse_ip};
use helm_core::runner::{Cmd, Output, RunError};
use helm_core::state::AppState;
use helm_core::testing::TestApp;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::{Arc, Mutex};

pub const SN4: &str = "41.82.0.0/16";
pub const SN6: &str = "2c0f:f0f8::/32";
pub const FR4: &str = "2.0.0.0/16";
pub const FR6: &str = "2a01:cb00::/32";
pub const US4: &str = "3.0.0.0/16";
pub const CF4: &str = "173.245.48.0/20";
pub const CF6: &str = "2400:cb00::/32";
pub const PHONE: &str = "45.33.1.2";
pub const STRANGER: &str = "45.33.2.3";
pub const OWNER_ONLY: &str = "Only the owner phone can do this";

pub fn ok(stdout: &str) -> Result<Output, RunError> {
    Ok(Output { code: Some(0), stdout: stdout.to_owned(), stderr: String::new() })
}

pub fn fail(code: i32, stderr: &str) -> Result<Output, RunError> {
    Ok(Output { code: Some(code), stdout: String::new(), stderr: stderr.to_owned() })
}

// ------------------------------------------------------------------------------------------------------ fake nft

/// One set of a fake table: its elements with their timeout (seconds) when the set has `flags timeout`.
#[derive(Debug, Clone, Default)]
pub struct NftSet {
    pub timeout: bool,
    pub elems: Vec<(String, Option<i64>)>,
}

/// One fake table: the rule text it was loaded from and its sets.
#[derive(Debug, Clone, Default)]
pub struct NftTable {
    pub family: String,
    pub text: String,
    pub sets: BTreeMap<String, NftSet>,
}

/// The kernel ruleset as the fake `nft` keeps it.
#[derive(Debug, Default)]
pub struct Ruleset {
    pub tables: BTreeMap<String, NftTable>,
    /// When set, `nft -f -` refuses rule texts containing the first string, with the second as stderr ("" matches all).
    pub refuse: Option<(String, String)>,
    /// Exit code and stderr of `nft -c -f -`.
    pub check: (i32, String),
    /// Every rule text loaded with `nft -f -` (and `-c`).
    pub loads: Vec<String>,
}

fn sets_of(body: &str) -> BTreeMap<String, NftSet> {
    let mut out = BTreeMap::new();
    let mut rest = body;
    while let Some(i) = rest.find("set ") {
        let after = &rest[i + 4..];
        let Some(open) = after.find('{') else { break };
        let name = after[..open].trim().to_owned();
        let mut depth = 0;
        let mut end = after.len();
        for (j, c) in after[open..].char_indices() {
            match c {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        end = open + j;
                        break;
                    }
                }
                _ => {}
            }
        }
        let inner = &after[open + 1..end];
        let timeout = inner.contains("flags timeout");
        let mut elems = Vec::new();
        if let Some(k) = inner.find("elements = {") {
            let list = &inner[k + 12..];
            let list = &list[..list.find('}').unwrap_or(list.len())];
            elems = list.split(',').map(str::trim).filter(|e| !e.is_empty()).map(|e| (e.to_owned(), None)).collect();
        }
        if !name.contains(' ') && !name.is_empty() {
            out.insert(name, NftSet { timeout, elems });
        }
        rest = &after[end.min(after.len())..];
    }
    out
}

impl Ruleset {
    /// Applies an `nft -f` file: `table F N`, `delete table F N` and `table F N { ... }` blocks.
    pub fn apply(&mut self, text: &str) -> Result<(), String> {
        if text.contains("nonsense") {
            return Err("Error: syntax error, unexpected string".into());
        }
        let mut lines = text.lines();
        while let Some(line) = lines.next() {
            let l = line.trim();
            let words: Vec<&str> = l.split_whitespace().collect();
            match words.as_slice() {
                ["delete", "table", _, name] => {
                    if self.tables.remove(*name).is_none() {
                        return Err(format!("Error: No such file or directory; did you mean table '{name}'?"));
                    }
                }
                ["table", family, name] => {
                    self.tables
                        .entry((*name).to_owned())
                        .or_insert_with(|| NftTable { family: (*family).to_owned(), ..NftTable::default() });
                }
                ["table", family, name, ..] if l.contains('{') => {
                    let mut block = l[l.find('{').unwrap() + 1..].to_owned();
                    let balance = |t: &str| t.matches('{').count() as i64 - t.matches('}').count() as i64;
                    let mut depth = 1 + balance(&block);
                    while depth > 0 {
                        let Some(next) = lines.next() else { return Err("Error: syntax error, unexpected end of file".into()) };
                        depth += balance(next);
                        block.push('\n');
                        block.push_str(next);
                    }
                    let t = self
                        .tables
                        .entry((*name).to_owned())
                        .or_insert_with(|| NftTable { family: (*family).to_owned(), ..NftTable::default() });
                    t.text.push_str(&block);
                    t.text.push('\n');
                    t.sets.extend(sets_of(&block));
                }
                [] => {}
                _ => return Err(format!("Error: syntax error: {l}")),
            }
        }
        Ok(())
    }

    pub fn has_table(&self, name: &str) -> bool {
        self.tables.contains_key(name)
    }

    /// Python `has(table, set, ip)`: `nft get element` finds the address (inside an interval too).
    pub fn has(&self, table: &str, set: &str, ip: &str) -> bool {
        let Some(addr) = parse_ip(ip) else { return false };
        self.tables
            .get(table)
            .and_then(|t| t.sets.get(set))
            .is_some_and(|s| s.elems.iter().any(|(e, _)| net_or_none(e).is_some_and(|n| n.contains(&addr))))
    }

    pub fn elements(&self, table: &str, set: &str) -> Vec<(String, Option<i64>)> {
        self.tables.get(table).and_then(|t| t.sets.get(set)).map(|s| s.elems.clone()).unwrap_or_default()
    }

    /// The rule text of a table (Python `chain_text`, whole table).
    pub fn text(&self, table: &str) -> String {
        self.tables.get(table).map(|t| t.text.clone()).unwrap_or_default()
    }

    fn elem_json(e: &str, timeout: Option<i64>) -> Value {
        if let Some((addr, len)) = e.split_once('/') {
            return json!({"prefix": {"addr": addr, "len": len.parse::<i64>().unwrap_or(0)}});
        }
        match timeout {
            Some(t) => json!({"elem": {"val": e, "timeout": t, "expires": t}}),
            None => json!(e),
        }
    }

    fn set_json(table: &NftTable, tname: &str, name: &str, set: &NftSet) -> Value {
        let mut m = Map::new();
        m.insert("family".into(), json!(table.family));
        m.insert("name".into(), json!(name));
        m.insert("table".into(), json!(tname));
        if !set.elems.is_empty() {
            m.insert("elem".into(), Value::Array(set.elems.iter().map(|(e, t)| Self::elem_json(e, *t)).collect()));
        }
        json!({"set": m})
    }

    fn run(&mut self, cmd: &Cmd) -> Result<Output, RunError> {
        let args: Vec<&str> = cmd.argv.iter().skip(1).map(String::as_str).collect();
        let stdin = || String::from_utf8_lossy(cmd.stdin.as_deref().unwrap_or_default()).into_owned();
        let missing = || fail(1, "Error: No such file or directory");
        match args.as_slice() {
            ["-c", "-f", "-"] => {
                let text = stdin();
                self.loads.push(text.clone());
                if text.contains("nonsense") {
                    return fail(1, "Error: syntax error");
                }
                let (code, err) = self.check.clone();
                Ok(Output { code: Some(code), stdout: String::new(), stderr: err })
            }
            ["-f", "-"] => {
                let text = stdin();
                self.loads.push(text.clone());
                if let Some((needle, err)) = self.refuse.clone()
                    && text.contains(&needle)
                {
                    return fail(1, &err);
                }
                match self.apply(&text) {
                    Ok(()) => ok(""),
                    Err(e) => fail(1, &e),
                }
            }
            ["-f", path] => match std::fs::read_to_string(path) {
                Ok(text) => match self.apply(&text) {
                    Ok(()) => ok(""),
                    Err(e) => fail(1, &e),
                },
                Err(_) => fail(1, "Error: Could not process rule: No such file or directory"),
            },
            ["list", "table", _, name] => match self.tables.get(*name) {
                Some(t) => ok(&format!("table {} {name} {{\n{}}}\n", t.family, t.text)),
                None => missing(),
            },
            ["list", "chain", _, table, chain] => match self.tables.get(*table) {
                Some(t) if t.text.contains(&format!("chain {chain} ")) => ok(&t.text),
                _ => missing(),
            },
            ["delete", "table", _, name] => match self.tables.remove(*name) {
                Some(_) => ok(""),
                None => missing(),
            },
            ["-j", "list", "tables"] => {
                let mut items = vec![json!({"metainfo": {"version": "1.0.6", "json_schema_version": 1}})];
                for (name, t) in &self.tables {
                    items.push(json!({"table": {"family": t.family, "name": name, "handle": 1}}));
                }
                ok(&json!({"nftables": items}).to_string())
            }
            ["-j", "list", "table", _, name] => match self.tables.get(*name) {
                Some(t) => {
                    let mut items = vec![json!({"metainfo": {}}), json!({"table": {"family": t.family, "name": name}})];
                    for (sname, set) in &t.sets {
                        items.push(Self::set_json(t, name, sname, set));
                    }
                    ok(&json!({"nftables": items}).to_string())
                }
                None => missing(),
            },
            ["-j", "list", "set", _, table, set] => match self.tables.get(*table).and_then(|t| t.sets.get(*set).map(|s| (t, s))) {
                Some((t, s)) => ok(&json!({"nftables": [{"metainfo": {}}, Self::set_json(t, table, set, s)]}).to_string()),
                None => missing(),
            },
            ["add", "element", _, table, set, "{", ip, rest @ ..] => {
                let timeout = match rest {
                    ["timeout", t, "}"] => Some(t.trim_end_matches('s').parse::<i64>().unwrap_or(0)),
                    ["}"] => None,
                    _ => return fail(1, "Error: syntax error"),
                };
                match self.tables.get_mut(*table).and_then(|t| t.sets.get_mut(*set)) {
                    Some(s) => {
                        if !s.elems.iter().any(|(e, _)| e == ip) {
                            let timed = s.timeout;
                            s.elems.push(((*ip).to_owned(), timeout.filter(|_| timed)));
                        }
                        ok("")
                    }
                    None => missing(),
                }
            }
            ["delete", "element", _, table, set, "{", ip, "}"] => match self.tables.get_mut(*table).and_then(|t| t.sets.get_mut(*set)) {
                Some(s) if s.elems.iter().any(|(e, _)| e == ip) => {
                    s.elems.retain(|(e, _)| e != ip);
                    ok("")
                }
                _ => missing(),
            },
            _ => fail(1, &format!("fake nft: unsupported {args:?}")),
        }
    }
}

/// Installs the fake `nft` on the app's runner; the returned ruleset is the kernel's.
pub fn fake_nft(t: &TestApp) -> Arc<Mutex<Ruleset>> {
    let rules = Arc::new(Mutex::new(Ruleset::default()));
    let r = rules.clone();
    t.runner.install("nft");
    t.runner.on_fn(&["nft"], move |cmd| r.lock().unwrap().run(cmd));
    rules
}

// ------------------------------------------------------------------------------------------------ fake fail2ban

/// The Python `FAKE_F2B` fail2ban-client.
#[derive(Debug, Default)]
pub struct F2b {
    pub banned: BTreeMap<String, Vec<String>>,
    pub ignored: BTreeMap<String, Vec<String>>,
    pub calls: Vec<Vec<String>>,
    /// `unbanip` does nothing (an unban that does not stick).
    pub sticky: bool,
}

fn py_list_repr(items: &[String]) -> String {
    format!("[{}]", items.iter().map(|i| format!("'{i}'")).collect::<Vec<_>>().join(", "))
}

impl F2b {
    fn run(&mut self, cmd: &Cmd) -> Result<Output, RunError> {
        let a: Vec<String> = cmd.argv.iter().skip(1).cloned().collect();
        self.calls.push(a.clone());
        let args: Vec<&str> = a.iter().map(String::as_str).collect();
        let out = match args.as_slice() {
            ["status"] => "Status\n|- Number of jail:\t1\n`- Jail list:\tsshd, recidive\n".to_owned(),
            ["status", jail] => {
                let ips: Vec<&str> =
                    self.banned.iter().filter(|(_, jails)| jails.iter().any(|j| j == jail)).map(|(ip, _)| ip.as_str()).collect();
                format!(
                    "Status for the jail: {jail}\n|- Currently failed:\t0\n|- Total failed:\t3\n`- Actions\n   |- Currently banned:\t{n}\n   \
                     |- Total banned:\t{n}\n   `- Banned IP list:\t{}\n",
                    ips.join(" "),
                    n = ips.len()
                )
            }
            ["banned", ip] => format!("[{}]", py_list_repr(self.banned.get(*ip).map(Vec::as_slice).unwrap_or_default())),
            ["set", jail, "unbanip", ip] => {
                if !self.sticky
                    && let Some(jails) = self.banned.get_mut(*ip)
                {
                    jails.retain(|j| j != jail);
                }
                "1".to_owned()
            }
            ["set", jail, "addignoreip", ip] => {
                self.ignored.entry((*jail).to_owned()).or_default().push((*ip).to_owned());
                String::new()
            }
            _ => String::new(),
        };
        ok(&format!("{out}\n"))
    }
}

/// Installs the fake `fail2ban-client` (and puts it on PATH).
pub fn fake_f2b(t: &TestApp, banned: &[(&str, &[&str])]) -> Arc<Mutex<F2b>> {
    let mut f = F2b::default();
    for (ip, jails) in banned {
        f.banned.insert((*ip).to_owned(), jails.iter().map(|j| (*j).to_owned()).collect());
    }
    let f = Arc::new(Mutex::new(f));
    let r = f.clone();
    t.runner.install("fail2ban-client");
    t.runner.on_fn(&["fail2ban-client"], move |cmd| r.lock().unwrap().run(cmd));
    f
}

// ---------------------------------------------------------------------------------------------------- Stalwart

/// Answers of the fake Stalwart JMAP endpoint, by method; every call is recorded (authorization, body).
#[derive(Default)]
pub struct Jmap {
    pub answers: HashMap<String, Vec<u8>>,
    pub calls: Vec<(String, Value)>,
}

pub type Stalwart = Arc<Mutex<Jmap>>;

/// A local JMAP endpoint on a free port; returns its URL.
pub async fn stalwart_server() -> (String, Stalwart) {
    use axum::body::Bytes;
    use axum::http::HeaderMap;
    let jmap: Stalwart = Arc::default();
    let j = jmap.clone();
    let app = axum::Router::new().route(
        "/jmap/",
        axum::routing::post(move |headers: HeaderMap, body: Bytes| {
            let j = j.clone();
            async move {
                let v: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                let method = v.pointer("/methodCalls/0/0").and_then(Value::as_str).unwrap_or_default().to_owned();
                let auth = headers.get("authorization").and_then(|h| h.to_str().ok()).unwrap_or_default().to_owned();
                let mut g = j.lock().unwrap();
                g.calls.push((auth, v));
                g.answers
                    .get(&method)
                    .cloned()
                    .unwrap_or_else(|| json!({"methodResponses": [[method, {"list": []}, "0"]]}).to_string().into_bytes())
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}/jmap/"), jmap)
}

/// `{"methodResponses": [[method, payload, "0"]]}`.
pub fn jmap_reply(method: &str, payload: Value) -> Vec<u8> {
    json!({"methodResponses": [[method, payload, "0"]]}).to_string().into_bytes()
}

// ------------------------------------------------------------------------------------------------------ set-up

pub fn write(path: &Path, text: &str) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(path, text).unwrap();
}

/// Python `seed_zones()`: Senegal, France (both families), US (IPv4 only) and Cloudflare's ranges.
pub fn seed_zones(s: &AppState) {
    let state = &s.config.paths.state;
    for (cc, v4, v6) in [("sn", SN4, Some(SN6)), ("fr", FR4, Some(FR6)), ("us", US4, None)] {
        write(&helm_core::geo::zone_path(state, cc, 4), &format!("{v4}\n"));
        if let Some(v6) = v6 {
            write(&helm_core::geo::zone_path(state, cc, 6), &format!("{v6}\n"));
        }
    }
    write(&s.config.paths.perimeter.join("cloudflare.txt"), &format!("{CF4}\n{CF6}\n"));
    s.cache.clear();
    s.geo.reload(state);
}

fn nft_case_config(c: &mut Config) {
    c.ssh_allow_countries = vec!["SN".into()];
    c.server_ips = Vec::new();
}

/// The Python `NftCase`: shield routes, Senegal always allowed, zones seeded, the fake nft installed.
pub fn app() -> TestApp {
    app_with(|_| {})
}

pub fn app_with(tweak: impl FnOnce(&mut Config)) -> TestApp {
    let t = TestApp::with_config(helm_shield::router(), |c| {
        nft_case_config(c);
        tweak(c);
    });
    seed_zones(&t.state);
    t
}

/// The Python web-threats `Case`: nothing always allowed, no zones, no nft.
pub fn plain_app() -> TestApp {
    TestApp::new(helm_shield::router())
}

pub fn sql(t: &TestApp, query: &str, params: Vec<rusqlite::types::Value>) {
    let q = query.to_owned();
    t.state.db.with(move |con| con.execute(&q, rusqlite::params_from_iter(params))).unwrap();
}

/// Python `NftCase.phone(ip, device, seen)`.
pub fn phone(t: &TestApp, ip: &str, device: &str, seen: Option<i64>) {
    let seen = seen.unwrap_or_else(|| t.state.unix());
    let (ip, device) = (ip.to_owned(), device.to_owned());
    t.state
        .db
        .with(move |con| {
            con.execute(
                "INSERT OR IGNORE INTO devices VALUES(?,?,?,?,?,?,?,0)",
                rusqlite::params![device, device, "owner", format!("key-{device}"), 0, 0, ip],
            )?;
            con.execute("INSERT OR REPLACE INTO device_ips VALUES(?,?,?)", rusqlite::params![device, ip, seen])
        })
        .unwrap();
}

/// Python `f2b_db(rows)`: fail2ban's database with `(jail, ip, timeofban, bantime, data)` rows.
pub fn f2b_db(t: &TestApp, rows: &[(&str, &str, i64, i64, &str)]) {
    let path = &t.state.config.paths.f2b_db;
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let con = rusqlite::Connection::open(path).unwrap();
    con.execute("DROP TABLE IF EXISTS bans", []).unwrap();
    con.execute("CREATE TABLE bans(jail TEXT, ip TEXT, timeofban INT, bantime INT, bancount INT, data JSON)", []).unwrap();
    for (jail, ip, at, bantime, data) in rows {
        con.execute("INSERT INTO bans VALUES(?,?,?,?,1,?)", rusqlite::params![jail, ip, at, bantime, data]).unwrap();
    }
}

/// `STATE/<name>` as JSON (`{}` when missing).
pub fn load_state(t: &TestApp, name: &str) -> Value {
    helm_core::jsonfile::load_json(&t.state.config.paths.state, name, json!({}))
}

pub fn save_state(t: &TestApp, name: &str, value: &Value) {
    helm_core::jsonfile::save_json(&t.state.config.paths.state, name, value).unwrap();
}

/// Events published so far: (type, data).
pub fn published(t: &TestApp) -> Vec<(String, Map<String, Value>)> {
    t.state.events.history().iter().map(|e| (e.get("type").and_then(Value::as_str).unwrap_or_default().to_owned(), (**e).clone())).collect()
}

/// Rows of `manual_bans` still running (ip, until).
pub async fn manual(t: &TestApp) -> Vec<(String, Option<i64>)> {
    helm_shield::bans::manual_bans(&t.state).await.unwrap().into_iter().map(|b| (b.ip, b.until.flatten())).collect()
}

/// Shell script stand-in: a file that exists (the agent only checks `exists()` before running it through the runner).
pub fn script(path: &Path) {
    write(path, "#!/bin/sh\n");
}
