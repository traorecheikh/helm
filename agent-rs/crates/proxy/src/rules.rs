//! What a phone may ask Dokploy and Coolify for, and what it may read back.
//!
//! Python: `DOKPLOY_DBS`, `PROXY_GET`, `PROXY_POST`, `PROXY_OWNER`, `PROXY_FIELDS`, `SECRET_FIELD`, `ALWAYS_SECRET`,
//! `COOLIFY_ID`, `COOLIFY_READ`, `COOLIFY_ACTION`, `redact`, `proxy_view`, `audit_detail`, plus the small Python
//! helpers the module needs (`urlencode`, `str()` of a JSON value).

use bytes::Bytes;
use helm_core::clients::Passthrough;
use helm_core::py::truncate_chars;
use regex::Regex;
use serde_json::{Map, Value};
use std::collections::{BTreeSet, HashSet};
use std::sync::LazyLock;

/// Python `DOKPLOY_DBS`: the database kinds the app shows.
pub const DOKPLOY_DBS: [&str; 5] = ["postgres", "redis", "mysql", "mariadb", "mongo"];

fn set(fixed: &[&str], per_db: &[&str]) -> HashSet<String> {
    let mut out: HashSet<String> = fixed.iter().map(|s| (*s).to_owned()).collect();
    for db in DOKPLOY_DBS {
        for action in per_db {
            out.insert(format!("{db}.{action}"));
        }
    }
    out
}

/// Python `PROXY_GET`: Dokploy procedures a phone may read.
pub static PROXY_GET: LazyLock<HashSet<String>> = LazyLock::new(|| {
    set(
        &[
            "project.all",
            "project.one",
            "application.one",
            "compose.one",
            "deployment.all",
            "deployment.allByCompose",
            "deployment.allCentralized",
            "domain.byApplicationId",
            "domain.byComposeId",
            "docker.getServerHealth",
            "docker.getContainers",
            "destination.all",
            "backup.listBackupFiles",
            "settings.getDokployVersion",
            "notification.all",
            "schedule.list",
            "schedule.one",
        ],
        &["one"],
    )
});

/// Python `PROXY_POST`: Dokploy procedures a phone may call.
pub static PROXY_POST: LazyLock<HashSet<String>> = LazyLock::new(|| {
    set(
        &[
            "application.redeploy",
            "application.start",
            "application.stop",
            "application.reload",
            "compose.redeploy",
            "compose.start",
            "compose.stop",
            "postgres.start",
            "postgres.stop",
            "postgres.reload",
            "docker.restartContainer",
            "application.saveEnvironment",
            "compose.saveEnvironment",
            "backup.manualBackupPostgres",
            "settings.cleanAll",
            "settings.reloadTraefik",
            "application.deploy",
            "compose.deploy",
            "application.update",
            "compose.update",
            "destination.create",
            "destination.testConnection",
            "destination.update",
            "backup.create",
            "backup.update",
            "backup.remove",
            "backup.manualBackupCompose",
            "rollback.rollback",
            "rollback.delete",
            "schedule.runManually",
            "application.cancelDeployment",
            "compose.cancelDeployment",
            "application.delete",
            "compose.delete",
            "project.remove",
        ],
        &["start", "stop", "reload", "saveEnvironment", "remove"],
    )
});

/// Python `PROXY_OWNER`: procedures only the owner phone may use (members get 403 `Only the owner phone can do
/// this`).
pub static PROXY_OWNER: LazyLock<HashSet<String>> = LazyLock::new(|| {
    set(
        &[
            "application.update",
            "compose.update",
            "destination.create",
            "destination.testConnection",
            "destination.update",
            "backup.create",
            "backup.update",
            "backup.remove",
            "settings.cleanAll",
            "application.saveEnvironment",
            "compose.saveEnvironment",
            "rollback.rollback",
            "rollback.delete",
            "schedule.runManually",
            "notification.all",
            "application.delete",
            "compose.delete",
            "project.remove",
        ],
        &["saveEnvironment", "remove"],
    )
});

/// Python `ALWAYS_SECRET`: S3 keys; the app only shows names, so nobody gets them back.
pub const ALWAYS_SECRET: [&str; 1] = ["destination.all"];

/// Python `PROXY_FIELDS`: the only fields a phone may send to these procedures.
pub fn proxy_fields(procedure: &str) -> Option<&'static [&'static str]> {
    match procedure {
        "application.update" => {
            Some(&["applicationId", "branch", "replicas", "memoryLimit", "memoryReservation", "cpuLimit", "cpuReservation"])
        }
        "compose.update" => Some(&["composeId", "branch"]),
        "application.delete" => Some(&["applicationId"]),
        "compose.delete" => Some(&["composeId", "deleteVolumes"]),
        "project.remove" => Some(&["projectId"]),
        "postgres.remove" => Some(&["postgresId"]),
        "mysql.remove" => Some(&["mysqlId"]),
        "mariadb.remove" => Some(&["mariadbId"]),
        "mongo.remove" => Some(&["mongoId"]),
        "redis.remove" => Some(&["redisId"]),
        _ => None,
    }
}

/// The fields of `data` outside `PROXY_FIELDS[procedure]`, sorted (Python `sorted(set(data) - PROXY_FIELDS.get(...))`).
pub fn extra_fields(procedure: &str, data: &Map<String, Value>) -> BTreeSet<String> {
    match proxy_fields(procedure) {
        None => BTreeSet::new(),
        Some(allowed) => data.keys().filter(|k| !allowed.contains(&k.as_str())).cloned().collect(),
    }
}

// Python `re.search` with `$` also matches before a final newline, hence `\n?\z`. Case-insensitive like `re.I`.
static SECRET_FIELD: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\A(?:env|previewEnv|buildArgs|previewBuildArgs|buildSecrets|previewBuildSecrets|composeFile|dockerfile)\n?\z|(?:password|secret|token|privatekey|accesskey|apikey|webhookurl|dsn|connectionurl)\n?\z",
    )
    .ok()
});

/// Python `SECRET_FIELD.search(key)`. Fails closed (every key is secret) if the pattern could not be built.
pub fn is_secret_field(key: &str) -> bool {
    SECRET_FIELD.as_ref().is_none_or(|re| re.is_match(key))
}

/// Python `redact(value)`: secret-named scalar fields (not objects, arrays or booleans, and not already empty) become
/// `""` for strings and `null` for anything else, at any depth.
pub fn redact(value: Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(k, v)| {
                    let blank = is_secret_field(&k)
                        && !matches!(v, Value::Object(_) | Value::Array(_) | Value::Bool(_) | Value::Null)
                        && v != Value::String(String::new());
                    let v = if blank { if v.is_string() { Value::String(String::new()) } else { Value::Null } } else { redact(v) };
                    (k, v)
                })
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.into_iter().map(redact).collect()),
        other => other,
    }
}

/// Python `proxy_view(procedure, owner, status, data)`: what a phone may read from a platform answer. Members never
/// get secrets, nobody gets `ALWAYS_SECRET` keys; errors and bodies that are not JSON are passed as they are.
pub fn proxy_view(procedure: &str, owner: bool, answer: Passthrough) -> Passthrough {
    if answer.status.as_u16() >= 400 || (owner && !ALWAYS_SECRET.contains(&procedure)) {
        return answer;
    }
    let Ok(parsed) = serde_json::from_slice::<Value>(&answer.body) else { return answer };
    match helm_core::pyjson::to_vec(&redact(parsed)) {
        Ok(bytes) => Passthrough { status: answer.status, body: Bytes::from(bytes) },
        // Never hand back the unredacted body when the redacted one cannot be written.
        Err(_) => Passthrough { status: answer.status, body: Bytes::from_static(b"null") },
    }
}

/// Python `audit_detail(body)`: which records an action touched (`<key>Id=<value>` pairs, sorted, values cut to 64
/// characters, 200 in all), never the values sent. Python's `isinstance(v, (str, int))` includes booleans
/// (`True`/`False`) and excludes floats.
pub fn audit_detail(body: &[u8]) -> String {
    let data = if body.is_empty() { Ok(Value::Object(Map::new())) } else { serde_json::from_slice::<Value>(body) };
    let Ok(Value::Object(map)) = data else { return String::new() };
    let mut pairs: Vec<(&String, String)> = map
        .iter()
        .filter(|(k, _)| k.ends_with("Id"))
        .filter_map(|(k, v)| {
            let text = match v {
                Value::String(s) => s.clone(),
                Value::Bool(b) => if *b { "True" } else { "False" }.to_owned(),
                Value::Number(n) if n.is_i64() || n.is_u64() => n.to_string(),
                _ => return None,
            };
            Some((k, truncate_chars(&text, 64)))
        })
        .collect();
    pairs.sort_by(|a, b| a.0.cmp(b.0));
    let joined = pairs.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join(" ");
    truncate_chars(&joined, 200)
}

const COOLIFY_ID: &str = "[A-Za-z0-9_-]{1,64}";

// Python COOLIFY_READ without its `projects/<id>/(?!envs$)<id>` branch (the regex crate has no look-ahead): that
// branch is `PROJECT_RESOURCE` plus a check that the second id is not `envs`.
static COOLIFY_READ: LazyLock<Option<Regex>> = LazyLock::new(|| {
    let id = COOLIFY_ID;
    Regex::new(&format!(
        r"\A(?:(?:projects|applications|services|databases|servers|deployments|resources)(?:/{id})?|servers/{id}/(?:resources|domains)|(?:applications|services|databases)/{id}/logs|deployments/applications/{id})\z"
    ))
    .ok()
});

static PROJECT_RESOURCE: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(&format!(r"\Aprojects/{COOLIFY_ID}/({COOLIFY_ID})\z")).ok());

static COOLIFY_ACTION: LazyLock<Option<Regex>> = LazyLock::new(|| {
    let id = COOLIFY_ID;
    Regex::new(&format!(r"\A(?:deploy|(?:applications|services|databases)/{id}/(?:start|stop|restart)|deployments/{id}/cancel)\z")).ok()
});

/// Python `COOLIFY_READ.fullmatch(path)`: Coolify reads a phone may make (never environment variables, keys or
/// teams).
pub fn coolify_read(path: &str) -> bool {
    COOLIFY_READ.as_ref().is_some_and(|re| re.is_match(path))
        || PROJECT_RESOURCE.as_ref().and_then(|re| re.captures(path)).and_then(|c| c.get(1)).is_some_and(|m| m.as_str() != "envs")
}

/// Python `COOLIFY_ACTION.fullmatch(path)`: Coolify actions a phone may start.
pub fn coolify_action(path: &str) -> bool {
    COOLIFY_ACTION.as_ref().is_some_and(|re| re.is_match(path))
}

/// Python `str(value)` for the JSON values Dokploy puts in ids and names.
pub fn py_str(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        Value::Null => "None".to_owned(),
        Value::Bool(true) => "True".to_owned(),
        Value::Bool(false) => "False".to_owned(),
        Value::Number(n) => n.to_string(),
        other => helm_core::pyjson::to_string(other).unwrap_or_default(),
    }
}

/// Python `urllib.parse.urlencode(pairs)` (`quote_plus`, nothing safe but `_.-~`).
pub fn urlencode(pairs: &[(&str, String)]) -> String {
    pairs.iter().map(|(k, v)| format!("{}={}", quote_plus(k), quote_plus(v))).collect::<Vec<_>>().join("&")
}

fn quote_plus(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.' | b'-' | b'~' => out.push(char::from(b)),
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::StatusCode;
    use serde_json::json;

    fn pass(status: u16, body: &'static [u8]) -> Passthrough {
        Passthrough { status: StatusCode::from_u16(status).unwrap(), body: Bytes::from_static(body) }
    }

    #[test]
    fn patterns_compile() {
        assert!(SECRET_FIELD.is_some() && COOLIFY_READ.is_some() && PROJECT_RESOURCE.is_some() && COOLIFY_ACTION.is_some());
    }

    #[test]
    fn redact_shapes() {
        // RedactTest.test_shapes
        assert_eq!(
            redact(json!({"password": 5, "token": null, "apiKey": true, "env": "", "nested": [{"secret": "x"}]})),
            json!({"password": null, "token": null, "apiKey": true, "env": "", "nested": [{"secret": ""}]})
        );
        assert_eq!(redact(json!("text")), json!("text"));
        assert_eq!(
            redact(json!({"password": 0, "dbPassword": "x", "registry": {"password": "p"}})),
            json!({"password": null, "dbPassword": "", "registry": {"password": ""}})
        );
        assert_eq!(redact(json!({"Env": "x", "myenv": "y", "composeFileX": "z"})), json!({"Env": "", "myenv": "y", "composeFileX": "z"}));
        assert_eq!(
            redact(json!({"password\n": "x", "secrets": "s"})),
            json!({"password\n": "", "secrets": "s"}),
            "Python `$` matches before a final newline"
        );
        assert_eq!(redact(json!({"accessKey": {"a": 1}, "token": [1]})), json!({"accessKey": {"a": 1}, "token": [1]}));
    }

    #[test]
    fn proxy_view_rules() {
        assert_eq!(proxy_view("application.one", false, pass(200, b"not json")).body, Bytes::from_static(b"not json"));
        assert_eq!(
            proxy_view("application.one", false, pass(500, br#"{"password":"x"}"#)).body,
            Bytes::from_static(br#"{"password":"x"}"#)
        );
        assert_eq!(proxy_view("application.one", true, pass(200, br#"{"password":"x"}"#)).body, Bytes::from_static(br#"{"password":"x"}"#));
        assert_eq!(
            proxy_view("application.one", false, pass(200, br#"{"password":"x","n":1}"#)).body,
            Bytes::from_static(br#"{"password": "", "n": 1}"#)
        );
        assert_eq!(
            proxy_view("destination.all", true, pass(200, br#"[{"secretAccessKey":"x"}]"#)).body,
            Bytes::from_static(br#"[{"secretAccessKey": ""}]"#)
        );
    }

    #[test]
    fn audit_detail_keeps_ids_only() {
        assert_eq!(audit_detail(b"not json"), "");
        assert_eq!(audit_detail(b"[1]"), "");
        assert_eq!(audit_detail(b""), "");
        assert_eq!(audit_detail(br#"{"b": 1, "zId": {"x": 1}, "aId": 7}"#), "aId=7");
        assert_eq!(audit_detail(br#"{"applicationId": "a1", "env": "SECRET=topsecret", "buildArgs": "X"}"#), "applicationId=a1");
        assert_eq!(audit_detail(br#"{"xId": true, "yId": 1.5, "wId": null}"#), "xId=True");
        let long = format!(
            r#"{{"aId": "{}", "bId": "{}", "cId": "{}", "dId": "{}"}}"#,
            "x".repeat(100),
            "y".repeat(100),
            "z".repeat(100),
            "w".repeat(100)
        );
        let d = audit_detail(long.as_bytes());
        assert_eq!(d.chars().count(), 200);
        assert!(d.starts_with(&format!("aId={} bId=", "x".repeat(64))));
    }

    #[test]
    fn allowlists() {
        for kind in DOKPLOY_DBS {
            assert!(PROXY_GET.contains(&format!("{kind}.one")));
            for action in ["start", "stop", "reload"] {
                assert!(PROXY_POST.contains(&format!("{kind}.{action}")));
            }
            assert!(PROXY_OWNER.contains(&format!("{kind}.saveEnvironment")));
            assert!(PROXY_POST.contains(&format!("{kind}.remove")) && PROXY_OWNER.contains(&format!("{kind}.remove")));
        }
        assert!(PROXY_GET.contains("notification.all") && PROXY_OWNER.contains("notification.all"));
        for delete in ["application.delete", "compose.delete", "project.remove"] {
            assert!(PROXY_POST.contains(delete) && PROXY_OWNER.contains(delete), "{delete}");
        }
        assert!(!PROXY_GET.contains("user.all") && !PROXY_POST.contains("user.remove") && !PROXY_POST.contains("server.remove"));
        assert_eq!(PROXY_GET.len(), 17 + 5);
        assert_eq!(PROXY_POST.len(), 35 + 25 - 3, "postgres start, stop and reload are listed twice");
        assert_eq!(PROXY_OWNER.len(), 18 + 10);
        let data: Map<String, Value> =
            serde_json::from_value(json!({"applicationId": "a1", "branch": "main", "env": "X", "aaa": 1})).unwrap();
        assert_eq!(extra_fields("application.update", &data).into_iter().collect::<Vec<_>>(), ["aaa", "env"]);
        assert!(extra_fields("application.redeploy", &data).is_empty());
    }

    #[test]
    fn coolify_patterns() {
        for ok in [
            "projects",
            "projects/p1",
            "applications/abc",
            "servers/s1/resources",
            "servers/s1/domains",
            "applications/a1/logs",
            "deployments/applications/a1",
            "projects/p1/production",
            "resources",
            "deployments",
        ] {
            assert!(coolify_read(ok), "{ok}");
        }
        for no in [
            "security/keys",
            "teams",
            "private-keys",
            "cloud-tokens",
            "applications/abc/envs",
            "projects/abc/envs",
            "applications/abc%2F..%2Fsecurity",
            "disable",
            "../devices",
            "projects/p1/envs",
            "",
            "applications/",
            "version",
            "projects/p1/production/x",
            &format!("applications/{}", "a".repeat(65)),
        ] {
            assert!(!coolify_read(no), "{no}");
        }
        assert!(coolify_read("projects/p1/envsx") && coolify_read("projects/p1/xenvs"));
        for ok in ["deploy", "applications/a1/restart", "services/s/start", "databases/d/stop", "deployments/d1/cancel"] {
            assert!(coolify_action(ok), "{ok}");
        }
        for no in ["deploy/x", "applications/a1/delete", "deployments/d1", "applications", "deploy\n"] {
            assert!(!coolify_action(no), "{no}");
        }
    }

    #[test]
    fn python_helpers() {
        assert_eq!(
            urlencode(&[("applicationId", "a 1/é".into()), ("type", "schedule".into())]),
            "applicationId=a+1%2F%C3%A9&type=schedule"
        );
        assert_eq!(py_str(&json!("x")), "x");
        assert_eq!(py_str(&json!(5)), "5");
        assert_eq!(py_str(&json!(null)), "None");
        assert_eq!(py_str(&json!(true)), "True");
        assert_eq!(py_str(&json!(false)), "False");
    }
}
