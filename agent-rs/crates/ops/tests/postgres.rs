//! The read-only Postgres browser (Python test_platform `PostgresTest`, test_pairing `SqlGuardTest`, test_routes
//! `AuthedGetTest.test_owner_only_reads*`, `AuthedPostTest.test_sql_query*`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::{OWNER_ONLY, TASK, answers, app, fake_pg, ok};
use helm_core::ApiError;
use helm_core::runner::{Output, RunError};
use helm_ops::pg::{self, Format, Pg};
use pretty_assertions::assert_eq;
use serde_json::{Value, json};
use std::time::Duration;

fn shop() -> Pg {
    Pg { name: "shop-db".into(), user: "shop".into(), default_db: "shopdb".into() }
}

fn message(e: ApiError) -> String {
    match e {
        ApiError::BadRequest(m) => m,
        other => panic!("not a 400: {other:?}"),
    }
}

fn execs(st: &common::SharedPg) -> Vec<Vec<String>> {
    st.lock().unwrap().execs.clone()
}

// ------------------------------------------------------------------------------------------------- PostgresTest

#[tokio::test]
async fn psql_command_and_errors() {
    let t = app();
    let st = fake_pg(&t);
    answers(
        &st,
        json!({"SELECT 1": {"out": "?column?\n1\n(1 row)\n"},
               "SELECT 2": {"err": "psql: error: connection to server on socket \"/var/run/postgresql/.s.PGSQL.5432\" failed: FATAL:  role \"x\" does not exist\n", "rc": 2},
               "SELECT 3": {"rc": 1}}),
    );
    let out = pg::psql(&t.state, &shop(), "shopdb", &["SELECT 1"], 15, Format::Tabs).await.unwrap();
    assert_eq!(out, "?column?\n1\n(1 row)\n");
    assert_eq!(
        execs(&st)[0],
        [
            "exec",
            "-e",
            "PGOPTIONS=-c statement_timeout=5000 -c default_transaction_read_only=on",
            "shop-db",
            "psql",
            "-U",
            "shop",
            "-d",
            "shopdb",
            "-X",
            "-A",
            "-F",
            "\t",
            "-v",
            "ON_ERROR_STOP=1",
            "-c",
            "SELECT 1"
        ]
    );
    let e = message(pg::psql(&t.state, &shop(), "shopdb", &["SELECT 2"], 15, Format::Tabs).await.unwrap_err());
    assert!(e.starts_with("psql: error: ") && e.ends_with("FATAL:  role \"x\" does not exist"), "{e}");
    let e = message(pg::psql(&t.state, &shop(), "shopdb", &["SELECT 3"], 15, Format::Tabs).await.unwrap_err());
    assert_eq!(e, "The query failed");
}

#[tokio::test]
async fn psql_falls_back_to_the_last_stderr_line() {
    let t = app();
    t.runner.on_output(&["docker", "exec"], Output { code: Some(3), stdout: String::new(), stderr: "first\nlast words\n".into() });
    let e = message(pg::psql(&t.state, &shop(), "shopdb", &["SELECT 1"], 15, Format::Tabs).await.unwrap_err());
    assert_eq!(e, "last words");
    t.runner
        .on_output(&["docker", "exec"], Output { code: Some(3), stdout: String::new(), stderr: "x\nFATAL:  no\nERROR:  later\n".into() });
    let e = message(pg::psql(&t.state, &shop(), "shopdb", &["SELECT 1"], 15, Format::Tabs).await.unwrap_err());
    assert_eq!(e, "FATAL:  no", "the first ERROR/FATAL/psql line wins");
}

#[tokio::test]
async fn psql_timeout_is_passed() {
    let t = app();
    let seen = std::sync::Arc::new(std::sync::Mutex::new(None));
    let s = seen.clone();
    t.runner.on_fn(&["docker", "exec"], move |cmd| {
        *s.lock().unwrap() = Some(cmd.timeout);
        Err(RunError::Timeout("docker".into(), 3))
    });
    let e = pg::psql(&t.state, &shop(), "shopdb", &["SELECT 1"], 3, Format::Tabs).await.unwrap_err();
    assert_eq!(e.status().as_u16(), 500, "a timeout is not a user error");
    assert_eq!(*seen.lock().unwrap(), Some(Duration::from_secs(3)));
    t.runner.on_missing(&["docker", "exec"]);
    assert_eq!(pg::psql(&t.state, &shop(), "shopdb", &["SELECT 1"], 3, Format::Tabs).await.unwrap_err().status().as_u16(), 500);
}

#[tokio::test]
async fn db_info() {
    let t = app();
    let st = fake_pg(&t);
    let out = pg::db_info(&t.state, "shop-db", None).await.unwrap();
    assert_eq!(
        serde_json::to_value(&out).unwrap(),
        json!({"container": format!("shop-db.1.{TASK}"), "database": "shopdb",
               "databases": [{"name": "shopdb", "sizeBytes": 8754399}, {"name": "postgres", "sizeBytes": 7631663}],
               "sizeBytes": 8754399, "activeConnections": 3, "maxConnections": 100, "version": "16.4",
               "largestTables": [{"name": "orders", "bytes": 4096000, "rows": 12000}, {"name": "customers", "bytes": 1024000, "rows": 800}]})
    );
    let seen: Vec<(String, String)> = execs(&st).iter().map(|e| (e[6].clone(), e[8].clone())).collect();
    assert_eq!(seen, vec![("shop".to_owned(), "shopdb".to_owned()); 3], "user and default database from the container env");
    assert!(execs(&st).iter().all(|e| e[3] == format!("shop-db.1.{TASK}")), "the inspected name is the one executed");
}

#[tokio::test]
async fn db_info_other_database_without_tables() {
    let t = app();
    let st = fake_pg(&t);
    let out = pg::db_info(&t.state, "shop-db", Some("postgres")).await.unwrap();
    assert_eq!((out.database.as_str(), out.size_bytes, out.active_connections, out.largest_tables.len()), ("postgres", 7631663, 1, 0));
    assert_eq!(execs(&st).last().unwrap()[8], "postgres");
}

#[tokio::test]
async fn db_info_without_footer() {
    let t = app();
    let st = fake_pg(&t);
    answers(&st, json!({"info": {"out": "pg_database_size\tcount\tcurrent_setting\tsplit_part\n8754399\t3\t100\t16.4\n"}}));
    assert_eq!(pg::db_info(&t.state, "shop-db", None).await.unwrap().version, "16.4");
}

#[tokio::test]
async fn db_info_refusals() {
    let t = app();
    let st = fake_pg(&t);
    for (container, database, expected) in [
        ("shop-db", Some("other"), "Unknown database"),
        ("cache", None, "That container is not a Postgres database"),
        ("missing", None, "That container is not a Postgres database"),
        ("../shop-db", None, "Bad container name"),
        ("", None, "Bad container name"),
        ("-x", None, "Bad container name"),
    ] {
        assert_eq!(message(pg::db_info(&t.state, container, database).await.unwrap_err()), expected, "{container}");
    }
    answers(&st, json!({"databases": {"out": "datname\tpg_database_size\n(0 rows)\n"}}));
    assert_eq!(message(pg::db_info(&t.state, "shop-db", None).await.unwrap_err()), "Unknown database");
}

#[tokio::test]
async fn db_info_with_odd_psql_output() {
    let t = app();
    let st = fake_pg(&t);
    answers(&st, json!({"databases": {"out": "datname\tpg_database_size\nshopdb\tlots\n(1 row)\n"}}));
    assert_eq!(message(pg::db_info(&t.state, "shop-db", None).await.unwrap_err()), "invalid literal for int() with base 10: 'lots'");
    answers(&st, json!({"databases": {"out": "datname\tpg_database_size\nshopdb\n(1 row)\n"}}));
    assert_eq!(message(pg::db_info(&t.state, "shop-db", None).await.unwrap_err()), "not enough values to unpack (expected 2, got 1)");
    answers(&st, json!({"info": {"out": ""}}));
    assert_eq!(pg::db_info(&t.state, "shop-db", None).await.unwrap_err().status().as_u16(), 500, "Python: IndexError");
    answers(&st, json!({"tables": {"out": "relname\tpg_total_relation_size\tn_live_tup\norders\t1\t2\t3\n(1 row)\n"}}));
    assert_eq!(message(pg::db_info(&t.state, "shop-db", None).await.unwrap_err()), "too many values to unpack (expected 3)");
}

#[tokio::test]
async fn inspect_answers_that_are_not_containers() {
    let t = app();
    t.runner.on(&["docker", "inspect"], "not json");
    assert_eq!(pg::postgres_container(&t.state, "x").await.unwrap_err().status().as_u16(), 400, "Python: json.loads raises ValueError");
    t.runner.on(&["docker", "inspect"], "");
    assert_eq!(message(pg::postgres_container(&t.state, "x").await.unwrap_err()), "That container is not a Postgres database");
    t.runner.on(&["docker", "inspect"], "[{}]");
    assert_eq!(pg::postgres_container(&t.state, "x").await.unwrap_err().status().as_u16(), 500, "Python: KeyError");
    t.runner
        .on(&["docker", "inspect"], r#"[{"Name": "/x", "Config": {"Image": "postgres:16", "Env": ["POSTGRES_USER=u", "POSTGRES_DB="]}}]"#);
    let p = pg::postgres_container(&t.state, "x").await.unwrap();
    assert_eq!((p.user.as_str(), p.default_db.as_str()), ("u", "u"), "an empty POSTGRES_DB falls back to the user");
    t.runner.on(&["docker", "inspect"], r#"[{"Name": "/x", "Config": {"Image": "postgres:16", "Env": []}}]"#);
    let p = pg::postgres_container(&t.state, "x").await.unwrap();
    assert_eq!((p.user.as_str(), p.default_db.as_str()), ("postgres", "postgres"));
    t.runner.on(&["docker", "inspect"], r#"[{"Name": "/coolify", "Config": {"Image": "postgres:16", "Env": []}}]"#);
    assert!(message(pg::postgres_container(&t.state, "x").await.unwrap_err()).contains("platform's own database"), "the real name decides");
}

#[tokio::test]
async fn query() {
    let t = app();
    let st = fake_pg(&t);
    let sql = "SELECT id, email FROM customers ORDER BY id LIMIT 2";
    answers(&st, json!({sql: {"out": "id\temail\n1\ta@example.com\n2\tb@example.com\n(2 rows)\n"}}));
    let out = pg::db_query(&t.state, "shop-db", &format!("  {sql} ; "), None).await.unwrap();
    assert_eq!(
        serde_json::to_value(&out).unwrap(),
        json!({"columns": ["id", "email"], "rows": [["1", "a@example.com"], ["2", "b@example.com"]], "truncated": false, "summary": "(2 rows)"})
    );
    let last = execs(&st).last().unwrap().clone();
    assert_eq!(last[last.len() - 6..], ["-c", "BEGIN TRANSACTION READ ONLY", "-c", sql, "-c", "ROLLBACK"]);
    assert!(last.iter().any(|x| x == "--csv"), "exact values whatever they hold");
    assert_eq!(last[8], "shopdb");
}

#[tokio::test]
async fn query_other_database_and_empty_result() {
    let t = app();
    let st = fake_pg(&t);
    let sql = "SELECT name FROM products WHERE false";
    answers(&st, json!({format!("postgres|{sql}"): {"out": "name\n(0 rows)\n"}}));
    let out = pg::db_query(&t.state, "shop-db", sql, Some("postgres")).await.unwrap();
    assert_eq!(serde_json::to_value(&out).unwrap(), json!({"columns": ["name"], "rows": [], "truncated": false, "summary": "(0 rows)"}));
    assert_eq!(execs(&st).last().unwrap()[8], "postgres");
}

#[tokio::test]
async fn query_without_footer_or_output() {
    let t = app();
    let st = fake_pg(&t);
    answers(&st, json!({"SHOW server_version": {"out": "server_version\n16.4\n"}, "VALUES (1)": {"out": ""}}));
    let out = pg::db_query(&t.state, "shop-db", "SHOW server_version", None).await.unwrap();
    assert_eq!(
        serde_json::to_value(&out).unwrap(),
        json!({"columns": ["server_version"], "rows": [["16.4"]], "truncated": false, "summary": "(1 row)"})
    );
    let out = pg::db_query(&t.state, "shop-db", "VALUES (1)", None).await.unwrap();
    assert_eq!(serde_json::to_value(&out).unwrap(), json!({"columns": [], "rows": [], "truncated": false, "summary": ""}));
}

#[tokio::test]
async fn query_row_cap() {
    let t = app();
    let st = fake_pg(&t);
    for (n, truncated) in [(200, false), (201, true), (250, true)] {
        let sql = format!("SELECT g FROM generate_series(1, {n}) g");
        let body: String = (1..=n).map(|i| format!("{i}\n")).collect();
        answers(&st, json!({sql.clone(): {"out": format!("g\n{body}({n} rows)\n")}}));
        let out = pg::db_query(&t.state, "shop-db", &sql, None).await.unwrap();
        assert_eq!(
            (out.rows.len(), out.truncated, out.rows.last().unwrap().clone(), out.summary),
            (200, truncated, vec!["200".to_owned()], format!("({n} rows)")),
            "{n}"
        );
    }
}

#[tokio::test]
async fn query_errors() {
    let t = app();
    let st = fake_pg(&t);
    answers(&st, json!({"SELECT * FROM secrets": {"err": "ERROR:  permission denied for table secrets\n", "rc": 1}}));
    assert_eq!(
        message(pg::db_query(&t.state, "shop-db", "SELECT * FROM secrets", None).await.unwrap_err()),
        "ERROR:  permission denied for table secrets"
    );
    assert_eq!(message(pg::db_query(&t.state, "shop-db", "SELECT 1", Some("nope")).await.unwrap_err()), "Unknown database");
    assert!(message(pg::db_query(&t.state, "cache", "SELECT 1", None).await.unwrap_err()).contains("not a Postgres"));
}

#[tokio::test]
async fn query_guard_runs_before_any_container_is_touched() {
    let t = app();
    for (sql, expected) in [
        ("  ;  ", "Write one query"),
        (&format!("SELECT {}1", "1,".repeat(2000)), "Write one query"),
        ("SELECT 1; SELECT 2", "Only one read-only"),
        ("UPDATE t SET a=1", "Only one read-only"),
        ("SELECT pg_sleep(10)", "reads server files"),
    ] {
        let e = message(pg::db_query(&t.state, "shop-db", sql, None).await.unwrap_err());
        assert!(e.contains(expected), "{sql}: {e}");
    }
    assert!(t.runner.calls().is_empty(), "must not run");
}

#[tokio::test]
async fn query_error_shows_the_error_line() {
    let t = app();
    let st = fake_pg(&t);
    let sql = "SELECT * FROM boom";
    answers(
        &st,
        json!({sql: {"err": "ERROR:  relation \"boom\" does not exist\nLINE 1: SELECT * FROM boom\n                      ^\n", "rc": 1}}),
    );
    assert_eq!(message(pg::db_query(&t.state, "shop-db", sql, None).await.unwrap_err()), "ERROR:  relation \"boom\" does not exist");
}

#[tokio::test]
async fn query_values_with_newlines_quotes_and_command_words() {
    let t = app();
    let st = fake_pg(&t);
    let sql = "SELECT id, body, t FROM posts";
    answers(&st, json!({sql: {"csv": "id,body,t\n1,\"first line\nsecond, \"\"quoted\"\"\",BEGIN\n2,short,\n"}}));
    let out = pg::db_query(&t.state, "shop-db", sql, None).await.unwrap();
    assert_eq!(out.rows, vec![vec!["1", "first line\nsecond, \"quoted\"", "BEGIN"], vec!["2", "short", ""]]);
    assert_eq!(out.summary, "(2 rows)");
    let sql = "SELECT 'ROLLBACK'";
    answers(&st, json!({sql: {"csv": "?column?\nROLLBACK\n"}}));
    assert_eq!(pg::db_query(&t.state, "shop-db", sql, None).await.unwrap().rows, vec![vec!["ROLLBACK"]], "a value, not the command tag");
}

#[tokio::test]
async fn rows_without_command_tags() {
    let t = app();
    t.runner.on(&["docker", "exec"], "a,b\n1,2\n");
    assert_eq!(pg::query_rows(&t.state, &shop(), "d", &["SELECT 1, 2"]).await.unwrap(), vec![vec!["a", "b"], vec!["1", "2"]]);
    t.runner.on(&["docker", "exec"], "");
    assert!(pg::query_rows(&t.state, &shop(), "d", &["SELECT"]).await.unwrap().is_empty());
    assert_eq!(pg::old_psql_rows("a\tb\n1\t2\n"), vec![vec!["a", "b"], vec!["1", "2"]]);
    assert!(pg::old_psql_rows("").is_empty());
}

#[tokio::test]
async fn query_with_a_psql_older_than_12() {
    let t = app();
    let st = fake_pg(&t);
    let sql = "SELECT id, body FROM posts";
    {
        let mut s = st.lock().unwrap();
        s.old_psql = true;
        s.answers.insert(sql.into(), json!({"out": "id\tbody\n1\tfirst line\nsecond line\n2\tshort\n(2 rows)\n"}));
    }
    let out = pg::db_query(&t.state, "shop-db", sql, None).await.unwrap();
    assert_eq!(out.rows, vec![vec!["1", "first line\nsecond line"], vec!["2", "short"]], "best effort: the newline is in the last column");
    let flags: Vec<bool> = execs(&st).iter().rev().take(2).rev().map(|e| e.iter().any(|x| x == "--csv")).collect();
    assert_eq!(flags, [true, false], "tried once with --csv, then the old format");
    st.lock().unwrap().answers.insert(sql.into(), json!({"err": "ERROR:  relation \"posts\" does not exist\n", "rc": 1}));
    assert_eq!(message(pg::db_query(&t.state, "shop-db", sql, None).await.unwrap_err()), "ERROR:  relation \"posts\" does not exist");
}

#[tokio::test]
async fn csv_output_that_python_cannot_read_is_a_500() {
    let t = app();
    let st = fake_pg(&t);
    answers(&st, json!({"SELECT 1": {"csv": "a\rb\n"}}));
    assert_eq!(pg::db_query(&t.state, "shop-db", "SELECT 1", None).await.unwrap_err().status().as_u16(), 500, "Python: csv.Error");
}

// ------------------------------------------------------------------------------------------------- SqlGuardTest

#[tokio::test]
async fn unsafe_functions_are_refused_before_any_container_is_touched() {
    let t = app();
    let long = "x".repeat(4001);
    for sql in [
        "SELECT pg_read_file('/etc/passwd')",
        "select PG_TERMINATE_BACKEND(1)",
        "SELECT pg_catalog.pg_ls_dir('.')",
        "SELECT set_config('default_transaction_read_only','off',false)",
        "SELECT \"pg_read_binary_file\"('x')",
        "SELECT query_to_xml('delete from t', true, true, '')",
        "EXPLAIN ANALYZE SELECT 1",
        "SELECT lo_import('/etc/shadow')",
        "SELECT * FROM dblink('host=x', 'select 1') AS t(a int)",
        "SELECT pg_sleep(100)",
        "SELECT 1; DROP TABLE x",
        "DELETE FROM users",
        "",
        long.as_str(),
    ] {
        assert_eq!(pg::db_query(&t.state, "app-db", sql, None).await.unwrap_err().status().as_u16(), 400, "{sql}");
    }
    assert!(t.runner.calls().is_empty());
}

#[tokio::test]
async fn platform_databases_are_off_limits() {
    let t = app();
    for name in ["dokploy-postgres.1.abc", "coolify-db"] {
        t.runner
            .on(&["docker", "inspect"], &json!([{"Name": format!("/{name}"), "Config": {"Image": "postgres:16", "Env": []}}]).to_string());
        assert!(message(pg::postgres_container(&t.state, name).await.unwrap_err()).contains("platform's own database"), "{name}");
    }
}

#[tokio::test]
async fn ordinary_databases() {
    let t = app();
    let inspect =
        json!([{"Name": "/app-db", "Config": {"Image": "postgres:16", "Env": ["POSTGRES_USER=app", "POSTGRES_DB=shop", "BROKEN"]}}]);
    t.runner.on(&["docker", "inspect"], &inspect.to_string());
    assert_eq!(
        pg::postgres_container(&t.state, "app-db").await.unwrap(),
        Pg { name: "app-db".into(), user: "app".into(), default_db: "shop".into() }
    );
    t.runner.on(&["docker", "inspect"], &json!([{"Name": "/redis", "Config": {"Image": "redis:7", "Env": []}}]).to_string());
    assert!(message(pg::postgres_container(&t.state, "redis").await.unwrap_err()).contains("not a Postgres"));
    assert!(message(pg::postgres_container(&t.state, "../x").await.unwrap_err()).contains("Bad container"));
    assert!(message(pg::postgres_container(&t.state, &"a".repeat(129)).await.unwrap_err()).contains("Bad container"));
    let _ = ok("");
}

// ------------------------------------------------------------------------------------------------ through the API

#[tokio::test]
async fn owner_reads_database_info_and_members_never_reach_it() {
    let t = app();
    fake_pg(&t);
    let r = t.get(&t.owner, "/db/shop-db").await;
    assert_eq!((r.status.as_u16(), r.json()["database"].clone()), (200, json!("shopdb")));
    let r = t.get(&t.owner, "/db/shop-db?database=postgres").await;
    assert_eq!((r.status.as_u16(), r.json()["database"].clone()), (200, json!("postgres")));
    let r = t.get(&t.owner, "/db/shop-db?database=").await;
    assert_eq!(r.json()["database"], json!("shopdb"), "a blank value is no value (parse_qs)");
    let r = t.get(&t.owner, "/db/shop-db/anything?database=postgres").await;
    assert_eq!(r.json()["database"], json!("postgres"), "the container is the first segment");
    let r = t.get(&t.owner, "/db/shop-db?database=nope").await;
    assert_eq!((r.status.as_u16(), r.error()), (400, "Unknown database".to_owned()));
    let r = t.get(&t.owner, "/db/").await;
    assert_eq!((r.status.as_u16(), r.error()), (400, "Bad container name".to_owned()));
    t.runner.clear_calls();
    for path in ["/db/shop-db", "/db/"] {
        let r = t.get(&t.member, path).await;
        assert_eq!((r.status.as_u16(), r.error()), (403, OWNER_ONLY.to_owned()), "{path}");
    }
    assert!(t.runner.calls().is_empty(), "a member never reaches the database");
}

#[tokio::test]
async fn sql_query_route() {
    let t = app();
    let st = fake_pg(&t);
    answers(&st, json!({"select 1": {"out": "a\n1\n(1 row)\n"}}));
    let r = t.post(&t.owner, "/db/shop-db/query", &json!({"sql": "select 1", "database": "postgres"})).await;
    assert_eq!(r.status, 200, "{}", r.text());
    assert_eq!(r.json(), json!({"columns": ["a"], "rows": [["1"]], "truncated": false, "summary": "(1 row)"}));
    assert_eq!(execs(&st).last().unwrap()[8], "postgres");
    let rows = t.audit_rows();
    assert_eq!((rows[0].0.as_str(), rows[0].1.as_str(), rows[0].2.as_str()), ("owner", "sql_query", "select 1"));
    let before = execs(&st).len();
    let r = t.post(&t.member, "/db/shop-db/query", &json!({"sql": "select 1"})).await;
    assert_eq!((r.status.as_u16(), r.error()), (403, OWNER_ONLY.to_owned()));
    assert_eq!(execs(&st).len(), before);
    assert_eq!(t.audit_rows().len(), 1);
}

#[tokio::test]
async fn sql_query_route_edges() {
    let t = app();
    let st = fake_pg(&t);
    answers(&st, json!({"select 1": {"out": "a\n1\n(1 row)\n"}}));
    // Another POST under /db/ is the guarded fallback's answer.
    let r = t.post(&t.owner, "/db/shop-db/other", &json!({"sql": "select 1"})).await;
    assert_eq!((r.status.as_u16(), r.error()), (403, OWNER_ONLY.to_owned()));
    // Not a JSON object: refused before anything else, for any phone.
    for device in [&t.owner, &t.member] {
        let r = t.post(device, "/db/shop-db/query", &json!([1])).await;
        assert_eq!((r.status.as_u16(), r.error()), (400, "Send a JSON object".to_owned()));
    }
    // str(data.get("sql", "")): a missing or odd SQL is refused by the guard.
    for body in [json!({}), json!({"sql": null}), json!({"sql": 5}), json!({"sql": ["select 1"]})] {
        let r = t.post(&t.owner, "/db/shop-db/query", &body).await;
        assert_eq!(r.status, 400, "{body}");
    }
    // A database that is not a name never matches.
    for database in [json!(5), json!(["shopdb"]), json!({"a": 1}), json!(true)] {
        let r = t.post(&t.owner, "/db/shop-db/query", &json!({"sql": "select 1", "database": database})).await;
        assert_eq!((r.status.as_u16(), r.error()), (400, "Unknown database".to_owned()), "{database}");
    }
    // A falsy one is the default.
    for database in [json!(""), json!(null), json!(0), json!(false)] {
        let r = t.post(&t.owner, "/db/shop-db/query", &json!({"sql": "select 1", "database": database})).await;
        assert_eq!(r.status, 200, "{database}");
    }
    // The audit keeps 200 characters of the SQL.
    let sql = format!("select 1 {}", " ".repeat(300));
    answers(&st, json!({"select 1": {"out": "a\n1\n(1 row)\n"}}));
    let r = t.post(&t.owner, "/db/shop-db/query", &json!({"sql": sql})).await;
    assert_eq!(r.status, 200);
    assert_eq!(t.audit_rows()[0].2.chars().count(), 200);
    let r = t.request(http::Method::POST, "/db/cache/query").signed(&t.owner).json(&json!({"sql": "select 1"})).french().send().await;
    assert_eq!(r.status, 400);
    let _: Value = r.json();
}
