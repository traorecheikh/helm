//! The read-only Postgres browser (`GET /db/<container>`, `POST /db/<container>/query`). Python:
//! `postgres_container`, `psql`, `db_info`, `db_query`, `query_rows`, `old_psql_rows`, `READ_ONLY_SQL`, `UNSAFE_SQL`.
//!
//! Every statement runs through `docker exec <container> psql` with `statement_timeout=5000` and
//! `default_transaction_read_only=on`; queries run inside `BEGIN TRANSACTION READ ONLY` / `ROLLBACK`.

use crate::dto::{DbInfo, DbName, DbTable, SqlResult};
use crate::py;
use helm_core::prelude::*;
use helm_core::runner::{Cmd, RunnerExt};
use std::sync::LazyLock;
use std::time::Duration;

/// Python `CONTAINER_NAME`.
static CONTAINER_NAME: LazyLock<Option<regex::Regex>> = LazyLock::new(|| regex::Regex::new(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$").ok());
/// Python `READ_ONLY_SQL`.
static READ_ONLY_SQL: LazyLock<Option<regex::Regex>> =
    LazyLock::new(|| regex::Regex::new(r"(?i)^\s*(select|with|show|explain|table|values)\b").ok());
/// Python `UNSAFE_SQL`.
static UNSAFE_SQL: LazyLock<Option<regex::Regex>> = LazyLock::new(|| {
    regex::Regex::new(concat!(
        r"(?i)\b(pg_(terminate|cancel)_backend|pg_reload_conf|pg_rotate_logfile|pg_read_(binary_)?file|pg_ls_\w+|pg_stat_file|lo_\w+",
        r"|dblink\w*|set_config|pg_promote|pg_switch_wal|pg_(create|drop)_\w+|pg_replication_\w+|pg_logical_\w+|pg_file_\w+",
        r"|pg_advisory\w*|pg_notify|(query|cursor)_to_xml\w*|pg_sleep\w*|txid_current|pg_current_xact_id|current_setting)\b",
        r"|\banalyze\b",
        // Unicode-escaped identifiers and strings (`U&"\0070g_read_file"`) would spell a blocked name the checks
        // above cannot see.
        r#"|\bu&["']"#
    ))
    .ok()
});
static ROWS_FOOTER: LazyLock<Option<regex::Regex>> = LazyLock::new(|| regex::Regex::new(r"^\(\d+ rows?\)$").ok());

/// Session options of every psql run.
pub const PGOPTIONS: &str = "PGOPTIONS=-c statement_timeout=5000 -c default_transaction_read_only=on";
/// The longest query accepted, in characters.
pub const MAX_SQL: usize = 4000;
/// Rows returned at most.
pub const MAX_ROWS: usize = 200;

fn matches(re: &LazyLock<Option<regex::Regex>>, text: &str) -> bool {
    re.as_ref().is_some_and(|r| r.is_match(text))
}

/// A Postgres container: its name (without `/`), the user and the default database from its environment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pg {
    pub name: String,
    pub user: String,
    pub default_db: String,
}

/// Python `postgres_container(name)`. 400 `Bad container name`, `That container is not a Postgres database`,
/// `The platform's own database holds its secrets and is not available from the app`.
pub async fn postgres_container(state: &AppState, name: &str) -> ApiResult<Pg> {
    if !matches(&CONTAINER_NAME, name) {
        return Err(ApiError::bad("Bad container name"));
    }
    let out = state.runner.run_text(&["docker", "inspect", name], 20).await;
    let info = py::json_loads(if out.is_empty() { "[]" } else { &out })?;
    let first = match &info {
        Value::Array(items) => items.first(),
        Value::Object(map) if !map.is_empty() => return Err(ApiError::internal("docker inspect: an object, not a list")),
        _ => None,
    };
    let Some(first) = first else { return Err(ApiError::bad("That container is not a Postgres database")) };
    let config = first.get("Config").ok_or_else(|| ApiError::internal("docker inspect: no Config"))?;
    let image = config.get("Image").and_then(Value::as_str).ok_or_else(|| ApiError::internal("docker inspect: no Config.Image"))?;
    if !image.starts_with("postgres") {
        return Err(ApiError::bad("That container is not a Postgres database"));
    }
    let full = first.get("Name").and_then(Value::as_str).ok_or_else(|| ApiError::internal("docker inspect: no Name"))?;
    let container = full.trim_start_matches('/');
    if ["dokploy-postgres", "coolify-db", "coolify"].iter().any(|p| container.starts_with(p)) {
        return Err(ApiError::bad("The platform's own database holds its secrets and is not available from the app"));
    }
    let mut env: Vec<(String, String)> = Vec::new();
    for entry in config.get("Env").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str) {
        if let Some((k, v)) = entry.split_once('=') {
            env.retain(|(key, _)| key != k);
            env.push((k.to_owned(), v.to_owned()));
        }
    }
    let get = |k: &str| env.iter().find(|(key, _)| key == k).map(|(_, v)| v.clone());
    let user = get("POSTGRES_USER").unwrap_or_else(|| "postgres".into());
    let default_db = get("POSTGRES_DB").filter(|d| !d.is_empty()).unwrap_or_else(|| user.clone());
    Ok(Pg { name: container.to_owned(), user, default_db })
}

/// Output format flags of psql: unaligned, tab-separated (Python's default) or CSV.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Tabs,
    Csv,
}

/// Python `psql(name, user, database, statements, timeout, fmt)`: stdout, or 400 with the first `ERROR:` /
/// `FATAL:` / `psql:` line of stderr (else its last line, else `The query failed`). A missing docker or a timeout is
/// a 500, like the Python exceptions.
pub async fn psql(state: &AppState, pg: &Pg, database: &str, statements: &[&str], timeout_secs: u64, fmt: Format) -> ApiResult<String> {
    let mut argv: Vec<String> = ["docker", "exec", "-e", PGOPTIONS].iter().map(|s| (*s).to_owned()).collect();
    argv.extend([pg.name.clone(), "psql".into(), "-U".into(), pg.user.clone(), "-d".into(), database.to_owned(), "-X".into()]);
    match fmt {
        Format::Tabs => argv.extend(["-A".into(), "-F".into(), "\t".into()]),
        Format::Csv => argv.push("--csv".into()),
    }
    argv.extend(["-v".into(), "ON_ERROR_STOP=1".into()]);
    for s in statements {
        argv.push("-c".into());
        argv.push((*s).to_owned());
    }
    let out =
        state.runner.run(Cmd::new(argv, Duration::from_secs(timeout_secs))).await.map_err(|e| ApiError::internal(format!("psql: {e}")))?;
    if out.success() {
        return Ok(out.stdout);
    }
    let lines = py::splitlines(py::strip(&out.stderr));
    let line = lines
        .iter()
        .find(|l| l.starts_with("ERROR:") || l.starts_with("FATAL:") || l.contains("psql: ") || l.starts_with("psql:"))
        .or(lines.last())
        .map_or("The query failed", |l| l);
    Err(ApiError::bad(line))
}

/// The value rows of a `-A -F <TAB>` result: header and `(N rows)` footer dropped.
fn body_lines(out: &str) -> Vec<&str> {
    let lines = py::splitlines(py::strip(out));
    let n = lines.len();
    if n < 2 { Vec::new() } else { lines.get(1..n - 1).map(<[&str]>::to_vec).unwrap_or_default() }
}

/// Python `db_info(container, database)`. 400 `Unknown database` plus the container errors.
pub async fn db_info(state: &AppState, container: &str, database: Option<&str>) -> ApiResult<DbInfo> {
    let pg = postgres_container(state, container).await?;
    let listing = psql(
        state,
        &pg,
        &pg.default_db,
        &["SELECT datname, pg_database_size(datname) FROM pg_database WHERE NOT datistemplate ORDER BY 2 DESC"],
        15,
        Format::Tabs,
    )
    .await?;
    let mut databases = Vec::new();
    for line in body_lines(&listing) {
        let parts = py::unpack(&line.split('\t').collect::<Vec<_>>(), 2)?;
        let (name, size) = (parts.first().copied().unwrap_or(""), parts.get(1).copied().unwrap_or(""));
        databases.push(DbName { name: name.to_owned(), size_bytes: py::int(size)? });
    }
    let database = match database.filter(|d| !d.is_empty()) {
        Some(d) => d.to_owned(),
        None => databases.first().map_or_else(|| pg.default_db.clone(), |d| d.name.clone()),
    };
    if !databases.iter().any(|d| d.name == database) {
        return Err(ApiError::bad("Unknown database"));
    }
    let info = psql(
        state,
        &pg,
        &database,
        &["SELECT pg_database_size(current_database()),
        (SELECT count(*) FROM pg_stat_activity WHERE datname = current_database()),
        current_setting('max_connections'), split_part(version(), ' ', 2)"],
        15,
        Format::Tabs,
    )
    .await?;
    let lines = py::splitlines(py::strip(&info));
    let last = lines.last().ok_or_else(|| ApiError::internal("list index out of range"))?;
    let row = if last.contains('\t') {
        *last
    } else {
        lines.len().checked_sub(2).and_then(|i| lines.get(i)).copied().ok_or_else(|| ApiError::internal("list index out of range"))?
    };
    let parts = py::unpack(&row.split('\t').collect::<Vec<_>>(), 4)?;
    let field = |i: usize| parts.get(i).copied().unwrap_or("");
    let (size, active, max_conn, version) = (py::int(field(0))?, py::int(field(1))?, py::int(field(2))?, field(3).to_owned());
    let tables_out = psql(
        state,
        &pg,
        &database,
        &["SELECT relname, pg_total_relation_size(relid), n_live_tup FROM pg_stat_user_tables
        ORDER BY pg_total_relation_size(relid) DESC LIMIT 10"],
        15,
        Format::Tabs,
    )
    .await?;
    let mut tables = Vec::new();
    for line in body_lines(&tables_out) {
        let parts = py::unpack(&line.split('\t').collect::<Vec<_>>(), 3)?;
        let field = |i: usize| parts.get(i).copied().unwrap_or("");
        tables.push(DbTable { name: field(0).to_owned(), bytes: py::int(field(1))?, rows: py::int(field(2))? });
    }
    Ok(DbInfo {
        container: pg.name,
        database,
        databases,
        size_bytes: size,
        active_connections: active,
        max_connections: max_conn,
        version,
        largest_tables: tables,
    })
}

/// Python `db_query`'s checks on the SQL text: returns the statement to run (trimmed, trailing `;` removed).
/// 400 `Write one query, under 4000 characters`, `Only one read-only query: SELECT, WITH, SHOW, EXPLAIN, TABLE or
/// VALUES`, `This function reads server files, ends sessions or changes settings: it is not available from the app`.
pub fn check_sql(sql: &str) -> ApiResult<String> {
    let sql = py::strip(py::strip(sql).trim_end_matches(';'));
    if sql.is_empty() || sql.chars().count() > MAX_SQL {
        return Err(ApiError::bad("Write one query, under 4000 characters"));
    }
    if sql.contains(';') || !matches(&READ_ONLY_SQL, sql) {
        return Err(ApiError::bad("Only one read-only query: SELECT, WITH, SHOW, EXPLAIN, TABLE or VALUES"));
    }
    if matches(&UNSAFE_SQL, sql) {
        return Err(ApiError::bad("This function reads server files, ends sessions or changes settings: it is not available from the app"));
    }
    Ok(sql.to_owned())
}

/// Python `db_query(container, sql, database)`: header and the first 200 rows of one read-only query.
pub async fn db_query(state: &AppState, container: &str, sql: &str, database: Option<&str>) -> ApiResult<SqlResult> {
    let sql = check_sql(sql)?;
    let pg = postgres_container(state, container).await?;
    let database = db_info(state, container, database).await?.database;
    let rows = query_rows(state, &pg, &database, &["BEGIN TRANSACTION READ ONLY", &sql, "ROLLBACK"]).await?;
    Ok(sql_result(rows))
}

/// The reply of a query from its rows (header first).
pub fn sql_result(mut rows: Vec<Vec<String>>) -> SqlResult {
    if rows.is_empty() {
        return SqlResult { columns: Vec::new(), rows: Vec::new(), truncated: false, summary: String::new() };
    }
    let columns = rows.remove(0);
    let n = rows.len();
    let truncated = n > MAX_ROWS;
    rows.truncate(MAX_ROWS);
    SqlResult { columns, rows, truncated, summary: format!("({n} row{})", if n == 1 { "" } else { "s" }) }
}

/// Python `query_rows`: CSV output (exact values, psql 12+), else the old unaligned format when psql refuses
/// `--csv`. The `BEGIN` / `ROLLBACK` command tags around the result are dropped.
pub async fn query_rows(state: &AppState, pg: &Pg, database: &str, statements: &[&str]) -> ApiResult<Vec<Vec<String>>> {
    let out = match psql(state, pg, database, statements, 20, Format::Csv).await {
        Ok(out) => out,
        Err(ApiError::BadRequest(msg)) if msg.contains("--csv") => {
            return Ok(old_psql_rows(&psql(state, pg, database, statements, 20, Format::Tabs).await?));
        }
        Err(e) => return Err(e),
    };
    let mut rows = csv_rows(&out)?;
    if rows.first().is_some_and(|r| r.len() == 1 && r.first().is_some_and(|c| c == "BEGIN")) {
        rows.remove(0);
    }
    if rows.last().is_some_and(|r| r.len() == 1 && r.first().is_some_and(|c| c == "ROLLBACK")) {
        rows.pop();
    }
    Ok(rows)
}

/// Python `old_psql_rows(out)`: psql 11 and older, where a value with a newline goes on over several lines.
pub fn old_psql_rows(out: &str) -> Vec<Vec<String>> {
    let mut lines = py::splitlines(out);
    if lines.first() == Some(&"BEGIN") {
        lines.remove(0);
    }
    if lines.last() == Some(&"ROLLBACK") {
        lines.pop();
    }
    if lines.last().is_some_and(|l| matches(&ROWS_FOOTER, l)) {
        lines.pop();
    }
    let mut rows: Vec<Vec<String>> = Vec::new();
    for line in lines {
        let parts: Vec<String> = line.split('\t').map(str::to_owned).collect();
        let width = rows.first().map_or(0, Vec::len);
        let continues = rows.len() > 1 && (rows.last().is_some_and(|r| r.len() < width) || parts.len() < width);
        if continues && let Some(last) = rows.last_mut() {
            let mut parts = parts.into_iter();
            let head = parts.next().unwrap_or_default();
            match last.last_mut() {
                Some(cell) => {
                    cell.push('\n');
                    cell.push_str(&head);
                }
                None => last.push(format!("\n{head}")),
            }
            last.extend(parts);
        } else {
            rows.push(parts);
        }
    }
    rows
}

/// Ends the current CSV field.
fn save(fields: &mut Vec<String>, field: &mut String) {
    fields.push(std::mem::take(field));
}

/// Python `list(csv.reader(io.StringIO(out)))` (excel dialect): quoted fields with doubled quotes and newlines,
/// a blank line is an empty row, a CR in an unquoted field is an error.
pub fn csv_rows(out: &str) -> ApiResult<Vec<Vec<String>>> {
    #[derive(PartialEq, Clone, Copy)]
    enum St {
        StartRecord,
        StartField,
        InField,
        InQuoted,
        QuoteInQuoted,
        EatCrnl,
    }
    let mut rows = Vec::new();
    let mut fields: Vec<String> = Vec::new();
    let mut field = String::new();
    let mut state = St::StartRecord;
    // io.StringIO yields lines split after each "\n".
    let lines = out.split_inclusive('\n');
    for line in lines {
        if line.contains('\0') {
            return Err(ApiError::internal("csv: line contains NUL"));
        }
        // Each character, then the end-of-line marker (None).
        for c in line.chars().map(Some).chain(std::iter::once(None)) {
            match state {
                St::StartRecord | St::StartField => {
                    if state == St::StartRecord {
                        match c {
                            None => {
                                // An empty line: an empty record.
                                state = St::StartRecord;
                                continue;
                            }
                            Some('\n' | '\r') => {
                                state = St::EatCrnl;
                                continue;
                            }
                            _ => state = St::StartField,
                        }
                    }
                    match c {
                        None => {
                            save(&mut fields, &mut field);
                            state = St::StartRecord;
                        }
                        Some('\n' | '\r') => {
                            save(&mut fields, &mut field);
                            state = St::EatCrnl;
                        }
                        Some('"') => {
                            state = St::InQuoted;
                        }
                        Some(',') => save(&mut fields, &mut field),
                        Some(ch) => {
                            field.push(ch);
                            state = St::InField;
                        }
                    }
                }
                St::InField => match c {
                    None => {
                        save(&mut fields, &mut field);
                        state = St::StartRecord;
                    }
                    Some('\n' | '\r') => {
                        save(&mut fields, &mut field);
                        state = St::EatCrnl;
                    }
                    Some(',') => {
                        save(&mut fields, &mut field);
                        state = St::StartField;
                    }
                    Some(ch) => field.push(ch),
                },
                St::InQuoted => match c {
                    None => {}
                    Some('"') => state = St::QuoteInQuoted,
                    Some(ch) => field.push(ch),
                },
                St::QuoteInQuoted => match c {
                    Some('"') => {
                        field.push('"');
                        state = St::InQuoted;
                    }
                    Some(',') => {
                        save(&mut fields, &mut field);
                        state = St::StartField;
                    }
                    None => {
                        save(&mut fields, &mut field);
                        state = St::StartRecord;
                    }
                    Some('\n' | '\r') => {
                        save(&mut fields, &mut field);
                        state = St::EatCrnl;
                    }
                    Some(ch) => {
                        field.push(ch);
                        state = St::InField;
                    }
                },
                St::EatCrnl => match c {
                    Some('\n' | '\r') => {}
                    None => state = St::StartRecord,
                    Some(_) => {
                        return Err(ApiError::internal("csv: new-line character seen in unquoted field"));
                    }
                },
            }
        }
        if state == St::StartRecord {
            rows.push(std::mem::take(&mut fields));
        }
    }
    // End of data inside a quoted field or with a pending field: Python (strict=False) saves what it has.
    if !field.is_empty() || state == St::InQuoted {
        fields.push(field);
        rows.push(fields);
    }
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_like_python() {
        let out = "id,body,t\n1,\"first line\nsecond, \"\"quoted\"\"\",BEGIN\n2,short,\n";
        assert_eq!(
            csv_rows(out).unwrap(),
            vec![vec!["id", "body", "t"], vec!["1", "first line\nsecond, \"quoted\"", "BEGIN"], vec!["2", "short", ""]]
        );
        assert_eq!(csv_rows("?column?\n\n").unwrap(), vec![vec!["?column?".to_owned()], vec![]], "a NULL row is an empty record");
        assert_eq!(csv_rows("").unwrap(), Vec::<Vec<String>>::new());
        assert_eq!(csv_rows("a,b").unwrap(), vec![vec!["a", "b"]]);
        assert_eq!(csv_rows("a\r\nb\r\n").unwrap(), vec![vec!["a"], vec!["b"]]);
        assert_eq!(csv_rows("\"open\nend").unwrap(), vec![vec!["open\nend"]], "unterminated quote: kept");
        assert_eq!(csv_rows("a\"b\",c\n").unwrap(), vec![vec!["a\"b\"", "c"]]);
        assert_eq!(csv_rows("\"a\"b,c\n").unwrap(), vec![vec!["ab", "c"]]);
        assert!(csv_rows("a\rb\n").is_err());
        assert!(csv_rows("a\0\n").is_err());
    }

    #[test]
    fn old_format_rows() {
        assert_eq!(old_psql_rows("a\tb\n1\t2\n"), vec![vec!["a", "b"], vec!["1", "2"]]);
        assert!(old_psql_rows("").is_empty());
        assert_eq!(
            old_psql_rows("BEGIN\nid\tbody\n1\tfirst line\nsecond line\n2\tshort\n(2 rows)\nROLLBACK"),
            vec![vec!["id", "body"], vec!["1", "first line\nsecond line"], vec!["2", "short"]]
        );
    }

    #[test]
    fn sql_guard() {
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
            "SELECT U&\"\\0070g_terminate_backend\"(1)",
            "select u&'\\0070g_read_file'::regproc",
            "SELECT 1; DROP TABLE x",
            "DELETE FROM users",
            "",
            &"x".repeat(4001),
        ] {
            assert!(check_sql(sql).is_err(), "{sql}");
        }
        for (sql, message) in [
            ("  ;  ", "Write one query"),
            (&format!("SELECT {}1", "1,".repeat(2000)), "Write one query"),
            ("SELECT 1; SELECT 2", "Only one read-only"),
            ("UPDATE t SET a=1", "Only one read-only"),
            ("SELECT pg_sleep(10)", "reads server files"),
        ] {
            assert!(check_sql(sql).unwrap_err().to_string().contains(message), "{sql}");
        }
        assert_eq!(check_sql("  SELECT 1 ;; ").unwrap(), "SELECT 1");
        assert_eq!(check_sql("with x as (select 1) table x").unwrap(), "with x as (select 1) table x");
        assert!(check_sql("selectx 1").is_err());
    }

    #[test]
    fn result_shape() {
        assert_eq!(sql_result(vec![]).summary, "");
        let r = sql_result(vec![vec!["a".into()], vec!["1".into()]]);
        assert_eq!((r.summary.as_str(), r.truncated), ("(1 row)", false));
        let r = sql_result(vec![vec!["a".into()]]);
        assert_eq!(r.summary, "(0 rows)");
    }
}
