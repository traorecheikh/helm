//! SQLite state in `STATE/helm.db`, byte-compatible with the Python agent (same tables, columns, indexes and the
//! `services.checked_at` migration), so an existing `/var/lib/helm-agent/helm.db` keeps working after the switch.
//!
//! Connections are pooled (rusqlite `Connection` is not `Sync`); every async caller goes through [`Db::call`], which
//! runs the closure on the blocking pool so a busy database (busy timeout 10 s, like Python's `timeout=10`) never
//! stalls the async workers. Autocommit, WAL journal.

use crate::error::ApiError;
use rusqlite::types::ValueRef;
use rusqlite::{Connection, OpenFlags, Row};
use serde_json::{Map, Value};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// The exact schema script of Python `init_db` (do not reformat: other tools may compare it).
pub const SCHEMA: &str = "
        PRAGMA journal_mode=WAL;
        CREATE TABLE IF NOT EXISTS devices(id TEXT PRIMARY KEY, name TEXT, role TEXT, pubkey TEXT UNIQUE, added_at INT, last_seen_at INT, last_ip TEXT, revoked INT DEFAULT 0);
        CREATE TABLE IF NOT EXISTS pair_requests(id TEXT PRIMARY KEY, pubkey TEXT, name TEXT, ip TEXT, requested_at INT, status TEXT, device_id TEXT);
        CREATE TABLE IF NOT EXISTS audit(at INT, device TEXT, action TEXT, detail TEXT, ip TEXT);
        CREATE TABLE IF NOT EXISTS uptime_days(day TEXT, service TEXT, up INT, total INT, PRIMARY KEY(day, service));
        CREATE TABLE IF NOT EXISTS incidents(service TEXT, start INT, end INT, reason TEXT);
        CREATE TABLE IF NOT EXISTS services(name TEXT PRIMARY KEY, kind TEXT, target TEXT, state TEXT, latency INT, cert_expires INT, checked_at INT);
        CREATE TABLE IF NOT EXISTS notices(key TEXT PRIMARY KEY, at INT);
        CREATE TABLE IF NOT EXISTS config_versions(path TEXT, at INT, sha256 TEXT, content TEXT);
        CREATE INDEX IF NOT EXISTS config_versions_path ON config_versions(path);
        CREATE TABLE IF NOT EXISTS container_samples(at INT, name TEXT, cpu REAL, mem INT);
        CREATE INDEX IF NOT EXISTS container_samples_at ON container_samples(at);
        CREATE TABLE IF NOT EXISTS env_versions(service_id TEXT, kind TEXT, at INT, sha TEXT, content TEXT);
        CREATE INDEX IF NOT EXISTS env_versions_service ON env_versions(service_id, kind);
        CREATE TABLE IF NOT EXISTS notes(service_id TEXT PRIMARY KEY, text TEXT, author TEXT, at INT);
        CREATE TABLE IF NOT EXISTS secret_findings(container TEXT, pattern TEXT, sample TEXT, first_seen INT, last_seen INT, count INT, PRIMARY KEY(container, pattern));
        CREATE TABLE IF NOT EXISTS traffic_slots(day TEXT, slot INT, real INT, total INT, PRIMARY KEY(day, slot));
        CREATE TABLE IF NOT EXISTS probe_hits(day TEXT, category TEXT, path TEXT, status INT, country TEXT, count INT, PRIMARY KEY(day, category, path, status, country));
        CREATE TABLE IF NOT EXISTS probe_ips(day TEXT, category TEXT, ip TEXT, PRIMARY KEY(day, category, ip));
        CREATE TABLE IF NOT EXISTS probe_exposed(host TEXT, path TEXT, category TEXT, status INT, bytes INT, at INT, PRIMARY KEY(host, path));
        CREATE TABLE IF NOT EXISTS manual_bans(ip TEXT PRIMARY KEY, until INT, by TEXT, at INT);
        CREATE TABLE IF NOT EXISTS allowed_ips(ip TEXT PRIMARY KEY, by TEXT, at INT);
        CREATE TABLE IF NOT EXISTS device_ips(device_id TEXT, ip TEXT, seen_at INT, PRIMARY KEY(device_id, ip));
        ";

/// Python `AUDIT_KEEP_DAYS`.
pub const AUDIT_KEEP_DAYS: i64 = 180;
/// Busy timeout (Python `sqlite3.connect(timeout=10)`).
pub const BUSY_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_IDLE: usize = 8;

/// Pooled access to `helm.db`.
#[derive(Debug)]
pub struct Db {
    path: PathBuf,
    idle: Mutex<Vec<Connection>>,
}

impl Db {
    /// Creates `state_dir` (mode 0700) if needed, opens `helm.db` and applies the schema (Python `init_db`).
    pub fn open(state_dir: &Path) -> Result<Arc<Self>, ApiError> {
        create_private_dir(state_dir)?;
        let db = Arc::new(Self { path: state_dir.join("helm.db"), idle: Mutex::new(Vec::new()) });
        db.with(init_schema)?;
        Ok(db)
    }

    /// Path of the database file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn take(&self) -> rusqlite::Result<Connection> {
        if let Ok(mut idle) = self.idle.lock()
            && let Some(con) = idle.pop()
        {
            return Ok(con);
        }
        let con = Connection::open_with_flags(
            &self.path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX
                | OpenFlags::SQLITE_OPEN_URI,
        )?;
        con.busy_timeout(BUSY_TIMEOUT)?;
        Ok(con)
    }

    fn give_back(&self, con: Connection) {
        if let Ok(mut idle) = self.idle.lock()
            && idle.len() < MAX_IDLE
        {
            idle.push(con);
        }
    }

    /// Runs `f` on a pooled connection, on the current thread. Use from blocking code (jobs in `spawn_blocking`,
    /// CLI commands). From async code use [`Db::call`].
    pub fn with<R>(&self, f: impl FnOnce(&mut Connection) -> rusqlite::Result<R>) -> Result<R, ApiError> {
        let mut con = self.take()?;
        let out = f(&mut con);
        self.give_back(con);
        Ok(out?)
    }

    /// Runs `f` on a pooled connection on the blocking pool.
    pub async fn call<R, F>(self: &Arc<Self>, f: F) -> Result<R, ApiError>
    where
        R: Send + 'static,
        F: FnOnce(&mut Connection) -> rusqlite::Result<R> + Send + 'static,
    {
        let db = Arc::clone(self);
        tokio::task::spawn_blocking(move || db.with(f)).await?
    }
}

/// Python `init_db`: schema script, then the `services.checked_at` migration for databases made before it existed.
pub fn init_schema(con: &mut Connection) -> rusqlite::Result<()> {
    con.execute_batch(SCHEMA)?;
    let mut has = false;
    {
        let mut stmt = con.prepare("PRAGMA table_info(services)")?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let name: String = row.get("name")?;
            has |= name == "checked_at";
        }
    }
    if !has {
        con.execute("ALTER TABLE services ADD COLUMN checked_at INT", [])?;
    }
    Ok(())
}

/// `mkdir -p` with mode 0700 on the leaf (Python `os.makedirs(STATE, mode=0o700, exist_ok=True)`).
pub fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)
}

/// One SQLite value as JSON (INTEGER -> number, REAL -> number, TEXT -> string, NULL -> null, BLOB -> hex string).
pub fn value_to_json(v: ValueRef<'_>) -> Value {
    match v {
        ValueRef::Null => Value::Null,
        ValueRef::Integer(i) => Value::from(i),
        ValueRef::Real(f) => serde_json::Number::from_f64(f).map_or(Value::Null, Value::Number),
        ValueRef::Text(t) => Value::String(String::from_utf8_lossy(t).into_owned()),
        ValueRef::Blob(b) => Value::String(hex::encode(b)),
    }
}

/// A row as an ordered JSON object keyed by column name (Python `dict(sqlite3.Row)`).
pub fn row_to_json(row: &Row<'_>) -> rusqlite::Result<Map<String, Value>> {
    let stmt = row.as_ref();
    let mut out = Map::new();
    for i in 0..stmt.column_count() {
        let name = stmt.column_name(i)?.to_owned();
        out.insert(name, value_to_json(row.get_ref(i)?));
    }
    Ok(out)
}

/// Runs a query and returns every row as a JSON object.
pub fn query_json(con: &Connection, sql: &str, params: impl rusqlite::Params) -> rusqlite::Result<Vec<Map<String, Value>>> {
    let mut stmt = con.prepare(sql)?;
    let mut rows = stmt.query(params)?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(row_to_json(row)?);
    }
    Ok(out)
}

/// A row of `devices`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceRow {
    pub id: String,
    pub name: String,
    pub role: String,
    pub pubkey: String,
    pub added_at: Option<i64>,
    pub last_seen_at: Option<i64>,
    pub last_ip: Option<String>,
    pub revoked: bool,
}

impl DeviceRow {
    /// Reads a `SELECT * FROM devices` row.
    pub fn from_row(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            id: row.get("id")?,
            name: row.get::<_, Option<String>>("name")?.unwrap_or_default(),
            role: row.get::<_, Option<String>>("role")?.unwrap_or_default(),
            pubkey: row.get::<_, Option<String>>("pubkey")?.unwrap_or_default(),
            added_at: row.get("added_at")?,
            last_seen_at: row.get("last_seen_at")?,
            last_ip: row.get("last_ip")?,
            revoked: row.get::<_, Option<i64>>("revoked")?.unwrap_or(0) != 0,
        })
    }

    /// The device that owns the server (full rights).
    pub fn is_owner(&self) -> bool {
        self.role == "owner"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_is_idempotent_and_migrates_old_services() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(dir.path()).unwrap();
        db.with(|con| {
            con.execute("DROP TABLE services", [])?;
            con.execute(
                "CREATE TABLE services(name TEXT PRIMARY KEY, kind TEXT, target TEXT, state TEXT, latency INT, cert_expires INT)",
                [],
            )
        })
        .unwrap();
        db.with(init_schema).unwrap();
        db.with(init_schema).unwrap();
        let cols = db.with(|con| query_json(con, "PRAGMA table_info(services)", [])).unwrap();
        assert!(cols.iter().any(|c| c["name"] == "checked_at"));
        let mode: String = db.with(|con| con.query_row("PRAGMA journal_mode", [], |r| r.get(0))).unwrap();
        assert_eq!(mode, "wal");
    }

    #[test]
    fn rows_as_json() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(dir.path()).unwrap();
        let rows = db
            .with(|con| {
                con.execute("INSERT INTO container_samples VALUES(1, 'web', 1.5, NULL)", [])?;
                query_json(con, "SELECT at, name, cpu, mem FROM container_samples", [])
            })
            .unwrap();
        assert_eq!(serde_json::Value::Object(rows[0].clone()), serde_json::json!({"at": 1, "name": "web", "cpu": 1.5, "mem": null}));
    }

    #[tokio::test]
    async fn async_calls_share_the_pool() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(dir.path()).unwrap();
        let mut tasks = Vec::new();
        for i in 0..20 {
            let db = Arc::clone(&db);
            tasks.push(tokio::spawn(async move {
                db.call(move |con| con.execute("INSERT INTO notices VALUES(?1, ?2)", rusqlite::params![format!("k{i}"), i])).await
            }));
        }
        for t in tasks {
            t.await.unwrap().unwrap();
        }
        let n: i64 = db.call(|con| con.query_row("SELECT count(*) FROM notices", [], |r| r.get(0))).await.unwrap();
        assert_eq!(n, 20);
    }
}
