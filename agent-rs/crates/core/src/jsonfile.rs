//! State files in `STATE` (Python `load_json` / `save_json`): a missing or broken file reads as the default; a write
//! goes to a unique temp file in the same folder then replaces the target atomically, so concurrent writers (the
//! daemon and the `reboot-if-safe` process) never tear a file and a failed write leaves the old file in place.

use serde::Serialize;
use serde::de::DeserializeOwned;
use std::io::Write;
use std::path::Path;

/// Reads `dir/name` as JSON, or `default` when it is missing, unreadable or not valid for `T`.
pub fn load_json<T: DeserializeOwned>(dir: &Path, name: &str, default: T) -> T {
    std::fs::read(dir.join(name)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or(default)
}

/// Writes `dir/name` atomically (temp file `.<name>.XXXX.tmp` in `dir`, then rename).
pub fn save_json<T: Serialize + ?Sized>(dir: &Path, name: &str, data: &T) -> std::io::Result<()> {
    let bytes = serde_json::to_vec(data).map_err(std::io::Error::other)?;
    write_atomic(dir, name, &bytes)
}

/// Atomic replace of `dir/name` with `bytes` (mode 0600 for new files).
pub fn write_atomic(dir: &Path, name: &str, bytes: &[u8]) -> std::io::Result<()> {
    let mut tmp = tempfile::Builder::new().prefix(&format!(".{name}.")).suffix(".tmp").tempfile_in(dir)?;
    tmp.write_all(bytes)?;
    tmp.as_file().sync_data()?;
    tmp.persist(dir.join(name)).map_err(|e| e.error)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    #[test]
    fn round_trip_and_defaults() {
        let dir = tempfile::tempdir().unwrap();
        save_json(dir.path(), "x.json", &json!({"a": [1, 2]})).unwrap();
        assert_eq!(load_json::<Value>(dir.path(), "x.json", Value::Null), json!({"a": [1, 2]}));
        assert_eq!(load_json(dir.path(), "missing.json", json!("dflt")), json!("dflt"));
        std::fs::write(dir.path().join("bad.json"), "{half").unwrap();
        assert_eq!(load_json(dir.path(), "bad.json", json!([])), json!([]));
        let names: Vec<_> = std::fs::read_dir(dir.path()).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
        assert!(names.iter().all(|n| !n.ends_with(".tmp")));
    }

    #[test]
    fn failed_write_keeps_the_old_file() {
        let dir = tempfile::tempdir().unwrap();
        save_json(dir.path(), "x.json", &json!({"v": 1})).unwrap();
        assert!(save_json(&dir.path().join("missing-dir"), "x.json", &json!({"v": 2})).is_err());
        assert_eq!(load_json(dir.path(), "x.json", Value::Null), json!({"v": 1}));
    }

    #[test]
    fn concurrent_writers_never_tear_a_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().to_path_buf();
        let threads: Vec<_> = (0..4)
            .map(|n| {
                let p = path.clone();
                std::thread::spawn(move || {
                    for i in 0..50 {
                        save_json(&p, "shared.json", &json!({"writer": n, "i": i, "pad": "x".repeat(2000)})).unwrap();
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        let v: Value = load_json(dir.path(), "shared.json", Value::Null);
        assert!(v["writer"].as_i64().unwrap() < 4);
    }
}
