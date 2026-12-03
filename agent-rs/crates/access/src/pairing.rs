//! Pairing primitives: the pairing code on disk, wrong-code bookkeeping, device keys and fingerprints, and the
//! Python value conversions the pairing bodies rely on (`str(x)`, `.strip()`).
//!
//! Python sources: `rotate_code`, `current_code`, `claim_locked`, `claim_failed`, `parse_pubkey`, `fingerprint`,
//! `expire_requests`, the module globals `code_failures`, `claim_failures` and `claim_lock`.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use helm_core::auth::B64;
use helm_core::prelude::*;
use p256::ecdsa::VerifyingKey;
use p256::pkcs8::DecodePublicKey;
use p256::pkcs8::der::Decode;
use p256::pkcs8::spki::SubjectPublicKeyInfoRef;
use rand::RngExt;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::Write;
use std::path::Path;
use std::sync::Mutex;

/// Python `CODE_ALPHABET`: no 0/O, 1/I/L.
pub const CODE_ALPHABET: &str = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";
/// Length of a pairing code.
pub const CODE_LEN: usize = 10;
/// Python `CODE_TTL`: a code older than this is replaced (seconds).
pub const CODE_TTL: f64 = 1800.0;
/// Python `MAX_CODE_FAILURES`: wrong codes from one address before it waits.
pub const MAX_CODE_FAILURES: u32 = 5;
/// Python `CODE_LOCKOUT`: how long that address waits (seconds).
pub const CODE_LOCKOUT: f64 = 900.0;
/// Python `GLOBAL_CODE_FAILURES`: wrong codes from everywhere before the code changes.
pub const GLOBAL_CODE_FAILURES: u32 = 30;
/// Python `REQUEST_TTL`: a pairing request waits this long for the owner (seconds).
pub const REQUEST_TTL: i64 = 600;
/// Pending pairing requests at once (Python literal `3`).
pub const MAX_PENDING: i64 = 3;
/// Addresses remembered for the lockout (Python kept them unbounded; the pairing budgets keep this small anyway).
pub const MAX_FAILURE_ADDRESSES: usize = 10_000;

/// In-memory pairing state of one agent (Python globals `code_failures`, `claim_failures`, `claim_lock`).
#[derive(Debug, Default)]
pub struct PairState {
    /// Serialises claims (Python `claim_lock`): two phones racing with the right code make one owner.
    pub claim_lock: tokio::sync::Mutex<()>,
    failures: Mutex<Failures>,
}

#[derive(Debug, Default)]
struct Failures {
    /// Wrong codes since the code last changed, from every address.
    global: u32,
    /// ip -> (wrong codes in the current streak, time of the first one).
    per_ip: HashMap<String, (u32, f64)>,
}

impl PairState {
    /// Python `claim_locked(ip)`: five wrong codes in the last 15 minutes from this address.
    pub fn claim_locked(&self, ip: &str, now: f64) -> bool {
        let Ok(f) = self.failures.lock() else { return true };
        let (count, at) = f.per_ip.get(ip).copied().unwrap_or((0, 0.0));
        count >= MAX_CODE_FAILURES && now - at < CODE_LOCKOUT
    }

    /// Python `claim_failed(ip)`: counts a wrong code for `ip` (a streak older than the lockout starts over) and
    /// returns the global count.
    pub fn claim_failed(&self, ip: &str, now: f64) -> u32 {
        let Ok(mut f) = self.failures.lock() else { return u32::MAX };
        if f.per_ip.len() >= MAX_FAILURE_ADDRESSES && !f.per_ip.contains_key(ip) {
            f.per_ip.retain(|_, (_, at)| now - *at <= CODE_LOCKOUT);
            if f.per_ip.len() >= MAX_FAILURE_ADDRESSES {
                // Still full: forget the oldest streaks (they would unlock soonest anyway).
                let mut by_age: Vec<(String, f64)> = f.per_ip.iter().map(|(k, (_, at))| (k.clone(), *at)).collect();
                by_age.sort_by(|a, b| a.1.total_cmp(&b.1));
                for (k, _) in by_age.into_iter().take(MAX_FAILURE_ADDRESSES / 2) {
                    f.per_ip.remove(&k);
                }
            }
        }
        let (mut count, mut at) = f.per_ip.get(ip).copied().unwrap_or((0, now));
        if now - at >= CODE_LOCKOUT {
            count = 0;
            at = now;
        }
        f.per_ip.insert(ip.to_owned(), (count.saturating_add(1), at));
        f.global = f.global.saturating_add(1);
        f.global
    }

    /// The streak of an address (tests).
    pub fn failures_of(&self, ip: &str) -> Option<(u32, f64)> {
        self.failures.lock().ok().and_then(|f| f.per_ip.get(ip).copied())
    }

    /// Seeds a streak (tests, Python `claim_failures[ip] = (...)`).
    pub fn set_failures(&self, ip: &str, count: u32, at: f64) {
        if let Ok(mut f) = self.failures.lock() {
            f.per_ip.insert(ip.to_owned(), (count, at));
        }
    }

    /// Addresses with a streak (tests).
    pub fn failing_addresses(&self) -> Vec<String> {
        let mut v: Vec<String> = self.failures.lock().map(|f| f.per_ip.keys().cloned().collect()).unwrap_or_default();
        v.sort();
        v
    }

    /// The global wrong-code count (tests).
    pub fn global_failures(&self) -> u32 {
        self.failures.lock().map(|f| f.global).unwrap_or(0)
    }

    /// Python `code_pass()` tail: forgets streaks older than the lockout.
    pub fn forget_old(&self, now: f64) {
        if let Ok(mut f) = self.failures.lock() {
            f.per_ip.retain(|_, (_, at)| now - *at <= CODE_LOCKOUT);
        }
    }

    /// Python `claim_failures.clear()` after a claim.
    pub fn clear_addresses(&self) {
        if let Ok(mut f) = self.failures.lock() {
            f.per_ip.clear();
        }
    }

    fn reset_global(&self) {
        if let Ok(mut f) = self.failures.lock() {
            f.global = 0;
        }
    }
}

// ------------------------------------------------------------------ the code file

/// A fresh pairing code: 10 characters of [`CODE_ALPHABET`] from the thread CSPRNG (Python `secrets.choice`).
pub fn new_code() -> String {
    let alphabet = CODE_ALPHABET.as_bytes();
    let mut rng = rand::rng();
    (0..CODE_LEN).filter_map(|_| alphabet.get(rng.random_range(0..alphabet.len())).map(|b| char::from(*b))).collect()
}

/// `n` random bytes as lowercase hex (Python `secrets.token_hex(n)`).
pub fn token_hex(n: usize) -> String {
    let mut bytes = vec![0u8; n];
    rand::rng().fill(&mut bytes[..]);
    hex::encode(bytes)
}

/// Python `rotate_code()`: a new code in `CODE_FILE` (mode 0600, replaced atomically) and the global wrong-code
/// count back to zero.
pub fn rotate_code(state: &AppState) -> ApiResult<String> {
    state.module::<PairState>().reset_global();
    let code = new_code();
    let path = &state.config.paths.code_file;
    let dir = path.parent().ok_or_else(|| ApiError::internal("pair-code has no folder"))?;
    if !dir.exists() {
        std::fs::create_dir_all(dir)?;
    }
    // A unique temp name (mode 0600) in the same folder: code_pass and a claim may rotate at the same time.
    let mut tmp = tempfile::Builder::new().prefix(".pair-code.").suffix(".tmp").tempfile_in(dir)?;
    tmp.write_all(format!("{code}\n").as_bytes())?;
    tmp.as_file().sync_data()?;
    tmp.persist(path).map_err(|e| ApiError::from(e.error))?;
    Ok(code)
}

fn code_is_valid(code: &str) -> bool {
    code.len() == CODE_LEN && code.chars().all(|c| CODE_ALPHABET.contains(c))
}

fn read_code(path: &Path, now: f64) -> Option<String> {
    let meta = std::fs::metadata(path).ok()?;
    let mtime = meta.modified().ok()?.duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0);
    if now - mtime > CODE_TTL {
        return None;
    }
    let code = std::fs::read_to_string(path).ok()?.trim().to_owned();
    // Python accepted whatever the file held, an empty file included (then an empty code claimed the server).
    code_is_valid(&code).then_some(code)
}

/// Python `current_code()`: the code on disk, replaced first when it is missing, unreadable, malformed or older than
/// [`CODE_TTL`].
pub fn current_code(state: &AppState) -> ApiResult<String> {
    if let Some(code) = read_code(&state.config.paths.code_file, state.now()) {
        return Ok(code);
    }
    rotate_code(state)
}

/// Removes `CODE_FILE`; a file already gone is fine.
pub fn remove_code_file(state: &AppState) -> std::io::Result<()> {
    match std::fs::remove_file(&state.config.paths.code_file) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

// ------------------------------------------------------------------ keys and fingerprints

/// `str.isspace()` of Python (Unicode White_Space plus the ASCII separators U+001C..U+001F).
fn py_space(c: char) -> bool {
    c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
}

/// Python `str.strip()`.
pub fn py_strip(s: &str) -> &str {
    s.trim_matches(py_space)
}

/// Python `str(value)` of a decoded JSON value (`None`, `True`, `1`, `['a']`, `{'a': 1}`).
pub fn py_str(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => py_repr(other),
    }
}

fn py_repr(v: &Value) -> String {
    match v {
        Value::Null => "None".into(),
        Value::Bool(true) => "True".into(),
        Value::Bool(false) => "False".into(),
        Value::Number(n) => match (n.as_i64(), n.as_u64(), n.as_f64()) {
            (Some(i), _, _) => i.to_string(),
            (_, Some(u), _) => u.to_string(),
            (_, _, Some(f)) if f.is_finite() && f.fract() == 0.0 && f.abs() < 1e16 => format!("{f:.1}"),
            _ => n.to_string(),
        },
        Value::String(s) => helm_core::py::repr(s),
        Value::Array(items) => format!("[{}]", items.iter().map(py_repr).collect::<Vec<_>>().join(", ")),
        Value::Object(map) => {
            format!("{{{}}}", map.iter().map(|(k, v)| format!("{}: {}", helm_core::py::repr(k), py_repr(v))).collect::<Vec<_>>().join(", "))
        }
    }
}

/// Python `str(data.get(key, ""))`.
pub fn field_str(data: &Map<String, Value>, key: &str) -> String {
    data.get(key).map(py_str).unwrap_or_default()
}

/// Python `str(data.get("deviceName") or "").strip()[:60] or "Phone"`.
pub fn device_name(data: &Map<String, Value>) -> String {
    let raw = match data.get("deviceName") {
        Some(v) if helm_core::py::truthy(v) => py_str(v),
        _ => String::new(),
    };
    let name = helm_core::py::truncate_chars(py_strip(&raw), 60);
    if name.is_empty() { "Phone".into() } else { name }
}

const B64_ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Python 3.11+ `base64.b64decode(s, validate=True)` (binascii strict mode), with its error messages.
pub fn b64decode_strict(s: &str) -> ApiResult<Vec<u8>> {
    if !s.is_ascii() {
        return Err(ApiError::bad("string argument should contain only ASCII characters"));
    }
    let bytes = s.as_bytes();
    if bytes.first() == Some(&b'=') {
        return Err(ApiError::bad("Leading padding not allowed"));
    }
    let mut quad = 0usize;
    let mut pads = 0usize;
    let mut padding = false;
    let mut data_chars = 0usize;
    let mut done = false;
    for (i, b) in bytes.iter().enumerate() {
        if *b == b'=' {
            padding = true;
            pads += 1;
            if quad >= 2 && quad + pads >= 4 {
                if i + 1 < bytes.len() {
                    return Err(ApiError::bad("Excess data after padding"));
                }
                done = true;
                break;
            }
            continue;
        }
        if !B64_ALPHABET.contains(b) {
            return Err(ApiError::bad("Only base64 data is allowed"));
        }
        if padding {
            return Err(ApiError::bad("Discontinuous padding not allowed"));
        }
        pads = 0;
        data_chars += 1;
        quad = (quad + 1) % 4;
    }
    if !done && quad != 0 {
        if quad == 1 {
            return Err(ApiError::bad(format!(
                "Invalid base64-encoded string: number of data characters ({data_chars}) cannot be 1 more than a multiple of 4"
            )));
        }
        return Err(ApiError::bad("Incorrect padding"));
    }
    B64.decode(s).map_err(|_| ApiError::bad("Incorrect padding"))
}

/// The OID of `id-ecPublicKey` and of the P-256 curve.
const EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
const P256_CURVE: &str = "1.2.840.10045.3.1.7";

/// Python `parse_pubkey(b64)`: base64 DER SubjectPublicKeyInfo of a P-256 key, returned re-encoded (canonical).
pub fn parse_pubkey(b64: &str) -> ApiResult<String> {
    let der = b64decode_strict(b64)?;
    if VerifyingKey::from_public_key_der(&der).is_ok() {
        return Ok(STANDARD.encode(&der));
    }
    match SubjectPublicKeyInfoRef::from_der(&der) {
        Ok(spki) => {
            let curve = spki.algorithm.parameters.and_then(|p| p.decode_as::<p256::pkcs8::ObjectIdentifier>().ok());
            if spki.algorithm.oid.to_string() == EC_PUBLIC_KEY && curve.is_some_and(|c| c.to_string() == P256_CURVE) {
                // A P-256 key whose point is not on the curve.
                Err(ApiError::bad("Invalid EC key"))
            } else {
                Err(ApiError::bad("Only P-256 device keys are accepted"))
            }
        }
        Err(_) => Err(ApiError::bad(
            "Could not deserialize key data. The data may be in an incorrect format, it may be encrypted with an unsupported \
             algorithm, or it may be an unsupported key type (e.g. EC curves with explicit parameters).",
        )),
    }
}

/// Python `fingerprint(pubkey_b64)`: first 10 hex characters of SHA-256 of the DER key, upper case, `XXXXX-XXXXX`.
/// Keys written by the agent are always valid base64; anything else is hashed as text instead of failing.
pub fn fingerprint(pubkey_b64: &str) -> String {
    let cleaned: String = pubkey_b64.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '+' || *c == '/' || *c == '=').collect();
    let der = B64.decode(&cleaned).unwrap_or_else(|_| pubkey_b64.as_bytes().to_vec());
    let digest = hex::encode(Sha256::digest(&der)).to_uppercase();
    let head = digest.get(..5).unwrap_or_default();
    let tail = digest.get(5..10).unwrap_or_default();
    format!("{head}-{tail}")
}

/// Python `expire_requests(con)`: pending requests older than [`REQUEST_TTL`] become `expired`; handled requests
/// older than a week go.
pub fn expire_requests(con: &rusqlite::Connection, now: i64) -> rusqlite::Result<()> {
    con.execute("UPDATE pair_requests SET status='expired' WHERE status='pending' AND requested_at < ?", [now - REQUEST_TTL])?;
    con.execute("DELETE FROM pair_requests WHERE status != 'pending' AND requested_at < ?", [now - 7 * 86400])?;
    Ok(())
}

/// Python `is_claimed()` on a connection.
pub fn claimed(con: &rusqlite::Connection) -> rusqlite::Result<bool> {
    let mut stmt = con.prepare("SELECT 1 FROM devices WHERE role='owner' AND revoked=0")?;
    stmt.exists([])
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::pkcs8::EncodePublicKey;

    #[test]
    fn codes_use_the_alphabet() {
        for _ in 0..50 {
            let c = new_code();
            assert_eq!(c.len(), 10);
            assert!(code_is_valid(&c), "{c}");
        }
        assert_eq!(token_hex(12).len(), 24);
        assert_ne!(token_hex(16), token_hex(16));
    }

    #[test]
    fn python_str_and_strip() {
        assert_eq!(py_str(&json!("x")), "x");
        assert_eq!(py_str(&json!(null)), "None");
        assert_eq!(py_str(&json!(true)), "True");
        assert_eq!(py_str(&json!(12)), "12");
        assert_eq!(py_str(&json!(1.5)), "1.5");
        assert_eq!(py_str(&json!(2.0)), "2.0");
        assert_eq!(py_str(&json!(["a", 1, null])), "['a', 1, None]");
        assert_eq!(py_str(&json!({"a": false})), "{'a': False}");
        assert_eq!(py_strip("\u{1f} \tab c\n\u{a0}"), "ab c");
        let m = |v: Value| v.as_object().cloned().unwrap();
        assert_eq!(device_name(&m(json!({"deviceName": "  "}))), "Phone");
        assert_eq!(device_name(&m(json!({"deviceName": 0}))), "Phone");
        assert_eq!(device_name(&m(json!({}))), "Phone");
        assert_eq!(device_name(&m(json!({"deviceName": 7}))), "7");
        assert_eq!(device_name(&m(json!({"deviceName": "é".repeat(80)}))).chars().count(), 60);
        assert_eq!(field_str(&m(json!({"code": 5})), "code"), "5");
        assert_eq!(field_str(&m(json!({})), "code"), "");
    }

    #[test]
    fn strict_base64_like_python() {
        assert_eq!(b64decode_strict("aGk=").unwrap(), b"hi");
        assert_eq!(b64decode_strict("").unwrap(), b"");
        let err = |s: &str| b64decode_strict(s).unwrap_err().to_string();
        assert_eq!(err("not base64!"), "Only base64 data is allowed");
        assert_eq!(err("=aGk"), "Leading padding not allowed");
        assert_eq!(err("aGk"), "Incorrect padding");
        assert_eq!(err("aGk=x"), "Excess data after padding");
        assert_eq!(err("aG=k"), "Discontinuous padding not allowed");
        assert_eq!(err("aGkhh"), "Invalid base64-encoded string: number of data characters (5) cannot be 1 more than a multiple of 4");
        assert_eq!(err("é"), "string argument should contain only ASCII characters");
    }

    #[test]
    fn keys() {
        let key = p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap();
        let der = key.verifying_key().to_public_key_der().unwrap();
        let b64 = STANDARD.encode(der.as_bytes());
        assert_eq!(parse_pubkey(&b64).unwrap(), b64);
        assert_eq!(
            parse_pubkey(&STANDARD.encode(b"junk")).unwrap_err().to_string().split('.').next(),
            Some("Could not deserialize key data")
        );
        assert!(matches!(parse_pubkey("not base64!"), Err(ApiError::BadRequest(_))));
        // An Ed25519 SubjectPublicKeyInfo.
        let ed = STANDARD.decode("MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=").unwrap();
        assert_eq!(parse_pubkey(&STANDARD.encode(ed)).unwrap_err().to_string(), "Only P-256 device keys are accepted");
        // A P-256 SubjectPublicKeyInfo whose point is off the curve.
        let mut bad = der.as_bytes().to_vec();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert_eq!(parse_pubkey(&STANDARD.encode(&bad)).unwrap_err().to_string(), "Invalid EC key");
        let fp = fingerprint(&b64);
        assert_eq!(fp.len(), 11);
        assert!(fp.chars().all(|c| c == '-' || c.is_ascii_digit() || ('A'..='F').contains(&c)));
        let digest = hex::encode(Sha256::digest(der.as_bytes())).to_uppercase();
        assert_eq!(fp, format!("{}-{}", &digest[..5], &digest[5..10]));
        assert_eq!(fingerprint("k").len(), 11, "a broken key never fails the listing");
    }

    #[test]
    fn lockout_bookkeeping() {
        let p = PairState::default();
        for i in 0..5 {
            assert!(!p.claim_locked("a", 1000.0));
            assert_eq!(p.claim_failed("a", 1000.0 + f64::from(i)), i + 1);
        }
        assert!(p.claim_locked("a", 1100.0));
        assert!(!p.claim_locked("b", 1100.0));
        assert!(!p.claim_locked("a", 1000.0 + CODE_LOCKOUT), "the lock ends 15 minutes after the first wrong code");
        p.claim_failed("a", 1000.0 + CODE_LOCKOUT);
        assert_eq!(p.failures_of("a").unwrap().0, 1, "an old streak starts over");
        assert_eq!(p.global_failures(), 6);
        p.set_failures("old", 5, 0.0);
        p.forget_old(1000.0 + CODE_LOCKOUT);
        assert_eq!(p.failing_addresses(), ["a"]);
        p.clear_addresses();
        assert!(p.failing_addresses().is_empty());
    }

    #[test]
    fn failure_table_is_bounded() {
        let p = PairState::default();
        for i in 0..(MAX_FAILURE_ADDRESSES + 10) {
            p.claim_failed(&format!("ip{i}"), i as f64);
        }
        assert!(p.failing_addresses().len() <= MAX_FAILURE_ADDRESSES);
        assert!(p.failures_of(&format!("ip{}", MAX_FAILURE_ADDRESSES + 9)).is_some(), "the newest address is kept");
    }
}
