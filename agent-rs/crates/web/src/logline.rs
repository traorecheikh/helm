//! Fields of one Traefik JSON access-log entry, read with Python's conversions (`str(e.get(k, ""))`,
//! `int(e.get(k) or 0)`, `round(x, 1)`), plus the time stamps and the Cloudflare-aware client address.
//!
//! Python crashed a whole pass on a line it could not convert (a JSON array instead of an object, a status that is
//! not a number); here such a line is skipped by the caller instead.

use ipnet::IpNet;
use serde_json::{Map, Value};

/// One parsed entry.
pub type Entry = Map<String, Value>;

/// `json.loads(line)` when it is an object; anything else (bad JSON, an array, a number) is `None`.
pub fn parse(line: &[u8]) -> Option<Entry> {
    match serde_json::from_slice::<Value>(line) {
        Ok(Value::Object(map)) => Some(map),
        _ => None,
    }
}

/// Python `repr(float)` for the values the access log can hold (shortest round trip, `.0` for whole numbers).
fn float_text(f: f64) -> String {
    if f.is_finite() && f == f.trunc() && f.abs() < 1e16 { format!("{f:.1}") } else { format!("{f}") }
}

/// Python `str(value)` of a JSON value.
pub fn py_str(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => "None".to_owned(),
        Value::Bool(true) => "True".to_owned(),
        Value::Bool(false) => "False".to_owned(),
        Value::Number(n) => match (n.as_i64(), n.as_u64(), n.as_f64()) {
            (Some(i), _, _) => i.to_string(),
            (None, Some(u), _) => u.to_string(),
            (_, _, Some(f)) => float_text(f),
            _ => n.to_string(),
        },
        other => helm_core::pyjson::to_string(other).unwrap_or_default(),
    }
}

/// `str(e.get(key, ""))`.
pub fn text(e: &Entry, key: &str) -> String {
    e.get(key).map(py_str).unwrap_or_default()
}

/// `int(e.get(key) or 0)`: a false value is 0, numbers are truncated, text goes through Python `int()`. `None`
/// where Python raised.
pub fn int(e: &Entry, key: &str) -> Option<i64> {
    let v = match e.get(key) {
        None => return Some(0),
        Some(v) if !helm_core::py::truthy(v) => return Some(0),
        Some(v) => v,
    };
    match v {
        Value::Bool(b) => Some(i64::from(*b)),
        Value::Number(n) => n.as_i64().or_else(|| n.as_f64().filter(|f| f.is_finite()).map(|f| f.trunc() as i64)),
        Value::String(s) => helm_core::py::int(s).ok(),
        _ => None,
    }
}

/// `e.get(key) == number` (Python compares `404 == 404.0` as equal, a string never).
pub fn equals(e: &Entry, key: &str, number: f64) -> bool {
    match e.get(key) {
        Some(Value::Number(n)) => n.as_f64() == Some(number),
        Some(Value::Bool(b)) => f64::from(u8::from(*b)) == number,
        _ => false,
    }
}

/// `round((e.get("Duration") or 0) / 1e6, 1)`: the request duration in milliseconds (0 when missing or not a
/// number).
pub fn duration_ms(e: &Entry) -> f64 {
    let ns = match e.get("Duration") {
        Some(Value::Number(n)) => n.as_f64().unwrap_or(0.0),
        Some(Value::Bool(true)) => 1.0,
        _ => 0.0,
    };
    py_round(ns / 1e6, 1)
}

/// Python `round(x, digits)`: the exact binary value rounded half to even (Rust's formatter does the same).
pub fn py_round(x: f64, digits: usize) -> f64 {
    if !x.is_finite() {
        return x;
    }
    format!("{x:.digits$}").parse().unwrap_or(x)
}

/// `str(e.get("RequestHost", "")).lower().split(":")[0]`.
pub fn host_key(e: &Entry) -> String {
    let host = text(e, "RequestHost").to_lowercase();
    host.split(':').next().unwrap_or("").to_owned()
}

/// Python `s[:n]` on characters.
pub fn cut(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

/// `str(e.get("RequestPath", "")).split("?")[0]`.
pub fn path_without_query(e: &Entry) -> String {
    let path = text(e, "RequestPath");
    path.split('?').next().unwrap_or("").to_owned()
}

/// Python `real_ip(entry)` with the Cloudflare networks already read: `Cf-Connecting-Ip` when the client was a
/// Cloudflare edge, else `ClientHost`.
pub fn real_ip(e: &Entry, cloudflare: &[IpNet]) -> String {
    let ip = match e.get("ClientHost") {
        None => String::new(),
        Some(v) => py_str(v),
    };
    let forwarded = helm_core::accesslog::header(e, "Cf-Connecting-Ip");
    if !forwarded.is_empty() && helm_core::net::in_networks(&ip, cloudflare) { forwarded } else { ip }
}

/// `Cf-Ipcountry` only when the client was a Cloudflare edge: a direct client can send any value.
pub fn cf_country(e: &Entry, cloudflare: &[IpNet]) -> String {
    let client = e.get("ClientHost").map(py_str).unwrap_or_default();
    if helm_core::net::in_networks(&client, cloudflare) { helm_core::accesslog::header(e, "Cf-Ipcountry") } else { String::new() }
}

/// `datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc).timestamp()`; `None` for an impossible
/// date (Python raised).
pub fn stamp_unix(ts: &str) -> Option<i64> {
    chrono::NaiveDateTime::parse_from_str(ts, "%Y-%m-%dT%H:%M:%S").ok().map(|d| d.and_utc().timestamp())
}

/// `time.strftime("%Y-%m-%d", time.gmtime(t))`.
pub fn utc_day(t: f64) -> String {
    cut(&helm_core::accesslog::utc_stamp(t), 10)
}

/// The half-hour slot of a `YYYY-MM-DDTHH:MM:SS` stamp: `int(ts[11:13]) * 2 + (int(ts[14:16]) >= 30)`.
pub fn half_hour_slot(ts: &str) -> Option<i64> {
    let hour: i64 = ts.get(11..13)?.parse().ok()?;
    let minute: i64 = ts.get(14..16)?.parse().ok()?;
    Some(hour * 2 + i64::from(minute >= 30))
}

/// The local-country origin of an address for traffic stats (Python `origin_of`): `CF` for a Cloudflare edge,
/// else the zone lists' country ("" when unknown). Memoized per pass, at most `MEMO_MAX` addresses.
#[derive(Debug, Default)]
pub struct Origins {
    memo: std::collections::HashMap<String, String>,
}

/// Addresses remembered by [`Origins`] in one pass.
pub const MEMO_MAX: usize = 200_000;

impl Origins {
    /// Python `origin_of(ip, nets, memo)`.
    pub fn of(&mut self, geo: &helm_core::geo::GeoDb, ip: &str, nets: &[IpNet]) -> String {
        if let Some(code) = self.memo.get(ip) {
            return code.clone();
        }
        let code = if helm_core::net::in_networks(ip, nets) { "CF".to_owned() } else { geo.local_country(ip) };
        if self.memo.len() < MEMO_MAX {
            self.memo.insert(ip.to_owned(), code.clone());
        }
        code
    }

    /// Addresses remembered.
    pub fn len(&self) -> usize {
        self.memo.len()
    }

    /// True when nothing is remembered.
    pub fn is_empty(&self) -> bool {
        self.memo.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn entry(v: Value) -> Entry {
        v.as_object().unwrap().clone()
    }

    #[test]
    fn python_conversions() {
        let e = entry(json!({"a": "x", "n": 5, "f": 2.0, "z": null, "t": true, "l": [1, 2], "s": " 404 ", "bad": "4o4", "fl": 404.9}));
        assert_eq!(text(&e, "a"), "x");
        assert_eq!(text(&e, "n"), "5");
        assert_eq!(text(&e, "f"), "2.0");
        assert_eq!(text(&e, "z"), "None");
        assert_eq!(text(&e, "t"), "True");
        assert_eq!(text(&e, "l"), "[1, 2]");
        assert_eq!(text(&e, "missing"), "");
        assert_eq!(int(&e, "missing"), Some(0));
        assert_eq!(int(&e, "z"), Some(0));
        assert_eq!(int(&e, "s"), Some(404));
        assert_eq!(int(&e, "fl"), Some(404));
        assert_eq!(int(&e, "t"), Some(1));
        assert_eq!(int(&e, "bad"), None);
        assert_eq!(int(&e, "l"), None);
        assert!(equals(&entry(json!({"s": 404.0})), "s", 404.0));
        assert!(!equals(&entry(json!({"s": "404"})), "s", 404.0));
    }

    #[test]
    fn rounding_is_half_even_on_the_exact_value() {
        assert_eq!(py_round(0.25, 1), 0.2);
        assert_eq!(py_round(0.35, 1), 0.3);
        assert_eq!(py_round(12.25, 1), 12.2);
        assert_eq!(py_round(233.333, 1), 233.3);
        assert_eq!(py_round(100.0 / 7.0, 2), 14.29);
        assert_eq!(py_round(2.675, 2), 2.67);
        assert_eq!(duration_ms(&entry(json!({"Duration": 12_500_000}))), 12.5);
        assert_eq!(duration_ms(&entry(json!({"Duration": null}))), 0.0);
        assert_eq!(duration_ms(&entry(json!({"Duration": "12"}))), 0.0);
    }

    #[test]
    fn stamps_and_slots() {
        assert_eq!(stamp_unix("2026-12-02T10:00:00"), Some(1_796_205_600));
        assert_eq!(stamp_unix("2026-13-02T10:00:00"), None);
        assert_eq!(half_hour_slot("2026-12-01T10:29:59"), Some(20));
        assert_eq!(half_hour_slot("2026-12-01T10:30:00"), Some(21));
        assert_eq!(half_hour_slot("short"), None);
        assert_eq!(utc_day(1_796_205_600.5), "2026-12-02");
    }

    #[test]
    fn entries_must_be_objects() {
        assert!(parse(b"{\"a\": 1}\n").is_some());
        assert!(parse(b"[{\"StartUTC\": \"x\"}]").is_none());
        assert!(parse(b"{broken").is_none());
    }

    #[test]
    fn hosts_and_paths() {
        let e = entry(json!({"RequestHost": "Shop.Example.com:443", "RequestPath": "/a?b=c?d"}));
        assert_eq!(host_key(&e), "shop.example.com");
        assert_eq!(path_without_query(&e), "/a");
        assert_eq!(cut("éàü", 2), "éà");
    }
}
