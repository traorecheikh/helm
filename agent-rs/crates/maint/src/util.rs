//! Small Python re-implementations shared by the maint modules: `str(value)`, `fullmatch` patterns, UTC formatting,
//! `urlencode`, `urlparse(...).hostname`, JSON state files and the reboot outbox.

use chrono::{DateTime, TimeZone, Utc};
use helm_core::prelude::*;
use regex::Regex;
use std::path::Path;
use std::sync::LazyLock;

/// A compiled pattern (None only if the literal pattern were invalid, which the tests rule out).
pub(crate) type Pattern = LazyLock<Option<Regex>>;

/// Python `re.fullmatch(pattern, text)` for the patterns below (they are anchored with `\A...\z`).
pub(crate) fn full(re: &Pattern, text: &str) -> bool {
    re.as_ref().is_some_and(|r| r.is_match(text))
}

/// Python `COOLIFY_ID`.
pub(crate) static COOLIFY_ID: Pattern = LazyLock::new(|| Regex::new(r"\A[A-Za-z0-9_-]{1,64}\z").ok());
/// Python `SERVICE_ID`.
pub(crate) static SERVICE_ID: Pattern = LazyLock::new(|| Regex::new(r"\A[A-Za-z0-9_.-]{1,128}\z").ok());
/// Python `DEB_PACKAGE`.
pub(crate) static DEB_PACKAGE: Pattern = LazyLock::new(|| Regex::new(r"\A[a-z0-9][a-z0-9+.-]{0,99}\z").ok());
/// Python `DOMAIN` without its `(?=.{1,253}$)` look-ahead (checked by [`is_domain`]).
static DOMAIN_BODY: Pattern = LazyLock::new(|| Regex::new(r"\A([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\z").ok());

/// Python `DOMAIN.fullmatch(text)`.
pub(crate) fn is_domain(text: &str) -> bool {
    let n = text.chars().count();
    (1..=253).contains(&n) && full(&DOMAIN_BODY, text)
}

/// Python `str(value)` for a JSON value (`None`, `True`, numbers as written, strings as is).
pub(crate) fn py_str(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => "None".to_owned(),
        Value::Bool(true) => "True".to_owned(),
        Value::Bool(false) => "False".to_owned(),
        Value::Number(n) => n.to_string(),
        other => helm_core::pyjson::to_string(other).unwrap_or_default(),
    }
}

/// Python `str(data.get(key, ""))`.
pub(crate) fn str_field(data: &Map<String, Value>, key: &str) -> String {
    data.get(key).map(py_str).unwrap_or_default()
}

/// Python truthiness of `data.get(key)`.
pub(crate) fn truthy_field(data: &Map<String, Value>, key: &str) -> bool {
    data.get(key).is_some_and(helm_core::py::truthy)
}

/// A JSON number as `f64` (bools and others are not numbers).
pub(crate) fn num(v: Option<&Value>) -> Option<f64> {
    v.and_then(Value::as_f64)
}

/// A JSON number as a whole number (floats are floored, like Python `int()` of the values the agent stores).
pub(crate) fn int(v: Option<&Value>) -> Option<i64> {
    let v = v?;
    v.as_i64().or_else(|| v.as_f64().filter(|f| f.is_finite()).map(|f| f.floor() as i64))
}

/// Python `s[:n]` on characters.
pub(crate) fn cut(s: &str, n: usize) -> String {
    helm_core::py::truncate_chars(s, n)
}

/// The UTC moment of a unix time (the epoch for times chrono cannot represent).
pub(crate) fn utc(t: f64) -> DateTime<Utc> {
    let secs = if t.is_finite() { t.floor() as i64 } else { 0 };
    Utc.timestamp_opt(secs, 0).single().unwrap_or_default()
}

/// `time.strftime(fmt, time.gmtime(t))`.
pub(crate) fn gm(t: f64, fmt: &str) -> String {
    utc(t).format(fmt).to_string()
}

/// Python `urlencode({key: value})` (`quote_plus`).
pub(crate) fn urlencode(key: &str, value: &str) -> String {
    format!("{}={}", quote_plus(key), quote_plus(value))
}

fn quote_plus(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.' | b'-' | b'~' => out.push(b as char),
            b' ' => out.push('+'),
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

/// Python `urlparse(url).hostname`: the host of `scheme://netloc/...` (or `//netloc`), lower-cased, without user
/// info and port; None when there is no network location.
pub(crate) fn url_hostname(url: &str) -> Option<String> {
    let rest = match url.find(':') {
        Some(i) if i > 0 && url[..i].chars().all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c)) => &url[i + 1..],
        _ => url,
    };
    let netloc = rest.strip_prefix("//")?;
    let netloc = netloc.split(['/', '?', '#']).next().unwrap_or("");
    let host = netloc.rsplit('@').next().unwrap_or("");
    let host =
        if let Some(inner) = host.strip_prefix('[') { inner.split(']').next().unwrap_or("") } else { host.split(':').next().unwrap_or("") };
    (!host.is_empty()).then(|| host.to_lowercase())
}

/// Python `load_json(name, {})` as an object (anything else reads as `{}`).
pub(crate) fn load_object(dir: &Path, name: &str) -> Map<String, Value> {
    match helm_core::jsonfile::load_json(dir, name, Value::Null) {
        Value::Object(m) => m,
        _ => Map::new(),
    }
}

/// Python `outbox(event)`: one JSON line appended to `STATE/outbox.jsonl` (mode 0600), re-published by the daemon.
pub(crate) fn outbox(state: &AppState, event: &Map<String, Value>) -> ApiResult<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut line = helm_core::pyjson::to_vec(event).map_err(ApiError::internal)?;
    line.push(b'\n');
    let mut f = std::fs::OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .open(state.config.paths.state_file("outbox.jsonl"))
        .map_err(ApiError::internal)?;
    f.write_all(&line).map_err(ApiError::internal)?;
    Ok(())
}

/// The last line of `text` once stripped (Python `text.strip().splitlines()[-1]`), None for blank text.
pub(crate) fn last_line(text: &str) -> Option<&str> {
    let t = text.trim();
    if t.is_empty() { None } else { t.rsplit(['\n', '\r']).next() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn python_like_helpers() {
        assert!(is_domain("app.example.com"));
        assert!(!is_domain("Bad Host"));
        assert!(!is_domain("BAD.example.com"));
        assert!(!is_domain(&format!("{}.com", "a.".repeat(130))));
        assert_eq!(py_str(&json!(null)), "None");
        assert_eq!(py_str(&json!(true)), "True");
        assert_eq!(py_str(&json!(5)), "5");
        assert_eq!(py_str(&json!("x")), "x");
        assert_eq!(urlencode("applicationId", "a 1/b"), "applicationId=a+1%2Fb");
        assert_eq!(url_hostname("https://App.example.com:8443/x"), Some("app.example.com".into()));
        assert_eq!(url_hostname("http://www.example.com:8080"), Some("www.example.com".into()));
        assert_eq!(url_hostname(" https://BAD_host".trim()), Some("bad_host".into()));
        assert_eq!(url_hostname(""), None);
        assert_eq!(url_hostname("app.example.com"), None);
        assert_eq!(url_hostname("https://user:pw@[::1]:80/"), Some("::1".into()));
        assert_eq!(gm(1_795_600_000.0, "%Y-%m-%d %H:%M:%S"), "2026-11-25 09:46:40");
        assert_eq!(last_line("  a\nb\n\n"), Some("b"));
        assert_eq!(last_line("  "), None);
        assert_eq!(int(Some(&json!(2.7))), Some(2));
        assert_eq!(int(Some(&json!(true))), None);
        assert!(full(&COOLIFY_ID, "abc_1-2"));
        assert!(!full(&COOLIFY_ID, "bad uuid"));
        assert!(!full(&SERVICE_ID, "a/b"));
        assert!(full(&DEB_PACKAGE, "libssl3"));
        assert!(!full(&DEB_PACKAGE, "-oAPT::Foo=1"));
        assert_eq!(cut("héllo", 2), "hé");
        assert_eq!(num(Some(&json!(1))), Some(1.0));
        assert!(truthy_field(&json!({"a": 1}).as_object().cloned().unwrap_or_default(), "a"));
        assert_eq!(str_field(&Map::new(), "x"), "");
    }
}
