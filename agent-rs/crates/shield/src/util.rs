//! Small Python-compatible helpers shared by the shield modules.

use helm_core::prelude::*;
use std::sync::LazyLock;

/// Python `str(value)` for a JSON value (strings unquoted, `True`/`False`/`None`, numbers as Python prints them).
pub fn py_str(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => "None".to_owned(),
        Value::Bool(true) => "True".to_owned(),
        Value::Bool(false) => "False".to_owned(),
        Value::Number(n) => n.to_string(),
        other => helm_core::pyjson::to_string(other).unwrap_or_default(),
    }
}

/// Python `repr(list_of_str)`: `['a', 'b']`.
pub fn py_list(items: &[String]) -> String {
    let inner: Vec<String> = items.iter().map(|s| helm_core::py::repr(s)).collect();
    format!("[{}]", inner.join(", "))
}

/// Python `int(value)` for a JSON value: integers, floats (truncated), numeric strings and booleans; `None`, lists
/// and objects are a `TypeError` (the message Python would give).
pub fn py_int(v: &Value) -> Result<i64, String> {
    match v {
        Value::Number(n) => n.as_i64().or_else(|| n.as_f64().map(|f| f.trunc() as i64)).ok_or_else(|| "int() overflow".to_owned()),
        Value::String(s) => helm_core::py::int(s),
        Value::Bool(b) => Ok(i64::from(*b)),
        Value::Null => Err("int() argument must be a string, a bytes-like object or a real number, not 'NoneType'".to_owned()),
        Value::Array(_) => Err("int() argument must be a string, a bytes-like object or a real number, not 'list'".to_owned()),
        Value::Object(_) => Err("int() argument must be a string, a bytes-like object or a real number, not 'dict'".to_owned()),
    }
}

/// Python's type name of a JSON value (for `AttributeError`-like messages).
pub fn py_type(v: &Value) -> &'static str {
    match v {
        Value::Null => "NoneType",
        Value::Bool(_) => "bool",
        Value::Number(n) if n.is_f64() => "float",
        Value::Number(_) => "int",
        Value::String(_) => "str",
        Value::Array(_) => "list",
        Value::Object(_) => "dict",
    }
}

/// The error Python raises when `.get` is called on something that is not a dict.
pub fn no_get(v: &Value) -> ApiError {
    ApiError::bad(format!("'{}' object has no attribute 'get'", py_type(v)))
}

/// Python `x or default` for JSON (falsy values become the default).
pub fn or_default(v: Option<&Value>, default: Value) -> Value {
    match v {
        Some(v) if helm_core::py::truthy(v) => v.clone(),
        _ => default,
    }
}

/// A compiled regex from a literal pattern; `None` only if the literal were invalid (it never is, tests cover it).
pub fn re(pattern: &str) -> Option<regex::Regex> {
    regex::Regex::new(pattern).ok()
}

/// Lazily compiled regex.
pub type Re = LazyLock<Option<regex::Regex>>;

/// Python `datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ")` as UTC unix seconds.
pub fn parse_utc(text: &str) -> Option<i64> {
    chrono::NaiveDateTime::parse_from_str(text, "%Y-%m-%dT%H:%M:%SZ").ok().map(|d| d.and_utc().timestamp())
}

/// Python `time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(t))`.
pub fn utc_stamp(t: i64) -> String {
    chrono::DateTime::from_timestamp(t, 0).map(|d| d.format("%Y-%m-%d %H:%M:%S").to_string()).unwrap_or_default()
}

/// Logs an error the way Python printed `label: message` to stderr.
pub fn warn(label: &str, e: &dyn std::fmt::Display) {
    tracing::warn!("{label}: {e}");
}

/// Python `except ValueError as e: print(...)`: a 400 (`ValueError`) is logged and swallowed, anything else goes up.
pub fn soft(r: ApiResult<()>, label: &str) -> ApiResult<()> {
    match r {
        Err(ApiError::BadRequest(m)) => {
            warn(label, &m);
            Ok(())
        }
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn python_strings() {
        assert_eq!(py_str(&json!("x")), "x");
        assert_eq!(py_str(&json!(5)), "5");
        assert_eq!(py_str(&json!(5.0)), "5.0");
        assert_eq!(py_str(&json!(null)), "None");
        assert_eq!(py_str(&json!(true)), "True");
        assert_eq!(py_str(&json!(false)), "False");
        assert_eq!(py_str(&json!([1])), "[1]");
        assert_eq!(py_list(&["1.2.3.0/24".into(), "x'y".into()]), "['1.2.3.0/24', \"x'y\"]");
        assert_eq!(py_list(&[]), "[]");
    }

    #[test]
    fn python_ints() {
        assert_eq!(py_int(&json!(3)), Ok(3));
        assert_eq!(py_int(&json!(3.9)), Ok(3));
        assert_eq!(py_int(&json!(" 12 ")), Ok(12));
        assert_eq!(py_int(&json!(true)), Ok(1));
        assert!(py_int(&json!("x")).is_err());
        assert!(py_int(&json!(null)).unwrap_err().contains("NoneType"));
        assert!(py_int(&json!([])).unwrap_err().contains("list"));
        assert!(py_int(&json!({})).unwrap_err().contains("dict"));
        assert_eq!(py_type(&json!(1.5)), "float");
        assert_eq!(no_get(&json!("s")).to_string(), "'str' object has no attribute 'get'");
        assert_eq!(or_default(Some(&json!([])), json!({})), json!({}));
        assert_eq!(or_default(Some(&json!([1])), json!({})), json!([1]));
        assert_eq!(or_default(None, json!(0)), json!(0));
    }

    #[test]
    fn times() {
        assert_eq!(parse_utc("2026-12-01T10:00:00Z"), Some(1_796_119_200));
        assert_eq!(parse_utc("1 Dec 2026"), None);
        assert_eq!(utc_stamp(1_796_119_200), "2026-12-01 10:00:00");
    }

    #[test]
    fn soft_swallows_only_bad_requests() {
        assert!(soft(Err(ApiError::bad("x")), "t").is_ok());
        assert!(soft(Err(ApiError::internal("x")), "t").is_err());
        assert!(soft(Ok(()), "t").is_ok());
        assert!(re("(").is_none());
    }
}
