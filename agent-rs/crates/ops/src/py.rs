//! Python behaviours the ops port depends on that core does not provide (yet): `str.splitlines()`, `str.strip()`,
//! `str(value)` of a JSON value, `round(x, n)`, `float(text)`, tuple unpacking messages.

use helm_core::prelude::*;

/// Python `str.isspace()` for one character (Unicode `White_Space` plus the four ASCII separators Python counts).
pub fn is_space(c: char) -> bool {
    c.is_whitespace() || ('\x1c'..='\x1f').contains(&c)
}

/// Python `s.strip()`.
pub fn strip(s: &str) -> &str {
    s.trim_matches(is_space)
}

/// Python `str.splitlines()` (no line ends kept): `\n`, `\r`, `\r\n`, `\v`, `\f`, `\x1c`, `\x1d`, `\x1e`, `\x85`,
/// ` `, ` `.
pub fn splitlines(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut chars = s.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        let breaks = matches!(c, '\n' | '\r' | '\x0b' | '\x0c' | '\x1c' | '\x1d' | '\x1e' | '\u{85}' | '\u{2028}' | '\u{2029}');
        if !breaks {
            continue;
        }
        out.push(s.get(start..i).unwrap_or(""));
        let mut end = i + c.len_utf8();
        if c == '\r'
            && let Some((j, '\n')) = chars.peek().copied()
        {
            chars.next();
            end = j + 1;
        }
        start = end;
    }
    if start < s.len() {
        out.push(s.get(start..).unwrap_or(""));
    }
    out
}

/// Python `str(value)` of a decoded JSON value (`repr` inside containers).
pub fn py_str(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => py_repr(other),
    }
}

/// Python `repr(value)` of a decoded JSON value.
pub fn py_repr(v: &Value) -> String {
    match v {
        Value::Null => "None".into(),
        Value::Bool(true) => "True".into(),
        Value::Bool(false) => "False".into(),
        Value::Number(n) => {
            if n.is_f64() {
                n.as_f64().map(float_repr).unwrap_or_default()
            } else {
                n.to_string()
            }
        }
        Value::String(s) => helm_core::py::repr(s),
        Value::Array(items) => format!("[{}]", items.iter().map(py_repr).collect::<Vec<_>>().join(", ")),
        Value::Object(map) => {
            format!("{{{}}}", map.iter().map(|(k, v)| format!("{}: {}", helm_core::py::repr(k), py_repr(v))).collect::<Vec<_>>().join(", "))
        }
    }
}

/// Python `repr(float)` for the usual range (shortest round trip, always with a fraction or an exponent).
pub fn float_repr(f: f64) -> String {
    if f.is_nan() {
        return "nan".into();
    }
    if f.is_infinite() {
        return if f > 0.0 { "inf".into() } else { "-inf".into() };
    }
    let s = format!("{f:?}");
    if s.contains('e') {
        // Rust `1e16` / `1e-7`; Python `1e+16` / `1e-07`.
        let (mantissa, exp) = s.split_once('e').unwrap_or((&s, "0"));
        let (sign, digits) = match exp.strip_prefix('-') {
            Some(d) => ("-", d),
            None => ("+", exp),
        };
        return format!("{mantissa}e{sign}{digits:0>2}");
    }
    s
}

/// Python `round(x, n)` (correctly rounded, ties to even on the exact binary value).
pub fn round_to(x: f64, digits: usize) -> f64 {
    if !x.is_finite() {
        return x;
    }
    format!("{x:.digits$}").parse().unwrap_or(x)
}

/// Python `float(text)`: surrounding whitespace allowed, `,` is NOT accepted (callers replace it first).
pub fn float(text: &str) -> Result<f64, String> {
    let t = strip(text);
    let lower = t.to_ascii_lowercase();
    let body = lower.trim_start_matches(['+', '-']);
    let special = matches!(body, "inf" | "infinity" | "nan");
    let plain = !t.is_empty() && t.chars().all(|c| c.is_ascii_digit() || matches!(c, '.' | 'e' | 'E' | '+' | '-' | '_'));
    if !(special || plain) {
        return Err(format!("could not convert string to float: {}", helm_core::py::repr(text)));
    }
    t.replace('_', "").parse::<f64>().map_err(|_| format!("could not convert string to float: {}", helm_core::py::repr(text)))
}

/// Python's message for `a, b = parts` when the lengths differ.
pub fn unpack<'a>(parts: &[&'a str], expected: usize) -> ApiResult<Vec<&'a str>> {
    match parts.len() {
        n if n == expected => Ok(parts.to_vec()),
        n if n < expected => Err(ApiError::bad(format!("not enough values to unpack (expected {expected}, got {n})"))),
        _ => Err(ApiError::bad(format!("too many values to unpack (expected {expected})"))),
    }
}

/// Python `int(text)` as a 400.
pub fn int(text: &str) -> ApiResult<i64> {
    helm_core::py::int(text).map_err(ApiError::BadRequest)
}

/// Python `int(value)` of a JSON value read from Docker (`"130"`, `130`, `True`); `None` / `""` count as 0 the way
/// `int(x or 0)` does.
pub fn int_value(v: Option<&Value>) -> ApiResult<i64> {
    match v {
        None | Some(Value::Null) => Ok(0),
        Some(Value::Bool(b)) => Ok(i64::from(*b)),
        Some(Value::String(s)) if s.is_empty() => Ok(0),
        Some(Value::String(s)) => int(s),
        Some(Value::Number(n)) => Ok(n.as_i64().or_else(|| n.as_f64().map(|f| f.trunc() as i64)).unwrap_or(0)),
        Some(other) if !helm_core::py::truthy(other) => Ok(0),
        Some(other) => Err(ApiError::internal(format!("int() argument must be a string or a number, not {}", py_repr(other)))),
    }
}

/// Python `json.loads(text)` as a 400 with a Python-like message.
pub fn json_loads(text: &str) -> ApiResult<Value> {
    serde_json::from_str(text).map_err(|e| ApiError::bad(helm_core::extract::json_error_message(&e)))
}

/// `os.path.basename`.
pub fn basename(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// Locks a std mutex, recovering from poisoning (a panic elsewhere must not stop the module).
pub fn lock<T>(m: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splitlines_like_python() {
        assert_eq!(splitlines("a\nb\r\nc\rd\x0be\u{2028}f"), ["a", "b", "c", "d", "e", "f"]);
        assert_eq!(splitlines("a\n"), ["a"]);
        assert_eq!(splitlines("a\n\nb"), ["a", "", "b"]);
        assert!(splitlines("").is_empty());
        assert_eq!(splitlines("\n"), [""]);
    }

    #[test]
    fn strip_and_str() {
        assert_eq!(strip("\x1c x ;\t"), "x ;");
        assert_eq!(py_str(&json!("x")), "x");
        assert_eq!(py_str(&json!(null)), "None");
        assert_eq!(py_str(&json!([1, "a", true, {"k": 1.5}])), "[1, 'a', True, {'k': 1.5}]");
        assert_eq!(float_repr(1e16), "1e+16");
        assert_eq!(float_repr(1e-7), "1e-07");
        assert_eq!(float_repr(2.0), "2.0");
    }

    #[test]
    fn rounding_and_floats() {
        assert_eq!(round_to(0.25, 1), 0.2);
        assert_eq!(round_to(86.95454545, 1), 87.0);
        assert_eq!(round_to(33.333333, 1), 33.3);
        assert_eq!(float(" 1.5 "), Ok(1.5));
        assert_eq!(float("1e3"), Ok(1000.0));
        assert!(float("x").unwrap_err().contains("'x'"));
        assert!(float("").is_err());
        assert!(float("inf").unwrap().is_infinite());
    }

    #[test]
    fn unpack_messages() {
        assert_eq!(unpack(&["a", "b"], 2).unwrap(), ["a", "b"]);
        assert_eq!(unpack(&["a"], 2).unwrap_err().to_string(), "not enough values to unpack (expected 2, got 1)");
        assert_eq!(unpack(&["a", "b", "c"], 2).unwrap_err().to_string(), "too many values to unpack (expected 2)");
    }

    #[test]
    fn docker_numbers() {
        assert_eq!(int_value(Some(&json!("130"))).unwrap(), 130);
        assert_eq!(int_value(Some(&json!(7))).unwrap(), 7);
        assert_eq!(int_value(None).unwrap(), 0);
        assert_eq!(int_value(Some(&json!(""))).unwrap(), 0);
        assert!(int_value(Some(&json!("x"))).is_err());
        assert_eq!(basename("/usr/bin/node"), "node");
        assert_eq!(basename("node"), "node");
    }
}
