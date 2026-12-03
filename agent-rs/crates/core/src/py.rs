//! Small re-implementations of Python behaviours the contract depends on: `parse_qs` (query strings),
//! `int()` (with its exact error message) and `repr()` of a string.

use percent_encoding::percent_decode;
use std::collections::HashMap;

/// Python `urllib.parse.parse_qs(query)` with default flags: `&`-separated pairs, `+` is a space, percent-decoding
/// with replacement of invalid UTF-8, pairs without `=` or with an empty value are dropped, repeated keys keep
/// every value in order.
pub fn parse_qs(query: &str) -> HashMap<String, Vec<String>> {
    let mut out: HashMap<String, Vec<String>> = HashMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let Some((name, value)) = pair.split_once('=') else { continue };
        if value.is_empty() {
            continue;
        }
        out.entry(unquote_plus(name)).or_default().push(unquote_plus(value));
    }
    out
}

/// Python `unquote_plus`.
pub fn unquote_plus(s: &str) -> String {
    let spaced = s.replace('+', " ");
    percent_decode(spaced.as_bytes()).decode_utf8_lossy().into_owned()
}

/// Python `repr(str)` for the characters a query string can carry.
pub fn repr(s: &str) -> String {
    let quote = if s.contains('\'') && !s.contains('"') { '"' } else { '\'' };
    let mut out = String::with_capacity(s.len() + 2);
    out.push(quote);
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c == quote => {
                out.push('\\');
                out.push(c);
            }
            c if (c as u32) < 0x20 || c as u32 == 0x7f => out.push_str(&format!("\\x{:02x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push(quote);
    out
}

/// Python `int(text)` in base 10: surrounding whitespace, an optional sign, ASCII digits with single `_` between
/// digits. Values outside `i64` saturate (every caller clamps them anyway). The error is Python's message:
/// `invalid literal for int() with base 10: '<text>'`.
pub fn int(text: &str) -> Result<i64, String> {
    let err = || format!("invalid literal for int() with base 10: {}", repr(text));
    let t = text.trim();
    let (negative, digits) = match t.as_bytes().first() {
        Some(b'-') => (true, &t[1..]),
        Some(b'+') => (false, &t[1..]),
        _ => (false, t),
    };
    if digits.is_empty() || digits.starts_with('_') || digits.ends_with('_') || digits.contains("__") {
        return Err(err());
    }
    let mut value: i64 = 0;
    for b in digits.bytes() {
        match b {
            b'_' => {}
            b'0'..=b'9' => {
                let d = i64::from(b - b'0');
                value = value.saturating_mul(10).saturating_add(d);
            }
            _ => return Err(err()),
        }
    }
    Ok(if negative { value.saturating_neg() } else { value })
}

/// Python `str.isdigit()` restricted to ASCII (the signature header check).
pub fn is_ascii_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

/// Python `s[:n]` on characters (not bytes).
pub fn truncate_chars(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

/// Python truthiness of a JSON value (`null`, `false`, `0`, `""`, `[]`, `{}` are false).
pub fn truthy(v: &serde_json::Value) -> bool {
    use serde_json::Value;
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|f| f != 0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_qs_like_python() {
        let q = parse_qs("days=7&days=9&empty=&flag&name=a+b%2Fc&bad=%ff&&x=1");
        assert_eq!(q["days"], ["7", "9"]);
        assert!(!q.contains_key("empty"));
        assert!(!q.contains_key("flag"));
        assert_eq!(q["name"], ["a b/c"]);
        assert_eq!(q["bad"], ["\u{fffd}"]);
        assert_eq!(q["x"], ["1"]);
        assert!(parse_qs("").is_empty());
    }

    #[test]
    fn int_like_python() {
        assert_eq!(int("42"), Ok(42));
        assert_eq!(int(" -7 "), Ok(-7));
        assert_eq!(int("+1_000"), Ok(1000));
        assert_eq!(int("99999999999999999999999"), Ok(i64::MAX));
        assert_eq!(int("x"), Err("invalid literal for int() with base 10: 'x'".to_owned()));
        assert_eq!(int(""), Err("invalid literal for int() with base 10: ''".to_owned()));
        assert_eq!(int("1__0").unwrap_err(), "invalid literal for int() with base 10: '1__0'");
        assert_eq!(int("1e3").unwrap_err(), "invalid literal for int() with base 10: '1e3'");
        assert_eq!(int("it's").unwrap_err(), "invalid literal for int() with base 10: \"it's\"");
    }

    #[test]
    fn repr_escapes() {
        assert_eq!(repr("a\nb\\"), "'a\\nb\\\\'");
        assert_eq!(repr("'\""), "'\\'\"'");
        assert_eq!(repr("\u{1}"), "'\\x01'");
    }

    #[test]
    fn helpers() {
        assert!(is_ascii_digits("123"));
        assert!(!is_ascii_digits(""));
        assert!(!is_ascii_digits("-1"));
        assert_eq!(truncate_chars("héllo", 2), "hé");
    }
}
