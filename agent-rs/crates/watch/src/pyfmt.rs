//! Small Python equivalents used by this crate: `round(x, n)`, UTC calendar days, the `DOMAIN` regex and the
//! `idna` codec's label check.

use chrono::{DateTime, NaiveDate};
use regex::Regex;
use std::sync::LazyLock;

/// Python `round(x, n)` for `n >= 0`: the exact binary value rounded half to even at `n` decimals.
pub fn py_round(x: f64, n: usize) -> f64 {
    if !x.is_finite() {
        return x;
    }
    // 80 decimals hold the exact expansion of every double this crate rounds (percentages): a tie is exact.
    let text = format!("{:.80}", x.abs());
    let Some((int_part, frac)) = text.split_once('.') else { return x };
    let keep = frac.get(..n).unwrap_or(frac);
    let rest = frac.get(n..).unwrap_or("");
    let mut digits: Vec<u8> = int_part.bytes().chain(keep.bytes()).map(|b| b.saturating_sub(b'0')).collect();
    let first = rest.as_bytes().first().map_or(0, |b| b.saturating_sub(b'0'));
    let tail_zero = rest.bytes().skip(1).all(|b| b == b'0');
    let last_odd = digits.last().is_some_and(|d| d % 2 == 1);
    let up = first > 5 || (first == 5 && (!tail_zero || last_odd));
    if up {
        let mut i = digits.len();
        loop {
            if i == 0 {
                digits.insert(0, 1);
                break;
            }
            i -= 1;
            if let Some(d) = digits.get_mut(i) {
                if *d == 9 {
                    *d = 0;
                } else {
                    *d += 1;
                    break;
                }
            }
        }
    }
    let split = digits.len().saturating_sub(keep.len());
    let to_text = |ds: &[u8]| ds.iter().map(|d| char::from(b'0' + d)).collect::<String>();
    let whole = to_text(digits.get(..split).unwrap_or(&[]));
    let fraction = to_text(digits.get(split..).unwrap_or(&[]));
    let value: f64 = format!("{}.{}", if whole.is_empty() { "0" } else { &whole }, if fraction.is_empty() { "0" } else { &fraction })
        .parse()
        .unwrap_or(x.abs());
    if x.is_sign_negative() { -value } else { value }
}

/// The UTC calendar day of a Unix time, `YYYY-MM-DD` (Python `datetime.fromtimestamp(t, timezone.utc).date()`).
pub fn utc_day(unix: i64) -> String {
    DateTime::from_timestamp(unix, 0).map(|d| d.format("%Y-%m-%d").to_string()).unwrap_or_default()
}

/// Midnight UTC of a `YYYY-MM-DD` day, as Unix seconds (Python `datetime.fromisoformat(day).replace(tzinfo=utc)`).
pub fn day_start(day: &str) -> Option<i64> {
    let d = NaiveDate::parse_from_str(day, "%Y-%m-%d").ok()?;
    if day.len() != 10 {
        return None;
    }
    Some(d.and_hms_opt(0, 0, 0)?.and_utc().timestamp())
}

static DOMAIN_RE: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$").ok());

/// Python `DOMAIN.fullmatch(name)`: lower-case DNS name of 1..253 characters with a letter TLD.
pub fn is_domain(name: &str) -> bool {
    let n = name.chars().count();
    (1..=253).contains(&n) && DOMAIN_RE.as_ref().is_some_and(|re| re.is_match(name))
}

/// Python `host.encode("idna")` on an ASCII name: the error message when a label is empty or longer than 63
/// characters (a trailing dot is allowed), `None` when the name encodes. Non-ASCII names are refused too (the agent
/// only ever probes the `[A-Za-z0-9.-]` names of Traefik rules).
pub fn idna_error(host: &str) -> Option<String> {
    if host.is_empty() {
        return None;
    }
    if !host.is_ascii() {
        return Some("encoding with 'idna' codec failed (UnicodeError: label empty or too long)".into());
    }
    let labels: Vec<&str> = host.split('.').collect();
    let (last, head) = labels.split_last()?;
    if head.iter().any(|l| l.is_empty() || l.len() > 63) {
        return Some("encoding with 'idna' codec failed (UnicodeError: label empty or too long)".into());
    }
    if last.len() > 63 {
        return Some("encoding with 'idna' codec failed (UnicodeError: label too long)".into());
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rounds_like_python() {
        assert_eq!(py_round(100.0 * 110.0 / 120.0, 3), 91.667);
        assert_eq!(py_round(100.0 * 50.0 / 60.0, 2), 83.33);
        assert_eq!(py_round(100.0, 3), 100.0);
        assert_eq!(py_round(0.0625, 3), 0.062, "exact tie: half to even");
        assert_eq!(py_round(0.1875, 3), 0.188);
        assert_eq!(py_round(2.675, 2), 2.67, "2.675 is below the tie in binary");
        assert_eq!(py_round(99.9996, 3), 100.0);
        assert_eq!(py_round(9.9996, 3), 10.0);
        assert_eq!(py_round(-1.25, 1), -1.2);
        assert_eq!(py_round(0.5, 0), 0.0);
        assert_eq!(py_round(1.5, 0), 2.0);
    }

    #[test]
    fn days() {
        assert_eq!(utc_day(1_796_255_400), "2026-12-02");
        assert_eq!(day_start("2026-12-02"), Some(1_796_169_600));
        assert_eq!(day_start("2026-13-02"), None);
        assert_eq!(day_start("nope"), None);
    }

    #[test]
    fn domains() {
        assert!(is_domain("example.com"));
        assert!(is_domain("mail.sub-x.example.co"));
        assert!(!is_domain("bad_domain"));
        assert!(!is_domain("Example.com"));
        assert!(!is_domain("123"));
        assert!(!is_domain("-a.example.com"));
        assert!(!is_domain(&format!("{}.com", "a.".repeat(130))));
    }

    #[test]
    fn idna_labels() {
        assert!(idna_error("shop.helm.test").is_none());
        assert!(idna_error("shop.helm.test.").is_none());
        assert!(idna_error("www..helm.test").unwrap().contains("label empty or too long"));
        assert!(idna_error(&format!("{}.helm.test", "a".repeat(64))).is_some());
        assert!(idna_error(&format!("helm.{}", "a".repeat(64))).unwrap().contains("label too long"));
        assert!(idna_error("").is_none());
    }
}
