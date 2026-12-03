//! JSON bytes exactly like Python's `json.dumps(value)` with default arguments: `", "` and `": "` separators and
//! `ensure_ascii=True` (every non-ASCII character as `\uXXXX`, astral characters as surrogate pairs). Every JSON body
//! the agent writes (replies, errors, SSE frames, state files) goes through here so the bytes match the Python agent.
//!
//! Known difference: floats use Rust's shortest round-trip form, which equals Python's `repr` except for exponents
//! (`1e16` here, `1e+16` in Python). The agent never emits such floats.

use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use serde::Serialize;
use serde_json::ser::{CharEscape, Formatter};
use std::io::{self, Write};

/// The Python formatter.
#[derive(Debug, Default, Clone, Copy)]
pub struct PyFormatter;

impl Formatter for PyFormatter {
    fn begin_array_value<W: ?Sized + Write>(&mut self, writer: &mut W, first: bool) -> io::Result<()> {
        if first { Ok(()) } else { writer.write_all(b", ") }
    }

    fn begin_object_key<W: ?Sized + Write>(&mut self, writer: &mut W, first: bool) -> io::Result<()> {
        if first { Ok(()) } else { writer.write_all(b", ") }
    }

    fn begin_object_value<W: ?Sized + Write>(&mut self, writer: &mut W) -> io::Result<()> {
        writer.write_all(b": ")
    }

    fn write_string_fragment<W: ?Sized + Write>(&mut self, writer: &mut W, fragment: &str) -> io::Result<()> {
        if fragment.is_ascii() {
            return writer.write_all(fragment.as_bytes());
        }
        let mut buf = [0u16; 2];
        for c in fragment.chars() {
            if c.is_ascii() {
                writer.write_all(&[c as u8])?;
            } else {
                for unit in c.encode_utf16(&mut buf) {
                    write!(writer, "\\u{unit:04x}")?;
                }
            }
        }
        Ok(())
    }

    fn write_char_escape<W: ?Sized + Write>(&mut self, writer: &mut W, char_escape: CharEscape) -> io::Result<()> {
        let s: &[u8] = match char_escape {
            CharEscape::Quote => b"\\\"",
            CharEscape::ReverseSolidus => b"\\\\",
            CharEscape::Solidus => b"\\/",
            CharEscape::Backspace => b"\\b",
            CharEscape::FormFeed => b"\\f",
            CharEscape::LineFeed => b"\\n",
            CharEscape::CarriageReturn => b"\\r",
            CharEscape::Tab => b"\\t",
            CharEscape::AsciiControl(byte) => return write!(writer, "\\u{:04x}", byte),
        };
        writer.write_all(s)
    }
}

/// `json.dumps(value).encode()`.
pub fn to_vec<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, serde_json::Error> {
    let mut out = Vec::with_capacity(128);
    let mut ser = serde_json::Serializer::with_formatter(&mut out, PyFormatter);
    value.serialize(&mut ser)?;
    Ok(out)
}

/// `json.dumps(value)`.
pub fn to_string<T: Serialize + ?Sized>(value: &T) -> Result<String, serde_json::Error> {
    // The formatter only writes ASCII.
    to_vec(value).map(|v| String::from_utf8_lossy(&v).into_owned())
}

/// One Server-Sent Events frame: `event: <event>\ndata: <json>\n\n` (Python `Handler.sse`).
pub fn sse_frame<T: Serialize + ?Sized>(event: &str, data: &T) -> Bytes {
    let json = to_vec(data).unwrap_or_else(|_| b"null".to_vec());
    let mut out = Vec::with_capacity(json.len() + event.len() + 16);
    out.extend_from_slice(b"event: ");
    out.extend_from_slice(event.as_bytes());
    out.extend_from_slice(b"\ndata: ");
    out.extend_from_slice(&json);
    out.extend_from_slice(b"\n\n");
    Bytes::from(out)
}

/// A JSON reply with Python's bytes: `Content-Type: application/json`, explicit length. Status 200 unless built
/// with [`Reply::status`]. Handlers return `ApiResult<Reply<Dto>>`.
#[derive(Debug, Clone)]
pub struct Reply<T> {
    /// The body.
    pub body: T,
    /// The status code.
    pub status: StatusCode,
}

#[allow(non_snake_case)]
/// `Reply(body)`: a 200 JSON reply (reads like a tuple struct at call sites).
pub fn Reply<T>(body: T) -> Reply<T> {
    Reply { body, status: StatusCode::OK }
}

impl<T> Reply<T> {
    /// The same body with another status (202 for started jobs, 409, ...).
    pub fn status(body: T, status: StatusCode) -> Self {
        Self { body, status }
    }
}

impl<T: Serialize> IntoResponse for Reply<T> {
    fn into_response(self) -> Response {
        match to_vec(&self.body) {
            Ok(bytes) => json_response(self.status, bytes),
            Err(e) => crate::error::ApiError::internal(format!("serialize reply: {e}")).into_response(),
        }
    }
}

/// A response carrying JSON bytes as they are.
pub fn json_response(status: StatusCode, bytes: Vec<u8>) -> Response {
    let mut res = (status, bytes).into_response();
    res.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn same_bytes_as_python() {
        let v = json!({"ok": true, "list": [1, 2.5, null], "text": "é\u{202f}😀\n\"/", "nested": {}});
        // python3 -c 'import json; print(json.dumps({"ok": True, "list": [1, 2.5, None], "text": "é\u202f😀\n\"/", "nested": {}}))'
        assert_eq!(
            to_string(&v).unwrap(),
            r#"{"ok": true, "list": [1, 2.5, null], "text": "\u00e9\u202f\ud83d\ude00\n\"/", "nested": {}}"#
        );
        assert_eq!(to_string(&json!("\u{1}\u{7f}")).unwrap(), "\"\\u0001\u{7f}\"");
        assert_eq!(to_string(&json!([])).unwrap(), "[]");
    }

    #[test]
    fn sse_frames() {
        assert_eq!(&sse_frame("event", &json!({"a": 1}))[..], b"event: event\ndata: {\"a\": 1}\n\n");
    }
}
