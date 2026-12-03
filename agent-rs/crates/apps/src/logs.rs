//! Live logs over Server-Sent Events (Python `Handler.stream_container`, `Handler.stream_deployment`).
//!
//! Container logs follow `docker logs -f`; the child is killed as soon as the phone leaves (the body stream is
//! dropped), the device is revoked (checked on the first line and every 200 lines) or the agent stops.
//!
//! Deployment logs follow one file under the Dokploy logs folder. The path is confined twice: the canonical path
//! (every symlink and `..` resolved) must be a regular file under the canonical logs folder, and the file actually
//! opened (without following a symlink) must still be there, read back from `/proc/self/fd`, so a path swapped
//! between the check and the open is refused too.

use crate::util::{container_name_ok, is_infra_container, utc_stamp};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use futures::StreamExt;
use helm_core::prelude::*;
use helm_core::runner::RunnerExt;
use helm_core::sse;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::io::AsyncReadExt;

/// Lines between two revocation checks of a container log stream (Python `count % 200 == 0`).
pub const CHECK_EVERY: u64 = 200;
/// Idle ticks (1 s each) before a deployment log stream ends (Python `idle < 120`).
pub const IDLE_TICKS: u32 = 120;
/// Bytes read from a deployment log at once.
const READ_CHUNK: usize = 64 * 1024;
/// A deployment log line longer than this is sent in pieces (memory bound; Python had none).
pub const MAX_LINE: usize = 64 * 1024;

/// 403 for members on the platform's own containers.
pub const INFRA_DENIED: &str = "Only the owner phone can read this container's logs";
/// 400 for any path that is not a deployment log.
pub const UNKNOWN_LOG: &str = "Unknown deployment log";

/// Timing of the deployment log follower (tests shorten the tick).
#[derive(Debug)]
pub struct LogTiming {
    tick_ms: AtomicU64,
}

impl Default for LogTiming {
    fn default() -> Self {
        Self { tick_ms: AtomicU64::new(1000) }
    }
}

impl LogTiming {
    /// Sets the idle tick (default 1 s; 120 idle ticks end the stream).
    pub fn set_tick(&self, tick: Duration) {
        self.tick_ms.store(u64::try_from(tick.as_millis()).unwrap_or(u64::MAX).max(1), Ordering::Relaxed);
    }

    fn tick(&self) -> Duration {
        Duration::from_millis(self.tick_ms.load(Ordering::Relaxed))
    }
}

async fn allowed(state: &AppState, device_id: &str) -> bool {
    match sse::still_allowed(state, device_id).await {
        Ok(ok) => ok,
        Err(e) => {
            tracing::warn!("still_allowed: {e}");
            false
        }
    }
}

/// How often a container stream that prints nothing re-checks that the phone is still allowed.
const QUIET_CHECK: std::time::Duration = std::time::Duration::from_secs(30);

/// `{"t": "<first 19 characters of the docker timestamp>Z", "line": "..."}` from a `--timestamps` line.
pub fn container_frame(raw: &str) -> Bytes {
    let (stamp, line) = raw.split_once(' ').unwrap_or((raw, ""));
    let t: String = stamp.chars().take(19).collect();
    sse::frame("line", &json!({"t": format!("{t}Z"), "line": line}))
}

/// Python `stream_container(device, name, tail)`, after `tail` was parsed.
pub async fn stream_container(state: AppState, device: Device, name: &str, tail: i64) -> ApiResult<Response> {
    if !container_name_ok(name) {
        return Err(ApiError::bad("Bad container name"));
    }
    if !device.is_owner() {
        let inspected = state.runner.run_text(&["docker", "inspect", "--format", "{{.Name}}", name], 10).await;
        let real = inspected.trim();
        let real = real.trim_start_matches('/');
        if is_infra_container(if real.is_empty() { name } else { real }) {
            // The platform's own databases and mail server print credentials and user data.
            return Err(ApiError::Forbidden(INFRA_DENIED.to_owned()));
        }
    }
    let argv: Vec<String> = ["docker", "logs", "-f", "--timestamps", "--tail", &tail.clamp(1, 2000).to_string(), name]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    let permit = sse::log_stream_permit(&state, device.id())?;
    let mut lines = state.runner.stream(argv, true).map_err(|e| ApiError::internal(format!("docker logs: {e}")))?;
    let id = device.id().to_owned();
    let body = async_stream::stream! {
        let _permit = permit;
        let mut count: u64 = 0;
        loop {
            let next = tokio::select! {
                line = lines.next() => Some(line),
                // A quiet container: the revocation check still runs (a revoked phone loses the stream).
                () = tokio::time::sleep(QUIET_CHECK) => None,
                () = state.shutdown.cancelled() => break,
            };
            let Some(next) = next else {
                if allowed(&state, &id).await { continue } else { break }
            };
            let Some(raw) = next else { break };
            yield container_frame(&raw);
            if count.is_multiple_of(CHECK_EVERY) && !allowed(&state, &id).await {
                break;
            }
            count += 1;
        }
        // Dropping `lines` here kills docker logs.
    };
    Ok(sse::response(body))
}

/// Resolves a client path to a deployment log: canonical, a regular file, under the canonical logs folder.
pub fn resolve_deploy_log(state: &AppState, raw: &str) -> ApiResult<PathBuf> {
    let unknown = || ApiError::bad(UNKNOWN_LOG);
    if raw.is_empty() || raw.contains('\0') {
        return Err(unknown());
    }
    let base = std::fs::canonicalize(&state.config.paths.deploy_logs).map_err(|_| unknown())?;
    let real = std::fs::canonicalize(state.config.host_from_client(raw)).map_err(|_| unknown())?;
    if real == base || !real.starts_with(&base) || !real.is_file() {
        return Err(unknown());
    }
    Ok(real)
}

/// Opens a resolved deployment log without following a symlink and checks the opened file is still a regular
/// file under the logs folder.
fn open_confined(state: &AppState, real: &Path) -> ApiResult<std::fs::File> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;
    let unknown = || ApiError::bad(UNKNOWN_LOG);
    let base = std::fs::canonicalize(&state.config.paths.deploy_logs).map_err(|_| unknown())?;
    let flags = nix::fcntl::OFlag::O_NOFOLLOW | nix::fcntl::OFlag::O_NONBLOCK | nix::fcntl::OFlag::O_CLOEXEC;
    let file = std::fs::OpenOptions::new().read(true).custom_flags(flags.bits()).open(real).map_err(|_| unknown())?;
    if !file.metadata().map_err(|_| unknown())?.is_file() {
        return Err(unknown());
    }
    let opened = std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd())).map_err(|_| unknown())?;
    if opened == base || !opened.starts_with(&base) {
        return Err(unknown());
    }
    Ok(file)
}

/// Splits complete lines off `buf` (`\n`, `\r\n` and `\r` end a line, like Python's text mode). At `eof`, the rest is
/// a line too (Python `readline()` returned a partial last line), except an incomplete UTF-8 sequence at the very
/// end, which waits for its next bytes. A line longer than [`MAX_LINE`] is cut.
pub fn take_lines(buf: &mut Vec<u8>, eof: bool) -> Vec<String> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut i = 0;
    while i < buf.len() {
        match buf.get(i) {
            Some(b'\n') => {
                out.push(String::from_utf8_lossy(buf.get(start..i).unwrap_or_default()).into_owned());
                i += 1;
                start = i;
            }
            Some(b'\r') => {
                match buf.get(i + 1) {
                    // A lone `\r` at the end of what was read: wait, a `\n` may follow.
                    None if !eof => break,
                    Some(b'\n') => {
                        out.push(String::from_utf8_lossy(buf.get(start..i).unwrap_or_default()).into_owned());
                        i += 2;
                    }
                    _ => {
                        out.push(String::from_utf8_lossy(buf.get(start..i).unwrap_or_default()).into_owned());
                        i += 1;
                    }
                }
                start = i;
            }
            _ if i - start >= MAX_LINE => {
                // Never cut inside a UTF-8 sequence.
                let mut cut = i;
                while cut > start && buf.get(cut).is_some_and(|b| b & 0xC0 == 0x80) {
                    cut -= 1;
                }
                let cut = if cut == start { i } else { cut };
                out.push(String::from_utf8_lossy(buf.get(start..cut).unwrap_or_default()).into_owned());
                start = cut;
                i = cut;
            }
            _ => i += 1,
        }
    }
    buf.drain(..start);
    if eof && !buf.is_empty() {
        let keep = match std::str::from_utf8(buf) {
            Err(e) if e.error_len().is_none() => buf.len() - e.valid_up_to(),
            _ => 0,
        };
        let cut = buf.len() - keep;
        if cut > 0 {
            let rest: Vec<u8> = buf.drain(..cut).collect();
            // A lone `\r` kept back above ends the line at EOF.
            let rest = rest.strip_suffix(b"\r").unwrap_or(&rest);
            out.push(String::from_utf8_lossy(rest).into_owned());
        }
    }
    out
}

/// Python `stream_deployment(device, path)`.
pub async fn stream_deployment(state: AppState, device: Device, raw_path: String) -> ApiResult<Response> {
    let s = state.clone();
    let file = tokio::task::spawn_blocking(move || {
        let real = resolve_deploy_log(&s, &raw_path)?;
        open_confined(&s, &real)
    })
    .await??;
    let permit = sse::log_stream_permit(&state, device.id())?;
    let mut file = tokio::fs::File::from_std(file);
    let id = device.id().to_owned();
    let tick = state.module::<LogTiming>().tick();
    let body = async_stream::stream! {
        let _permit = permit;
        let mut idle: u32 = 0;
        let mut buf: Vec<u8> = Vec::new();
        let mut chunk = vec![0u8; READ_CHUNK];
        while idle < IDLE_TICKS && !state.shutdown.is_cancelled() && allowed(&state, &id).await {
            let n = match file.read(&mut chunk).await {
                Ok(n) => n,
                Err(e) => {
                    tracing::warn!("deployment log: {e}");
                    break;
                }
            };
            let got = chunk.get(..n).unwrap_or_default();
            buf.extend_from_slice(got);
            let lines = take_lines(&mut buf, n == 0);
            if lines.is_empty() && n == 0 {
                idle += 1;
                tokio::select! {
                    () = tokio::time::sleep(tick) => {},
                    () = state.shutdown.cancelled() => {},
                }
                continue;
            }
            idle = 0;
            for line in lines {
                yield sse::frame("line", &json!({"t": utc_stamp(state.unix()), "line": line}));
            }
        }
        yield sse::frame("end", &json!({}));
    };
    Ok(sse::response(body))
}

/// Turns a handler result into a response (SSE handlers return a `Response` either way).
pub fn respond(r: ApiResult<Response>) -> Response {
    r.unwrap_or_else(IntoResponse::into_response)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(input: &[u8], eof: bool) -> (Vec<String>, Vec<u8>) {
        let mut buf = input.to_vec();
        let out = take_lines(&mut buf, eof);
        (out, buf)
    }

    #[test]
    fn splits_like_python_text_mode() {
        assert_eq!(lines(b"step 1\nstep 2\n", false), (vec!["step 1".into(), "step 2".into()], vec![]));
        assert_eq!(lines(b"a\r\nb\rc\n", false), (vec!["a".into(), "b".into(), "c".into()], vec![]));
        assert_eq!(lines(b"partial", false), (vec![], b"partial".to_vec()), "not at EOF: wait for the rest");
        assert_eq!(lines(b"partial", true), (vec!["partial".into()], vec![]), "at EOF a partial line is a line");
        assert_eq!(lines(b"a\r", false), (vec![], b"a\r".to_vec()), "a \\r at the end may be followed by \\n");
        assert_eq!(lines(b"a\r", true), (vec!["a".into()], vec![]));
        assert_eq!(lines(b"\n\n", false), (vec![String::new(), String::new()], vec![]));
        assert_eq!(lines(b"", true), (Vec::<String>::new(), vec![]));
    }

    #[test]
    fn invalid_utf8_is_replaced_and_split_sequences_wait() {
        assert_eq!(lines(b"bad \xff\n", false).0, vec!["bad \u{fffd}".to_owned()]);
        let (out, rest) = lines(b"caf\xc3", true);
        assert_eq!((out, rest), (vec!["caf".to_owned()], b"\xc3".to_vec()));
        let mut buf = b"\xc3".to_vec();
        buf.extend_from_slice(b"\xa9\n");
        assert_eq!(take_lines(&mut buf, false), vec!["é".to_owned()], "the held bytes complete the character");
    }

    #[test]
    fn long_lines_are_cut() {
        let mut buf = vec![b'x'; MAX_LINE * 2 + 10];
        let out = take_lines(&mut buf, false);
        assert_eq!(out.len(), 2);
        assert!(out.iter().all(|l| l.len() == MAX_LINE));
        assert_eq!(buf.len(), 10);
        let mut multi = "é".repeat(MAX_LINE).into_bytes();
        multi.push(b'\n');
        let out = take_lines(&mut multi, false);
        assert!(out.iter().all(|l| !l.contains('\u{fffd}')), "never cut inside a character");
        assert_eq!(out.concat(), "é".repeat(MAX_LINE));
    }

    #[test]
    fn container_frames() {
        assert_eq!(
            &container_frame("2026-12-01T10:00:00.000000000Z line 0")[..],
            b"event: line\ndata: {\"t\": \"2026-12-01T10:00:00Z\", \"line\": \"line 0\"}\n\n"
        );
        assert_eq!(&container_frame("nospace")[..], b"event: line\ndata: {\"t\": \"nospaceZ\", \"line\": \"\"}\n\n");
        assert_eq!(&container_frame("t a b")[..], b"event: line\ndata: {\"t\": \"tZ\", \"line\": \"a b\"}\n\n");
    }
}
