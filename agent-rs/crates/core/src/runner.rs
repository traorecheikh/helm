//! External commands. Every command the agent runs goes through the [`Runner`] in `AppState`, so tests swap in a
//! [`FakeRunner`](crate::testing::FakeRunner) with scripted answers and a call log (the Python suite used fake
//! executables on PATH).
//!
//! Real commands: tokio process, stdin piped only when given, stdout/stderr captured up to `max_output` bytes,
//! a hard timeout, `kill_on_drop` (a dropped future or a timeout kills the child). Output is decoded as UTF-8 with
//! replacement (Python `errors="replace"`).
//!
//! Python's two helpers map to [`RunnerExt::run_text`] (`run()`: stdout, or "" when the command is missing or
//! timed out) and [`RunnerExt::must`] (`must()`: stdout, or 400 `Could not run: <cmd>: <err>` /
//! `Command failed: <cmd>: <stderr or stdout, stripped, first 200 chars>`).

use crate::error::ApiError;
use futures::future::BoxFuture;
use futures::stream::BoxStream;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

/// Default output cap per stream.
pub const DEFAULT_MAX_OUTPUT: usize = 64 << 20;

/// One command to run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cmd {
    /// Program and arguments. `argv[0]` is looked up on PATH unless it contains a `/`.
    pub argv: Vec<String>,
    /// Bytes written to stdin, then stdin is closed. `None`: stdin is `/dev/null`.
    pub stdin: Option<Vec<u8>>,
    /// Hard limit; the child is killed after it.
    pub timeout: Duration,
    /// Extra environment variables.
    pub env: Vec<(String, String)>,
    /// Start from an empty environment (Python passes `env=` to trivy: no API keys reach it).
    pub clear_env: bool,
    /// Output cap per stream, in bytes.
    pub max_output: usize,
}

impl Cmd {
    /// A command with a timeout and no stdin.
    pub fn new<I, S>(argv: I, timeout: Duration) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            argv: argv.into_iter().map(Into::into).collect(),
            stdin: None,
            timeout,
            env: Vec::new(),
            clear_env: false,
            max_output: DEFAULT_MAX_OUTPUT,
        }
    }

    /// Same with stdin.
    pub fn stdin(mut self, input: impl Into<Vec<u8>>) -> Self {
        self.stdin = Some(input.into());
        self
    }

    /// Adds an environment variable.
    pub fn env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.env.push((key.into(), value.into()));
        self
    }

    /// Starts from an empty environment.
    pub fn clear_env(mut self) -> Self {
        self.clear_env = true;
        self
    }

    /// The program name for messages (`argv[0]`).
    pub fn program(&self) -> &str {
        self.argv.first().map_or("", String::as_str)
    }
}

/// What a finished command produced.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Output {
    /// Exit code, `None` when killed by a signal.
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

impl Output {
    /// Exit code 0.
    pub fn success(&self) -> bool {
        self.code == Some(0)
    }
}

/// Why a command did not finish.
#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum RunError {
    /// The program does not exist (Python `FileNotFoundError`).
    #[error("[Errno 2] No such file or directory: '{0}'")]
    NotFound(String),
    /// Killed after the timeout (Python `TimeoutExpired`).
    #[error("Command '{0}' timed out after {1} seconds")]
    Timeout(String, u64),
    /// Any other spawn or I/O failure.
    #[error("{0}")]
    Io(String),
}

/// A running command whose stdout is read line by line (`docker logs -f`, `docker events`). Dropping it kills the
/// child.
pub type LineStream = BoxStream<'static, String>;

/// Runs external commands.
pub trait Runner: Send + Sync + 'static {
    /// Runs to completion (or timeout).
    fn run(&self, cmd: Cmd) -> BoxFuture<'_, Result<Output, RunError>>;

    /// Starts a long-running command and streams its stdout lines (stderr merged when `merge_stderr`).
    /// The stream ends when the process exits; dropping the stream kills the process.
    fn stream(&self, argv: Vec<String>, merge_stderr: bool) -> Result<LineStream, RunError>;

    /// Python `shutil.which`: the program's path on PATH, or None.
    fn which(&self, program: &str) -> Option<PathBuf>;
}

/// Python helpers on any runner.
pub trait RunnerExt: Runner {
    /// Python `run(*cmd, timeout=...)`: stdout, or "" when the program is missing, failed to start or timed out.
    /// A non-zero exit still returns its stdout.
    fn run_text<'a>(&'a self, argv: &[&str], timeout_secs: u64) -> BoxFuture<'a, String> {
        let cmd = Cmd::new(argv.iter().copied(), Duration::from_secs(timeout_secs));
        Box::pin(async move {
            match self.run(cmd).await {
                Ok(out) => out.stdout,
                Err(e) => {
                    tracing::debug!("run: {e}");
                    String::new()
                }
            }
        })
    }

    /// Python `must(*cmd, timeout=...)`.
    fn must<'a>(&'a self, argv: &[&str], timeout_secs: u64) -> BoxFuture<'a, Result<String, ApiError>> {
        let cmd = Cmd::new(argv.iter().copied(), Duration::from_secs(timeout_secs));
        Box::pin(async move { self.must_cmd(cmd).await })
    }

    /// [`RunnerExt::must`] for a prepared command.
    fn must_cmd(&self, cmd: Cmd) -> BoxFuture<'_, Result<String, ApiError>> {
        Box::pin(async move {
            let program = cmd.program().to_owned();
            match self.run(cmd).await {
                Err(e) => Err(ApiError::bad(format!("Could not run: {program}: {e}"))),
                Ok(out) if !out.success() => {
                    let text = if out.stderr.is_empty() { out.stdout.trim() } else { out.stderr.trim() };
                    Err(ApiError::bad(format!("Command failed: {program}: {}", crate::py::truncate_chars(text, 200))))
                }
                Ok(out) => Ok(out.stdout),
            }
        })
    }
}

impl<R: Runner + ?Sized> RunnerExt for R {}

/// The real runner (tokio process).
#[derive(Debug, Default, Clone)]
pub struct SystemRunner;

async fn read_capped<R: tokio::io::AsyncRead + Unpin>(r: Option<R>, cap: usize) -> Vec<u8> {
    let mut buf = Vec::new();
    if let Some(r) = r {
        let _ = r.take(cap as u64).read_to_end(&mut buf).await;
    }
    buf
}

fn spawn_error(program: &str, e: &std::io::Error) -> RunError {
    if e.kind() == std::io::ErrorKind::NotFound { RunError::NotFound(program.to_owned()) } else { RunError::Io(e.to_string()) }
}

impl Runner for SystemRunner {
    fn run(&self, cmd: Cmd) -> BoxFuture<'_, Result<Output, RunError>> {
        Box::pin(async move {
            let program = cmd.program().to_owned();
            if program.is_empty() {
                return Err(RunError::NotFound(program));
            }
            let mut command = tokio::process::Command::new(&program);
            command
                .args(&cmd.argv[1..])
                .stdin(if cmd.stdin.is_some() { Stdio::piped() } else { Stdio::null() })
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true);
            if cmd.clear_env {
                command.env_clear();
            }
            for (k, v) in &cmd.env {
                command.env(k, v);
            }
            let mut child = command.spawn().map_err(|e| spawn_error(&program, &e))?;
            let input = cmd.stdin.clone();
            let mut stdin = child.stdin.take();
            let stdout = child.stdout.take();
            let stderr = child.stderr.take();
            let cap = cmd.max_output;
            let work = async move {
                let writer = async move {
                    if let (Some(mut pipe), Some(data)) = (stdin.take(), input) {
                        let _ = pipe.write_all(&data).await;
                        let _ = pipe.shutdown().await;
                    }
                };
                let ((), out, err) = tokio::join!(writer, read_capped(stdout, cap), read_capped(stderr, cap));
                let status = child.wait().await.map_err(|e| RunError::Io(e.to_string()))?;
                Ok(Output {
                    code: status.code(),
                    stdout: String::from_utf8_lossy(&out).into_owned(),
                    stderr: String::from_utf8_lossy(&err).into_owned(),
                })
            };
            match tokio::time::timeout(cmd.timeout, work).await {
                Ok(result) => result,
                Err(_) => Err(RunError::Timeout(program, cmd.timeout.as_secs())),
            }
        })
    }

    fn stream(&self, argv: Vec<String>, merge_stderr: bool) -> Result<LineStream, RunError> {
        let program = argv.first().cloned().unwrap_or_default();
        if program.is_empty() {
            return Err(RunError::NotFound(program));
        }
        // One pipe for stdout and (when merged) stderr, like Python's `stderr=subprocess.STDOUT`: the lines keep the
        // order the child wrote them in.
        let (reader, writer) = std::io::pipe().map_err(|e| RunError::Io(e.to_string()))?;
        let err_writer = if merge_stderr { Some(writer.try_clone().map_err(|e| RunError::Io(e.to_string()))?) } else { None };
        let mut command = tokio::process::Command::new(&program);
        command.args(argv.iter().skip(1)).stdin(Stdio::null()).stdout(Stdio::from(writer)).kill_on_drop(true);
        command.stderr(match err_writer {
            Some(w) => Stdio::from(w),
            None => Stdio::null(),
        });
        let mut child = command.spawn().map_err(|e| spawn_error(&program, &e))?;
        // The parent's copies of the write end were moved into `command`; drop it so EOF arrives when the child exits.
        drop(command);
        let pipe =
            tokio::net::unix::pipe::Receiver::from_owned_fd(std::os::fd::OwnedFd::from(reader)).map_err(|e| RunError::Io(e.to_string()))?;
        let (tx, rx) = tokio::sync::mpsc::channel::<String>(256);
        tokio::spawn(async move {
            let mut lines = LineReader::new(pipe);
            loop {
                tokio::select! {
                    line = lines.next_line() => match line {
                        Ok(Some(line)) => if tx.send(line).await.is_err() { break },
                        _ => break,
                    },
                    () = tx.closed() => break,
                }
            }
            let _ = child.start_kill();
            let _ = child.wait().await;
        });
        Ok(Box::pin(tokio_stream::wrappers::ReceiverStream::new(rx)))
    }

    fn which(&self, program: &str) -> Option<PathBuf> {
        which_on_path(program, std::env::var_os("PATH").as_deref())
    }
}

/// Longest line a stream yields; a longer one is cut into pieces of this size (a child printing one endless line
/// cannot grow the agent's memory).
pub const MAX_LINE: usize = 64 << 10;

/// Python text-mode line reading over any byte stream: `\n`, `\r\n` and a lone `\r` end a line, invalid UTF-8 is
/// replaced (`errors="replace"`), and a line is cut at [`MAX_LINE`] bytes.
pub struct LineReader<R> {
    inner: BufReader<R>,
    buf: Vec<u8>,
    skip_lf: bool,
}

impl<R: tokio::io::AsyncRead + Unpin> LineReader<R> {
    /// Wraps a reader.
    pub fn new(inner: R) -> Self {
        Self { inner: BufReader::with_capacity(16 << 10, inner), buf: Vec::new(), skip_lf: false }
    }

    /// The next line without its terminator, `None` at the end of the stream.
    pub async fn next_line(&mut self) -> std::io::Result<Option<String>> {
        self.buf.clear();
        loop {
            let avail = self.inner.fill_buf().await?;
            if avail.is_empty() {
                return Ok((!self.buf.is_empty()).then(|| String::from_utf8_lossy(&self.buf).into_owned()));
            }
            if self.skip_lf {
                self.skip_lf = false;
                if avail.first() == Some(&b'\n') {
                    self.inner.consume(1);
                    continue;
                }
            }
            let room = MAX_LINE.saturating_sub(self.buf.len());
            let window = &avail[..avail.len().min(room)];
            if let Some(i) = window.iter().position(|&b| b == b'\n' || b == b'\r') {
                self.skip_lf = window.get(i) == Some(&b'\r');
                self.buf.extend_from_slice(&window[..i]);
                self.inner.consume(i + 1);
                return Ok(Some(String::from_utf8_lossy(&self.buf).into_owned()));
            }
            let n = window.len();
            self.buf.extend_from_slice(window);
            self.inner.consume(n);
            if self.buf.len() >= MAX_LINE {
                return Ok(Some(String::from_utf8_lossy(&self.buf).into_owned()));
            }
        }
    }
}

/// `shutil.which` on an explicit PATH value.
pub fn which_on_path(program: &str, path: Option<&std::ffi::OsStr>) -> Option<PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    let executable = |p: &Path| p.metadata().is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0);
    if program.contains('/') {
        let p = PathBuf::from(program);
        return executable(&p).then_some(p);
    }
    std::env::split_paths(path?).map(|dir| dir.join(program)).find(|p| executable(p))
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::StreamExt;

    #[tokio::test]
    async fn runs_with_stdin_env_and_exit_codes() {
        let r = SystemRunner;
        let out =
            r.run(Cmd::new(["sh", "-c", "cat; echo \"$X\" >&2; exit 3"], Duration::from_secs(5)).stdin("hi").env("X", "y")).await.unwrap();
        assert_eq!((out.code, out.stdout.as_str(), out.stderr.as_str()), (Some(3), "hi", "y\n"));
        assert!(!out.success());
    }

    #[tokio::test]
    async fn missing_program_and_timeout() {
        let r = SystemRunner;
        assert_eq!(
            r.run(Cmd::new(["no-such-program-x"], Duration::from_secs(5))).await,
            Err(RunError::NotFound("no-such-program-x".into()))
        );
        let started = std::time::Instant::now();
        let e = r.run(Cmd::new(["sleep", "10"], Duration::from_millis(200))).await.unwrap_err();
        assert!(matches!(e, RunError::Timeout(..)));
        assert!(started.elapsed() < Duration::from_secs(5));
        assert_eq!(r.run_text(&["no-such-program-x"], 5).await, "");
    }

    #[tokio::test]
    async fn must_messages() {
        let r = SystemRunner;
        let e = r.must(&["no-such-program-x"], 5).await.unwrap_err();
        assert_eq!(e.to_string(), "Could not run: no-such-program-x: [Errno 2] No such file or directory: 'no-such-program-x'");
        let e = r.must(&["sh", "-c", "echo out; echo '  boom  ' >&2; exit 1"], 5).await.unwrap_err();
        assert_eq!(e.to_string(), "Command failed: sh: boom");
        let e = r.must(&["sh", "-c", "echo only-out; exit 1"], 5).await.unwrap_err();
        assert_eq!(e.to_string(), "Command failed: sh: only-out");
        assert_eq!(r.must(&["echo", "ok"], 5).await.unwrap(), "ok\n");
    }

    #[tokio::test]
    async fn clear_env_hides_secrets() {
        let r = SystemRunner;
        let out = r.run(Cmd::new(["/usr/bin/env"], Duration::from_secs(5)).clear_env().env("ONLY", "1")).await.unwrap();
        assert_eq!(out.stdout.trim(), "ONLY=1");
    }

    #[tokio::test]
    async fn output_is_capped() {
        let mut cmd = Cmd::new(["sh", "-c", "head -c 100000 /dev/zero"], Duration::from_secs(5));
        cmd.max_output = 1000;
        let out = SystemRunner.run(cmd).await.unwrap();
        assert_eq!(out.stdout.len(), 1000);
    }

    #[tokio::test]
    async fn merged_streams_keep_order_and_decode_lossily() {
        let script = "printf 'a\\n'; printf 'b \\377\\n' >&2; printf 'c\\r\\nd\\re'; sleep 0.1; printf '\\nf\\n' >&2";
        let s = SystemRunner.stream(vec!["sh".into(), "-c".into(), script.into()], true).unwrap();
        let got: Vec<String> = s.collect().await;
        assert_eq!(got, ["a", "b \u{fffd}", "c", "d", "e", "f"]);
        let s = SystemRunner.stream(vec!["sh".into(), "-c".into(), "echo out; echo err >&2".into()], false).unwrap();
        assert_eq!(s.collect::<Vec<_>>().await, ["out"]);
    }

    #[tokio::test]
    async fn endless_lines_are_cut() {
        let s = SystemRunner.stream(vec!["sh".into(), "-c".into(), "head -c 200000 /dev/zero | tr '\\0' x".into()], false).unwrap();
        let got: Vec<String> = s.collect().await;
        assert_eq!(got.iter().map(String::len).collect::<Vec<_>>(), [MAX_LINE, MAX_LINE, MAX_LINE, 200_000 - 3 * MAX_LINE]);
    }

    #[tokio::test]
    async fn streams_lines_and_kills_on_drop() {
        let mut s = SystemRunner.stream(vec!["sh".into(), "-c".into(), "echo a; echo b >&2; sleep 30".into()], true).unwrap();
        let mut got = vec![s.next().await.unwrap(), s.next().await.unwrap()];
        got.sort();
        assert_eq!(got, ["a", "b"]);
        drop(s);
        assert!(SystemRunner.stream(vec!["no-such-program-x".into()], false).is_err());
    }

    #[test]
    fn which_finds_executables() {
        assert!(SystemRunner.which("sh").is_some());
        assert!(SystemRunner.which("no-such-program-x").is_none());
        assert_eq!(which_on_path("/bin/sh", None), Some(PathBuf::from("/bin/sh")));
        assert_eq!(which_on_path("sh", None), None);
    }
}
