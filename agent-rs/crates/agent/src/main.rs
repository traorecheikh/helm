//! `helm-agent`: with no argument, serves the API on `HELM_BIND:9311`; `reset`, `selftest` and `reboot-if-safe` are
//! the maintenance commands; `openapi` prints the OpenAPI document (gen.sh); `--version` prints the version and
//! `--check` validates the binary and its configuration for the installer (exit 0 when it can serve).

use helm_core::config::Config;
use helm_core::state::AppState;
use std::process::ExitCode;

/// Usage line (exit 2). `openapi` is a development command and is not advertised.
const USAGE: &str = "Usage: helm-agent [reset | selftest | reboot-if-safe | --check | --version]";

/// `helm-agent --version`.
const VERSION: &str = concat!("helm-agent ", env!("CARGO_PKG_VERSION"));

enum Command {
    Serve,
    Reset,
    Selftest,
    RebootIfSafe,
    OpenApi,
    Check,
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let command = match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        [] => Command::Serve,
        ["reset"] => Command::Reset,
        ["selftest"] => Command::Selftest,
        ["reboot-if-safe"] => Command::RebootIfSafe,
        ["openapi"] => Command::OpenApi,
        ["--check" | "check"] => Command::Check,
        ["--version" | "-V" | "version"] => {
            print_line(VERSION);
            return ExitCode::SUCCESS;
        }
        _ => {
            print_err(USAGE);
            return ExitCode::from(2);
        }
    };
    if let Command::Check = command {
        init_tracing();
        return check();
    }
    if let Command::OpenApi = command {
        return match helm_agent::openapi().to_pretty_json() {
            Ok(json) => {
                print_line(&json);
                ExitCode::SUCCESS
            }
            Err(e) => {
                print_err(&format!("openapi: {e}"));
                ExitCode::FAILURE
            }
        };
    }
    init_tracing();
    let runtime = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
        Ok(rt) => rt,
        Err(e) => {
            print_err(&format!("runtime: {e}"));
            return ExitCode::FAILURE;
        }
    };
    runtime.block_on(run(command))
}

fn init_tracing() {
    let filter = tracing_subscriber::EnvFilter::try_from_env("HELM_LOG").unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    // Logs go to stderr (journald), like the Python prints.
    let ansi = std::io::IsTerminal::is_terminal(&std::io::stderr());
    let _ = tracing_subscriber::fmt().with_env_filter(filter).with_writer(std::io::stderr).with_ansi(ansi).with_target(false).try_init();
}

/// `print()` that never panics (println! does on a closed pipe, e.g. `helm-agent openapi | head`).
fn print_line(text: &str) {
    use std::io::Write;
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{text}").and_then(|()| out.flush());
}

fn state(config: Config) -> Result<AppState, ExitCode> {
    match AppState::new(config) {
        Ok(s) => {
            helm_agent::register_hooks(&s);
            Ok(s)
        }
        Err(e) => {
            print_err(&format!("helm-agent: {e}"));
            Err(ExitCode::FAILURE)
        }
    }
}

async fn run(command: Command) -> ExitCode {
    match command {
        Command::Serve => serve().await,
        Command::Reset => {
            let s = match state(Config::from_env()) {
                Ok(s) => s,
                Err(code) => return code,
            };
            match helm_access::reset_cli(&s) {
                Ok(line) => {
                    print_line(&line);
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    print_err(&format!("reset: {e}"));
                    ExitCode::FAILURE
                }
            }
        }
        Command::Selftest => match state(Config::from_env()) {
            Ok(s) => ExitCode::from(u8::try_from(helm_shield::selftest_cli(&s).await).unwrap_or(1)),
            Err(code) => code,
        },
        Command::RebootIfSafe => {
            // Runs from a systemd timer outside the service's EnvironmentFile; always exits 0 (Python: a failed
            // transient unit would block every later reboot schedule).
            if let Ok(s) = state(Config::from_env_and_file()) {
                let _ = helm_maint::reboot_if_safe(&s).await;
            }
            ExitCode::SUCCESS
        }
        Command::OpenApi => ExitCode::SUCCESS,
        Command::Check => check(),
    }
}

/// `helm-agent --check`: what the installer runs before it switches to this binary. It loads the configuration
/// (environment and `/etc/helm-agent/env`), builds the API, opens the database (creating or migrating it, as the
/// service would) and lists the host tools it would use. Missing tools are warnings: the agent runs without them
/// and reports what they would show as unavailable. Exit 0 when the agent can serve, 1 otherwise.
fn check() -> ExitCode {
    let config = Config::from_env_and_file();
    print_line(&format!("{VERSION} ({}-{})", std::env::consts::ARCH, std::env::consts::OS));
    print_line(&format!("listen: {}:{}", config.bind, config.port));
    print_line(&format!("state: {}", config.paths.state.display()));
    let mut ok = true;
    let doc = helm_agent::openapi();
    print_line(&format!("api: {} paths", doc.paths.paths.len()));
    match AppState::new(config.clone()) {
        Ok(_) => print_line("database: ok"),
        Err(e) => {
            print_line(&format!("database: FAILED {e}"));
            ok = false;
        }
    }
    let path = std::env::var_os("PATH");
    for tool in ["nft", "docker", "systemctl", "systemd-run", "journalctl", "fail2ban-client", "apt-get", "ss", "trivy"] {
        match helm_core::runner::which_on_path(tool, path.as_deref()) {
            Some(p) => print_line(&format!("tool {tool}: {}", p.display())),
            None => print_line(&format!("tool {tool}: missing (warning)")),
        }
    }
    print_line(&format!("dokploy: {}", if config.dokploy_key.is_some() { "configured" } else { "not configured" }));
    print_line(&format!("coolify: {}", if config.coolify_token.is_some() { "configured" } else { "not configured" }));
    print_line(if ok { "check: ok" } else { "check: FAILED" });
    if ok { ExitCode::SUCCESS } else { ExitCode::FAILURE }
}

async fn serve() -> ExitCode {
    let s = match state(Config::from_env()) {
        Ok(s) => s,
        Err(code) => return code,
    };
    helm_agent::startup(&s).await;
    let handles = helm_core::jobs::start(&s, helm_agent::jobs());
    let addr = (s.config.bind.clone(), s.config.port);
    let listener = match tokio::net::TcpListener::bind((addr.0.as_str(), addr.1)).await {
        Ok(l) => l,
        Err(e) => {
            print_err(&format!("helm-agent: cannot listen on {}:{}: {e}", addr.0, addr.1));
            s.shutdown.cancel();
            return ExitCode::FAILURE;
        }
    };
    tracing::info!("listening on {}:{}", addr.0, addr.1);
    let shutdown = s.shutdown.clone();
    tokio::spawn(async move {
        wait_for_signal().await;
        tracing::info!("stopping");
        shutdown.cancel();
    });
    let router = helm_agent::app(s.clone());
    let served = helm_core::app::serve(listener, router, &s).await;
    s.shutdown.cancel();
    // Jobs stop at their next sleep; one stuck in a command is cut after 5 s (commands are kill_on_drop).
    let all = futures_join(handles);
    if tokio::time::timeout(std::time::Duration::from_secs(5), all).await.is_err() {
        tracing::warn!("background jobs cut at shutdown");
    }
    match served {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            print_err(&format!("helm-agent: {e}"));
            ExitCode::FAILURE
        }
    }
}

async fn futures_join(handles: Vec<tokio::task::JoinHandle<()>>) {
    for h in handles {
        let _ = h.await;
    }
}

#[cfg(unix)]
async fn wait_for_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    match signal(SignalKind::terminate()) {
        Ok(mut term) => {
            tokio::select! {
                _ = term.recv() => {}
                _ = tokio::signal::ctrl_c() => {}
            }
        }
        Err(e) => {
            tracing::warn!("SIGTERM handler: {e}");
            let _ = tokio::signal::ctrl_c().await;
        }
    }
}

#[cfg(not(unix))]
async fn wait_for_signal() {
    let _ = tokio::signal::ctrl_c().await;
}

/// `print(..., file=sys.stderr)` that never panics.
fn print_err(text: &str) {
    use std::io::Write;
    let _ = writeln!(std::io::stderr().lock(), "{text}");
}
