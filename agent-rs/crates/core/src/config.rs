//! Configuration: every host path (prefixed by `HELM_ROOT`) and every `HELM_*` variable, read once at start.
//!
//! `HELM_ROOT` (default `/`) prefixes EVERY file or directory the agent opens, so a black-box test can run the
//! agent against a temp folder: `/var/lib/helm-agent` becomes `$HELM_ROOT/var/lib/helm-agent`. Strings that are
//! only passed to external commands as argv for the host to interpret (e.g. the agent binary path given to
//! `systemd-run`) are NOT prefixed. The full mapping table is in CONTRACT.md "Host paths".

use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// Default outbox kinds (Python `OUTBOX_KINDS`).
pub const DEFAULT_OUTBOX_KINDS: &str =
    "service_down,service_up,server_unreachable,docker_restarted,disk_high,oom,panic_on,updates_failed,vuln_critical";

/// Agent version reported by `/health` and `/capabilities` (Python `VERSION`).
pub const VERSION: &str = "3";

/// Every host path the agent touches, already prefixed with `HELM_ROOT`.
#[derive(Debug, Clone)]
pub struct Paths {
    /// `/var/lib/helm-agent` (Python `STATE`): helm.db, events.json, mem.json, disk.json, geo.json, panic.json,
    /// reboot.json, reboot.lock, audit.json, autofix.json, logwatch.json, access_pos.json, mail_pos.json,
    /// mail_events.json, probe_sizes.json, login_countries.json, outbox.jsonl(.read), updates.running, zones/, zones6/, trivy/.
    pub state: PathBuf,
    /// `/etc/helm-agent/pair-code` (Python `CODE_FILE`).
    pub code_file: PathBuf,
    /// `/etc/helm-agent/env` (Python `ENV_FILE`).
    pub env_file: PathBuf,
    /// `/etc/helm-agent/firewall.nft` (Python `AGENT_FIREWALL`).
    pub agent_firewall: PathBuf,
    /// `/var/lib/fail2ban/fail2ban.sqlite3` (Python `F2B_DB`).
    pub f2b_db: PathBuf,
    /// `/etc/fail2ban/jail.local` (Python `JAIL_LOCAL`).
    pub jail_local: PathBuf,
    /// `/etc/dokploy/logs/` (Python `DEPLOY_LOGS`), with the trailing slash.
    pub deploy_logs: PathBuf,
    /// `/etc/dokploy/traefik/dynamic` (Python `TRAEFIK_DYNAMIC`).
    pub traefik_dynamic: PathBuf,
    /// `/etc/dokploy/traefik/dynamic/acme.json` (Python `ACME_JSON`).
    pub acme_json: PathBuf,
    /// `/etc/docker/daemon.json`, `/etc/dokploy/traefik/traefik.yml` (Python `CONFIG_FIXED`).
    pub config_fixed: [PathBuf; 2],
    /// `/var/log/traefik/access.log`, `/etc/dokploy/traefik/dynamic/access.log` (Python `ACCESS_LOGS`).
    pub access_logs: Vec<PathBuf>,
    /// `/etc/perimeter` (Python `PERIMETER`): cloudflare.txt, web-limit.nft, web-limit.off, origin-lock.nft, origin-lock.on.
    pub perimeter: PathBuf,
    /// `/usr/local/sbin/perimeter-ban` (Python `PERIMETER_BAN`).
    pub perimeter_ban: PathBuf,
    /// `/usr/local/sbin/perimeter-unban` (Python `PERIMETER_UNBAN`).
    pub perimeter_unban: PathBuf,
    /// `/usr/local/sbin/stalwart-ban-sync` (Python `STALWART_BAN_SYNC`).
    pub stalwart_ban_sync: PathBuf,
    /// `/var/log/stalwart/stalwart.log` (Python `STALWART_LOG`).
    pub stalwart_log: PathBuf,
    /// `/var/log/unattended-upgrades/unattended-upgrades.log` (Python `UU_LOG`).
    pub uu_log: PathBuf,
    /// `/run/systemd/system` (Python `SYSTEMD_RUNTIME`).
    pub systemd_runtime: PathBuf,
    /// `/var/lib/dpkg/lock-frontend` (Python `APT_LOCK`).
    pub apt_lock: PathBuf,
    /// `/var/run/reboot-required` (Python `REQUIRED`); `.pkgs` sits next to it.
    pub reboot_required: PathBuf,
    /// `/usr/lib/update-notifier/apt-check`.
    pub apt_check: PathBuf,
    /// `/usr/bin/cscli` and `/usr/local/bin/cscli` (a host install of CrowdSec).
    pub cscli_bins: [PathBuf; 2],
    /// `/proc` (meminfo, stat, net/dev, loadavg, uptime, `<pid>/cgroup`, `<pid>/cmdline`, sys/kernel/hostname).
    pub proc: PathBuf,
    /// `/proc/uptime` (Python `UPTIME`).
    pub uptime: PathBuf,
    /// `/` for disk usage (Python `os.statvfs("/")`).
    pub disk_root: PathBuf,
}

impl Paths {
    /// `STATE/<name>`.
    pub fn state_file(&self, name: &str) -> PathBuf {
        self.state.join(name)
    }

    /// `STATE/updates.running` (Python `UPDATES_FLAG`).
    pub fn updates_flag(&self) -> PathBuf {
        self.state.join("updates.running")
    }

    /// `/var/run/reboot-required.pkgs`.
    pub fn reboot_required_pkgs(&self) -> PathBuf {
        let mut p = self.reboot_required.clone().into_os_string();
        p.push(".pkgs");
        PathBuf::from(p)
    }

    /// `PERIMETER/<name>`.
    pub fn perimeter_file(&self, name: &str) -> PathBuf {
        self.perimeter.join(name)
    }
}

/// The whole configuration. Cheap to clone; shared through `AppState`.
#[derive(Debug, Clone)]
pub struct Config {
    /// `HELM_ROOT`, default `/`.
    pub root: PathBuf,
    /// `HELM_BIND`, default `127.0.0.1`.
    pub bind: String,
    /// `HELM_PORT` (Rust only), default 9311.
    pub port: u16,
    /// `HELM_NO_EXTERNAL_LOOKUPS=1`: no ipinfo.io lookups, no country list downloads.
    pub no_lookups: bool,
    /// `HELM_DOKPLOY_BASE` (Rust only), default `http://127.0.0.1:3000/api/` (Python `DOKPLOY`).
    pub dokploy_base: String,
    /// `HELM_DOKPLOY_KEY`: Dokploy API key; without it every Dokploy call answers 503 `Dokploy is not configured`.
    pub dokploy_key: Option<String>,
    /// `HELM_COOLIFY_BASE`, default `http://127.0.0.1:8000/api/v1/`.
    pub coolify_base: String,
    /// `HELM_COOLIFY_TOKEN`.
    pub coolify_token: Option<String>,
    /// `HELM_HOOK_SECRET`: shared secret of `POST /notify`.
    pub hook_secret: Option<String>,
    /// `HELM_OUTBOX_URL`: where alerts are pushed (POST JSON), off when empty.
    pub outbox_url: Option<String>,
    /// `HELM_OUTBOX_KINDS`: event kinds pushed to the outbox.
    pub outbox_kinds: Vec<String>,
    /// `HELM_STALWART_ENV`: host path of the Stalwart compose `.env` (holds `STALWART_ADMIN_KEY`), prefixed.
    pub stalwart_env: Option<PathBuf>,
    /// `HELM_STALWART_URL` (Rust only), default `http://127.0.0.1:18080/jmap/`.
    pub stalwart_url: String,
    /// `HELM_SSH_ALLOW_COUNTRIES`: raw country codes (validated against the country table by `geo::never_block`).
    pub ssh_allow_countries: Vec<String>,
    /// `HELM_SERVER_IPS`.
    pub server_ips: Vec<String>,
    /// `HELM_OWN_HOSTS`, lower-cased.
    pub own_hosts: Vec<String>,
    /// `HELM_PUBLIC_IP`, may be empty.
    pub public_ip: String,
    /// `HELM_NO_AUTOFIX=1`.
    pub no_autofix: bool,
    /// `HELM_IPINFO_URL` (Rust only), default `https://ipinfo.io/` (`<base><ip>/country`).
    pub ipinfo_url: String,
    /// `HELM_ZONES_V4_URL` / `HELM_ZONES_V6_URL` (Rust only): ipdeny archives.
    pub zone_sources: [(u8, String); 2],
    /// `HELM_AGENT_BIN` (Rust only, argv only, not prefixed), default `/usr/local/bin/helm-agent`.
    pub agent_bin: String,
    /// All host paths.
    pub paths: Paths,
}

/// Python `env_list`: commas become spaces, then split on whitespace.
pub fn env_list(raw: &str) -> Vec<String> {
    raw.replace(',', " ").split_whitespace().map(str::to_owned).collect()
}

fn non_empty(v: Option<&String>) -> Option<String> {
    v.filter(|s| !s.is_empty()).cloned()
}

impl Config {
    /// Reads the process environment.
    pub fn from_env() -> Self {
        Self::from_vars(&std::env::vars().collect())
    }

    /// Reads the process environment, then fills missing keys from an env file (Python `load_env_file`, used by
    /// `reboot-if-safe`, which runs outside the service's EnvironmentFile).
    pub fn from_env_and_file() -> Self {
        let mut vars: HashMap<String, String> = std::env::vars().collect();
        let root = PathBuf::from(vars.get("HELM_ROOT").cloned().unwrap_or_else(|| "/".into()));
        let file = prefixed(&root, "/etc/helm-agent/env");
        if let Ok(text) = std::fs::read_to_string(file) {
            for (k, v) in parse_env_file(&text) {
                vars.entry(k).or_insert(v);
            }
        }
        Self::from_vars(&vars)
    }

    /// Builds the configuration from a variable map (tests pass their own).
    pub fn from_vars(vars: &HashMap<String, String>) -> Self {
        let get = |k: &str| vars.get(k);
        let root = PathBuf::from(get("HELM_ROOT").filter(|s| !s.is_empty()).cloned().unwrap_or_else(|| "/".into()));
        let paths = Paths::under(&root);
        Self {
            bind: non_empty(get("HELM_BIND")).unwrap_or_else(|| "127.0.0.1".into()),
            port: get("HELM_PORT").and_then(|p| p.parse().ok()).unwrap_or(9311),
            no_lookups: get("HELM_NO_EXTERNAL_LOOKUPS").is_some_and(|v| v == "1"),
            dokploy_base: non_empty(get("HELM_DOKPLOY_BASE")).unwrap_or_else(|| "http://127.0.0.1:3000/api/".into()),
            dokploy_key: non_empty(get("HELM_DOKPLOY_KEY")),
            coolify_base: non_empty(get("HELM_COOLIFY_BASE")).unwrap_or_else(|| "http://127.0.0.1:8000/api/v1/".into()),
            coolify_token: non_empty(get("HELM_COOLIFY_TOKEN")),
            hook_secret: non_empty(get("HELM_HOOK_SECRET")),
            outbox_url: non_empty(get("HELM_OUTBOX_URL")),
            outbox_kinds: env_list(get("HELM_OUTBOX_KINDS").map(String::as_str).unwrap_or(DEFAULT_OUTBOX_KINDS)),
            stalwart_env: non_empty(get("HELM_STALWART_ENV")).map(|p| prefixed(&root, &p)),
            stalwart_url: non_empty(get("HELM_STALWART_URL")).unwrap_or_else(|| "http://127.0.0.1:18080/jmap/".into()),
            ssh_allow_countries: env_list(get("HELM_SSH_ALLOW_COUNTRIES").map(String::as_str).unwrap_or("")),
            server_ips: env_list(get("HELM_SERVER_IPS").map(String::as_str).unwrap_or("")),
            own_hosts: env_list(get("HELM_OWN_HOSTS").map(String::as_str).unwrap_or("")).into_iter().map(|h| h.to_lowercase()).collect(),
            public_ip: get("HELM_PUBLIC_IP").cloned().unwrap_or_default(),
            no_autofix: get("HELM_NO_AUTOFIX").is_some_and(|v| v == "1"),
            ipinfo_url: non_empty(get("HELM_IPINFO_URL")).unwrap_or_else(|| "https://ipinfo.io/".into()),
            zone_sources: [
                (
                    4,
                    non_empty(get("HELM_ZONES_V4_URL"))
                        .unwrap_or_else(|| "https://www.ipdeny.com/ipblocks/data/countries/all-zones.tar.gz".into()),
                ),
                (
                    6,
                    non_empty(get("HELM_ZONES_V6_URL"))
                        .unwrap_or_else(|| "https://www.ipdeny.com/ipv6/ipaddresses/blocks/ipv6-all-zones.tar.gz".into()),
                ),
            ],
            agent_bin: non_empty(get("HELM_AGENT_BIN")).unwrap_or_else(|| "/usr/local/bin/helm-agent".into()),
            root,
            paths,
        }
    }

    /// A configuration rooted at `root` with no other variable set (tests).
    pub fn for_root(root: &Path) -> Self {
        let mut vars = HashMap::new();
        vars.insert("HELM_ROOT".to_owned(), root.to_string_lossy().into_owned());
        Self::from_vars(&vars)
    }

    /// Maps a host path (`/etc/x`) under `HELM_ROOT`.
    pub fn host(&self, path: &str) -> PathBuf {
        prefixed(&self.root, path)
    }

    /// Maps a host path that came from a client or from Dokploy (e.g. the `path` of `/logs/deployment`). A path that
    /// already starts with `HELM_ROOT` is kept (the black-box suite may send either form); others are prefixed.
    pub fn host_from_client(&self, path: &str) -> PathBuf {
        let p = Path::new(path);
        if self.root != Path::new("/") && p.starts_with(&self.root) { p.to_path_buf() } else { self.host(path) }
    }

    /// `/proc/<rest>` under the root.
    pub fn proc_file(&self, rest: &str) -> PathBuf {
        self.paths.proc.join(rest)
    }
}

/// `root` + absolute `path`.
pub fn prefixed(root: &Path, path: &str) -> PathBuf {
    let rel = path.trim_start_matches('/');
    if rel.is_empty() { root.to_path_buf() } else { root.join(rel) }
}

impl Paths {
    /// Every path under `root`.
    pub fn under(root: &Path) -> Self {
        let p = |s: &str| prefixed(root, s);
        let mut deploy_logs = p("/etc/dokploy/logs").into_os_string();
        deploy_logs.push("/");
        Self {
            state: p("/var/lib/helm-agent"),
            code_file: p("/etc/helm-agent/pair-code"),
            env_file: p("/etc/helm-agent/env"),
            agent_firewall: p("/etc/helm-agent/firewall.nft"),
            f2b_db: p("/var/lib/fail2ban/fail2ban.sqlite3"),
            jail_local: p("/etc/fail2ban/jail.local"),
            deploy_logs: PathBuf::from(deploy_logs),
            traefik_dynamic: p("/etc/dokploy/traefik/dynamic"),
            acme_json: p("/etc/dokploy/traefik/dynamic/acme.json"),
            config_fixed: [p("/etc/docker/daemon.json"), p("/etc/dokploy/traefik/traefik.yml")],
            access_logs: vec![p("/var/log/traefik/access.log"), p("/etc/dokploy/traefik/dynamic/access.log")],
            perimeter: p("/etc/perimeter"),
            perimeter_ban: p("/usr/local/sbin/perimeter-ban"),
            perimeter_unban: p("/usr/local/sbin/perimeter-unban"),
            stalwart_ban_sync: p("/usr/local/sbin/stalwart-ban-sync"),
            stalwart_log: p("/var/log/stalwart/stalwart.log"),
            uu_log: p("/var/log/unattended-upgrades/unattended-upgrades.log"),
            systemd_runtime: p("/run/systemd/system"),
            apt_lock: p("/var/lib/dpkg/lock-frontend"),
            reboot_required: p("/var/run/reboot-required"),
            apt_check: p("/usr/lib/update-notifier/apt-check"),
            cscli_bins: [p("/usr/bin/cscli"), p("/usr/local/bin/cscli")],
            proc: p("/proc"),
            uptime: p("/proc/uptime"),
            disk_root: root.to_path_buf(),
        }
    }
}

/// Python `load_env_file` line rules: `KEY=value`, blank and `#` keys skipped, value stripped then quotes stripped.
pub fn parse_env_file(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if let Some((key, value)) = line.split_once('=')
            && !key.is_empty()
            && !key.starts_with('#')
        {
            out.push((key.to_owned(), value.trim().trim_matches('"').to_owned()));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_the_python_paths() {
        let c = Config::from_vars(&HashMap::new());
        assert_eq!(c.paths.state, PathBuf::from("/var/lib/helm-agent"));
        assert_eq!(c.paths.deploy_logs, PathBuf::from("/etc/dokploy/logs/"));
        assert_eq!(c.paths.reboot_required_pkgs(), PathBuf::from("/var/run/reboot-required.pkgs"));
        assert_eq!(c.bind, "127.0.0.1");
        assert_eq!(c.port, 9311);
        assert_eq!(c.outbox_kinds.len(), 9);
        assert_eq!(c.host("/etc/x"), PathBuf::from("/etc/x"));
        assert_eq!(c.host_from_client("/etc/dokploy/logs/a.log"), PathBuf::from("/etc/dokploy/logs/a.log"));
    }

    #[test]
    fn root_prefixes_every_path() {
        let c = Config::for_root(Path::new("/tmp/r"));
        assert_eq!(c.paths.state, PathBuf::from("/tmp/r/var/lib/helm-agent"));
        assert_eq!(c.paths.code_file, PathBuf::from("/tmp/r/etc/helm-agent/pair-code"));
        assert_eq!(c.paths.deploy_logs, PathBuf::from("/tmp/r/etc/dokploy/logs/"));
        assert_eq!(c.paths.disk_root, PathBuf::from("/tmp/r"));
        assert_eq!(c.host_from_client("/etc/dokploy/logs/a.log"), PathBuf::from("/tmp/r/etc/dokploy/logs/a.log"));
        assert_eq!(c.host_from_client("/tmp/r/etc/dokploy/logs/a.log"), PathBuf::from("/tmp/r/etc/dokploy/logs/a.log"));
    }

    #[test]
    fn lists_and_flags() {
        let mut v = HashMap::new();
        v.insert("HELM_SSH_ALLOW_COUNTRIES".into(), "sn, fr".into());
        v.insert("HELM_OWN_HOSTS".into(), "Mail.Example.com".into());
        v.insert("HELM_NO_EXTERNAL_LOOKUPS".into(), "1".into());
        v.insert("HELM_DOKPLOY_KEY".into(), String::new());
        let c = Config::from_vars(&v);
        assert_eq!(c.ssh_allow_countries, ["sn", "fr"]);
        assert_eq!(c.own_hosts, ["mail.example.com"]);
        assert!(c.no_lookups);
        assert_eq!(c.dokploy_key, None);
    }

    #[test]
    fn env_file_lines() {
        let parsed = parse_env_file("# c\nHELM_X=\"a b\"\n=bad\n#K=v\n  Y = 2 \nnoequals\n");
        assert_eq!(parsed, vec![("HELM_X".into(), "a b".into()), ("Y ".into(), "2".into())]);
    }
}
