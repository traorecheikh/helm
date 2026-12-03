//! Host numbers: `/stats` (memory, disk, uptime, sampler output), `/host` (load, network rates, top processes,
//! pending updates, SSH failures, Docker disk use), the sampler loop and the memory/disk histories.
//!
//! Python: `meminfo`, `net_bytes`, `sampler`, `sample_history`, `disk_full_in_days`, `stats`, `top_consumers`, `host`.

use crate::dto::{DiskPoint, Host, MemPoint, Stats, TopProcess};
use crate::py;
use crate::state::{OpsState, Samples};
use helm_core::prelude::*;
use helm_core::runner::{Cmd, RunnerExt};
use std::collections::HashMap;
use std::path::Path;
use std::sync::LazyLock;
use std::time::Duration;

/// Files read from `/proc` are small; anything bigger is not what the kernel wrote.
const PROC_CAP: u64 = 4 << 20;

/// Reads a small text file (lossy UTF-8), at most 4 MiB.
pub fn read_small(path: &Path) -> std::io::Result<String> {
    use std::io::Read;
    let mut buf = Vec::new();
    std::fs::File::open(path)?.take(PROC_CAP).read_to_end(&mut buf)?;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// `os.statvfs` numbers.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DiskStat {
    pub blocks: u64,
    pub bavail: u64,
    pub bfree: u64,
    pub frsize: u64,
}

impl DiskStat {
    /// `os.statvfs(path)`.
    pub fn of(path: &Path) -> ApiResult<Self> {
        let s = nix::sys::statvfs::statvfs(path).map_err(|e| ApiError::internal(format!("statvfs {}: {e}", path.display())))?;
        Ok(Self { blocks: s.blocks(), bavail: s.blocks_available(), bfree: s.blocks_free(), frsize: s.fragment_size() })
    }

    fn bytes(blocks: u64, frsize: u64) -> i64 {
        i64::try_from(u128::from(blocks) * u128::from(frsize)).unwrap_or(i64::MAX)
    }

    /// `f_blocks * f_frsize`.
    pub fn total(&self) -> i64 {
        Self::bytes(self.blocks, self.frsize)
    }

    /// `(f_blocks - f_bfree) * f_frsize` (`/stats`).
    pub fn used_free(&self) -> i64 {
        Self::bytes(self.blocks.saturating_sub(self.bfree), self.frsize)
    }

    /// `(f_blocks - f_bavail) * f_frsize` (history points).
    pub fn used_avail(&self) -> i64 {
        Self::bytes(self.blocks.saturating_sub(self.bavail), self.frsize)
    }
}

/// Python `meminfo()`: `(MemTotal, MemTotal - MemAvailable)` in bytes.
pub fn meminfo(text: &str) -> ApiResult<(i64, i64)> {
    let mut info: HashMap<&str, i64> = HashMap::new();
    for line in text.lines() {
        let (key, value) = line.split_once(':').ok_or_else(|| ApiError::bad("not enough values to unpack (expected 2, got 1)"))?;
        let first = value.split_whitespace().next().ok_or_else(|| ApiError::internal("meminfo: empty value"))?;
        info.insert(key, py::int(first)?.saturating_mul(1024));
    }
    let total = *info.get("MemTotal").ok_or_else(|| ApiError::internal("meminfo: no MemTotal"))?;
    let available = *info.get("MemAvailable").ok_or_else(|| ApiError::internal("meminfo: no MemAvailable"))?;
    Ok((total, total - available))
}

/// Python `net_bytes()`: received and sent bytes of the real interfaces (not `lo`, `veth*`, `docker*`, `br-*`).
pub fn net_bytes(text: &str) -> ApiResult<(i64, i64)> {
    let (mut rx, mut tx) = (0i64, 0i64);
    for line in text.lines().skip(2) {
        let (name, data) = line.split_once(':').ok_or_else(|| ApiError::bad("not enough values to unpack (expected 2, got 1)"))?;
        let name = name.trim();
        if name == "lo" || name.starts_with("veth") || name.starts_with("docker") || name.starts_with("br-") {
            continue;
        }
        let fields: Vec<&str> = data.split_whitespace().collect();
        let field = |i: usize| fields.get(i).copied().ok_or_else(|| ApiError::internal("net/dev: short line"));
        rx = rx.saturating_add(py::int(field(0)?)?);
        tx = tx.saturating_add(py::int(field(8)?)?);
    }
    Ok((rx, tx))
}

/// The first line of `/proc/stat`: `(total, idle + iowait)`.
pub fn cpu_times(text: &str) -> ApiResult<(i64, i64)> {
    let first = text.lines().next().unwrap_or("");
    let values = first.split_whitespace().skip(1).map(py::int).collect::<ApiResult<Vec<i64>>>()?;
    let idle = values.get(3).zip(values.get(4)).map(|(a, b)| a + b).ok_or_else(|| ApiError::internal("/proc/stat: short cpu line"))?;
    Ok((values.iter().sum(), idle))
}

/// Python `os.cpu_count()` (sysconf `_SC_NPROCESSORS_ONLN`, read from `/sys/devices/system/cpu/online`).
pub fn cpu_count(state: &AppState) -> i64 {
    let online = read_small(&state.config.host("/sys/devices/system/cpu/online")).ok().and_then(|t| count_cpu_list(t.trim()));
    online.unwrap_or_else(|| std::thread::available_parallelism().map(|n| n.get() as i64).unwrap_or(1))
}

/// `0-3,5` -> 5.
fn count_cpu_list(text: &str) -> Option<i64> {
    let mut n = 0i64;
    for part in text.split(',') {
        match part.split_once('-') {
            Some((a, b)) => n += b.parse::<i64>().ok()? - a.parse::<i64>().ok()? + 1,
            None => {
                part.parse::<i64>().ok()?;
                n += 1;
            }
        }
    }
    (n > 0).then_some(n)
}

/// Node name (Python `os.uname().nodename`).
pub fn hostname(state: &AppState) -> String {
    match read_small(&state.config.proc_file("sys/kernel/hostname")) {
        Ok(name) if !name.trim().is_empty() => name.trim().to_owned(),
        _ => helm_core::hostinfo::hostname(),
    }
}

/// Python `sample_history(now)`: the `disk_high` notice (> 90 % used, once a day), a memory point and, at most
/// hourly, a disk point; both histories saved to `mem.json` / `disk.json` (a write error is logged, sampling goes on).
pub async fn sample_history(state: &AppState, now: f64, disk: DiskStat, mem: (i64, i64)) -> ApiResult<()> {
    let used = if disk.blocks > 0 { 100.0 * (1.0 - disk.bavail as f64 / disk.blocks as f64) } else { 0.0 };
    if used > 90.0 {
        let mut data = fr(format!("Disque plein à {used:.0}\u{202f}%"), "Nettoyez Docker depuis Maintenance ou agrandissez le disque.");
        data.insert("kind".into(), json!("disk_high"));
        data.insert("title".into(), json!(format!("Disk {used:.0}% full")));
        data.insert("message".into(), json!("Clean Docker from Maintenance or grow the disk."));
        state.notice_once("disk_high", 86400, "system", data).await?;
    }
    let (mem_total, mem_used) = mem;
    let ops = state.module::<OpsState>();
    let (mems, disks) = {
        let mut s = py::lock(&ops.samples);
        let percent = if mem_total != 0 { py::round_to(100.0 * mem_used as f64 / mem_total as f64, 1) } else { 0.0 };
        let t = now.floor() as i64;
        s.push_mem(MemPoint { t, used_percent: percent });
        if s.disk_history.back().is_none_or(|last| now - last.t as f64 >= 3600.0) {
            s.push_disk(DiskPoint { t, used_bytes: disk.used_avail() });
        }
        (s.mem_history.iter().cloned().collect::<Vec<_>>(), s.disk_history.iter().cloned().collect::<Vec<_>>())
    };
    let dir = &state.config.paths.state;
    if let Err(e) = helm_core::jsonfile::save_json(dir, "mem.json", &mems) {
        tracing::error!("sampler: mem.json: {e}");
    }
    if let Err(e) = helm_core::jsonfile::save_json(dir, "disk.json", &disks) {
        tracing::error!("sampler: disk.json: {e}");
    }
    Ok(())
}

/// Reads the host and records a history point (the sampler's 15-minute step).
pub async fn sample_history_now(state: &AppState, now: f64) -> ApiResult<()> {
    let disk = DiskStat::of(&state.config.paths.disk_root)?;
    let mem = meminfo(&read_small(&state.config.proc_file("meminfo"))?)?;
    sample_history(state, now, disk, mem).await
}

/// Python `disk_full_in_days(total_bytes)`: days until the disk is full at the 7-day linear trend (at least 12
/// points over a day), one decimal; `None` when there is not enough history or usage does not grow.
pub fn disk_full_in_days(samples: &Samples, now: f64, total_bytes: i64) -> Option<f64> {
    let points: Vec<&DiskPoint> = samples.disk_history.iter().filter(|p| p.t as f64 > now - 7.0 * 86400.0).collect();
    let (first, last) = (points.first()?, points.last()?);
    if points.len() < 12 || last.t - first.t < 86400 {
        return None;
    }
    let n = points.len() as f64;
    let mean_t = points.iter().map(|p| p.t as f64).sum::<f64>() / n;
    let mean_u = points.iter().map(|p| p.used_bytes as f64).sum::<f64>() / n;
    let num: f64 = points.iter().map(|p| (p.t as f64 - mean_t) * (p.used_bytes as f64 - mean_u)).sum();
    let den: f64 = points.iter().map(|p| (p.t as f64 - mean_t).powi(2)).sum();
    let slope = num / den;
    if slope.is_nan() || slope <= 0.0 {
        return None;
    }
    Some(py::round_to((total_bytes - last.used_bytes) as f64 / slope / 86400.0, 1))
}

/// Python `stats()` (`GET /stats`, never cached).
pub async fn stats(state: &AppState) -> ApiResult<Stats> {
    let (mem_total, mem_used) = meminfo(&read_small(&state.config.proc_file("meminfo"))?)?;
    let disk = DiskStat::of(&state.config.paths.disk_root)?;
    let uptime_text = read_small(&state.config.paths.uptime)?;
    let first = uptime_text.split_whitespace().next().ok_or_else(|| ApiError::internal("/proc/uptime: list index out of range"))?;
    let uptime = py::float(first).map_err(ApiError::BadRequest)?;
    let ops = state.module::<OpsState>();
    let s = py::lock(&ops.samples).clone();
    let disk_history: Vec<DiskPoint> = s.disk_history.iter().skip(s.disk_history.len().saturating_sub(168)).cloned().collect();
    Ok(Stats {
        cpu_percent: s.cpu_percent,
        cpu_count: cpu_count(state),
        mem_used_bytes: mem_used,
        mem_total_bytes: mem_total,
        disk_used_bytes: disk.used_free(),
        disk_total_bytes: disk.total(),
        uptime_seconds: uptime.trunc() as i64,
        hostname: hostname(state),
        mem_history: s.mem_history.iter().cloned().collect(),
        disk_history,
        disk_full_in_days: disk_full_in_days(&s, state.now(), disk.total()),
    })
}

/// The sampler's memory between two 5-second steps.
#[derive(Debug, Clone, Copy, Default)]
pub struct SamplerMemo {
    pub total: i64,
    pub idle: i64,
    pub rx: i64,
    pub tx: i64,
    /// Time of the last history point (0: never).
    pub last_point: f64,
}

/// Starts the sampler: the first CPU and network readings.
pub fn sampler_start(state: &AppState) -> ApiResult<SamplerMemo> {
    let (total, idle) = cpu_times(&read_small(&state.config.proc_file("stat"))?)?;
    let (rx, tx) = net_bytes(&read_small(&state.config.proc_file("net/dev"))?)?;
    Ok(SamplerMemo { total, idle, rx, tx, last_point: 0.0 })
}

/// One sampler step after the 5-second wait: CPU percent, network rates, and a history point every 15 minutes.
pub async fn sampler_step(state: &AppState, memo: &mut SamplerMemo) -> ApiResult<()> {
    let (total, idle) = cpu_times(&read_small(&state.config.proc_file("stat"))?)?;
    let (rx, tx) = net_bytes(&read_small(&state.config.proc_file("net/dev"))?)?;
    let ops = state.module::<OpsState>();
    {
        let mut s = py::lock(&ops.samples);
        if total > memo.total {
            s.cpu_percent = py::round_to(100.0 * (1.0 - (idle - memo.idle) as f64 / (total - memo.total) as f64), 1);
        }
        s.net_rx = (rx - memo.rx) as f64 / 5.0;
        s.net_tx = (tx - memo.tx) as f64 / 5.0;
    }
    (memo.total, memo.idle, memo.rx, memo.tx) = (total, idle, rx, tx);
    let now = state.now();
    if now - memo.last_point >= 900.0 {
        memo.last_point = now;
        sample_history_now(state, now).await?;
    }
    Ok(())
}

/// Python `sampler()`: a loop every 5 s until the agent stops. An error ends the run (the supervisor restarts it
/// after 30 s, like Python's `supervise`).
pub async fn sampler(state: AppState) -> ApiResult<()> {
    let mut memo = sampler_start(&state)?;
    loop {
        let period = state.module::<OpsState>().sample_period();
        tokio::select! {
            () = tokio::time::sleep(period) => {}
            () = state.shutdown.cancelled() => return Ok(()),
        }
        sampler_step(&state, &mut memo).await?;
    }
}

/// Python `top_consumers()`: the top 8 process groups (by container service, else `argv0 script`), from two `top`
/// iterations, CPU as a share of the whole machine.
pub async fn top_consumers(state: &AppState, cpus: i64) -> ApiResult<Vec<TopProcess>> {
    let mut names: HashMap<String, String> = HashMap::new();
    for line in py::splitlines(&state.runner.run_text(&["docker", "ps", "--no-trunc", "--format", "{{.ID}} {{.Names}}"], 20).await) {
        let (cid, name) = line.split_once(' ').unwrap_or((line, ""));
        names.insert(cid.to_owned(), helm_core::util::task_name(name));
    }
    let out = state.runner.run_text(&["top", "-b", "-n", "2", "-d", "0.5", "-w", "512"], 20).await;
    let lines = py::splitlines(&out);
    let Some(second) = lines.iter().rposition(|l| l.trim_start_matches(py::is_space).starts_with("PID")) else {
        return Ok(Vec::new());
    };
    let units: [(char, f64); 5] = [('k', 1024.0), ('m', 1048576.0), ('g', 1073741824.0), ('t', 1099511627776.0), ('p', 1125899906842624.0)];
    let divisor = if cpus > 0 { cpus as f64 } else { 1.0 };
    let mut groups: Vec<TopProcess> = Vec::new();
    for line in lines.iter().skip(second + 1) {
        let parts: Vec<&str> = split_max(line, 11);
        let Some(command) = parts.get(11) else { continue };
        let Some(argv0) = command.split_whitespace().next() else { continue };
        if matches!(argv0, "top" | "ps" | "docker" | "python3") {
            continue;
        }
        let (Some(pid), Some(cpu_text), Some(res_text)) = (parts.first(), parts.get(8), parts.get(5)) else { continue };
        let Ok(cpu) = py::float(&cpu_text.replace(',', ".")) else { continue };
        let res = res_text.replace(',', ".").to_lowercase();
        let mem = match res.chars().last().and_then(|c| units.iter().find(|(u, _)| *u == c)) {
            Some((unit, factor)) => match py::float(res.strip_suffix(*unit).unwrap_or(&res)) {
                Ok(v) => (v * factor) as i64,
                Err(_) => continue,
            },
            None => match py::float(&res) {
                Ok(v) => (v * 1024.0) as i64,
                Err(_) => continue,
            },
        };
        if !pid.bytes().all(|b| b.is_ascii_digit()) {
            continue; // Python: open("/proc/<pid>/...") fails, the line is skipped
        }
        let Ok(cgroup) = read_small(&state.config.proc_file(&format!("{pid}/cgroup"))) else { continue };
        let owner = match CONTAINER_ID.as_ref().and_then(|re| re.find(&cgroup)).map(|m| m.as_str()).and_then(|id| names.get(id)) {
            Some(service) => service.clone(),
            None => {
                let Ok(raw) = std::fs::read(state.config.proc_file(&format!("{pid}/cmdline"))) else { continue };
                let argv: Vec<String> =
                    raw.split(|b| *b == 0).filter(|x| !x.is_empty()).map(|x| String::from_utf8_lossy(x).into_owned()).collect();
                match argv.first() {
                    Some(first) => {
                        let script = argv.iter().skip(1).find(|x| !x.starts_with('-') && x.contains('/')).map_or("", |s| s.as_str());
                        let joined: Vec<&str> = [py::basename(first), py::basename(script)].into_iter().filter(|s| !s.is_empty()).collect();
                        helm_core::py::truncate_chars(&joined.join(" "), 40)
                    }
                    None => argv0.to_owned(),
                }
            }
        };
        match groups.iter_mut().find(|g| g.name == owner) {
            Some(g) => {
                g.cpu_percent += cpu / divisor;
                g.mem_bytes = g.mem_bytes.saturating_add(mem);
            }
            None => groups.push(TopProcess { name: owner, cpu_percent: cpu / divisor, mem_bytes: mem }),
        }
    }
    groups.sort_by(|a, b| b.cpu_percent.total_cmp(&a.cpu_percent).then(b.mem_bytes.cmp(&a.mem_bytes)));
    groups.truncate(8);
    for g in &mut groups {
        g.cpu_percent = py::round_to(g.cpu_percent, 1);
    }
    Ok(groups)
}

static CONTAINER_ID: LazyLock<Option<regex::Regex>> = LazyLock::new(|| regex::Regex::new(r"[0-9a-f]{64}").ok());

/// Python `line.split(None, maxsplit)`.
fn split_max(line: &str, maxsplit: usize) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = line.trim_start_matches(py::is_space);
    while !rest.is_empty() {
        if out.len() == maxsplit {
            out.push(rest.trim_end_matches(py::is_space));
            break;
        }
        match rest.find(py::is_space) {
            Some(i) => {
                out.push(&rest[..i]);
                rest = rest[i..].trim_start_matches(py::is_space);
            }
            None => {
                out.push(rest);
                break;
            }
        }
    }
    out
}

static UPGRADABLE: LazyLock<Option<regex::Regex>> =
    LazyLock::new(|| regex::Regex::new(r"(?m)^([^/\s]+)/(\S+) (\S+) \S+ \[upgradable from: (\S+)\]").ok());

/// Python `host().updates()`: `(pending, security)` from `apt-check`, else from `apt list --upgradable` without the
/// held packages (a private copy of maint's `apt_pending`: ops does not depend on maint).
pub async fn updates(state: &AppState) -> ApiResult<(i64, i64)> {
    let apt_check = &state.config.paths.apt_check;
    if apt_check.exists() {
        let cmd = Cmd::new([apt_check.to_string_lossy().into_owned()], Duration::from_secs(60));
        let out = state.runner.run(cmd).await.map_err(|e| ApiError::internal(format!("apt-check: {e}")))?;
        let text = py::strip(&out.stderr);
        let (total, security) = text.split_once(';').unwrap_or((text, ""));
        let parse = |s: &str| if s.is_empty() { Ok(0) } else { helm_core::py::int(s) };
        return Ok(match (parse(total), parse(security)) {
            (Ok(t), Ok(s)) => (t, s),
            _ => (0, 0), // "E: ..." when the package cache is broken
        });
    }
    let cmd = Cmd::new(["apt", "list", "--upgradable"], Duration::from_secs(60)).env("LC_ALL", "C");
    let listing = state.runner.run(cmd).await.map_err(|e| ApiError::internal(format!("apt: {e}")))?.stdout;
    let held_text = state.runner.run_text(&["apt-mark", "showhold"], 20).await;
    let held: Vec<&str> = py::splitlines(&held_text).into_iter().map(py::strip).filter(|l| !l.is_empty()).collect();
    let (mut pending, mut security) = (0i64, 0i64);
    for c in UPGRADABLE.iter().flat_map(|re| re.captures_iter(&listing)).take(300) {
        let name = c.get(1).map_or("", |m| m.as_str());
        let origins = c.get(2).map_or("", |m| m.as_str());
        if held.contains(&name) {
            continue;
        }
        pending += 1;
        if origins.contains("-security") {
            security += 1;
        }
    }
    Ok((pending, security))
}

static SSH_FAILURE: LazyLock<Option<regex::Regex>> =
    LazyLock::new(|| regex::Regex::new(r"Invalid user|Failed password|authentication failure").ok());

/// Failed SSH logins over 24 h (journalctl).
pub async fn failed_ssh(state: &AppState) -> ApiResult<i64> {
    let out = state.runner.run_text(&["journalctl", "-u", "ssh", "--since", "-24h", "--no-pager", "-q"], 60).await;
    Ok(py::splitlines(&out).iter().filter(|l| SSH_FAILURE.as_ref().is_some_and(|re| re.is_match(l))).count() as i64)
}

/// `docker system df` sizes by type, in Docker's order.
pub async fn docker_disk(state: &AppState) -> ApiResult<Map<String, Value>> {
    let mut out = Map::new();
    for line in py::splitlines(&state.runner.run_text(&["docker", "system", "df", "--format", "{{json .}}"], 120).await) {
        let row = py::json_loads(line)?;
        let kind = row.get("Type").ok_or_else(|| ApiError::internal("docker system df: no Type"))?;
        let kind = py::py_str(kind);
        let size = row.get("Size").and_then(Value::as_str).unwrap_or("");
        let key = match kind.as_str() {
            "Images" => "imagesBytes".to_owned(),
            "Containers" => "containersBytes".to_owned(),
            "Local Volumes" => "volumesBytes".to_owned(),
            "Build Cache" => "buildCacheBytes".to_owned(),
            other => other.to_owned(),
        };
        out.insert(key, json!(helm_core::util::size_bytes(size)));
    }
    Ok(out)
}

/// Python `host()` (`GET /host`, cached 30 s under `host` by the caller).
pub async fn host(state: AppState) -> ApiResult<Host> {
    let load_text = read_small(&state.config.proc_file("loadavg"))?;
    let load = load_text.split_whitespace().take(3).map(|x| py::float(x).map_err(ApiError::BadRequest)).collect::<ApiResult<Vec<f64>>>()?;
    let st = state.clone();
    let cpus = cpu_count(&state);
    let top = state.cached("top", 20.0, move || async move { top_consumers(&st, cpus).await }).await?;
    let st = state.clone();
    let (pending, security) = state.cached("updates", 3600.0, move || async move { updates(&st).await }).await?;
    let st = state.clone();
    let failed = state.cached("ssh24", 300.0, move || async move { failed_ssh(&st).await }).await?;
    let st = state.clone();
    let docker = state.cached("dockerdf", 600.0, move || async move { docker_disk(&st).await }).await?;
    let (rx, tx) = {
        let ops = state.module::<OpsState>();
        let s = py::lock(&ops.samples);
        (s.net_rx, s.net_tx)
    };
    Ok(Host {
        load,
        net_rx_bytes_per_sec: rx.trunc() as i64,
        net_tx_bytes_per_sec: tx.trunc() as i64,
        top_processes: top,
        pending_updates: pending,
        security_updates: security,
        reboot_required: state.config.paths.reboot_required.exists(),
        failed_ssh_logins_24h: failed,
        docker_disk: docker,
    })
}

/// Loads the saved histories (Python `serve()`: `mem_history.extend(load_json("mem.json", []))`, same for disk).
pub fn load_histories(state: &AppState) {
    let dir = &state.config.paths.state;
    let mems: Vec<Value> = helm_core::jsonfile::load_json(dir, "mem.json", Vec::new());
    let disks: Vec<Value> = helm_core::jsonfile::load_json(dir, "disk.json", Vec::new());
    let ops = state.module::<OpsState>();
    let mut s = py::lock(&ops.samples);
    for p in mems.into_iter().filter_map(|v| serde_json::from_value::<MemPoint>(v).ok()) {
        s.push_mem(p);
    }
    for p in disks.into_iter().filter_map(|v| serde_json::from_value::<DiskPoint>(v).ok()) {
        s.push_disk(p);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_like_python() {
        assert_eq!(split_max("  1 root  20 x", 11), ["1", "root", "20", "x"]);
        assert_eq!(split_max("a b c d", 2), ["a", "b", "c d"]);
        assert_eq!(split_max("a b   c d  ", 2), ["a", "b", "c d"]);
        assert!(split_max("   ", 2).is_empty());
    }

    #[test]
    fn cpu_lists() {
        assert_eq!(count_cpu_list("0-3"), Some(4));
        assert_eq!(count_cpu_list("0-3,5,7-8"), Some(7));
        assert_eq!(count_cpu_list("x"), None);
    }

    #[test]
    fn proc_parsers() {
        assert_eq!(meminfo("MemTotal: 2048 kB\nMemFree: 1 kB\nMemAvailable: 1024 kB\n").unwrap(), (2048 * 1024, 1024 * 1024));
        assert!(meminfo("MemTotal: 2048 kB\n").is_err());
        assert!(meminfo("garbage\n").is_err());
        assert_eq!(cpu_times("cpu 100 0 100 700 100 0 0 0 0 0\ncpu0 1\n").unwrap(), (1000, 800));
        assert!(cpu_times("cpu 1 2\n").is_err());
    }
}
