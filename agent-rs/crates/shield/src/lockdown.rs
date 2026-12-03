//! Lockdown ("panic" mode): only trusted addresses reach the server until a deadline (Python `panic_state`,
//! `panic_expiry`, `panic_apply`, `panic_rules`, `panic_watcher`). `STATE/panic.json` holds
//! `{"until": <unix>, "extra": <requester ip or null>}` or `{}`.

use crate::nft::{INTERVAL, NDP, nft_drop_table, nft_load, nft_set, nft_table_live};
use crate::region::trusted;
use crate::util::utc_stamp;
use crate::{ShieldState, dto};
use helm_core::jsonfile::{load_json, save_json};
use helm_core::net::ip_or_none;
use helm_core::prelude::*;
use helm_core::runner::RunnerExt;

/// Python `PANIC_EXPIRY_UNIT`.
pub const PANIC_EXPIRY_UNIT: &str = "helm-panic-expire";

fn saved(s: &AppState) -> Value {
    load_json(&s.config.paths.state, "panic.json", json!({}))
}

/// `panic.json` `until` as a number (0 when missing or not a number).
pub fn saved_until(s: &AppState) -> f64 {
    saved(s).get("until").and_then(Value::as_f64).unwrap_or(0.0)
}

/// Python `panic_state()`.
pub async fn panic_state(s: &AppState) -> dto::PanicState {
    let until = saved_until(s);
    let wanted = until > s.now();
    let enforced = wanted && nft_table_live(s, "helm-panic").await;
    dto::PanicState { active: wanted, enforced, until: wanted.then_some(until as i64) }
}

/// Python `panic_expiry(until)`: a dead-man switch outside this process (a systemd timer deletes the `helm-panic`
/// table at `until`), so the lockdown ends on time even if the agent dies or hangs. `None` only clears it.
pub async fn panic_expiry(s: &AppState, until: Option<i64>) {
    let timer = format!("{PANIC_EXPIRY_UNIT}.timer");
    let service = format!("{PANIC_EXPIRY_UNIT}.service");
    s.runner.run_text(&["systemctl", "stop", &timer, &service], 20).await;
    s.runner.run_text(&["systemctl", "reset-failed", &timer, &service], 20).await;
    let Some(until) = until.filter(|u| *u != 0) else { return };
    if !(s.config.paths.systemd_runtime.is_dir() && s.runner.which("systemd-run").is_some()) {
        return;
    }
    let nft = s.runner.which("nft").map_or_else(|| "/usr/sbin/nft".to_owned(), |p| p.to_string_lossy().into_owned());
    let unit = format!("--unit={PANIC_EXPIRY_UNIT}");
    let calendar = format!("--on-calendar={} UTC", utc_stamp(until));
    s.runner
        .run_text(
            &[
                "systemd-run",
                &unit,
                "--collect",
                "--timer-property=AccuracySec=1s",
                &calendar,
                &nft,
                "delete",
                "table",
                "inet",
                "helm-panic",
            ],
            20,
        )
        .await;
}

/// Python `panic_rules(extra_ip)`: trusted addresses (home countries and Cloudflare included) and neighbour discovery
/// pass, everything else is dropped in input and forward.
pub async fn panic_rules(s: &AppState, extra: Option<&str>) -> ApiResult<String> {
    let keep: Vec<String> = extra.into_iter().map(str::to_owned).collect();
    let (allow4, allow6) = trusted(s, &keep, true, true).await?;
    let mut rules = vec![
        "table inet helm-panic".to_owned(),
        "delete table inet helm-panic".to_owned(),
        "table inet helm-panic {".to_owned(),
        nft_set("allow4", 4, &allow4, INTERVAL),
        nft_set("allow6", 6, &allow6, INTERVAL),
    ];
    for hook in ["input", "forward"] {
        rules.push(format!(
            " chain {hook} {{ type filter hook {hook} priority filter - 4; policy accept; ct state established,related accept; \
             iif lo accept; {NDP}; ip saddr @allow4 accept; ip6 saddr @allow6 accept; drop; }}"
        ));
    }
    rules.push("}".to_owned());
    Ok(rules.join("\n"))
}

/// Python `panic_apply(until, extra_ip)` (takes the firewall lock).
pub async fn panic_apply(s: &AppState, until: f64, extra_ip: Option<&str>) -> ApiResult<()> {
    let shield = s.module::<ShieldState>();
    let _guard = shield.firewall.lock().await;
    panic_apply_locked(s, until, extra_ip).await
}

/// [`panic_apply`] for a caller that holds the firewall lock. A past `until` ends the lockdown. The phone that
/// turned it on stays allowed for the whole lockdown, also after an agent restart (`extra` in `panic.json`).
pub async fn panic_apply_locked(s: &AppState, until: f64, extra_ip: Option<&str>) -> ApiResult<()> {
    if until <= s.now() {
        nft_drop_table(s, "helm-panic").await;
        save_json(&s.config.paths.state, "panic.json", &json!({}))?;
        panic_expiry(s, None).await;
        return Ok(());
    }
    let extra = extra_ip.and_then(ip_or_none).or_else(|| saved(s).get("extra").and_then(Value::as_str).and_then(ip_or_none));
    nft_load(s, &panic_rules(s, extra.as_deref()).await?, "lockdown").await?;
    let until = until as i64;
    save_json(&s.config.paths.state, "panic.json", &json!({"until": until, "extra": extra}))?;
    panic_expiry(s, Some(until)).await;
    Ok(())
}

/// One round of Python `panic_watcher()`: ends an expired lockdown (`system`/`panic_off` event) or reloads a wanted
/// lockdown whose table vanished (agent restart, reboot, `nft flush ruleset`).
pub async fn panic_round(s: &AppState) -> ApiResult<()> {
    let until = saved_until(s);
    if until != 0.0 && until <= s.now() {
        panic_apply(s, 0.0, None).await?;
        let mut event = fr("Verrouillage terminé", "Tous les pays peuvent de nouveau joindre le serveur.");
        event.insert("kind".into(), json!("panic_off"));
        event.insert("title".into(), json!("Lockdown ended"));
        event.insert("message".into(), json!("All countries can reach the server again."));
        s.publish("system", event, false);
    } else if until != 0.0 && !nft_table_live(s, "helm-panic").await {
        panic_apply(s, until, None).await?;
    }
    Ok(())
}

/// Python `panic_watcher()`: a round every 15 s; an error ends the loop (the supervisor restarts it after 30 s).
pub async fn panic_watcher(s: AppState) -> ApiResult<()> {
    loop {
        panic_round(&s).await?;
        tokio::select! {
            () = tokio::time::sleep(std::time::Duration::from_secs(15)) => {}
            () = s.shutdown.cancelled() => return Ok(()),
        }
    }
}
