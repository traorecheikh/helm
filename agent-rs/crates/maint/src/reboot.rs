//! Reboots: the transient systemd timer `helm-quiet-reboot`, the owner's schedule and cancel, the daemon's planner,
//! the `reboot-if-safe` process the timer starts, and the follow-up after boot (Python `stop_timer`, `timer_active`,
//! `timer_time`, `schedule_timer`, `reboot_schedule`, `reboot_cancel`, `set_auto_reboot`, `reboot_plan_pass`,
//! `reboot_status`, `apt_locked`, `deploy_running`, `reboot_busy`, `reboot_if_safe`, `reboot_decide`,
//! `reboot_followup`).

use crate::apt::unit_active;
use crate::quiet::{next_slot, quiet_profile, slot_of};
use crate::store::{self, Plan, Rb, rb_load, rb_save};
use crate::util::{gm, int, num, outbox, truthy_field};
use bytes::Bytes;
use helm_core::prelude::*;
use helm_core::runner::{Cmd, RunnerExt};
use http::Method;
use regex::Regex;
use std::sync::LazyLock;
use std::time::Duration;

/// Python `REBOOT_UNIT`.
pub(crate) const REBOOT_UNIT: &str = "helm-quiet-reboot";
/// Python `REBOOT_TIMER`.
pub(crate) const REBOOT_TIMER: &str = "helm-quiet-reboot.timer";
/// Python `REBOOT_SERVICE`.
pub(crate) const REBOOT_SERVICE: &str = "helm-quiet-reboot.service";

/// Python `SKIP_REASONS`.
pub(crate) const SKIP_REASONS: [(&str, &str, &str); 7] = [
    ("not_required", "The update no longer needs a restart", "La mise à jour ne demande plus de redémarrage"),
    ("already_rebooted", "Already restarted for these updates", "Déjà redémarré pour ces mises à jour"),
    (
        "recent_reboot",
        "An automatic restart already happened in the last 7 days",
        "Un redémarrage automatique a déjà eu lieu ces 7 derniers jours",
    ),
    ("reboot_cap", "3 automatic restarts in 90 days, restart manually", "3 redémarrages automatiques en 90 jours, redémarrez manuellement"),
    (
        "traffic_spike",
        "Visitors are on the site right now, retrying tomorrow",
        "Des visiteurs sont sur le site en ce moment, nouvel essai demain",
    ),
    ("apt_busy", "Another update is running, retrying tomorrow", "Une autre mise à jour est en cours, nouvel essai demain"),
    (
        "deploy_busy",
        "A deployment or update was still running, retrying tomorrow",
        "Un déploiement ou une mise à jour était encore en cours, nouvel essai demain",
    ),
];

static NEXT_ELAPSE: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"@?(\d{9,})").ok());

/// Python `stop_timer()`: a transient unit that exited non-zero stays loaded as "failed" and blocks the next
/// `systemd-run` with the same name, so every stop also clears that state.
pub(crate) async fn stop_timer(state: &AppState) {
    state.runner.run_text(&["systemctl", "stop", REBOOT_TIMER, REBOOT_SERVICE], 20).await;
    state.runner.run_text(&["systemctl", "reset-failed", REBOOT_TIMER, REBOOT_SERVICE], 20).await;
}

/// Python `timer_active()`.
pub(crate) async fn timer_active(state: &AppState) -> bool {
    unit_active(state, REBOOT_TIMER).await
}

/// Python `timer_time()`: when the timer fires next (unix seconds).
pub(crate) async fn timer_time(state: &AppState) -> Option<i64> {
    let out = state
        .runner
        .run_text(&["systemctl", "show", REBOOT_TIMER, "-p", "NextElapseUSecRealtime", "--value", "--timestamp=unix"], 20)
        .await;
    NEXT_ELAPSE.as_ref()?.captures(&out)?.get(1)?.as_str().parse().ok()
}

fn plan_value(at: i64, kind: &str, final_: bool) -> Value {
    Plan { at, kind: kind.to_owned(), final_ }.to_value()
}

/// Python `schedule_timer(at, kind, final, announce)`: arms the transient timer that runs `reboot-if-safe`.
pub(crate) async fn schedule_timer(state: &AppState, at: i64, kind: &str, final_: bool, announce: bool) -> ApiResult<()> {
    stop_timer(state).await;
    rb_save(state, vec![("plan", plan_value(at, kind, final_))]).await?;
    let stamp = gm(at as f64, "%Y-%m-%d %H:%M:%S");
    let argv = vec![
        "systemd-run".to_owned(),
        format!("--unit={REBOOT_UNIT}"),
        "--collect".to_owned(),
        "--timer-property=AccuracySec=1s".to_owned(),
        format!("--on-calendar={stamp} UTC"),
        state.config.agent_bin.clone(),
        "reboot-if-safe".to_owned(),
    ];
    let error = match state.runner.run(Cmd::new(argv, Duration::from_secs(20))).await {
        Ok(out) if out.success() => None,
        Ok(out) => Some(crate::util::cut(out.stderr.trim(), 200)),
        Err(e) => Some(crate::util::cut(&e.to_string(), 200)),
    };
    if let Some(error) = error {
        rb_save(state, vec![("plan", Value::Null)]).await?;
        return Err(ApiError::bad(format!("The reboot could not be scheduled: {error}")));
    }
    if !announce {
        return Ok(());
    }
    let when = format!("{} UTC", stamp.chars().take(16).collect::<String>());
    let data = if kind == "auto" {
        ev(
            "reboot_scheduled",
            "Reboot scheduled",
            &format!("Automatic restart on {when} to finish the updates"),
            "Redémarrage programmé",
            &format!("Redémarrage automatique le {when} pour terminer les mises à jour"),
            json!({"at": at, "plan": kind}),
        )
    } else {
        ev(
            "reboot_scheduled",
            "Reboot scheduled",
            &format!("The server restarts on {when}"),
            "Redémarrage programmé",
            &format!("Le serveur redémarre le {when}"),
            json!({"at": at, "plan": kind}),
        )
    };
    state.publish("system", data, false);
    Ok(())
}

/// Python `reboot_schedule(at)`: `"quiet"`, `"now"` or unix seconds; returns the planned time.
pub(crate) async fn reboot_schedule(state: &AppState, at: Option<&Value>) -> ApiResult<i64> {
    let now = state.now();
    let at = match at {
        Some(Value::String(s)) if s == "quiet" => Some(next_slot(quiet_profile(state).await?.slot, now + 1800.0)),
        Some(Value::String(s)) if s == "now" => Some(now.ceil() as i64 + 60),
        Some(Value::Number(n)) => n.as_i64(),
        _ => None,
    };
    let waiting = store::reboot_required(state);
    let span = if waiting { 48.0 * 3600.0 } else { 30.0 * 86400.0 };
    let Some(at) = at.filter(|at| now + 60.0 <= *at as f64 && *at as f64 <= now + span) else {
        return Err(ApiError::bad(if waiting {
            "Choose a reboot time between 1 minute and 48 hours from now"
        } else {
            "Choose a reboot time between 1 minute and 30 days from now"
        }));
    };
    schedule_timer(state, at, "manual", false, true).await?;
    rb_save(state, vec![("hold_until", json!(0))]).await?;
    Ok(at)
}

/// Python `reboot_cancel(confirm)`.
pub(crate) async fn reboot_cancel(state: &AppState, confirm: Option<&Value>) -> ApiResult<()> {
    let (rb, now) = (rb_load(state), state.now());
    if !truthy_field(&rb, "plan") {
        return Err(ApiError::bad("No reboot is scheduled"));
    }
    let waiting = store::reboot_required(state);
    let plan_final = store::plan(&rb).is_some_and(|p| p.final_);
    let overdue = waiting && (plan_final || store::reboot_final(&rb, now));
    if overdue && confirm.and_then(Value::as_str) != Some("postpone") {
        return Err(ApiError::bad("This reboot is overdue. Send confirm postpone to cancel it"));
    }
    // Python compared `rb.get("overdue_cancel_hash") == rb.get("required_hash")`, which also refused the first
    // postpone when neither was set: here only a postpone that was recorded counts.
    let required = rb.get("required_hash").cloned().unwrap_or(Value::Null);
    if overdue && rb.get("overdue_cancel_hash").is_some_and(|h| *h == required) {
        return Err(ApiError::bad("This overdue reboot was already postponed once"));
    }
    stop_timer(state).await;
    let hours = if overdue { 48.0 } else { 24.0 };
    let mut changes: Vec<(&'static str, Value)> = vec![("plan", Value::Null), ("hold_until", json!(now + hours * 3600.0))];
    if overdue {
        changes.push(("overdue_cancel_hash", required));
    } else if waiting {
        changes.push(("postponements", json!(int(rb.get("postponements")).unwrap_or(0) + 1)));
    }
    rb_save(state, changes).await?;
    state.publish(
        "system",
        ev(
            "reboot_cancelled",
            "Reboot cancelled",
            "The scheduled restart was removed",
            "Redémarrage annulé",
            "Le redémarrage programmé a été supprimé",
            json!({}),
        ),
        false,
    );
    Ok(())
}

/// Python `set_auto_reboot(enabled)`.
pub(crate) async fn set_auto_reboot(state: &AppState, enabled: bool) -> ApiResult<()> {
    let mut changes: Vec<(&'static str, Value)> = vec![("autoReboot", json!(enabled))];
    if enabled {
        changes.push(("rebooted_for_hash", Value::Null));
    } else if store::plan(&rb_load(state)).is_some_and(|p| p.kind == "auto") {
        stop_timer(state).await;
        changes.push(("plan", Value::Null));
    }
    rb_save(state, changes).await?;
    Ok(())
}

/// Python `reboot_plan_pass()` (every 300 s): adopts an orphan timer, re-arms a lost one, tracks the reboot
/// requirement (hash, since, security batch) and plans the automatic reboot in the quiet slot.
pub(crate) async fn reboot_plan_pass(state: &AppState) -> ApiResult<()> {
    let (mut rb, now) = (rb_load(state), state.now());
    if truthy_field(&rb, "followup") {
        return Ok(());
    }
    let mut raw_plan = rb.get("plan").cloned().filter(helm_core::py::truthy);
    let mut plan = store::plan(&rb).filter(|_| raw_plan.is_some());
    let active = timer_active(state).await;
    if raw_plan.is_none()
        && active
        && let Some(at) = timer_time(state).await.filter(|at| *at != 0)
    {
        rb_save(state, vec![("plan", plan_value(at, "manual", false))]).await?;
        return Ok(());
    }
    if raw_plan.is_some() && !active && !unit_active(state, REBOOT_SERVICE).await {
        if let Some(p) = plan.as_ref().filter(|p| p.at as f64 > now) {
            // Transient timers vanish on any reboot, and reboot-if-safe moves a busy manual reboot to a later
            // time: in both cases the plan is still wanted, so arm it again.
            return schedule_timer(state, p.at, &p.kind, p.final_, false).await;
        }
        raw_plan = None;
        plan = None;
        rb = rb_save(state, vec![("plan", Value::Null)]).await?;
    }
    if !store::reboot_required(state) {
        if plan.as_ref().is_some_and(|p| p.kind == "auto") {
            stop_timer(state).await;
            raw_plan = None;
        }
        rb_save(
            state,
            vec![
                ("plan", raw_plan.unwrap_or(Value::Null)),
                ("required_hash", Value::Null),
                ("required_since", Value::Null),
                ("postponements", json!(0)),
                ("skips", json!([])),
                ("security", json!(false)),
                ("rebooted_for_hash", Value::Null),
            ],
        )
        .await?;
        return Ok(());
    }
    let h = store::required_hash(state);
    if rb.get("required_hash").and_then(Value::as_str) != Some(h.as_str()) {
        let security = num(rb.get("security_batch_at")).unwrap_or(0.0) > now - 3.0 * 86400.0;
        rb = rb_save(
            state,
            vec![
                ("required_hash", json!(h)),
                ("required_since", json!(now.floor() as i64)),
                ("postponements", json!(0)),
                ("skips", json!([])),
                ("hold_until", json!(0)),
                ("security", json!(security)),
            ],
        )
        .await?;
    }
    if !truthy_field(&rb, "security") && crate::apt::pending_cached(state).await?.0.iter().any(|p| p.group == "security") {
        rb = rb_save(state, vec![("security", json!(true))]).await?;
    }
    let final_ = store::reboot_final(&rb, now);
    if raw_plan.is_some() {
        if let Some(p) = plan {
            let when = gm(p.at as f64, "%H:%M");
            let at = p.at as f64;
            if now < at && at <= now + 1800.0 {
                state
                    .notice_once(
                        &format!("reboot_soon:{}", p.at),
                        86400,
                        "system",
                        ev(
                            "reboot_soon",
                            "Server restarts soon",
                            &format!("The restart is planned at {when} UTC"),
                            "Redémarrage imminent",
                            &format!("Le redémarrage est prévu à {when} UTC"),
                            json!({"at": p.at}),
                        ),
                    )
                    .await?;
            }
            if now < at && at <= now + 7200.0 && (p.final_ || final_) {
                state
                    .notice_once(
                        &format!("reboot_final:{}", p.at),
                        86400,
                        "system",
                        ev(
                            "reboot_final",
                            "Reboot overdue",
                            &format!("Reboot overdue, it will happen at {when}, cannot be postponed automatically"),
                            "Redémarrage en retard",
                            &format!("Redémarrage en retard, il aura lieu à {when}, il ne peut plus être reporté automatiquement"),
                            json!({"at": p.at}),
                        ),
                    )
                    .await?;
            }
        }
        return Ok(());
    }
    let recent: Vec<f64> = store::history(&rb).into_iter().filter(|t| *t > now - 90.0 * 86400.0).collect();
    let hold_until = num(rb.get("hold_until")).unwrap_or(0.0);
    if !truthy_field(&rb, "autoReboot")
        || rb.get("rebooted_for_hash").and_then(Value::as_str) == Some(h.as_str())
        || now < hold_until
        || recent.len() >= 3
    {
        return Ok(());
    }
    let last = recent.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    let spacing = if !recent.is_empty() && last > now - 7.0 * 86400.0 { last + 7.0 * 86400.0 } else { 0.0 };
    let earliest = (now + 7200.0).max(spacing);
    let slot = quiet_profile(state).await?.slot;
    schedule_timer(state, next_slot(slot, earliest), "auto", final_, true).await
}

/// Python `reboot_status()`: the reboot half of `GET /updates`, keys in Python order.
pub(crate) async fn reboot_status(state: &AppState) -> ApiResult<Map<String, Value>> {
    let (rb, now) = (rb_load(state), state.now());
    let q = quiet_profile(state).await?;
    let plan = store::plan(&rb).filter(|_| truthy_field(&rb, "plan"));
    // Once the timer fired, reboot-if-safe may wait up to 2 h for a deploy or apt: the plan is still on.
    let in_progress = plan.is_some() && unit_active(state, REBOOT_SERVICE).await;
    let mut upcoming = None;
    if let Some(p) = &plan
        && (in_progress || (p.at as f64 > now && timer_active(state).await))
    {
        upcoming = Some(p.clone());
    }
    let required = store::reboot_required(state);
    let since = if required { rb.get("required_since").cloned().unwrap_or(Value::Null) } else { Value::Null };
    let has_since = helm_core::py::truthy(&since);
    let mut out = Map::new();
    out.insert("autoReboot".into(), rb.get("autoReboot").cloned().unwrap_or(json!(false)));
    let at = upcoming.as_ref().map_or(Value::Null, |p| json!(p.at));
    out.insert("nextReboot".into(), at.clone());
    out.insert("scheduledReboot".into(), at);
    out.insert("rebootPlan".into(), upcoming.as_ref().map_or(Value::Null, |p| json!(p.kind)));
    out.insert("rebootInProgress".into(), json!(in_progress));
    out.insert("lastReboot".into(), rb.get("last").cloned().unwrap_or(Value::Null));
    out.insert("skippedReasons".into(), rb.get("skips").cloned().unwrap_or(json!([])));
    out.insert("quietSlot".into(), json!(q.quiet_slot));
    out.insert("quietHour".into(), json!(q.slot / 2));
    out.insert("learning".into(), json!(q.learning));
    out.insert("learningDays".into(), json!(q.learning_days));
    out.insert("trafficByHour".into(), json!(q.traffic_by_hour));
    out.insert("allByHour".into(), json!(q.all_by_hour));
    out.insert("rebootRequired".into(), json!(required));
    out.insert("requiredSince".into(), since);
    out.insert("postponements".into(), if has_since { rb.get("postponements").cloned().unwrap_or(json!(0)) } else { json!(0) });
    out.insert("deadline".into(), if has_since { store::deadline(&rb).map_or(Value::Null, |d| json!(d)) } else { Value::Null });
    out.insert("final".into(), json!(has_since && store::reboot_final(&rb, now)));
    Ok(out)
}

/// Python `apt_locked()`: dpkg's frontend lock is held (any open error counts as held). dpkg and apt take a
/// classic `fcntl` write lock on `lock-frontend`; the probe uses an open-file-description lock, which conflicts with
/// those and also with another description opened in this same process (Python's `lockf` could not see a lock held by
/// its own process).
pub(crate) fn apt_locked(state: &AppState) -> bool {
    use nix::fcntl::{FcntlArg, fcntl};
    use nix::libc;
    let Ok(file) = std::fs::OpenOptions::new().append(true).create(true).open(&state.config.paths.apt_lock) else { return true };
    let mut lock =
        libc::flock { l_type: libc::F_WRLCK as libc::c_short, l_whence: libc::SEEK_SET as libc::c_short, l_start: 0, l_len: 0, l_pid: 0 };
    if fcntl(&file, FcntlArg::F_OFD_SETLK(&lock)).is_err() {
        return true;
    }
    lock.l_type = libc::F_UNLCK as libc::c_short;
    let _ = fcntl(&file, FcntlArg::F_OFD_SETLK(&lock));
    false
}

/// Python `deploy_running()`: a Dokploy deployment is running (started less than 2 h ago, or with no readable
/// start). An answer 200 that is not JSON fails like Python's `json.loads`.
pub(crate) async fn deploy_running(state: &AppState) -> ApiResult<bool> {
    let answer = crate::seams::dokploy(state, Method::GET, "deployment.allCentralized", "", Bytes::new()).await;
    if answer.status != http::StatusCode::OK {
        return Ok(false);
    }
    let rows: Value = serde_json::from_slice(&answer.body).map_err(|e| ApiError::bad(helm_core::extract::json_error_message(&e)))?;
    let Value::Array(rows) = rows else { return Ok(false) };
    let now = state.now();
    Ok(rows.iter().filter_map(Value::as_object).filter(|d| d.get("status").and_then(Value::as_str) == Some("running")).any(|d| {
        let started = d.get("createdAt").map(crate::util::py_str).and_then(|t| helm_core::util::iso_time(&t));
        !started.is_some_and(|t| now - t.timestamp() as f64 > 7200.0)
    }))
}

/// Python `reboot_busy(include_apt)`: a deployment, our own update (flag younger than 3 h) or, with `include_apt`,
/// any dpkg run.
pub(crate) async fn reboot_busy(state: &AppState, include_apt: bool) -> ApiResult<bool> {
    if deploy_running(state).await? {
        return Ok(true);
    }
    let flag = state.config.paths.updates_flag();
    if let Ok(meta) = std::fs::metadata(&flag) {
        let modified = meta.modified().ok().and_then(|m| m.duration_since(std::time::UNIX_EPOCH).ok()).map_or(0.0, |d| d.as_secs_f64());
        if state.now() - modified <= 3.0 * 3600.0 {
            return Ok(true);
        }
    }
    Ok(include_apt && apt_locked(state))
}

fn skip_text(reason: &str) -> (&'static str, &'static str) {
    SKIP_REASONS.iter().find(|(k, _, _)| *k == reason).map_or(("", ""), |(_, en, fr_text)| (*en, *fr_text))
}

fn last_value(at: i64, for_hash: Option<&str>, result: &str) -> Value {
    json!({"at": at, "forHash": for_hash, "result": result})
}

fn with_skip(rb: &Rb, at: i64, reason: &str) -> Value {
    let mut skips = store::skips(rb);
    skips.push(json!({"at": at, "reason": reason}));
    let start = skips.len().saturating_sub(10);
    Value::Array(skips.split_off(start))
}

/// Why the reboot must not happen now (Python's inner `verdict()`), and whether a skip counts as a postponement.
async fn verdict(state: &AppState, rb: &Rb, plan: &Map<String, Value>, recent: &[f64], h: &str) -> ApiResult<(Option<&'static str>, bool)> {
    let now = state.now();
    let manual = plan.get("kind").and_then(Value::as_str) == Some("manual");
    let final_ = truthy_field(plan, "final") || store::reboot_final(rb, now);
    if !manual {
        if !store::reboot_required(state) {
            return Ok((Some("not_required"), false));
        }
        if rb.get("rebooted_for_hash").and_then(Value::as_str) == Some(h) {
            return Ok((Some("already_rebooted"), false));
        }
        if recent.iter().any(|t| *t > now - 7.0 * 86400.0) {
            return Ok((Some("recent_reboot"), false));
        }
        if recent.len() >= 3 {
            return Ok((Some("reboot_cap"), false));
        }
    }
    let limit = num(plan.get("at")).unwrap_or(now) + 7200.0;
    let busy = loop {
        let busy = reboot_busy(state, final_ || manual).await?;
        if !(busy && state.now() < limit) {
            break busy;
        }
        crate::seams::sleep(state, 120.0).await;
    };
    if busy {
        return Ok((Some("deploy_busy"), !final_));
    }
    if !final_ && !manual {
        if apt_locked(state) {
            return Ok((Some("apt_busy"), true));
        }
        let visitors = crate::seams::real_recent(state).await?;
        let average = quiet_profile(state).await?.average.get(slot_of(state.now())).copied().unwrap_or(0.0);
        if visitors as f64 > average.max(10.0) {
            return Ok((Some("traffic_spike"), true));
        }
    }
    Ok((None, false))
}

/// Python `reboot_decide()`.
async fn reboot_decide(state: &AppState) -> ApiResult<()> {
    let (rb, now) = (rb_load(state), state.now());
    let plan = rb.get("plan").and_then(Value::as_object).cloned().unwrap_or_default();
    let manual = plan.get("kind").and_then(Value::as_str) == Some("manual");
    let (present, h) = (store::reboot_required(state), store::required_hash(state));
    let recent_raw: Vec<Value> = rb
        .get("history")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter(|v| num(Some(v)).is_some_and(|t| t > now - 90.0 * 86400.0)).cloned().collect())
        .unwrap_or_default();
    let recent: Vec<f64> = recent_raw.iter().filter_map(|v| num(Some(v))).collect();
    let (reason, postpone) = verdict(state, &rb, &plan, &recent, &h).await?;
    let stamp = state.unix();
    let for_hash = present.then_some(h.as_str());
    if let Some(reason) = reason {
        if manual {
            // The owner asked for this reboot: move it to the next quiet slot instead of dropping it. The daemon
            // arms the timer again once this process has exited (reboot_plan_pass).
            let at = next_slot(quiet_profile(state).await?.slot, stamp as f64 + 1800.0);
            let when = gm(at as f64, "%H:%M");
            rb_save(
                state,
                vec![
                    ("plan", plan_value(at, "manual", false)),
                    ("skips", with_skip(&rb, stamp, reason)),
                    ("last", last_value(stamp, for_hash, &format!("moved:{reason}"))),
                ],
            )
            .await?;
            outbox(
                state,
                &ev(
                    "reboot_skipped",
                    "Reboot moved",
                    &format!("A deployment or update was still running, the restart moves to {when} UTC"),
                    "Redémarrage déplacé",
                    &format!("Un déploiement ou une mise à jour était encore en cours, le redémarrage est déplacé à {when} UTC"),
                    json!({"reason": reason, "at": at}),
                ),
            )?;
            return Ok(());
        }
        let mut changes: Vec<(&'static str, Value)> = vec![
            ("plan", Value::Null),
            ("skips", with_skip(&rb, stamp, reason)),
            ("last", last_value(stamp, for_hash, &format!("skipped:{reason}"))),
        ];
        if postpone {
            changes.push(("postponements", json!(int(rb.get("postponements")).unwrap_or(0) + 1)));
        }
        rb_save(state, changes).await?;
        let (en, fr_text) = skip_text(reason);
        outbox(state, &ev("reboot_skipped", "Reboot postponed", en, "Redémarrage reporté", fr_text, json!({"reason": reason})))?;
        return Ok(());
    }
    let previous = rb.get("rebooted_for_hash").cloned().unwrap_or(Value::Null);
    let rebooted_for = match for_hash {
        Some(h) if !h.is_empty() => json!(h),
        _ => previous.clone(),
    };
    let mut history = recent_raw;
    if !manual {
        history.push(json!(stamp));
    }
    rb_save(
        state,
        vec![
            ("plan", Value::Null),
            ("rebooted_for_hash", rebooted_for),
            ("history", Value::Array(history)),
            ("followup", json!({"hash": for_hash, "at": stamp})),
            ("last", last_value(stamp, for_hash, "rebooting")),
        ],
    )
    .await?;
    let detail = match state.runner.run(Cmd::new(["systemctl", "reboot"], Duration::from_secs(60))).await {
        Ok(out) if out.success() => return Ok(()),
        Ok(out) => {
            let text = out.stderr.trim();
            if text.is_empty() { format!("exit code {}", out.code.unwrap_or(-1)) } else { text.to_owned() }
        }
        // Python let this raise and left `followup` set; roll back the same way as a refusal.
        Err(e) => e.to_string(),
    };
    let detail = crate::util::cut(&detail, 200);
    rb_save(
        state,
        vec![
            ("followup", Value::Null),
            ("rebooted_for_hash", previous),
            ("history", rb.get("history").cloned().unwrap_or(json!([]))),
            ("last", last_value(stamp, for_hash, "failed")),
        ],
    )
    .await?;
    outbox(
        state,
        &ev(
            "reboot_failed",
            "Reboot failed",
            &format!("systemctl reboot refused: {detail}"),
            "Le redémarrage a échoué",
            &format!("systemctl reboot a refusé : {detail}"),
            json!({}),
        ),
    )
}

/// Python `type(e).__name__` for the errors `reboot_decide` can end with.
fn error_name(e: &ApiError) -> &'static str {
    match e {
        ApiError::BadRequest(_) => "ValueError",
        ApiError::Internal(_) => "OSError",
        _ => "Error",
    }
}

/// Python `reboot_if_safe()`: runs as its own process from the transient timer. It must never exit non-zero and
/// must always leave a trace: a reboot, a new plan, or an outbox event that tells the owner why not.
pub(crate) async fn reboot_if_safe(state: &AppState) -> i32 {
    let s = state.clone();
    let detail = match tokio::spawn(async move { reboot_decide(&s).await }).await {
        Ok(Ok(())) => return 0,
        Ok(Err(e)) => format!("{}: {}", error_name(&e), e),
        Err(join) => {
            let message = join
                .try_into_panic()
                .ok()
                .and_then(|p| p.downcast_ref::<String>().cloned().or_else(|| p.downcast_ref::<&str>().map(|s| (*s).to_owned())))
                .unwrap_or_default();
            format!("RuntimeError: {message}")
        }
    };
    tracing::warn!("reboot-if-safe: {detail}");
    let detail = crate::util::cut(&detail, 200);
    let stamp = state.unix();
    if let Err(e) = rb_save(state, vec![("plan", Value::Null), ("last", last_value(stamp, None, "failed"))]).await {
        tracing::warn!("reboot-if-safe: {e}");
    }
    let event = ev(
        "reboot_failed",
        "Reboot failed",
        &format!("The restart could not run: {detail}"),
        "Le redémarrage a échoué",
        &format!("Le redémarrage n’a pas pu se lancer : {detail}"),
        json!({}),
    );
    if let Err(e) = outbox(state, &event) {
        tracing::warn!("reboot-if-safe: {e}");
    }
    0
}

/// Python `reboot_followup()` (at start): reports the reboot that just happened, once the uptime monitor has checked
/// the services after boot.
pub(crate) async fn reboot_followup(state: &AppState) -> ApiResult<()> {
    let rb = rb_load(state);
    let Some(follow) = rb.get("followup").filter(|f| helm_core::py::truthy(f)).cloned() else { return Ok(()) };
    let text = std::fs::read_to_string(&state.config.paths.uptime).map_err(ApiError::internal)?;
    let up: f64 = text.split_whitespace().next().and_then(|t| t.parse().ok()).ok_or_else(|| ApiError::internal("bad /proc/uptime"))?;
    if up > 900.0 {
        rb_save(state, vec![("followup", Value::Null)]).await?;
        return Ok(());
    }
    // Rows in `services` written before the reboot are stale, and containers need a few minutes to come up: only a
    // monitor pass that started 5 minutes after boot tells whether something is still down.
    let ready = state.now() - up + 300.0;
    let monitor = crate::seams::seams(state).monitor_pass;
    while monitor(state) < ready && state.now() < ready + 600.0 {
        crate::seams::sleep(state, 15.0).await;
    }
    let pass = monitor(state);
    let since = if pass >= ready { pass } else { ready };
    let (counts, first_down) = state
        .db
        .call(move |con| {
            let mut stmt = con.prepare("SELECT state, count(*) n FROM services WHERE checked_at >= ? GROUP BY state")?;
            let rows = stmt.query_map([since], |r| Ok((r.get::<_, Option<String>>(0)?.unwrap_or_default(), r.get::<_, i64>(1)?)))?;
            let counts: std::collections::HashMap<String, i64> = rows.collect::<rusqlite::Result<_>>()?;
            let first: Option<String> = con
                .query_row("SELECT name FROM services WHERE state='down' AND checked_at >= ? ORDER BY name LIMIT 1", [since], |r| r.get(0))
                .map(Some)
                .or_else(|e| if matches!(e, rusqlite::Error::QueryReturnedNoRows) { Ok(None) } else { Err(e) })?;
            Ok((counts, first.unwrap_or_else(|| "a service".to_owned())))
        })
        .await?;
    let stamp = state.unix();
    let hash = follow.get("hash").cloned().unwrap_or(Value::Null);
    let hash_str = hash.as_str().filter(|h| !h.is_empty());
    if let Some(h) = hash_str
        && store::reboot_required(state)
        && store::required_hash(state) == h
    {
        rb_save(
            state,
            vec![
                ("followup", Value::Null),
                ("autoReboot", json!(false)),
                ("last", json!({"at": stamp, "forHash": h, "result": "ineffective"})),
            ],
        )
        .await?;
        state.publish(
            "system",
            ev(
                "reboot_ineffective",
                "Reboot did not help",
                "Restarted but the update still needs a reboot. Automatic reboots paused, check the server.",
                "Le redémarrage n’a rien changé",
                "Redémarré, mais la mise à jour demande toujours un redémarrage. Redémarrages automatiques en pause, vérifiez le serveur.",
                json!({}),
            ),
            false,
        );
        return Ok(());
    }
    rb_save(state, vec![("followup", Value::Null), ("last", json!({"at": stamp, "forHash": hash, "result": "ok"}))]).await?;
    let (up_n, down_n) = (counts.get("up").copied().unwrap_or(0), counts.get("down").copied().unwrap_or(0));
    state.publish(
        "system",
        ev(
            "reboot_done",
            "Server restarted",
            &format!("{up_n} services up, {down_n} down"),
            "Serveur redémarré",
            &format!("{up_n} services en marche, {down_n} en panne"),
            json!({}),
        ),
        false,
    );
    if down_n > 0 {
        state.publish(
            "system",
            ev(
                "server_unreachable",
                "The server came back with services down",
                &format!("{down_n} still down after the reboot, e.g. {first_down}. The site may be unreachable."),
                "Le serveur est revenu avec des services en panne",
                &format!("{down_n} encore en panne après le redémarrage, par ex. {first_down}. Le site est peut-être injoignable."),
                json!({}),
            ),
            false,
        );
    }
    Ok(())
}
