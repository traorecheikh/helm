//! `test_reboot.py` (RebootTest, UpdatesTest) and `RebootHelpersTest` of `test_updates_vulns.py`: schedule, timer,
//! the reboot-if-safe process, the planner, follow-up after boot, the apt unit. Runs against the fake systemd.

use super::*;
use crate::reboot::{self as rb, REBOOT_SERVICE, REBOOT_TIMER};
use crate::store;
use pretty_assertions::assert_eq;
use std::sync::atomic::AtomicUsize;

/// Python `RebootTest.setUp`: fake systemd, `apt` and `apt-mark` answering nothing, no deploy, no visitors.
fn ctx() -> Ctx {
    let c = Ctx::new();
    c.use_systemd();
    c.program("apt", |_, _| ok(""));
    c.program("apt-mark", |_, _| ok(""));
    c
}

fn plan(c: &Ctx) -> Value {
    c.rb().get("plan").cloned().unwrap_or(Value::Null)
}

fn last_result(c: &Ctx) -> String {
    c.rb()["last"]["result"].as_str().unwrap().to_owned()
}

async fn schedule(c: &Ctx, at: Value) -> ApiResult<i64> {
    rb::reboot_schedule(c.s(), Some(&at)).await
}

/// Python `fire()`: the clock reaches the plan, the timer elapses, the reboot process runs.
async fn fire(c: &Ctx) {
    let at = c.rb()["plan"]["at"].as_f64().unwrap();
    c.set_now(at);
    c.systemd.fire();
    assert_eq!(rb::reboot_if_safe(c.s()).await, 0);
}

fn rebooted(c: &Ctx) -> u32 {
    c.systemd.st.lock().unwrap().rebooted
}

fn timer_state(c: &Ctx) -> Option<String> {
    c.systemd.unit_state(REBOOT_TIMER)
}

// --- scheduling -------------------------------------------------------------------------------------------------

#[tokio::test]
async fn schedule_creates_a_collected_transient_timer() {
    let c = ctx();
    let at = schedule(&c, json!(NOW as i64 + 3600)).await.unwrap();
    assert_eq!(at, NOW as i64 + 3600);
    let run = c.systemd.calls(&["systemd-run"]).pop().unwrap();
    assert!(run.contains(&"--unit=helm-quiet-reboot".to_owned()));
    assert!(run.contains(&"--collect".to_owned()));
    assert!(run.contains(&"--on-calendar=2026-11-25 10:46:40 UTC".to_owned()));
    assert_eq!(run.last().unwrap(), "reboot-if-safe");
    assert_eq!(run[run.len() - 2], c.s().config.agent_bin);
    assert_eq!(plan(&c), json!({"at": NOW as i64 + 3600, "kind": "manual", "final": false}));
    assert_eq!(c.event("reboot_scheduled")["at"], json!(NOW as i64 + 3600));
    assert_eq!(c.event("reboot_scheduled")["message"], "The server restarts on 2026-11-25 10:46 UTC");
    assert_eq!(c.rb()["hold_until"], json!(0));
}

#[tokio::test]
async fn failed_reboot_unit_does_not_block_the_next_schedule() {
    let c = ctx();
    schedule(&c, json!(NOW as i64 + 3600)).await.unwrap();
    c.systemd.fail(REBOOT_SERVICE);
    // Same unit name again: without reset-failed systemd refuses with "already loaded".
    assert_eq!(schedule(&c, json!(NOW as i64 + 7200)).await.unwrap(), NOW as i64 + 7200);
    assert_eq!(timer_state(&c).as_deref(), Some("active"));
}

#[tokio::test]
async fn reboot_now() {
    let c = ctx();
    let at = schedule(&c, json!("now")).await.unwrap() as f64;
    assert!((NOW + 60.0..=NOW + 120.0).contains(&at), "{at}");
    assert_eq!(c.rb()["plan"]["kind"], "manual");
}

#[tokio::test]
async fn reboot_now_works_without_reboot_required() {
    let c = ctx();
    assert!(!c.s().config.paths.reboot_required.exists());
    assert!(schedule(&c, json!("now")).await.unwrap() > 0);
}

#[tokio::test]
async fn schedule_bounds() {
    let c = ctx();
    let now = NOW as i64;
    for at in
        [json!(now), json!(now + 59), json!(now + 31 * 86400), json!("soon"), Value::Null, json!(true), json!(1.5), json!([now + 3600])]
    {
        let e = schedule(&c, at.clone()).await.unwrap_err();
        assert_eq!(e.to_string(), "Choose a reboot time between 1 minute and 30 days from now", "{at}");
    }
    assert!(rb::reboot_schedule(c.s(), None).await.is_err());
    c.require(&[]);
    let e = schedule(&c, json!(now + 49 * 3600)).await.unwrap_err();
    assert_eq!(e.to_string(), "Choose a reboot time between 1 minute and 48 hours from now");
    assert_eq!(schedule(&c, json!(now + 47 * 3600)).await.unwrap(), now + 47 * 3600);
    // The limits themselves are allowed.
    assert_eq!(schedule(&c, json!(now + 60)).await.unwrap(), now + 60);
    assert_eq!(schedule(&c, json!(now + 48 * 3600)).await.unwrap(), now + 48 * 3600);
}

#[tokio::test]
async fn quiet_schedules_the_next_quiet_slot_at_least_30_minutes_away() {
    let c = ctx();
    let at = schedule(&c, json!("quiet")).await.unwrap();
    assert!(at as f64 >= NOW + 1800.0);
    assert_eq!(crate::util::gm(at as f64, "%H:%M"), "04:30");
}

#[tokio::test]
async fn schedule_failure_is_reported_and_leaves_no_plan() {
    let c = ctx();
    c.runner().on_fn(&["systemd-run"], |_| exit(1, "", "Failed to connect to bus\n"));
    let e = schedule(&c, json!(NOW as i64 + 3600)).await.unwrap_err();
    assert_eq!(e.to_string(), "The reboot could not be scheduled: Failed to connect to bus");
    assert_eq!(plan(&c), Value::Null);
    assert!(c.kinds().is_empty());
}

#[tokio::test]
async fn schedule_failure_when_systemd_run_is_missing() {
    let c = ctx();
    c.runner().on_missing(&["systemd-run"]);
    let e = schedule(&c, json!(NOW as i64 + 3600)).await.unwrap_err();
    assert!(e.to_string().starts_with("The reboot could not be scheduled: "), "{e}");
    assert_eq!(plan(&c), Value::Null);
}

// --- cancel -----------------------------------------------------------------------------------------------------

#[tokio::test]
async fn cancel_a_plain_scheduled_reboot() {
    let c = ctx();
    schedule(&c, json!(NOW as i64 + 3600)).await.unwrap();
    rb::reboot_cancel(c.s(), None).await.unwrap();
    assert!(!c.systemd.units().contains_key(REBOOT_TIMER));
    let r = c.rb();
    assert_eq!(r["plan"], Value::Null);
    assert_eq!(r["postponements"], json!(0));
    assert_eq!(r["hold_until"].as_f64(), Some(NOW + 24.0 * 3600.0));
    assert_eq!(c.event("reboot_cancelled")["title"], "Reboot cancelled");
}

#[tokio::test]
async fn cancel_without_a_plan_is_refused_and_does_not_count() {
    let c = ctx();
    c.require(&[]);
    for _ in 0..3 {
        let e = rb::reboot_cancel(c.s(), Some(&json!("postpone"))).await.unwrap_err();
        assert_eq!(e.to_string(), "No reboot is scheduled");
    }
    assert_eq!(c.rb()["postponements"], json!(0));
    assert!(!c.kinds().contains(&"reboot_cancelled".to_owned()));
}

#[tokio::test]
async fn overdue_reboot_needs_explicit_postpone_and_only_once() {
    let c = ctx();
    c.require(&[]);
    let h = store::required_hash(c.s());
    c.rb_save(json!({"required_hash": h, "required_since": NOW - 80.0 * 3600.0})).await;
    rb::schedule_timer(c.s(), NOW as i64 + 3600, "auto", true, true).await.unwrap();
    let e = rb::reboot_cancel(c.s(), None).await.unwrap_err();
    assert!(e.to_string().contains("overdue"), "{e}");
    // Anything but the word "postpone" is refused too.
    assert!(rb::reboot_cancel(c.s(), Some(&json!(true))).await.is_err());
    rb::reboot_cancel(c.s(), Some(&json!("postpone"))).await.unwrap();
    assert_eq!(c.rb()["hold_until"].as_f64(), Some(NOW + 48.0 * 3600.0));
    assert_eq!(c.rb()["overdue_cancel_hash"], json!(h));
    rb::schedule_timer(c.s(), NOW as i64 + 3600, "auto", true, true).await.unwrap();
    let e = rb::reboot_cancel(c.s(), Some(&json!("postpone"))).await.unwrap_err();
    assert_eq!(e.to_string(), "This overdue reboot was already postponed once");
}

#[tokio::test]
async fn overdue_postpone_works_once_even_before_the_hash_is_recorded() {
    // Python compared overdue_cancel_hash == required_hash, both None here: it refused the very first postpone.
    let c = ctx();
    c.require(&[]);
    rb::schedule_timer(c.s(), NOW as i64 + 3600, "auto", true, true).await.unwrap();
    rb::reboot_cancel(c.s(), Some(&json!("postpone"))).await.unwrap();
    assert_eq!(c.rb()["overdue_cancel_hash"], Value::Null);
    assert_eq!(c.rb()["plan"], Value::Null);
}

#[tokio::test]
async fn cancel_counts_a_postponement_while_a_reboot_is_required() {
    let c = ctx();
    c.require(&[]);
    c.rb_save(json!({"required_hash": store::required_hash(c.s()), "required_since": NOW})).await;
    schedule(&c, json!(NOW as i64 + 3600)).await.unwrap();
    rb::reboot_cancel(c.s(), None).await.unwrap();
    let r = c.rb();
    assert_eq!((r["postponements"].clone(), r["hold_until"].as_f64()), (json!(1), Some(NOW + 24.0 * 3600.0)));
}

// --- the reboot-if-safe process ---------------------------------------------------------------------------------

#[tokio::test]
async fn manual_reboot_reboots() {
    let c = ctx();
    schedule(&c, json!(NOW as i64 + 600)).await.unwrap();
    fire(&c).await;
    assert_eq!(rebooted(&c), 1);
    let r = c.rb();
    assert_eq!(r["plan"], Value::Null);
    assert_eq!(r["last"]["result"], "rebooting");
    assert!(helm_core::py::truthy(&r["followup"]));
    // A manual reboot does not count against the automatic cap.
    assert_eq!(r["history"], json!([]));
}

#[tokio::test]
async fn manual_reboot_still_busy_after_two_hours_is_rescheduled_not_dropped() {
    let c = ctx();
    schedule(&c, json!(NOW as i64 + 600)).await.unwrap();
    c.deploying(true);
    fire(&c).await;
    assert_eq!(rebooted(&c), 0);
    let p = plan(&c);
    assert!(!p.is_null(), "a manual reboot must never be dropped silently");
    assert_eq!(p["kind"], "manual");
    assert!(p["at"].as_f64().unwrap() > c.now());
    assert!(c.now() >= NOW + 600.0 + 7200.0, "waited two hours");
    let event = c.outbox().pop().unwrap();
    assert_eq!((event["kind"].as_str(), event["reason"].as_str()), (Some("reboot_skipped"), Some("deploy_busy")));
    assert!(event["message"].as_str().unwrap().contains(&crate::util::gm(p["at"].as_f64().unwrap(), "%H:%M")));
    assert_eq!(c.rb()["last"]["result"], "moved:deploy_busy");
    // The daemon re-arms the timer for the new time once the reboot process has exited.
    c.systemd.finish(REBOOT_SERVICE, true);
    rb::reboot_plan_pass(c.s()).await.unwrap();
    assert_eq!(timer_state(&c).as_deref(), Some("active"));
}

#[tokio::test]
async fn manual_reboot_waits_for_a_running_deploy() {
    let c = ctx();
    schedule(&c, json!(NOW as i64 + 600)).await.unwrap();
    let n = Arc::new(AtomicUsize::new(0));
    let k = n.clone();
    c.platform.route_fn("dokploy", "GET", "deployment.allCentralized", move |_, _| {
        let busy = k.fetch_add(1, Ordering::SeqCst) < 2;
        (200, if busy { json!([{"status": "running"}]) } else { json!([]) })
    });
    fire(&c).await;
    assert_eq!(rebooted(&c), 1);
    assert_eq!(n.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn deploy_older_than_two_hours_does_not_block() {
    let c = ctx();
    let old = iso(NOW - 3.0 * 3600.0);
    c.platform.route(
        "dokploy",
        "GET",
        "deployment.allCentralized",
        200,
        json!([{"status": "running", "createdAt": old}, {"status": "done"}]),
    );
    assert!(!rb::deploy_running(c.s()).await.unwrap());
    let fresh = iso(NOW - 600.0);
    c.platform.route("dokploy", "GET", "deployment.allCentralized", 200, json!([{"status": "running", "createdAt": fresh}]));
    assert!(rb::deploy_running(c.s()).await.unwrap());
    // No readable start: counted as running.
    c.platform.route("dokploy", "GET", "deployment.allCentralized", 200, json!([{"status": "running", "createdAt": "garbage"}, 5]));
    assert!(rb::deploy_running(c.s()).await.unwrap());
    // Dokploy down or not an array: not busy.
    c.platform.route("dokploy", "GET", "deployment.allCentralized", 502, json!({"error": "bad gateway"}));
    assert!(!rb::deploy_running(c.s()).await.unwrap());
    c.platform.route("dokploy", "GET", "deployment.allCentralized", 200, json!({"rows": []}));
    assert!(!rb::deploy_running(c.s()).await.unwrap());
}

#[tokio::test]
async fn failed_reboot_command_rolls_back_and_tells_the_owner() {
    let c = ctx();
    c.require(&[]);
    c.systemd.st.lock().unwrap().reboot_fails = true;
    schedule(&c, json!(NOW as i64 + 600)).await.unwrap();
    fire(&c).await;
    let r = c.rb();
    assert!(r.get("followup").is_none_or(Value::is_null));
    assert_ne!(r.get("rebooted_for_hash"), Some(&json!(store::required_hash(c.s()))));
    assert_eq!(r["history"], json!([]));
    assert_eq!(r["last"]["result"], "failed");
    let event = c.outbox().pop().unwrap();
    assert_eq!(event["kind"], "reboot_failed");
    assert_eq!(event["message"], "systemctl reboot refused: Failed to reboot: access denied");
}

#[tokio::test]
async fn reboot_command_that_cannot_start_rolls_back_too() {
    let c = ctx();
    schedule(&c, json!(NOW as i64 + 600)).await.unwrap();
    c.runner().on_missing(&["systemctl", "reboot"]);
    fire(&c).await;
    let r = c.rb();
    assert!(r["followup"].is_null());
    assert_eq!(r["last"]["result"], "failed");
    assert_eq!(c.outbox().pop().unwrap()["kind"], "reboot_failed");
}

#[tokio::test]
async fn reboot_process_never_crashes() {
    // Python patched reboot_busy to raise; here Dokploy answers 200 with a body that is not JSON.
    let c = ctx();
    schedule(&c, json!(NOW as i64 + 600)).await.unwrap();
    c.platform.route_raw("dokploy", "GET", "deployment.allCentralized", 200, "<html>boom");
    fire(&c).await;
    let r = c.rb();
    assert_eq!(r["last"]["result"], "failed");
    assert_eq!(r["plan"], Value::Null);
    let event = c.outbox().pop().unwrap();
    assert_eq!(event["kind"], "reboot_failed");
    assert!(event["message"].as_str().unwrap().starts_with("The restart could not run: ValueError: "), "{event}");
    assert_eq!(rebooted(&c), 0);
}

#[tokio::test]
async fn auto_reboot_skips_when_not_required() {
    let c = ctx();
    rb::schedule_timer(c.s(), NOW as i64 + 600, "auto", false, true).await.unwrap();
    fire(&c).await;
    assert_eq!(rebooted(&c), 0);
    assert_eq!(last_result(&c), "skipped:not_required");
    let event = c.outbox().pop().unwrap();
    assert_eq!((event["kind"].as_str(), event["reason"].as_str()), (Some("reboot_skipped"), Some("not_required")));
    assert_eq!(event["message"], "The update no longer needs a restart");
    assert_eq!(c.rb()["postponements"], json!(0), "not counted as a postponement");
    assert_eq!(c.rb()["skips"][0]["reason"], "not_required");
}

#[tokio::test]
async fn auto_reboot_skips_on_traffic_and_apt() {
    let c = ctx();
    c.require(&[]);
    c.rb_save(json!({"required_hash": store::required_hash(c.s()), "required_since": NOW})).await;
    rb::schedule_timer(c.s(), NOW as i64 + 600, "auto", false, true).await.unwrap();
    c.recent.store(500, Ordering::SeqCst);
    fire(&c).await;
    assert_eq!(last_result(&c), "skipped:traffic_spike");
    assert_eq!(c.rb()["postponements"], json!(1));
    c.recent.store(0, Ordering::SeqCst);
    rb::schedule_timer(c.s(), NOW as i64 + 600, "auto", false, true).await.unwrap();
    let lock = c.hold_apt_lock();
    fire(&c).await;
    drop(lock);
    assert_eq!(last_result(&c), "skipped:apt_busy");
    assert_eq!(c.rb()["postponements"], json!(2));
    assert_eq!(rebooted(&c), 0);
}

#[tokio::test]
async fn ten_visitors_is_not_a_spike() {
    let c = ctx();
    c.require(&[]);
    c.rb_save(json!({"required_hash": store::required_hash(c.s()), "required_since": NOW})).await;
    rb::schedule_timer(c.s(), NOW as i64 + 600, "auto", false, true).await.unwrap();
    c.recent.store(10, Ordering::SeqCst);
    fire(&c).await;
    assert_eq!(rebooted(&c), 1);
    let r = c.rb();
    assert_eq!(r["rebooted_for_hash"], json!(store::required_hash(c.s())));
    assert_eq!(r["history"].as_array().unwrap().len(), 1, "an automatic reboot counts");
}

#[tokio::test]
async fn final_auto_reboot_ignores_traffic_and_waits_for_apt() {
    let c = ctx();
    c.require(&[]);
    c.rb_save(json!({"required_hash": store::required_hash(c.s()), "required_since": NOW - 80.0 * 3600.0})).await;
    rb::schedule_timer(c.s(), NOW as i64 + 600, "auto", true, true).await.unwrap();
    c.recent.store(500, Ordering::SeqCst);
    let lock = c.hold_apt_lock();
    fire(&c).await;
    drop(lock);
    // dpkg kept its lock for the 2 hours: a final reboot is skipped as busy but not counted as a postponement.
    assert_eq!(last_result(&c), "skipped:deploy_busy");
    assert_eq!(c.rb()["postponements"], json!(0));
    rb::schedule_timer(c.s(), c.now() as i64 + 600, "auto", true, true).await.unwrap();
    fire(&c).await;
    assert_eq!(rebooted(&c), 1);
}

#[tokio::test]
async fn auto_reboot_respects_spacing_and_cap() {
    let c = ctx();
    c.require(&[]);
    c.rb_save(json!({"history": [NOW - 86400.0]})).await;
    rb::schedule_timer(c.s(), NOW as i64 + 600, "auto", false, true).await.unwrap();
    fire(&c).await;
    assert_eq!(last_result(&c), "skipped:recent_reboot");
    c.rb_save(json!({"history": [NOW - 80.0 * 86400.0, NOW - 60.0 * 86400.0, NOW - 30.0 * 86400.0]})).await;
    rb::schedule_timer(c.s(), NOW as i64 + 600, "auto", false, true).await.unwrap();
    fire(&c).await;
    assert_eq!(last_result(&c), "skipped:reboot_cap");
    c.rb_save(json!({"history": [], "rebooted_for_hash": store::required_hash(c.s())})).await;
    rb::schedule_timer(c.s(), NOW as i64 + 600, "auto", false, true).await.unwrap();
    fire(&c).await;
    assert_eq!(last_result(&c), "skipped:already_rebooted");
    assert_eq!(rebooted(&c), 0);
}

#[tokio::test]
async fn skips_keep_the_last_ten() {
    let c = ctx();
    let old: Vec<Value> = (0..12).map(|i| json!({"at": i, "reason": "x"})).collect();
    c.rb_save(json!({"skips": old})).await;
    rb::schedule_timer(c.s(), NOW as i64 + 600, "auto", false, true).await.unwrap();
    fire(&c).await;
    let skips = c.rb()["skips"].as_array().unwrap().clone();
    assert_eq!(skips.len(), 10);
    assert_eq!(skips[9]["reason"], "not_required");
    assert_eq!(skips[0]["at"], json!(3));
}

// --- the daemon's planner ---------------------------------------------------------------------------------------

#[tokio::test]
async fn lost_timer_is_rearmed() {
    let c = ctx();
    schedule(&c, json!(NOW as i64 + 3600)).await.unwrap();
    c.systemd.set_units(&[]); // an unrelated reboot wiped transient units
    rb::reboot_plan_pass(c.s()).await.unwrap();
    assert_eq!(timer_state(&c).as_deref(), Some("active"));
    assert_eq!(c.rb()["plan"]["at"], json!(NOW as i64 + 3600));
}

#[tokio::test]
async fn stale_plan_is_dropped() {
    let c = ctx();
    schedule(&c, json!(NOW as i64 + 600)).await.unwrap();
    c.systemd.set_units(&[]);
    c.set_now(NOW + 4.0 * 3600.0);
    rb::reboot_plan_pass(c.s()).await.unwrap();
    assert_eq!(plan(&c), Value::Null);
}

#[tokio::test]
async fn orphan_timer_is_adopted() {
    let c = ctx();
    let next = (NOW as i64 + 900).to_string();
    c.systemd.set_units(&[(REBOOT_TIMER, "active", &next)]);
    rb::reboot_plan_pass(c.s()).await.unwrap();
    assert_eq!(plan(&c), json!({"at": NOW as i64 + 900, "kind": "manual", "final": false}));
}

#[tokio::test]
async fn auto_plan() {
    let c = ctx();
    c.require(&["linux-image-6.1.0-28-amd64", "openssl"]);
    rb::reboot_plan_pass(c.s()).await.unwrap();
    assert_eq!(plan(&c), Value::Null, "auto reboot is off by default");
    assert_eq!(c.rb()["required_hash"], json!(store::required_hash(c.s())));
    assert_eq!(c.rb()["required_since"], json!(NOW as i64));
    rb::set_auto_reboot(c.s(), true).await.unwrap();
    rb::reboot_plan_pass(c.s()).await.unwrap();
    let p = plan(&c);
    assert_eq!(p["kind"], "auto");
    assert!(p["at"].as_f64().unwrap() >= NOW + 7200.0);
    assert_eq!(crate::util::gm(p["at"].as_f64().unwrap(), "%H:%M"), "04:30");
    assert_eq!(c.event("reboot_scheduled")["plan"], "auto");
    rb::set_auto_reboot(c.s(), false).await.unwrap();
    assert_eq!(plan(&c), Value::Null);
    assert!(!c.systemd.units().contains_key(REBOOT_TIMER));
}

#[tokio::test]
async fn auto_plan_waits_for_spacing_hold_and_cap() {
    let c = ctx();
    c.require(&[]);
    rb::set_auto_reboot(c.s(), true).await.unwrap();
    c.rb_save(json!({"history": [NOW - 2.0 * 86400.0]})).await;
    rb::reboot_plan_pass(c.s()).await.unwrap();
    let at = c.rb()["plan"]["at"].as_f64().unwrap();
    assert!(at >= NOW + 5.0 * 86400.0, "7 days after the last automatic reboot");
    rb::set_auto_reboot(c.s(), false).await.unwrap();
    rb::set_auto_reboot(c.s(), true).await.unwrap();
    c.rb_save(json!({"history": [], "hold_until": NOW + 3600.0})).await;
    rb::reboot_plan_pass(c.s()).await.unwrap();
    assert_eq!(plan(&c), Value::Null, "held after a cancel");
    c.rb_save(json!({"hold_until": 0, "history": [NOW - 50.0 * 86400.0, NOW - 40.0 * 86400.0, NOW - 30.0 * 86400.0]})).await;
    rb::reboot_plan_pass(c.s()).await.unwrap();
    assert_eq!(plan(&c), Value::Null, "3 automatic reboots in 90 days");
}

#[tokio::test]
async fn auto_plan_dropped_when_no_longer_required() {
    let c = ctx();
    c.require(&[]);
    rb::set_auto_reboot(c.s(), true).await.unwrap();
    rb::reboot_plan_pass(c.s()).await.unwrap();
    assert!(!plan(&c).is_null());
    c.unrequire();
    rb::reboot_plan_pass(c.s()).await.unwrap();
    let r = c.rb();
    assert_eq!(r["plan"], Value::Null);
    assert_eq!((r["required_hash"].clone(), r["postponements"].clone(), r["security"].clone()), (Value::Null, json!(0), json!(false)));
}

#[tokio::test]
async fn manual_plan_survives_when_not_required() {
    let c = ctx();
    schedule(&c, json!(NOW as i64 + 3600)).await.unwrap();
    rb::reboot_plan_pass(c.s()).await.unwrap();
    assert_eq!(c.rb()["plan"]["at"], json!(NOW as i64 + 3600));
}

#[tokio::test]
async fn planner_waits_while_a_followup_is_pending() {
    let c = ctx();
    c.require(&[]);
    c.rb_save(json!({"followup": {"hash": "x", "at": NOW}})).await;
    rb::reboot_plan_pass(c.s()).await.unwrap();
    assert!(c.rb().get("required_hash").is_none());
}

#[tokio::test]
async fn security_batch_marks_the_reboot() {
    let c = ctx();
    c.require(&[]);
    c.rb_save(json!({"security_batch_at": NOW - 86400.0})).await;
    rb::reboot_plan_pass(c.s()).await.unwrap();
    assert_eq!(c.rb()["security"], json!(true));
    let c = ctx();
    c.require(&[]);
    c.program("apt", |_, _| ok("Listing...\nopenssl/bookworm-security 3.0.15-1 amd64 [upgradable from: 3.0.14-1]\n"));
    rb::reboot_plan_pass(c.s()).await.unwrap();
    assert_eq!(c.rb()["security"], json!(true), "a pending security update counts too");
}

#[tokio::test]
async fn reboot_soon_and_final_notices() {
    let c = ctx();
    c.require(&[]);
    c.rb_save(json!({"required_hash": store::required_hash(c.s()), "required_since": NOW - 80.0 * 3600.0})).await;
    rb::schedule_timer(c.s(), NOW as i64 + 900, "auto", true, true).await.unwrap();
    rb::reboot_plan_pass(c.s()).await.unwrap();
    let kinds = c.kinds();
    assert!(kinds.contains(&"reboot_soon".to_owned()));
    assert!(kinds.contains(&"reboot_final".to_owned()));
    // Once per plan.
    rb::reboot_plan_pass(c.s()).await.unwrap();
    assert_eq!(c.kinds().iter().filter(|k| *k == "reboot_soon").count(), 1);
}

#[tokio::test]
async fn status_shows_the_plan_while_the_reboot_waits() {
    let c = ctx();
    schedule(&c, json!(NOW as i64 + 600)).await.unwrap();
    c.set_now(NOW + 700.0);
    c.systemd.fire();
    let status = rb::reboot_status(c.s()).await.unwrap();
    assert_eq!(status["scheduledReboot"], json!(NOW as i64 + 600));
    assert_eq!(status["nextReboot"], json!(NOW as i64 + 600));
    assert_eq!(status["rebootPlan"], "manual");
    assert_eq!(status["rebootInProgress"], json!(true));
}

#[tokio::test]
async fn status_when_nothing_planned() {
    let c = ctx();
    let status = rb::reboot_status(c.s()).await.unwrap();
    assert_eq!(
        (status["scheduledReboot"].clone(), status["rebootInProgress"].clone(), status["rebootRequired"].clone()),
        (Value::Null, json!(false), json!(false))
    );
    let keys: Vec<&String> = status.keys().collect();
    assert_eq!(
        keys,
        [
            "autoReboot",
            "nextReboot",
            "scheduledReboot",
            "rebootPlan",
            "rebootInProgress",
            "lastReboot",
            "skippedReasons",
            "quietSlot",
            "quietHour",
            "learning",
            "learningDays",
            "trafficByHour",
            "allByHour",
            "rebootRequired",
            "requiredSince",
            "postponements",
            "deadline",
            "final"
        ]
    );
    assert_eq!((status["quietSlot"].clone(), status["quietHour"].clone()), (json!("04:30"), json!(4)));
}

#[tokio::test]
async fn status_while_a_reboot_is_required() {
    let c = ctx();
    c.require(&[]);
    c.rb_save(json!({"required_hash": "x", "required_since": NOW as i64 - 80 * 3600, "postponements": 2})).await;
    let status = rb::reboot_status(c.s()).await.unwrap();
    assert_eq!(status["requiredSince"], json!(NOW as i64 - 80 * 3600));
    assert_eq!(status["postponements"], json!(2));
    assert_eq!(status["deadline"], json!(NOW as i64 - 80 * 3600 + 72 * 3600));
    assert_eq!(status["final"], json!(true));
    // A plan whose timer is gone is not shown.
    c.rb_save(json!({"plan": {"at": NOW as i64 + 600, "kind": "auto", "final": false}})).await;
    assert_eq!(rb::reboot_status(c.s()).await.unwrap()["scheduledReboot"], Value::Null);
}

#[tokio::test]
async fn timer_time_reads_a_unix_timestamp() {
    let c = ctx();
    c.systemd.set_units(&[(REBOOT_TIMER, "active", "1795603600")]);
    assert_eq!(rb::timer_time(c.s()).await, Some(1_795_603_600));
    c.systemd.set_units(&[(REBOOT_TIMER, "active", "@1795603600")]);
    assert_eq!(rb::timer_time(c.s()).await, Some(1_795_603_600));
    c.systemd.set_units(&[(REBOOT_TIMER, "active", "")]);
    assert_eq!(rb::timer_time(c.s()).await, None);
    c.systemd.set_units(&[(REBOOT_TIMER, "active", "n/a")]);
    assert_eq!(rb::timer_time(c.s()).await, None);
}

// --- after boot -------------------------------------------------------------------------------------------------

fn boot(c: &Ctx, uptime: f64) {
    c.write(&c.s().config.paths.uptime, &format!("{uptime} 0.0\n"));
}

fn service(c: &Ctx, state: &str, at: i64) {
    let state = state.to_owned();
    c.s()
        .db
        .with(move |con| {
            con.execute("INSERT OR REPLACE INTO services VALUES('web','http','https://a',?,0,0,?)", rusqlite::params![state, at])
        })
        .unwrap();
}

#[tokio::test]
async fn followup_reports_success() {
    let c = ctx();
    c.require(&[]);
    c.rb_save(json!({"followup": {"hash": "old", "at": NOW - 200.0}})).await;
    boot(&c, 30.0);
    *c.monitor.lock().unwrap() = NOW + 400.0;
    rb::reboot_followup(c.s()).await.unwrap();
    let r = c.rb();
    assert_eq!(r["followup"], Value::Null);
    assert_eq!(r["last"]["result"], "ok");
    assert_eq!(r["last"]["forHash"], "old");
    assert_eq!(c.event("reboot_done")["message"], "0 services up, 0 down");
    assert_eq!(c.now(), NOW, "the monitor had already passed: no wait");
}

#[tokio::test]
async fn followup_detects_an_ineffective_reboot() {
    let c = ctx();
    c.require(&[]);
    c.rb_save(json!({"followup": {"hash": store::required_hash(c.s()), "at": NOW - 200.0}, "autoReboot": true})).await;
    boot(&c, 30.0);
    *c.monitor.lock().unwrap() = NOW + 400.0;
    rb::reboot_followup(c.s()).await.unwrap();
    let r = c.rb();
    assert_eq!(r["last"]["result"], "ineffective");
    assert_eq!(r["autoReboot"], json!(false));
    assert!(c.kinds().contains(&"reboot_ineffective".to_owned()));
    assert!(!c.kinds().contains(&"reboot_done".to_owned()));
}

#[tokio::test]
async fn followup_ignores_stale_service_rows_from_before_the_boot() {
    let c = ctx();
    c.rb_save(json!({"followup": {"hash": null, "at": NOW - 200.0}})).await;
    service(&c, "down", NOW as i64 - 300);
    boot(&c, 30.0);
    *c.monitor.lock().unwrap() = 0.0; // the uptime monitor has not finished a pass since boot yet
    rb::reboot_followup(c.s()).await.unwrap();
    assert!(!c.kinds().contains(&"server_unreachable".to_owned()));
    assert_eq!(c.event("reboot_done")["message"], "0 services up, 0 down");
    // It waited for the monitor up to 10 minutes after the ready time (boot + 5 min), 15 s at a time.
    assert!(c.now() >= NOW - 30.0 + 300.0 + 600.0);
}

#[tokio::test]
async fn followup_reports_services_still_down() {
    let c = ctx();
    c.rb_save(json!({"followup": {"hash": null, "at": NOW - 200.0}})).await;
    boot(&c, 30.0);
    let (clock, state, monitor) = (c.t.clock.clone(), c.s().clone(), c.monitor.clone());
    *c.on_sleep.lock().unwrap() = Some(Arc::new(move |secs| {
        clock.advance(secs);
        let at = state.now() as i64;
        state
            .db
            .with(move |con| con.execute("INSERT OR REPLACE INTO services VALUES('web','http','https://a','down',0,0,?)", [at]))
            .unwrap();
        *monitor.lock().unwrap() = state.now() - 1.0;
    }));
    rb::reboot_followup(c.s()).await.unwrap();
    let message = c.event("server_unreachable")["message"].as_str().unwrap().to_owned();
    assert_eq!(message.split(' ').next(), Some("1"));
    assert!(message.contains("e.g. web"), "{message}");
}

#[tokio::test]
async fn followup_long_after_boot_is_cleared_silently() {
    let c = ctx();
    c.rb_save(json!({"followup": {"hash": null, "at": NOW - 9000.0}})).await;
    boot(&c, 5000.0);
    rb::reboot_followup(c.s()).await.unwrap();
    assert_eq!(c.rb()["followup"], Value::Null);
    assert!(c.kinds().is_empty());
}

#[tokio::test]
async fn followup_without_a_reboot_does_nothing() {
    let c = ctx();
    rb::reboot_followup(c.s()).await.unwrap();
    assert!(c.kinds().is_empty());
    assert!(!c.s().config.paths.state_file("reboot.json").exists());
}

// --- RebootHelpersTest --------------------------------------------------------------------------------------------

#[tokio::test]
async fn rb_load_defaults_and_merge() {
    let c = ctx();
    assert_eq!(Value::Object(c.rb()), json!({"autoReboot": false, "postponements": 0, "skips": [], "history": []}));
    c.save_json("reboot.json", &json!({"autoReboot": true, "extra": 1}));
    let r = c.rb();
    assert_eq!((r["autoReboot"].clone(), r["extra"].clone(), r["skips"].clone()), (json!(true), json!(1), json!([])));
    c.write(&c.s().config.paths.state_file("reboot.json"), "not json");
    assert_eq!(c.rb()["autoReboot"], json!(false));
    c.write(&c.s().config.paths.state_file("reboot.json"), "[1, 2]");
    assert_eq!(c.rb()["postponements"], json!(0));
}

#[tokio::test]
async fn rb_save_merges_and_returns_the_document() {
    let c = ctx();
    let r = store::rb_save(c.s(), vec![("autoReboot", json!(true))]).await.unwrap();
    assert_eq!(r["autoReboot"], json!(true));
    let r = store::rb_save(c.s(), vec![("plan", json!({"at": 1}))]).await.unwrap();
    assert_eq!((r["autoReboot"].clone(), r["plan"]["at"].clone()), (json!(true), json!(1)));
    assert!(c.s().config.paths.state_file("reboot.lock").exists());
}

#[tokio::test]
async fn required_pkgs_and_hash() {
    let c = ctx();
    assert!(store::required_pkgs(c.s()).is_empty());
    let empty = store::required_hash(c.s());
    c.write(&c.s().config.paths.reboot_required_pkgs(), "b\n\n a \nb\n");
    assert_eq!(store::required_pkgs(c.s()), ["a", "b"]);
    let h = store::required_hash(c.s());
    assert_ne!(h, empty);
    assert_eq!(h.len(), 16);
    c.write(&c.s().config.paths.reboot_required_pkgs(), "a\nb\n");
    assert_eq!(store::required_hash(c.s()), h, "order and duplicates do not change the hash");
}

#[tokio::test]
async fn deadline_and_final() {
    let mut r = Map::new();
    assert_eq!(store::deadline(&r), None);
    assert!(!store::reboot_final(&r, NOW));
    r.insert("required_since".into(), json!(NOW as i64));
    assert_eq!(store::deadline(&r), Some(NOW as i64 + 72 * 3600));
    assert!(!store::reboot_final(&r, NOW + 71.0 * 3600.0));
    assert!(store::reboot_final(&r, NOW + 72.0 * 3600.0));
    r.insert("security".into(), json!(true));
    assert_eq!(store::deadline(&r), Some(NOW as i64 + 24 * 3600));
    r.insert("postponements".into(), json!(2));
    r.insert("security".into(), json!(false));
    assert!(store::reboot_final(&r, NOW + 3600.0), "two postponements make the next reboot final");
    r.insert("required_since".into(), json!("garbage"));
    r.insert("postponements".into(), json!(0));
    assert_eq!(store::deadline(&r), None);
}

#[tokio::test]
async fn plan_history_and_skips_are_read_leniently() {
    let mut r = Map::new();
    r.insert("plan".into(), json!({"at": 5, "kind": "auto", "final": true}));
    r.insert("history".into(), json!([1, "x", 2.5, null]));
    r.insert("skips".into(), json!({"not": "a list"}));
    let p = store::plan(&r).unwrap();
    assert_eq!((p.at, p.kind.as_str(), p.final_), (5, "auto", true));
    assert_eq!(store::history(&r), [1.0, 2.5]);
    assert!(store::skips(&r).is_empty());
    r.insert("plan".into(), json!("garbage"));
    assert!(store::plan(&r).is_none());
}

#[tokio::test]
async fn apt_locked_sees_a_held_dpkg_lock() {
    let c = ctx();
    assert!(!rb::apt_locked(c.s()));
    let lock = c.hold_apt_lock();
    assert!(rb::apt_locked(c.s()));
    drop(lock);
    assert!(!rb::apt_locked(c.s()));
}

#[tokio::test]
async fn reboot_busy_sources() {
    let c = ctx();
    assert!(!rb::reboot_busy(c.s(), true).await.unwrap());
    c.deploying(true);
    assert!(rb::reboot_busy(c.s(), false).await.unwrap());
    c.deploying(false);
    // Our own update flag counts for 3 hours.
    std::fs::write(c.s().config.paths.updates_flag(), "").unwrap();
    c.set_now(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs_f64());
    assert!(rb::reboot_busy(c.s(), false).await.unwrap());
    c.set_now(c.now() + 3.0 * 3600.0 + 60.0);
    assert!(!rb::reboot_busy(c.s(), false).await.unwrap());
    std::fs::remove_file(c.s().config.paths.updates_flag()).unwrap();
    let lock = c.hold_apt_lock();
    assert!(!rb::reboot_busy(c.s(), false).await.unwrap(), "dpkg only counts with include_apt");
    assert!(rb::reboot_busy(c.s(), true).await.unwrap());
    drop(lock);
}

#[tokio::test]
async fn stop_timer_clears_failed_units() {
    let c = ctx();
    c.systemd.set_units(&[(REBOOT_TIMER, "active", ""), (REBOOT_SERVICE, "failed", "")]);
    rb::stop_timer(c.s()).await;
    assert!(c.systemd.units().is_empty());
    assert!(!rb::timer_active(c.s()).await);
}

#[tokio::test]
async fn schedule_timer_without_announce_publishes_nothing() {
    let c = ctx();
    rb::schedule_timer(c.s(), NOW as i64 + 600, "auto", false, false).await.unwrap();
    assert!(c.kinds().is_empty());
    rb::schedule_timer(c.s(), NOW as i64 + 600, "auto", false, true).await.unwrap();
    assert_eq!(c.event("reboot_scheduled")["message"], "Automatic restart on 2026-11-25 09:56 UTC to finish the updates");
    assert_eq!(c.event("reboot_scheduled")["messageFr"], "Redémarrage automatique le 2026-11-25 09:56 UTC pour terminer les mises à jour");
}

#[tokio::test]
async fn set_auto_reboot_resets_the_done_hash_and_keeps_manual_plans() {
    let c = ctx();
    c.rb_save(json!({"rebooted_for_hash": "h"})).await;
    rb::set_auto_reboot(c.s(), true).await.unwrap();
    assert_eq!(c.rb()["rebooted_for_hash"], Value::Null);
    schedule(&c, json!(NOW as i64 + 3600)).await.unwrap();
    rb::set_auto_reboot(c.s(), false).await.unwrap();
    assert_eq!(c.rb()["plan"]["kind"], "manual");
    assert_eq!(timer_state(&c).as_deref(), Some("active"));
}

#[test]
fn skip_reasons_are_complete() {
    let keys: Vec<&str> = rb::SKIP_REASONS.iter().map(|r| r.0).collect();
    assert_eq!(keys, ["not_required", "already_rebooted", "recent_reboot", "reboot_cap", "traffic_spike", "apt_busy", "deploy_busy"]);
    assert!(rb::SKIP_REASONS.iter().all(|r| !r.1.is_empty() && !r.2.is_empty()));
}

// Regression: every pass rewrote reboot.json even when nothing changed (a write and an fsync every few seconds).
#[tokio::test]
async fn an_unchanged_reboot_state_is_not_rewritten() {
    let c = ctx();
    c.rb_save(json!({"security": true})).await;
    let path = c.s().config.paths.state_file("reboot.json");
    let before = std::fs::metadata(&path).unwrap().modified().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(20));
    c.rb_save(json!({"security": true})).await;
    assert_eq!(std::fs::metadata(&path).unwrap().modified().unwrap(), before, "same document: no write");
    c.rb_save(json!({"security": false})).await;
    assert_ne!(std::fs::metadata(&path).unwrap().modified().unwrap(), before, "a change is still saved");
    assert_eq!(c.rb()["security"], json!(false));
}
