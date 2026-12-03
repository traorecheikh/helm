//! `QuietTest` and `QuietWindowTest` of `test_updates_vulns.py`.

use super::*;
use crate::quiet::{self, next_slot};
use pretty_assertions::assert_eq;

/// Dokploy backups at the given cron schedules (Python patched `backup_slots`).
fn backups(c: &Ctx, schedules: &[&str]) {
    let list: Vec<Value> = schedules.iter().enumerate().map(|(i, s)| json!({"backupId": format!("b{i}"), "schedule": s})).collect();
    c.platform.route(
        "dokploy",
        "GET",
        "project.all",
        200,
        json!([{"name": "p", "environments": [{"postgres": [{"postgresId": "pg1", "backups": list}]}]}]),
    );
}

#[tokio::test]
async fn learning_defaults_to_0430() {
    let c = Ctx::new();
    let q = quiet::quiet_profile(c.s()).await.unwrap();
    assert_eq!((q.slot, q.quiet_slot.as_str(), q.learning, q.learning_days), (9, "04:30", true, 0));
    assert_eq!((q.traffic_by_hour, q.all_by_hour, q.average), (vec![0; 24], vec![0; 24], vec![0.0; 48]));
}

#[tokio::test]
async fn two_days_of_data_is_still_learning() {
    let c = Ctx::new();
    for back in [1, 2] {
        c.traffic(back, 10, &[(20, 0)], None);
    }
    let q = quiet::quiet_profile(c.s()).await.unwrap();
    assert_eq!((q.slot, q.learning, q.learning_days), (9, true, 2));
    assert_eq!(q.traffic_by_hour[10], 10);
    assert_eq!(q.traffic_by_hour[0], 20);
    assert_eq!(c.platform.projects_calls.load(Ordering::SeqCst), 0, "backups are not consulted while learning");
}

#[tokio::test]
async fn quietest_slot_ignores_today_the_first_partial_day_and_old_days() {
    let c = Ctx::new();
    for back in [1, 2, 3, 4] {
        c.traffic(back, 10, &[(20, 0)], None);
    }
    c.traffic(5, 10, &[(20, 1000)], None); // oldest day of the window: dropped as possibly partial
    c.traffic(0, 10, &[(20, 1000)], None); // today: incomplete, never counted
    c.traffic(20, 10, &[(20, 1000)], None); // outside the 14-day window
    let q = quiet::quiet_profile(c.s()).await.unwrap();
    assert_eq!((q.slot, q.quiet_slot.as_str(), q.learning, q.learning_days), (20, "10:00", false, 4));
    assert_eq!((q.average[20], q.average[0]), (0.0, 10.0));
    assert_eq!((q.traffic_by_hour[10], q.traffic_by_hour[3]), (10, 20));
}

#[tokio::test]
async fn ties_go_to_the_slot_nearest_0430() {
    let c = Ctx::new();
    for back in [1, 2, 3] {
        c.traffic(back, 10, &[(11, 0), (6, 0)], None);
    }
    assert_eq!(quiet::quiet_profile(c.s()).await.unwrap().slot, 11);
    for back in [1, 2, 3] {
        c.traffic(back, 0, &[], None);
    }
    assert_eq!(quiet::quiet_profile(c.s()).await.unwrap().slot, 9);
}

#[tokio::test]
async fn slot_0400_and_backup_slots_are_never_chosen() {
    let c = Ctx::new();
    for back in [1, 2, 3] {
        c.traffic(back, 10, &[(8, 0), (30, 0), (40, 1)], None);
    }
    backups(&c, &["0 15 * * *"]); // 15:00 and the half hour after it: slots 30 and 31
    assert_eq!(quiet::quiet_profile(c.s()).await.unwrap().slot, 40);
}

#[tokio::test]
async fn when_every_slot_is_excluded_all_slots_are_candidates() {
    let c = Ctx::new();
    for back in [1, 2, 3] {
        c.traffic(back, 10, &[(8, 0)], None);
    }
    backups(&c, &["0,30 0-22 * * *", "0,30 23 * * *"]);
    assert_eq!(quiet::backup_slots(c.s()).await.len(), 48);
    assert_eq!(quiet::quiet_profile(c.s()).await.unwrap().slot, 8);
}

#[tokio::test]
async fn backups_every_hour_or_with_bad_schedules_exclude_nothing() {
    let c = Ctx::new();
    backups(&c, &["0 * * * *", "not a cron", "@reboot"]);
    assert!(quiet::backup_slots(c.s()).await.is_empty());
    backups(&c, &["@daily", "45 3 * * *"]);
    let slots: Vec<usize> = quiet::backup_slots(c.s()).await.into_iter().collect();
    assert_eq!(slots, [0, 1, 7, 8]);
    c.platform.route("dokploy", "GET", "project.all", 503, json!({"error": "Dokploy is not reachable"}));
    assert!(quiet::backup_slots(c.s()).await.is_empty());
}

#[tokio::test]
async fn all_by_hour_counts_every_request_real_by_hour_only_real_visitors() {
    let c = Ctx::new();
    for back in [1, 2, 3] {
        c.traffic(back, 1, &[], Some(7));
    }
    let q = quiet::quiet_profile(c.s()).await.unwrap();
    assert_eq!((q.traffic_by_hour, q.all_by_hour), (vec![2; 24], vec![14; 24]));
}

// --- QuietWindowTest --------------------------------------------------------------------------------------------------

/// A learned quiet slot (three days where only `slot` is empty).
async fn window(slot: i64, moments: &[f64]) -> Vec<bool> {
    let c = Ctx::new();
    if slot != 9 {
        for back in [1, 2, 3] {
            c.traffic(back, 10, &[(slot, 0)], None);
        }
    }
    assert_eq!(quiet::quiet_profile(c.s()).await.unwrap().slot as i64, slot);
    let mut out = Vec::new();
    for m in moments {
        out.push(quiet::in_quiet_window(c.s(), *m).await.unwrap());
    }
    out
}

#[tokio::test]
async fn two_hour_window_boundaries() {
    let got =
        window(9, &[utc(2026, 11, 25, 4, 29, 59), utc(2026, 11, 25, 4, 30, 0), utc(2026, 11, 25, 6, 29, 59), utc(2026, 11, 25, 6, 30, 0)])
            .await;
    assert_eq!(got, [false, true, true, false]);
}

#[tokio::test]
async fn window_wraps_past_midnight() {
    let got =
        window(46, &[utc(2026, 11, 25, 22, 59, 0), utc(2026, 11, 25, 23, 0, 0), utc(2026, 11, 26, 0, 59, 0), utc(2026, 11, 26, 1, 0, 0)])
            .await;
    assert_eq!(got, [false, true, true, false]);
    let got =
        window(0, &[utc(2026, 11, 25, 23, 59, 0), utc(2026, 11, 26, 0, 0, 0), utc(2026, 11, 26, 1, 59, 0), utc(2026, 11, 26, 2, 0, 0)])
            .await;
    assert_eq!(got, [false, true, true, false]);
}

#[tokio::test]
async fn window_is_in_utc() {
    // Python also ran this under TZ=XYZ-14; the Rust code never reads the local zone for the window.
    assert_eq!(window(9, &[utc(2026, 11, 25, 4, 30, 0), utc(2026, 11, 25, 18, 30, 0)]).await, [true, false]);
}

#[test]
fn next_slot_cases() {
    assert_eq!(next_slot(9, utc(2026, 11, 25, 3, 0, 0)) as f64, utc(2026, 11, 25, 4, 30, 0));
    assert_eq!(next_slot(9, utc(2026, 11, 25, 4, 30, 0)) as f64, utc(2026, 11, 25, 4, 30, 0));
    assert_eq!(next_slot(9, utc(2026, 11, 25, 4, 30, 1)) as f64, utc(2026, 11, 26, 4, 30, 0));
    assert_eq!(next_slot(47, utc(2026, 11, 25, 23, 45, 0)) as f64, utc(2026, 11, 26, 23, 30, 0));
    assert_eq!(next_slot(9, utc(2026, 11, 30, 5, 0, 0)) as f64, utc(2026, 12, 1, 4, 30, 0));
    assert_eq!(next_slot(0, utc(2026, 12, 31, 0, 0, 1)) as f64, utc(2027, 1, 1, 0, 0, 0));
    // A fractional earliest time rounds to the next slot start, never before it.
    assert_eq!(next_slot(9, utc(2026, 11, 25, 4, 30, 0) + 0.5) as f64, utc(2026, 11, 26, 4, 30, 0));
}
