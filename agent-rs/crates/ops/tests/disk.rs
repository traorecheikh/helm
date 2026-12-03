//! Docker disk cleanup (Python test_platform `DiskTest`, test_routes `ExtraGetTest.test_cached_member_reads`,
//! `ExtraWriteTest.test_disk_clean*`, `PlatformRoutesTest.test_bad_inputs_are_400`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::{OWNER_ONLY, app, events_of};
use helm_core::runner::RunError;
use helm_core::testing::TestApp;
use helm_ops::OpsState;
use helm_ops::disk;
use pretty_assertions::assert_eq;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

fn img(key: &str) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(key.as_bytes())))
}

fn image_line(key: &str, repo: &str, tag: &str, size: &str) -> String {
    json!({"Containers": "N/A", "CreatedAt": "2026-11-30 10:00:00 +0000 UTC", "CreatedSince": "2 days ago", "Digest": "<none>",
           "ID": img(key), "Repository": repo, "SharedSize": "N/A", "Size": size, "Tag": tag, "UniqueSize": "N/A", "VirtualSize": size})
    .to_string()
}

fn dangling() -> Vec<String> {
    vec![image_line("d1", "<none>", "<none>", "300MB"), image_line("d2", "<none>", "<none>", "1.5GB")]
}

fn all_images() -> Vec<String> {
    let mut v = vec![
        image_line("nginx", "nginx", "1.27", "187MB"),
        image_line("app", "registry/app", "latest", "250MB"),
        image_line("redis", "redis", "7", "120MB"),
        image_line("oldapp", "registry/app", "v1", "450MB"),
    ];
    v.extend(dangling());
    v
}

/// Python test_platform `DOCKER_DF`.
pub fn docker_df() -> String {
    [
        json!({"Active": "3", "Reclaimable": "570MB (31%)", "Size": "1.5GB", "TotalCount": "6", "Type": "Images"}),
        json!({"Active": "2", "Reclaimable": "12.5MB (40%)", "Size": "31.25MB", "TotalCount": "4", "Type": "Containers"}),
        json!({"Active": "1", "Reclaimable": "0B (0%)", "Size": "220MB", "TotalCount": "1", "Type": "Local Volumes"}),
        json!({"Active": "4", "Reclaimable": "2GB", "Size": "2.5GB", "TotalCount": "130", "Type": "Build Cache"}),
    ]
    .iter()
    .map(|r| format!("{r}\n"))
    .collect()
}

fn preview_run(t: &TestApp, images: &[String], stopped: &str, df: &str) {
    let inspect: Vec<Value> = [("c1", "nginx"), ("c2", "app"), ("c3", "app")]
        .iter()
        .map(|(c, i)| json!({"Id": c, "Name": format!("/{c}"), "Image": img(i), "Config": {"Image": i}}))
        .collect();
    t.runner.on(&["docker", "system", "df"], df);
    t.runner.on(&["docker", "ps", "-aq"], "c1\nc2\nc3\n");
    t.runner.on(&["docker", "inspect"], &Value::Array(inspect).to_string());
    t.runner.on(&["docker", "images", "--no-trunc"], &format!("{}\n", images.join("\n")));
    t.runner.on(&["docker", "images", "--no-trunc", "-f", "dangling=true"], &format!("{}\n", dangling().join("\n")));
    t.runner.on(&["docker", "ps", "-a", "-q"], stopped);
}

fn items(p: &helm_ops::dto::DiskPreview) -> Vec<(String, i64, i64)> {
    p.items.iter().map(|i| (i.id.clone(), i.count, i.bytes)).collect()
}

#[tokio::test]
async fn preview() {
    let t = app();
    preview_run(&t, &all_images(), "c3\nc4\n", &docker_df());
    let out = disk::disk_preview(t.state.clone()).await.unwrap();
    assert_eq!(
        items(&out),
        vec![
            ("build_cache".to_owned(), 126, 2_000_000_000),
            ("dangling_images".to_owned(), 2, 1_800_000_000),
            ("unused_images".to_owned(), 2, 570_000_000),
            ("stopped_containers".to_owned(), 2, 12_500_000)
        ]
    );
    assert_eq!(out.total_bytes, 2_000_000_000 + 1_800_000_000 + 570_000_000 + 12_500_000);
    assert!(t.runner.called(&["docker", "ps", "-a", "-q", "-f", "status=exited", "-f", "status=created", "-f", "status=dead"]));
}

#[tokio::test]
async fn preview_on_a_clean_host() {
    let t = app();
    let df = [
        json!({"Active": "0", "Reclaimable": "0B", "Size": "0B", "TotalCount": "0", "Type": "Images"}),
        json!({"Active": "0", "Reclaimable": "12MB (100%)", "Size": "12MB", "TotalCount": "0", "Type": "Containers"}),
    ]
    .iter()
    .map(Value::to_string)
    .collect::<Vec<_>>()
    .join("\n");
    t.runner.on(&["docker", "system", "df"], &df);
    t.runner.on(&["docker", "ps"], "");
    t.runner.on(&["docker", "images"], "");
    let out = disk::disk_preview(t.state.clone()).await.unwrap();
    assert_eq!(out.total_bytes, 0, "no stopped container: their reclaimable bytes are not counted");
    let ids: Vec<(String, i64)> = out.items.iter().map(|i| (i.id.clone(), i.count)).collect();
    assert_eq!(
        ids,
        [("build_cache", 0), ("dangling_images", 0), ("unused_images", 0), ("stopped_containers", 0)].map(|(a, b)| (a.to_owned(), b))
    );
}

#[tokio::test]
async fn preview_without_docker() {
    let t = app();
    let out = disk::disk_preview(t.state.clone()).await.unwrap();
    assert_eq!(out.total_bytes, 0, "every command answers nothing");
}

#[tokio::test]
async fn preview_more_active_than_total_cache() {
    let t = app();
    t.runner.on(
        &["docker", "system", "df"],
        &json!({"Active": "9", "Reclaimable": null, "Size": "1GB", "TotalCount": "3", "Type": "Build Cache"}).to_string(),
    );
    let out = disk::disk_preview(t.state.clone()).await.unwrap();
    assert_eq!(items(&out)[0], ("build_cache".to_owned(), 0, 0));
}

#[tokio::test]
async fn preview_with_odd_docker_answers() {
    let t = app();
    t.runner.on(&["docker", "system", "df"], "not json\n");
    assert_eq!(disk::disk_preview(t.state.clone()).await.unwrap_err().status().as_u16(), 400, "Python: json.loads raises ValueError");
    t.runner.on(&["docker", "system", "df"], &json!({"TotalCount": "lots", "Type": "Build Cache"}).to_string());
    assert_eq!(disk::disk_preview(t.state.clone()).await.unwrap_err().status().as_u16(), 400, "Python: int() raises ValueError");
    t.runner.on(&["docker", "system", "df"], &json!({"Size": "1GB"}).to_string());
    assert_eq!(disk::disk_preview(t.state.clone()).await.unwrap_err().status().as_u16(), 500, "Python: KeyError");
    t.runner
        .on(&["docker", "system", "df"], &json!({"Type": "Build Cache", "TotalCount": 7, "Active": 2, "Reclaimable": "1kB"}).to_string());
    assert_eq!(items(&disk::disk_preview(t.state.clone()).await.unwrap())[0], ("build_cache".to_owned(), 5, 1000), "numbers as numbers");
}

#[tokio::test]
async fn preview_counts_a_multi_tagged_image_once() {
    let t = app();
    let mut twice = all_images();
    twice.push(image_line("redis", "redis", "latest", "120MB"));
    preview_run(&t, &twice, "c3\nc4\n", &docker_df());
    let out = disk::disk_preview(t.state.clone()).await.unwrap();
    assert_eq!(items(&out)[2], ("unused_images".to_owned(), 2, 570_000_000));
}

fn clean_run(t: &TestApp) {
    t.runner.on(&["docker", "container", "prune"], "Deleted Containers:\n4f0c1e\n\nTotal reclaimed space: 12.5MB\n");
    t.runner.on(
        &["docker", "image", "prune", "-f", "-a"],
        "Deleted Images:\nuntagged: redis:7\ndeleted: sha256:abc\n\nTotal reclaimed space: 1.5GB\n",
    );
    t.runner.on(&["docker", "builder", "prune"], "ID\t\tRECLAIMABLE\tSIZE\tLAST ACCESSED\nxyz\ttrue\t120MB\t2 days ago\nTotal:\t2GB\n");
}

fn argvs(t: &TestApp) -> Vec<Vec<String>> {
    t.runner.calls().into_iter().map(|c| c.argv).collect()
}

#[tokio::test]
async fn clean_everything() {
    let t = app();
    clean_run(&t);
    t.state.cache.set("dockerdf", json!({}));
    t.state.cache.set("disk_preview", json!({}));
    let chosen =
        disk::clean_choice(Some(&json!(["build_cache", "dangling_images", "unused_images", "stopped_containers", "build_cache"]))).unwrap();
    assert_eq!(chosen, ["build_cache", "dangling_images", "unused_images", "stopped_containers"], "duplicates dropped, order kept");
    let freed = disk::disk_clean(&t.state, &chosen).await.unwrap();
    assert_eq!(freed, 12_500_000 + 1_500_000_000 + 2_000_000_000);
    assert_eq!(
        argvs(&t),
        [
            vec!["docker", "container", "prune", "-f"],
            vec!["docker", "image", "prune", "-f", "-a"],
            vec!["docker", "builder", "prune", "-f", "-a"]
        ],
        "pruning all images already removes the dangling ones, each command runs once"
    );
    assert!(!t.state.cache.contains("dockerdf"));
    assert!(!t.state.cache.contains("disk_preview"));
    let event = events_of(&t.state, "cleanup_done").remove(0);
    assert_eq!(event["type"], json!("system"));
    assert_eq!(event["freedBytes"], json!(freed));
    assert_eq!(event["message"], json!(format!("Freed {}", helm_core::util::human(freed as f64, false))));
    assert_eq!(event["messageFr"], json!(format!("{} libérés", helm_core::util::human(freed as f64, true))));
    assert_eq!(event["title"], json!("Cleanup done"));
    assert_eq!(event["titleFr"], json!("Nettoyage terminé"));
    assert!(t.state.module::<OpsState>().clean_lock.try_lock().is_ok(), "the lock is free again");
}

#[tokio::test]
async fn clean_dangling_only_and_nothing_reclaimed() {
    let t = app();
    t.runner.on(&["docker", "image", "prune"], "Total reclaimed space: 0B\n");
    assert_eq!(disk::disk_clean(&t.state, &["dangling_images".into()]).await.unwrap(), 0);
    assert_eq!(argvs(&t), [vec!["docker", "image", "prune", "-f"]]);
    let t = app();
    assert_eq!(disk::disk_clean(&t.state, &["stopped_containers".into()]).await.unwrap(), 0, "docker gone: nothing parsed, nothing freed");
    let last = events_of(&t.state, "cleanup_done").pop().unwrap();
    assert_eq!(last["message"], json!(format!("Freed {}", helm_core::util::human(0.0, false))));
}

#[tokio::test]
async fn clean_refuses_bad_choices() {
    for items in
        [json!([]), json!(["everything"]), json!(["build_cache", "volumes"]), json!("build_cache"), json!(null), json!([{}]), json!([1])]
    {
        assert_eq!(disk::clean_choice(Some(&items)).unwrap_err().to_string(), "Choose what to clean", "{items}");
    }
    assert!(disk::clean_choice(None).is_err());
}

#[tokio::test]
async fn clean_is_one_at_a_time() {
    let t = app();
    let ops = t.state.module::<OpsState>();
    let guard = ops.clean_lock.try_lock().unwrap();
    let e = disk::disk_clean(&t.state, &["build_cache".into()]).await.unwrap_err();
    assert_eq!(e.to_string(), "Busy, try again");
    drop(guard);
    assert!(t.runner.calls().is_empty());
    assert!(events_of(&t.state, "cleanup_done").is_empty());
}

#[tokio::test]
async fn clean_survives_a_failing_docker() {
    // Python's test raises from run(): Rust's run() cannot raise (a failed command prints nothing), so the cleanup
    // ends normally with nothing freed and the lock released.
    let t = app();
    t.runner.on_fn(&["docker"], |_| Err(RunError::Io("daemon died".into())));
    assert_eq!(disk::disk_clean(&t.state, &["build_cache".into()]).await.unwrap(), 0);
    assert!(t.state.module::<OpsState>().clean_lock.try_lock().is_ok());
}

// ------------------------------------------------------------------------------------------------ through the API

#[tokio::test]
async fn preview_route_is_cached_for_every_phone() {
    let t = app();
    preview_run(&t, &all_images(), "c3\nc4\n", &docker_df());
    let r = t.get(&t.member, "/disk/preview").await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json()["totalBytes"], json!(4_382_500_000i64));
    assert_eq!(r.json()["items"][0], json!({"id": "build_cache", "count": 126, "bytes": 2_000_000_000i64}));
    let r = t.get(&t.owner, "/disk/preview").await;
    assert_eq!(r.status, 200);
    assert_eq!(t.runner.calls_to(&["docker", "system", "df"]).len(), 1, "served from the cache the second time");
}

#[tokio::test]
async fn clean_route() {
    let t = app();
    clean_run(&t);
    let r = t.post(&t.owner, "/disk/clean", &json!({"items": ["build_cache", "dangling_images"]})).await;
    assert_eq!((r.status.as_u16(), r.json()), (200, json!({"freedBytes": 2_000_000_000i64})));
    let rows = t.audit_rows();
    assert_eq!((rows[0].1.as_str(), rows[0].2.as_str()), ("disk_clean", "build_cache,dangling_images"));
    let r = t.post(&t.owner, "/disk/clean", &json!({"items": ["build_cache", "build_cache"]})).await;
    assert_eq!(r.status, 200);
    assert_eq!(t.audit_rows()[0].2, "build_cache,build_cache", "the audit keeps the list as sent");
}

#[tokio::test]
async fn clean_route_refusals() {
    let t = app();
    for body in [json!({}), json!({"items": "build_cache"}), json!({"items": []}), json!({"items": ["rm -rf /"]}), json!({"items": null})] {
        let r = t.request(http::Method::POST, "/disk/clean").signed(&t.owner).json(&body).french().send().await;
        assert_eq!((r.status.as_u16(), r.error()), (400, "Choisissez quoi nettoyer".to_owned()), "{body}");
    }
    let r = t.post(&t.owner, "/disk/clean", &json!({"items": [{}]})).await;
    assert_eq!(r.status, 400, "unhashable items");
    let r = t.post(&t.owner, "/disk/clean", &json!({"items": ["everything"]})).await;
    assert_eq!((r.status.as_u16(), r.error()), (400, "Choose what to clean".to_owned()));
    let r = t.post(&t.owner, "/disk/clean", &json!([1, 2])).await;
    assert_eq!(r.status, 400, "not an object: no items");
    let r = t.request(http::Method::POST, "/disk/clean").signed(&t.owner).body("{bad").send().await;
    assert_eq!(r.status, 400, "not JSON");
    let r = t.post(&t.member, "/disk/clean", &json!({"items": ["build_cache"]})).await;
    assert_eq!((r.status.as_u16(), r.error()), (403, OWNER_ONLY.to_owned()));
    assert!(t.audit_rows().is_empty());
    assert!(t.runner.calls().is_empty());
}
