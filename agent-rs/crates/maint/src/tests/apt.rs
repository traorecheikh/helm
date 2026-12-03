//! `UpdatesTest` of `test_reboot.py`, `RebootReasonTest`, `AptTest` and `UnattendedTest` of `test_updates_vulns.py`.

use super::*;
use crate::apt::{self, Center};
use crate::seams::MaintState;
use pretty_assertions::assert_eq;

const LISTING: &str = "Listing...\nopenssl/bookworm-security 3.0.15-1 amd64 [upgradable from: 3.0.14-1]\n\
curl/bookworm 7.88.1-10+deb12u8 amd64 [upgradable from: 7.88.1-10+deb12u7]\n\
docker-ce/bookworm 5:27.0.3-1~debian.12~bookworm amd64 [upgradable from: 5:26.1.4-1~debian.12~bookworm]\n";

/// The scripted apt tools of `AptTest`: the listing, the held packages, `apt-get` answers per verb, every call.
#[derive(Default)]
struct Apt {
    listing: Mutex<String>,
    held: Mutex<String>,
    lc_all: Mutex<Option<String>>,
    /// verb (`update` / `upgrade`) -> (code, stdout, stderr).
    answers: Mutex<HashMap<String, (i32, String, String)>>,
    calls: Mutex<Vec<(Vec<String>, HashMap<String, String>)>>,
}

impl Apt {
    fn listing(&self, text: &str, held: &str) {
        *self.listing.lock().unwrap() = text.into();
        *self.held.lock().unwrap() = held.into();
    }

    fn answer(&self, verb: &str, code: i32, stdout: &str, stderr: &str) {
        self.answers.lock().unwrap().insert(verb.into(), (code, stdout.into(), stderr.into()));
    }

    fn calls(&self) -> Vec<(Vec<String>, HashMap<String, String>)> {
        self.calls.lock().unwrap().clone()
    }
}

fn apt_ctx() -> (Ctx, Arc<Apt>) {
    let c = Ctx::new();
    let a = Arc::new(Apt::default());
    *a.listing.lock().unwrap() = "Listing...".into();
    let x = a.clone();
    c.program("apt", move |_, env| {
        *x.lc_all.lock().unwrap() = env.get("LC_ALL").cloned();
        ok(&format!("{}\n", x.listing.lock().unwrap()))
    });
    let x = a.clone();
    c.program("apt-mark", move |args, _| ok(&if args == ["showhold"] { x.held.lock().unwrap().clone() } else { String::new() }));
    let x = a.clone();
    c.program("apt-get", move |args, env| {
        x.calls.lock().unwrap().push((args.to_vec(), env.clone()));
        let verb = if args.last().map(String::as_str) == Some("update") { "update" } else { "upgrade" };
        let (code, out, err) = x.answers.lock().unwrap().get(verb).cloned().unwrap_or((0, String::new(), String::new()));
        exit(code, &out, &err)
    });
    c.program("show-env", |args, env| {
        let code = args.first().map_or(0, |a| a.parse().unwrap());
        exit(code, &format!("FOO={}\n", env.get("FOO").cloned().unwrap_or_default()), "")
    });
    (c, a)
}

fn running(c: &Ctx) -> bool {
    c.s().module::<MaintState>().updates_running.load(Ordering::SeqCst)
}

fn pkg(name: &str, from: &str, to: &str, group: &str) -> crate::dto::PendingPackage {
    crate::dto::PendingPackage { name: name.into(), from: from.into(), to: to.into(), group: group.into() }
}

// --- RebootReasonTest -----------------------------------------------------------------------------------------------

fn pkgs(c: &Ctx, names: &[&str]) {
    c.write(&c.s().config.paths.reboot_required_pkgs(), &format!("{}\n", names.join("\n")));
}

#[test]
fn reboot_reason_unknown_packages() {
    let c = Ctx::new();
    assert_eq!(
        apt::reboot_reason(c.s()),
        ("Some updates need a restart to take effect".to_owned(), "Certaines mises à jour demandent un redémarrage".to_owned())
    );
    pkgs(&c, &["linux-firmware", "linux-headers-6.1.0-28-amd64", ""]);
    assert_eq!(apt::reboot_reason(c.s()).0, "Some updates need a restart to take effect");
}

#[test]
fn reboot_reason_one_kernel() {
    let c = Ctx::new();
    pkgs(&c, &["linux-image-6.1.0-28-amd64", "linux-image-6.1.0-28-amd64"]);
    assert_eq!(apt::reboot_reason(c.s()), ("New kernel 6.1.0-28 is installed".to_owned(), "Nouveau noyau 6.1.0-28 installé".to_owned()));
}

#[test]
fn reboot_reason_kernel_and_libraries() {
    let c = Ctx::new();
    pkgs(&c, &["openssl", "linux-image-6.1.0-28-amd64", "libssl3", "linux-firmware"]);
    assert_eq!(
        apt::reboot_reason(c.s()),
        (
            "New kernel 6.1.0-28, libssl3 and openssl are installed".to_owned(),
            "Nouveau noyau 6.1.0-28, libssl3 et openssl installés".to_owned()
        )
    );
}

#[test]
fn reboot_reason_names_at_most_three_other_packages() {
    let c = Ctx::new();
    pkgs(&c, &["e", "d", "c", "b", "a", "dbus"]);
    assert_eq!(apt::reboot_reason(c.s()).0, "a, b and c are installed");
}

// --- apt_pending / updates_center -----------------------------------------------------------------------------------

#[tokio::test]
async fn pending_groups_security_system_and_held() {
    let (c, a) = apt_ctx();
    a.listing(LISTING, "docker-ce\n\n");
    let (pending, held) = apt::apt_pending(c.s()).await.unwrap();
    assert_eq!(held, ["docker-ce"]);
    assert_eq!(
        pending,
        [
            pkg("openssl", "3.0.14-1", "3.0.15-1", "security"),
            pkg("curl", "7.88.1-10+deb12u7", "7.88.1-10+deb12u8", "system"),
            pkg("docker-ce", "5:26.1.4-1~debian.12~bookworm", "5:27.0.3-1~debian.12~bookworm", "held"),
        ]
    );
    assert_eq!(a.lc_all.lock().unwrap().as_deref(), Some("C"), "apt output is parsed, so it must not be translated");
    assert_eq!(
        serde_json::to_value(&pending[0]).unwrap(),
        json!({"name": "openssl", "from": "3.0.14-1", "to": "3.0.15-1", "group": "security"})
    );
}

#[tokio::test]
async fn pending_list_is_capped() {
    let (c, a) = apt_ctx();
    let text: String = std::iter::once("Listing...\n".to_owned())
        .chain((0..400).map(|i| format!("pkg{i}/bookworm 2 amd64 [upgradable from: 1]\n")))
        .collect();
    a.listing(&text, "");
    assert_eq!(apt::apt_pending(c.s()).await.unwrap().0.len(), 300);
}

#[tokio::test]
async fn pending_without_apt_mark_or_apt() {
    let (c, a) = apt_ctx();
    a.listing(LISTING, "");
    c.remove_program("apt-mark");
    let (pending, held) = apt::apt_pending(c.s()).await.unwrap();
    assert_eq!((pending.len(), held.len()), (3, 0));
    c.remove_program("apt");
    let e = apt::apt_pending(c.s()).await.unwrap_err();
    assert!(matches!(e, ApiError::Internal(_)), "{e:?}");
    assert!(e.to_string().contains("apt"), "{e}");
    c.runner().on_timeout(&["apt"]);
    assert!(apt::apt_pending(c.s()).await.is_err());
}

#[tokio::test]
async fn updates_center() {
    let (c, a) = apt_ctx();
    a.listing(LISTING, "curl\n");
    pkgs(&c, &["linux-image-6.1.0-28-amd64"]);
    c.write(&c.s().config.proc_file("sys/kernel/osrelease"), "6.1.0-27-amd64\n");
    let center = apt::updates_center(c.s()).await.unwrap();
    let groups: Vec<&str> = center.pending.iter().map(|p| p.group.as_str()).collect();
    assert_eq!(groups, ["security", "held", "system"]);
    assert_eq!(center.held, ["curl"]);
    assert_eq!(center.reason, ("New kernel 6.1.0-28 is installed".to_owned(), "Nouveau noyau 6.1.0-28 installé".to_owned()));
    assert_eq!(center.running_kernel, "6.1.0-27-amd64");
    assert_eq!((center.unattended.installed, center.kernel_pending, center.microcode_pending), (false, false, false));
    let v = apt::center_value(&center);
    let keys: Vec<&String> = v.keys().collect();
    assert_eq!(
        keys,
        ["pending", "held", "rebootReason", "rebootReasonFr", "runningKernel", "unattended", "kernelPending", "microcodePending"]
    );
}

#[tokio::test]
async fn running_kernel_falls_back_to_uname() {
    let (c, _) = apt_ctx();
    c.runner().on(&["uname", "-r"], "6.8.0-generic\n");
    assert_eq!(apt::updates_center(c.s()).await.unwrap().running_kernel, "6.8.0-generic");
}

#[tokio::test]
async fn needrestart_reports_kernel_and_microcode() {
    let (c, _) = apt_ctx();
    assert_eq!(apt::needrestart_status(c.s()).await, (false, false));
    assert!(!c.runner().called(&["needrestart"]), "not asked when missing");
    for (out, expected) in [
        ("NEEDRESTART-KSTA: 3\nNEEDRESTART-UCSTA: 2\n", (true, true)),
        ("NEEDRESTART-KSTA: 2\nNEEDRESTART-UCSTA: 1\n", (true, false)),
        ("NEEDRESTART-KSTA: 1\n", (false, false)),
        ("", (false, false)),
    ] {
        let out = out.to_owned();
        c.program("needrestart", move |args, _| {
            assert_eq!(args, ["-b", "-r", "l"]);
            ok(&out)
        });
        assert_eq!(apt::needrestart_status(c.s()).await, expected);
    }
}

// --- host_command -----------------------------------------------------------------------------------------------------

#[tokio::test]
async fn host_command_runs_in_a_collected_transient_unit_even_after_a_failed_one() {
    let (c, _) = apt_ctx();
    c.use_systemd();
    let argv = |a: &[&str]| a.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    apt::host_command(c.s(), "helm-apt", &argv(&["show-env"]), &[], Duration::from_secs(30)).await.unwrap();
    c.systemd.fail("helm-apt.service"); // a previous run crashed: the unit stays loaded as failed
    let out =
        apt::host_command(c.s(), "helm-apt", &argv(&["show-env", "7"]), &[("FOO", "bar baz")], Duration::from_secs(30)).await.unwrap();
    assert_eq!((out.code, out.stdout.trim()), (Some(7), "FOO=bar baz"));
    let calls = c.systemd.calls(&[]);
    let run = &calls[calls.len() - 1];
    assert_eq!(calls[calls.len() - 2], ["systemctl", "reset-failed", "helm-apt.service"]);
    assert_eq!(run[..7], ["systemd-run", "--unit=helm-apt", "--collect", "--wait", "--pipe", "--quiet", "-p"]);
    assert!(run.contains(&"TimeoutStartSec=infinity".to_owned()));
    assert!(run.contains(&"--setenv=FOO=bar baz".to_owned()));
    assert_eq!(run[run.len() - 2..], ["show-env", "7"]);
    assert!(!c.systemd.units().contains_key("helm-apt.service"));
}

#[tokio::test]
async fn host_command_without_systemd_runs_directly_with_the_env() {
    let (c, _) = apt_ctx();
    assert!(!c.s().config.paths.systemd_runtime.is_dir());
    let out = apt::host_command(c.s(), "helm-apt", &["show-env".to_owned(), "3".to_owned()], &[("FOO", "direct")], Duration::from_secs(30))
        .await
        .unwrap();
    assert_eq!((out.code, out.stdout.trim()), (Some(3), "FOO=direct"));
}

#[tokio::test]
async fn host_command_without_systemd_run_binary_runs_directly() {
    let (c, _) = apt_ctx();
    std::fs::create_dir_all(&c.s().config.paths.systemd_runtime).unwrap();
    let out = apt::host_command(c.s(), "helm-apt", &["show-env".to_owned()], &[("FOO", "x")], Duration::from_secs(30)).await.unwrap();
    assert_eq!(out.stdout.trim(), "FOO=x");
    assert!(!c.runner().called(&["systemctl"]));
    assert!(!c.runner().called(&["systemd-run"]));
}

#[tokio::test]
async fn host_command_timeout_is_an_error() {
    let (c, _) = apt_ctx();
    c.runner().install("hang");
    c.runner().on_timeout(&["hang"]);
    let e = apt::host_command(c.s(), "helm-apt", &["hang".to_owned()], &[], Duration::from_millis(500)).await.unwrap_err();
    assert!(matches!(e, RunError::Timeout(..)), "{e:?}");
}

// --- updates_job ------------------------------------------------------------------------------------------------------

/// The background rescan `updates_job` starts: a host-only Trivy scan.
async fn wait_host_rescan(c: &Ctx) {
    for _ in 0..200 {
        if c.runner().called(&["trivy", "rootfs"]) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("no host rescan");
}

fn with_trivy(c: &Ctx) {
    c.program("trivy", |_, _| ok("{\"Results\": []}"));
}

#[tokio::test]
async fn upgrade_refreshes_lists_and_takes_new_dependencies() {
    let (c, a) = apt_ctx();
    c.use_systemd();
    a.listing("Listing...\nopenssl/bookworm-security 3.0.15-1 amd64 [upgradable from: 3.0.14-1]\n", "");
    a.answer("upgrade", 0, "2 upgraded, 1 newly installed\n", "");
    apt::updates_job(c.s().clone(), None).await;
    let calls = a.calls();
    assert_eq!(calls[0].0.last().unwrap(), "update");
    let upgrade = &calls[1].0;
    assert!(upgrade.contains(&"--with-new-pkgs".to_owned()));
    assert_eq!(upgrade.last().unwrap(), "upgrade");
    let env: HashMap<String, String> = calls[1].1.clone();
    assert_eq!(
        env,
        HashMap::from([
            ("DEBIAN_FRONTEND".to_owned(), "noninteractive".to_owned()),
            ("NEEDRESTART_MODE".to_owned(), "l".to_owned()),
            ("APT_LISTCHANGES_FRONTEND".to_owned(), "none".to_owned())
        ])
    );
    let runs = c.systemd.calls(&["systemd-run"]);
    assert!(!runs.is_empty() && runs.iter().all(|r| r.contains(&"--collect".to_owned()) && r.contains(&"--wait".to_owned())), "{runs:?}");
    assert!(!c.s().config.paths.updates_flag().exists());
    assert_eq!(c.event("updates_done")["count"], json!(2));
    assert_eq!(c.event("updates_started")["count"], json!(1));
}

#[tokio::test]
async fn upgrade_without_systemd_runs_apt_directly() {
    let (c, a) = apt_ctx();
    apt::updates_job(c.s().clone(), None).await;
    assert!(c.systemd.calls(&["systemd-run"]).is_empty());
    assert_eq!(a.calls().len(), 2);
    assert_eq!(a.calls()[1].1["DEBIAN_FRONTEND"], "noninteractive");
}

#[tokio::test]
async fn targeted_upgrade() {
    let (c, a) = apt_ctx();
    c.use_systemd();
    a.listing(LISTING, "");
    apt::updates_job(c.s().clone(), Some(vec!["openssl".into(), "libssl3".into(), "zlib1g".into()])).await;
    assert_eq!(a.calls()[1].0[a.calls()[1].0.len() - 5..], ["install", "--only-upgrade", "openssl", "libssl3", "zlib1g"]);
    assert_eq!(c.event("updates_started")["count"], json!(3));
}

#[tokio::test]
async fn failure_is_reported_with_apt_stderr() {
    let (c, a) = apt_ctx();
    c.use_systemd();
    a.answer("upgrade", 100, "", "E: Sub-process /usr/bin/dpkg returned an error code (1)\n");
    c.s().module::<MaintState>().updates_running.store(true, Ordering::SeqCst);
    apt::updates_job(c.s().clone(), None).await;
    assert!(c.event("updates_failed")["message"].as_str().unwrap().contains("dpkg returned an error code"));
    assert!(!running(&c));
}

#[tokio::test]
async fn failed_list_refresh_does_not_stop_the_upgrade() {
    let (c, a) = apt_ctx();
    c.use_systemd();
    a.answer("update", 100, "", "E: 404 Not Found\n");
    apt::updates_job(c.s().clone(), None).await;
    assert_eq!(a.calls().last().unwrap().0.last().unwrap(), "upgrade");
    assert!(c.kinds().contains(&"updates_done".to_owned()));
}

#[tokio::test]
async fn job_reports_a_missing_apt_and_cleans_up() {
    let (c, _) = apt_ctx();
    with_trivy(&c);
    c.remove_program("apt");
    c.s().module::<MaintState>().updates_running.store(true, Ordering::SeqCst);
    let stale = apt::updates_center(c.s()).await.err();
    assert!(stale.is_some());
    c.s().cache.set("updates_center", "stale".to_owned());
    apt::updates_job(c.s().clone(), None).await;
    assert_eq!(c.kinds(), ["updates_failed"]);
    assert!(c.event("updates_failed")["message"].as_str().unwrap().contains("apt"));
    assert!(!c.s().config.paths.updates_flag().exists());
    assert!(!running(&c));
    assert!(!c.s().cache.contains("updates_center"));
    wait_host_rescan(&c).await;
    // host_only: no image is scanned.
    assert!(!c.runner().calls().iter().any(|x| x.argv.contains(&"--image-src".to_owned())));
}

#[tokio::test]
async fn failure_message_falls_back_to_stdout_then_a_generic_text() {
    let (c, a) = apt_ctx();
    a.listing(LISTING, "");
    a.answer("upgrade", 100, "Reading lists\nE: Unable to fetch some archives\n", "");
    apt::updates_job(c.s().clone(), None).await;
    assert_eq!(c.event("updates_failed")["message"], "E: Unable to fetch some archives");
    a.answer("upgrade", 1, "", "");
    apt::updates_job(c.s().clone(), None).await;
    assert_eq!(c.event("updates_failed")["message"], "apt-get failed");
    assert!(!c.kinds().contains(&"updates_done".to_owned()));
}

#[tokio::test]
async fn success_counts_marks_the_security_batch_and_announces_the_restart() {
    let (c, a) = apt_ctx();
    a.listing(LISTING, "docker-ce\n");
    c.write(&c.s().config.paths.reboot_required, "");
    a.answer("upgrade", 0, "3 upgraded, 1 newly installed, 0 to remove and 1 not upgraded.\n", "");
    apt::updates_job(c.s().clone(), None).await;
    assert_eq!(c.event("updates_started")["count"], json!(2), "held packages are not installed");
    let done = c.event("updates_done");
    assert_eq!(
        (done["count"].clone(), done["rebootRequired"].clone(), done["message"].clone()),
        (json!(3), json!(true), json!("3 packages updated. A restart is needed."))
    );
    assert!(done["messageFr"].as_str().unwrap().contains("Un redémarrage est nécessaire"));
    assert_eq!(c.rb()["security_batch_at"], json!(NOW as i64));
    let center: Center = c.s().cache.get("updates_center").unwrap();
    assert_eq!(center.pending[0].name, "openssl");
    let envs: Vec<String> = a.calls().iter().map(|x| x.1["DEBIAN_FRONTEND"].clone()).collect();
    assert_eq!(envs, ["noninteractive", "noninteractive"]);
}

#[tokio::test]
async fn success_without_security_updates_or_a_count() {
    let (c, a) = apt_ctx();
    a.listing("Listing...\ncurl/bookworm 2 amd64 [upgradable from: 1]\n", "");
    a.answer("upgrade", 0, "Nothing to do\n", "");
    apt::updates_job(c.s().clone(), None).await;
    let done = c.event("updates_done");
    assert_eq!(
        (done["count"].clone(), done["rebootRequired"].clone(), done["message"].clone()),
        (json!(0), json!(false), json!("0 packages updated"))
    );
    assert!(!c.rb().contains_key("security_batch_at"));
}

#[tokio::test]
async fn targeted_job_announces_the_requested_packages() {
    let (c, a) = apt_ctx();
    a.listing(LISTING, "");
    apt::updates_job(c.s().clone(), Some(vec!["openssl".into(), "libssl3".into(), "zlib1g".into()])).await;
    assert_eq!(c.event("updates_started")["count"], json!(3));
    let last = a.calls().last().unwrap().0.clone();
    assert_eq!(last[last.len() - 5..], ["install", "--only-upgrade", "openssl", "libssl3", "zlib1g"]);
}

#[tokio::test]
async fn empty_package_list_means_everything() {
    let (c, a) = apt_ctx();
    a.listing(LISTING, "");
    apt::updates_job(c.s().clone(), Some(Vec::new())).await;
    assert_eq!(a.calls().last().unwrap().0.last().unwrap(), "upgrade");
}

#[tokio::test]
async fn center_refresh_failure_after_the_job_drops_the_cache() {
    let (c, a) = apt_ctx();
    a.listing(LISTING, "");
    c.s().cache.set("updates_center", "stale".to_owned());
    // The listing works for the job, then fails for the refresh.
    let n = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let k = n.clone();
    c.program("apt", move |_, _| if k.fetch_add(1, Ordering::SeqCst) == 0 { ok(LISTING) } else { Err(RunError::NotFound("apt".into())) });
    apt::updates_job(c.s().clone(), None).await;
    assert!(!c.s().cache.contains("updates_center"));
    assert!(c.kinds().contains(&"updates_done".to_owned()));
}

#[tokio::test]
async fn flag_kept_while_apt_still_runs_after_a_client_timeout() {
    let (c, a) = apt_ctx();
    c.use_systemd();
    a.listing(LISTING, "");
    let sd = c.systemd.clone();
    // The upgrade outlives our wait: the client times out while helm-apt.service still runs.
    c.runner().on_fn(&["systemd-run"], move |cmd| {
        if cmd.argv.last().map(String::as_str) == Some("update") {
            return ok("");
        }
        sd.st.lock().unwrap().units.insert("helm-apt.service".into(), Unit { state: "active".into(), collect: true, next: String::new() });
        Err(RunError::Timeout("systemd-run".into(), 3600))
    });
    apt::updates_job(c.s().clone(), None).await;
    assert!(c.event("updates_failed")["message"].as_str().unwrap().contains("timed out"));
    assert!(c.s().config.paths.updates_flag().exists(), "dpkg is still running in helm-apt.service");
}

// --- clear_stale_updates_flag / updates_install -------------------------------------------------------------------------

#[tokio::test]
async fn stale_updates_flag_from_a_crash_is_cleared_at_start() {
    let (c, _) = apt_ctx();
    c.use_systemd();
    std::fs::write(c.s().config.paths.updates_flag(), "").unwrap();
    crate::startup(c.s()).await.unwrap();
    assert!(!c.s().config.paths.updates_flag().exists());
}

#[tokio::test]
async fn updates_flag_kept_while_apt_unit_runs() {
    let (c, _) = apt_ctx();
    c.use_systemd();
    std::fs::write(c.s().config.paths.updates_flag(), "").unwrap();
    c.systemd.set_units(&[("helm-apt.service", "active", "")]);
    apt::clear_stale_updates_flag(c.s()).await;
    assert!(c.s().config.paths.updates_flag().exists());
}

#[tokio::test]
async fn clear_flag_without_a_flag_does_not_ask_systemd() {
    let (c, _) = apt_ctx();
    c.use_systemd();
    apt::clear_stale_updates_flag(c.s()).await;
    assert!(c.systemd.calls(&[]).is_empty());
}

#[tokio::test]
async fn install_refused_while_busy_or_already_running() {
    let (c, a) = apt_ctx();
    c.deploying(true);
    let e = apt::updates_install(c.s(), None).await.unwrap_err();
    assert_eq!(e.to_string(), "A deployment or update is running, try again after it finishes");
    assert!(!running(&c));
    // dpkg alone does not block an install: apt waits for its lock itself.
    c.deploying(false);
    let lock = c.hold_apt_lock();
    c.s().module::<MaintState>().updates_running.store(true, Ordering::SeqCst);
    let e = apt::updates_install(c.s(), None).await.unwrap_err();
    assert_eq!(e.to_string(), "Updates are already running");
    drop(lock);
    assert!(a.calls().is_empty());
}

#[tokio::test]
async fn install_starts_the_job_in_the_background() {
    let (c, a) = apt_ctx();
    a.listing(LISTING, "");
    apt::updates_install(c.s(), Some(vec!["openssl".into()])).await.unwrap();
    assert!(running(&c), "the flag stays until the job itself clears it");
    for _ in 0..200 {
        if !running(&c) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(!running(&c));
    assert_eq!(a.calls().last().unwrap().0.last().unwrap(), "openssl");
}

#[tokio::test]
async fn fix_host_upgrades_the_fixable_host_packages() {
    let (c, a) = apt_ctx();
    let e = apt::vuln_fix_host(c.s()).await.unwrap_err();
    assert_eq!(e.to_string(), "Nothing to fix");
    c.save_json(
        "audit.json",
        &json!({"targets": [
            {"kind": "image", "findings": [{"package": "libimage", "fixable": true}]},
            {"kind": "host", "findings": [
                {"package": "openssl", "fixable": true}, {"package": "libc6", "fixable": false}, {"package": "openssl", "fixable": true},
                {"package": "bad name; rm", "fixable": true}, {"package": "curl", "fixable": true}, {"fixable": true}
            ]}
        ]}),
    );
    let packages = apt::vuln_fix_host(c.s()).await.unwrap();
    assert_eq!(packages, ["curl", "openssl"]);
    for _ in 0..200 {
        if !running(&c) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let last = a.calls().last().unwrap().0.clone();
    assert_eq!(last[last.len() - 4..], ["install", "--only-upgrade", "curl", "openssl"]);
}

// --- UnattendedTest ---------------------------------------------------------------------------------------------------

fn uu_ctx(installed: Option<bool>) -> Ctx {
    let c = Ctx::new();
    let called = Arc::new(Mutex::new(false));
    if let Some(enabled) = installed {
        c.runner().install("unattended-upgrade");
        let flag = called.clone();
        c.program("apt-config", move |_, _| {
            *flag.lock().unwrap() = true;
            ok(&format!("APT::Periodic::Unattended-Upgrade \"{}\";\n", u8::from(enabled)))
        });
    } else {
        c.runner().on_fn(&["apt-config"], |_| panic!("apt-config must not be asked"));
    }
    c
}

fn uu_log(c: &Ctx, text: &str) {
    c.write(&c.s().config.paths.uu_log, text);
}

#[tokio::test]
async fn unattended_not_installed() {
    let c = uu_ctx(None);
    let out = apt::unattended_status(c.s()).await;
    assert_eq!(
        serde_json::to_value(&out).unwrap(),
        json!({"installed": false, "enabled": false, "lastRun": null, "upgraded": [], "keptBack": [], "ok": null, "error": null})
    );
}

#[tokio::test]
async fn unattended_installed_but_disabled_and_no_log() {
    let c = uu_ctx(Some(false));
    let out = apt::unattended_status(c.s()).await;
    assert_eq!((out.installed, out.enabled, out.last_run), (true, false, None));
}

#[tokio::test]
async fn unattended_log_without_a_run() {
    let c = uu_ctx(Some(true));
    uu_log(&c, "2026-11-25 06:10:00,100 INFO Initial blacklist: \n");
    let out = apt::unattended_status(c.s()).await;
    assert_eq!((out.enabled, out.last_run, out.ok), (true, None, None));
}

#[tokio::test]
async fn unattended_only_the_last_run_counts() {
    let c = uu_ctx(Some(true));
    uu_log(
        &c,
        "2026-11-24 06:10:00,100 INFO Starting unattended upgrades script\n\
2026-11-24 06:10:05,000 INFO Packages that will be upgraded: bash\n\
2026-11-24 06:10:30,000 INFO All upgrades installed\n\
2026-11-25 06:12:00,100 INFO Starting unattended upgrades script\n\
2026-11-25 06:12:05,000 INFO Packages that are kept back: linux-image-amd64 docker-ce\n\
2026-11-25 06:12:30,000 ERROR dpkg returned an error code (1)\n",
    );
    let out = apt::unattended_status(c.s()).await;
    let local = chrono::NaiveDateTime::parse_from_str("2026-11-25 06:12:00", "%Y-%m-%d %H:%M:%S")
        .unwrap()
        .and_local_timezone(chrono::Local)
        .earliest()
        .unwrap()
        .timestamp();
    assert_eq!(out.last_run, Some(local));
    assert_eq!(
        (out.upgraded.clone(), out.kept_back.clone(), out.ok, out.error.clone()),
        (
            Vec::<String>::new(),
            vec!["linux-image-amd64".to_owned(), "docker-ce".to_owned()],
            Some(false),
            Some("dpkg returned an error code (1)".to_owned())
        )
    );
}

#[tokio::test]
async fn unattended_long_package_lists_and_errors_are_capped() {
    let c = uu_ctx(Some(true));
    let many: Vec<String> = (0..150).map(|i| format!("p{i}")).collect();
    uu_log(
        &c,
        &format!(
            "2026-11-25 06:12:00,100 INFO Starting unattended upgrades script\n2026-11-25 06:12:05,000 INFO Packages that will be upgraded: {}\n2026-11-25 06:12:30,000 CRITICAL {}\n",
            many.join(" "),
            "x".repeat(500)
        ),
    );
    let out = apt::unattended_status(c.s()).await;
    assert_eq!(
        (out.upgraded.len(), out.upgraded.last().unwrap().as_str(), out.error.as_ref().unwrap().len(), out.ok),
        (100, "p99", 200, Some(false))
    );
}

#[tokio::test]
async fn unattended_only_the_tail_of_a_big_log_is_read() {
    let c = uu_ctx(Some(true));
    let start = "2026-11-25 06:12:00,100 INFO Starting unattended upgrades script\n";
    uu_log(&c, &format!("{}\n{start}2026-11-25 06:12:05,000 INFO Packages that will be upgraded: openssl\n", "x".repeat(300 << 10)));
    assert_eq!(apt::unattended_status(c.s()).await.upgraded, ["openssl"]);
    uu_log(&c, &format!("{start}{}\n", "y".repeat(300 << 10)));
    assert_eq!(apt::unattended_status(c.s()).await.last_run, None, "a run older than the last 256 KB is not reported");
}

#[tokio::test]
async fn unattended_clean_run_is_ok() {
    let c = uu_ctx(Some(true));
    uu_log(
        &c,
        "2026-11-25 06:12:00,100 INFO Starting unattended upgrades script\n2026-11-25 06:12:05,000 INFO Packages that will be upgraded: bash curl\n",
    );
    let out = apt::unattended_status(c.s()).await;
    assert_eq!((out.upgraded, out.ok, out.error), (vec!["bash".to_owned(), "curl".to_owned()], Some(true), None));
}
