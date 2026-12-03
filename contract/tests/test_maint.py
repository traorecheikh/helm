"""Maint crate: /updates, /updates/install, /updates/settings, /reboot/schedule, /reboot/cancel, /vulns, /vulns/run,
/vulns/fix-host, /vulns/redeploy, /vulns/autofix, and the reboot-if-safe command."""
import json
import time

import pytest

from helmc.fakes import container

UPGRADABLE = ("Listing...\n"
              "openssl/stable-security 3.0.15-1~deb12u1 amd64 [upgradable from: 3.0.14-1~deb12u2]\n"
              "curl/stable 7.88.1-10+deb12u8 amd64 [upgradable from: 7.88.1-10+deb12u7]\n"
              "nginx/stable 1.22.1-9 amd64 [upgradable from: 1.22.1-8]\n")


# ------------------------------------------------------------------ updates

def test_updates(make_agent):
    a = make_agent()
    a.tools.on("apt", ["list", "--upgradable"], stdout=UPGRADABLE)
    a.tools.on("apt-mark", ["showhold"], stdout="nginx\n")
    a.start()
    r = a.get("/updates", who="member")
    assert r.status == 200
    assert r.json["pending"] == [{"name": "openssl", "from": "3.0.14-1~deb12u2", "to": "3.0.15-1~deb12u1", "group": "security"},
                                 {"name": "curl", "from": "7.88.1-10+deb12u7", "to": "7.88.1-10+deb12u8", "group": "system"},
                                 {"name": "nginx", "from": "1.22.1-8", "to": "1.22.1-9", "group": "held"}]
    assert r.json["held"] == ["nginx"]
    assert (r.json["rebootRequired"], r.json["autoReboot"], r.json["nextReboot"], r.json["final"]) == (False, False, None, False)
    assert r.json["rebootReason"] == "Some updates need a restart to take effect"
    assert r.json["rebootReasonFr"] == "Certaines mises à jour demandent un redémarrage"
    assert a.tools.calls("apt", ["list"])  # LC_ALL=C is set on that call (not visible here)


def test_updates_reboot_reason(make_agent):
    a = make_agent()
    a.write("/var/run/reboot-required", "")
    a.write("/var/run/reboot-required.pkgs", "linux-image-6.1.0-28-amd64\nlibc6\nlinux-base\nlibssl3\n")
    a.start()
    r = a.get("/updates")
    assert r.json["rebootRequired"] is True
    assert r.json["rebootReason"] == "New kernel 6.1.0-28, libc6 and libssl3 are installed"
    assert r.json["rebootReasonFr"] == "Nouveau noyau 6.1.0-28, libc6 et libssl3 installés"


def test_updates_install(make_agent):
    a = make_agent()
    a.tools.on("apt", ["list", "--upgradable"], stdout=UPGRADABLE)
    a.tools.on("apt-get", regex="update", hold=3)
    a.tools.on("apt-get", regex="upgrade", stdout="3 upgraded, 1 newly installed, 0 to remove and 0 not upgraded.\n")
    a.start()
    r = a.post("/updates/install", {})
    assert (r.status, r.json) == (202, {"started": True})
    assert a.audit_rows("updates_install")[-1]["detail"] == ""
    r = a.post("/updates/install", {})
    assert (r.status, r.json) == (400, {"error": "Updates are already running"})
    done = a.wait_for(lambda: next((e for e in a.get("/events/history").json if e.get("kind") == "updates_done"), None), timeout=20, what="updates_done")
    assert done["count"] == 3 and done["rebootRequired"] is False
    assert (done["title"], done["message"], done["titleFr"]) == ("Server updated", "3 packages updated", "Serveur à jour")
    started = next(e for e in a.get("/events/history").json if e.get("kind") == "updates_started")
    assert started["count"] == 3 and started["message"] == "Installing 3 updates"
    upgrade = [c["argv"] for c in a.tools.calls("apt-get") if "upgrade" in c["argv"]][-1]
    assert upgrade == ["-y", "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold", "-o", "DPkg::Lock::Timeout=300",
                       "--with-new-pkgs", "upgrade"]
    runs = [c for c in a.tools.systemd["calls"] if c[0] == "systemd-run"]
    assert runs and "--unit=helm-apt" in runs[0] and "--setenv=DEBIAN_FRONTEND=noninteractive" in runs[0]
    assert not a.exists("/var/lib/helm-agent/updates.running")


def test_updates_install_failure_event(make_agent):
    a = make_agent()
    a.tools.on("apt-get", regex="upgrade", stderr="E: Could not get lock\n", rc=100)
    a.start()
    assert a.post("/updates/install").status == 202
    failed = a.wait_for(lambda: next((e for e in a.get("/events/history").json if e.get("kind") == "updates_failed"), None), timeout=20, what="updates_failed")
    assert failed["message"] == "E: Could not get lock" and failed["title"] == "Server update failed"


def test_updates_install_while_busy(agent):
    agent.write("/var/lib/helm-agent/updates.running", "")
    r = agent.post("/updates/install")
    assert (r.status, r.json) == (400, {"error": "A deployment or update is running, try again after it finishes"})


def test_updates_install_while_deploying(make_agent):
    a = make_agent()
    a.web.dokploy("deployment.allCentralized", body=[{"status": "running", "createdAt": time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime())}])
    a.start()
    r = a.post("/updates/install")
    assert (r.status, r.json) == (400, {"error": "A deployment or update is running, try again after it finishes"})


def test_updates_install_member(agent):
    assert agent.post("/updates/install", who="member").json == {"error": "Only the owner phone can do this"}


@pytest.mark.parametrize("value", [None, 1, "true"])
def test_updates_settings_refused(agent, value):
    r = agent.put("/updates/settings", {} if value is None else {"autoReboot": value})
    assert (r.status, r.json) == (400, {"error": "Send autoReboot as true or false"})


def test_updates_settings(agent):
    r = agent.put("/updates/settings", {"autoReboot": True})
    assert (r.status, r.json) == (200, {"autoReboot": True})
    assert agent.audit_rows("auto_reboot")[-1]["detail"] == "True"
    assert agent.get("/updates").json["autoReboot"] is True
    assert agent.put("/updates/settings", {"autoReboot": False}).json == {"autoReboot": False}
    assert agent.audit_rows("auto_reboot")[-1]["detail"] == "False"


# ------------------------------------------------------------------ reboot

@pytest.mark.parametrize("at", [None, True, "soon", 1.5, 10])
def test_reboot_schedule_refused(agent, at):
    r = agent.post("/reboot/schedule", {} if at is None else {"at": at})
    assert (r.status, r.json) == (400, {"error": "Choose a reboot time between 1 minute and 30 days from now"})


def test_reboot_schedule_window_when_required(agent):
    agent.write("/var/run/reboot-required", "")
    r = agent.post("/reboot/schedule", {"at": int(time.time()) + 3 * 86400})
    assert (r.status, r.json) == (400, {"error": "Choose a reboot time between 1 minute and 48 hours from now"})


def test_reboot_schedule_and_cancel(agent):
    a = agent
    at = int(time.time()) + 7200
    r = a.post("/reboot/schedule", {"at": at})
    assert (r.status, r.json) == (200, {"scheduledReboot": at})
    assert a.audit_rows("reboot_schedule")[-1]["detail"] == str(at)
    units = a.tools.systemd["units"]
    assert "helm-quiet-reboot.timer" in units
    argv = units["helm-quiet-reboot.service"]["argv"]
    stamp = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(at))
    assert argv[:4] == ["--unit=helm-quiet-reboot", "--collect", "--timer-property=AccuracySec=1s", f"--on-calendar={stamp} UTC"]
    assert argv[-1] == "reboot-if-safe"
    ev = a.get("/events/history").json[0]
    assert (ev["kind"], ev["at"], ev["plan"], ev["message"]) == ("reboot_scheduled", at, "manual", f"The server restarts on {stamp[:16]} UTC")
    st = a.get("/updates").json
    assert (st["scheduledReboot"], st["nextReboot"], st["rebootPlan"]) == (at, at, "manual")
    r = a.post("/reboot/cancel", {})
    assert (r.status, r.json) == (200, {"scheduledReboot": None})
    assert "helm-quiet-reboot.timer" not in a.tools.systemd["units"]
    assert a.get("/events/history").json[0]["kind"] == "reboot_cancelled"
    assert a.audit_rows("reboot_cancel")[-1]["detail"] == ""
    r = a.post("/reboot/cancel", {})
    assert (r.status, r.json) == (400, {"error": "No reboot is scheduled"})


def test_reboot_schedule_now(agent):
    r = agent.post("/reboot/schedule", {"at": "now"})
    assert r.status == 200 and abs(r.json["scheduledReboot"] - (time.time() + 60)) <= 3


def test_reboot_schedule_systemd_refuses(agent):
    agent.tools.install("systemd-run", "sys.stderr.write(\"Failed to start transient timer unit: Access denied\\n\"); sys.exit(1)")
    r = agent.post("/reboot/schedule", {"at": int(time.time()) + 3600})
    assert (r.status, r.json) == (400, {"error": "The reboot could not be scheduled: Failed to start transient timer unit: Access denied"})
    assert agent.get("/updates").json["scheduledReboot"] is None
    assert agent.state_json("reboot.json")["plan"] is None


def overdue(a, **extra):
    now = int(time.time())
    a.write("/var/run/reboot-required", "")
    a.write("/var/lib/helm-agent/reboot.json", json.dumps({"plan": {"at": now + 3600, "kind": "auto", "final": True}, "required_since": now - 100,
                                                           "required_hash": "abc", **extra}))


def test_reboot_cancel_overdue(make_agent):
    a = make_agent()
    overdue(a)
    a.start()
    r = a.post("/reboot/cancel", {})
    assert (r.status, r.json) == (400, {"error": "This reboot is overdue. Send confirm postpone to cancel it"})
    r = a.post("/reboot/cancel", {"confirm": "postpone"})
    assert (r.status, r.json) == (200, {"scheduledReboot": None})
    assert a.audit_rows("reboot_cancel")[-1]["detail"] == "postpone"
    st = a.state_json("reboot.json")
    assert st["overdue_cancel_hash"] == "abc" and st["plan"] is None and st["hold_until"] >= time.time() + 47 * 3600


def test_reboot_cancel_overdue_twice(make_agent):
    a = make_agent()
    overdue(a, overdue_cancel_hash="abc")
    a.start()
    r = a.post("/reboot/cancel", {"confirm": "postpone"})
    assert (r.status, r.json) == (400, {"error": "This overdue reboot was already postponed once"})


def test_reboot_if_safe_always_exits_0(agent):
    rc, out, err = agent.cli("reboot-if-safe")
    assert rc == 0


# ------------------------------------------------------------------ vulns

def test_vulns_default(agent):
    r = agent.get("/vulns", who="member")
    assert (r.status, r.json) == (200, {"installed": False, "running": False, "autofixOff": False, "autofix": []})


def test_vulns_report_and_autofix_off(make_agent):
    a = make_agent(env={"HELM_NO_AUTOFIX": "1"})
    a.write("/var/lib/helm-agent/audit.json", json.dumps({"at": 1000, "targets": [], "summary": {"critical": 0}}))
    a.write("/var/lib/helm-agent/autofix.json", json.dumps({"dokploy:application:a1": {"enabled": True, "name": "web"}}))
    a.start()
    r = a.get("/vulns").json
    assert r["at"] == 1000 and r["autofixOff"] is True
    assert r["autofix"] == [{"key": "dokploy:application:a1", "enabled": True, "name": "web"}]


def test_vulns_run_without_trivy(agent):
    r = agent.post("/vulns/run", {})
    assert (r.status, r.json) == (400, {"error": "Trivy is not installed on the server"})


def test_vulns_run(make_agent):
    a = make_agent()
    a.tools.install("trivy")
    a.tools.on("trivy", ["--version"], stdout="Version: 0.57.0\n", hold=3)
    a.start()
    r = a.post("/vulns/run", {})
    assert (r.status, r.json) == (202, {"started": True})
    assert a.audit_rows("vuln_scan_start")
    assert a.get("/vulns").json["running"] is True
    r = a.post("/vulns/run", {})
    assert (r.status, r.json) == (400, {"error": "A scan is already running"})
    a.wait_for(lambda: a.get("/vulns").json["running"] is False, timeout=30, what="scan end")
    r = a.post("/vulns/run", {})
    assert (r.status, r.json) == (400, {"error": "A scan ran less than 10 minutes ago, try again later"})


def test_vulns_run_while_busy(make_agent):
    a = make_agent()
    a.tools.install("trivy")
    a.start()
    a.write("/var/lib/helm-agent/updates.running", "")
    r = a.post("/vulns/run", {})
    assert (r.status, r.json) == (400, {"error": "A deployment or update is running, try again after it finishes"})


def test_fix_host_nothing(agent):
    r = agent.post("/vulns/fix-host", {})
    assert (r.status, r.json) == (400, {"error": "Nothing to fix"})


def test_fix_host(make_agent):
    a = make_agent()
    a.write("/var/lib/helm-agent/audit.json", json.dumps({"targets": [{"kind": "host", "findings": [
        {"package": "openssl", "fixable": True}, {"package": "openssl", "fixable": True}, {"package": "libc6", "fixable": False},
        {"package": "Bad Name;rm", "fixable": True}, {"package": "curl", "fixable": True}]}]}))
    a.start()
    r = a.post("/vulns/fix-host", {})
    assert r.status == 202
    assert r.json == {"started": True, "packages": ["curl", "openssl"],
                      "message": "Update of these packages requested, check afterwards that the CVE count went down",
                      "messageFr": "Mise à jour de ces paquets demandée, vérifie après coup que les CVE ont baissé"}
    assert a.audit_rows("vuln_fix_host")[-1]["detail"] == "curl openssl"
    a.wait_for(lambda: any(e.get("kind") in ("updates_done", "updates_failed") for e in a.get("/events/history").json), timeout=20, what="apt run")
    install = [c["argv"] for c in a.tools.calls("apt-get") if "install" in c["argv"]][-1]
    assert install[-4:] == ["install", "--only-upgrade", "curl", "openssl"]


PROJECTS = [{"name": "Shop", "environments": [{"applications": [{"applicationId": "a1", "name": "web", "appName": "web-x"}],
                                              "compose": [], "postgres": [{"postgresId": "p1", "name": "db", "appName": "db-x"}]}]}]


def owned(make_agent, redeploy_status=200):
    a = make_agent()
    a.web.dokploy("project.all", body=PROJECTS)
    a.web.dokploy("application.redeploy", status=redeploy_status, body={"ok": redeploy_status == 200})
    a.tools.docker(containers=[container("web-x.1.x", image="ghcr.io/me/web:1", labels={"com.docker.swarm.service.name": "web-x"}),
                               container("db-x.1.x", image="postgres:16", labels={"com.docker.swarm.service.name": "db-x"})])
    return a.start()


@pytest.mark.parametrize("target", [None, "", "x" * 301, 5])
def test_redeploy_needs_a_target(agent, target):
    r = agent.post("/vulns/redeploy", {} if target is None else {"target": target})
    assert (r.status, r.json) == (400, {"error": "Send the image target to redeploy"})


def test_redeploy(make_agent):
    a = owned(make_agent)
    r = a.post("/vulns/redeploy", {"target": "ghcr.io/me/web:1"})
    assert r.status == 202, r
    assert r.json == {"requested": True, "service": {"platform": "dokploy", "kind": "application", "id": "a1", "name": "web"},
                      "message": "Redeploy requested, check afterwards that the CVE count went down",
                      "messageFr": "Redéploiement demandé, vérifie après coup que les CVE ont baissé"}
    assert json.loads(a.web.seen("/api/application.redeploy")[-1]["body"]) == {"applicationId": "a1"}
    assert a.audit_rows("vuln_redeploy")[-1]["detail"] == "dokploy:application:a1 ghcr.io/me/web:1"


def test_redeploy_errors(make_agent):
    a = owned(make_agent)
    r = a.post("/vulns/redeploy", {"target": "nobody/runs:this"})
    assert (r.status, r.json) == (400, {"error": "No owning service found, cannot redeploy"})
    r = a.post("/vulns/redeploy", {"target": "postgres:16"})
    assert (r.status, r.json) == (400, {"error": "Only applications and compose services can be redeployed"})


def test_redeploy_refused_by_the_platform(make_agent):
    a = owned(make_agent, redeploy_status=500)
    r = a.post("/vulns/redeploy", {"target": "ghcr.io/me/web:1"})
    assert (r.status, r.json) == (400, {"error": "The platform refused the redeploy"})


@pytest.mark.parametrize("body,error", [
    ({"platform": "dokploy", "kind": "postgres", "id": "p1", "enabled": True}, "Only applications and compose services can be fixed automatically"),
    ({"platform": "coolify", "kind": "compose", "id": "x", "enabled": True}, "Only applications and compose services can be fixed automatically"),
    ({"kind": "application", "id": "a1", "enabled": True}, "Only applications and compose services can be fixed automatically"),
    ({"platform": "dokploy", "kind": "application", "id": "a b", "enabled": True}, "Bad service id"),
    ({"platform": "dokploy", "kind": "application", "id": "a1", "enabled": "yes"}, "Send enabled and allowStateful as true or false"),
    ({"platform": "dokploy", "kind": "application", "id": "a1", "enabled": True, "allowStateful": 1}, "Send enabled and allowStateful as true or false"),
    ({"platform": "dokploy", "kind": "application", "id": "zz", "enabled": True}, "Unknown service"),
])
def test_autofix_refused(make_agent, body, error):
    a = owned(make_agent)
    r = a.put("/vulns/autofix", body)
    assert (r.status, r.json) == (400, {"error": error})


def test_autofix(make_agent):
    a = owned(make_agent)
    r = a.put("/vulns/autofix", {"platform": "dokploy", "kind": "application", "id": "a1", "enabled": True, "allowStateful": True})
    assert r.status == 200
    assert r.json["key"] == "dokploy:application:a1" and r.json["enabled"] is True and r.json["allowStateful"] is True
    assert a.audit_rows("autofix_settings")[-1]["detail"] == "dokploy:application:a1 enabled=True allowStateful=True"
    assert a.get("/vulns").json["autofix"][0]["key"] == "dokploy:application:a1"
    r = a.put("/vulns/autofix", {"platform": "dokploy", "kind": "application", "id": "a1", "enabled": False, "allowStateful": True})
    assert r.json["enabled"] is False and r.json["allowStateful"] is False


def test_autofix_never_on_databases(make_agent):
    a = make_agent()
    a.web.dokploy("project.all", body=PROJECTS)
    a.write("/var/lib/helm-agent/audit.json", json.dumps({"targets": [{"kind": "image", "database": True,
                                                                        "service": {"platform": "dokploy", "kind": "application", "id": "a1", "name": "web"}}]}))
    a.start()
    r = a.put("/vulns/autofix", {"platform": "dokploy", "kind": "application", "id": "a1", "enabled": True})
    assert (r.status, r.json) == (400, {"error": "Databases are never fixed automatically"})
