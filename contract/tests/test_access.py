"""Access crate: /health, /pair/*, /devices, /audit, /logins, /capabilities, /notify (CONTRACT.md 6, access rows)."""
import base64
import hashlib
import os
import re
import shutil
import time

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from helmc import signing
from helmc.agent import HOOK_SECRET, Device


def fingerprint(pubkey_b64):
    digest = hashlib.sha256(base64.b64decode(pubkey_b64)).hexdigest()[:10].upper()
    return f"{digest[:5]}-{digest[5:]}"


def code_of(a):
    return a.wait_for(lambda: a.exists("/etc/helm-agent/pair-code") and a.read("/etc/helm-agent/pair-code").strip(), what="pairing code")


def claim(a, code=None, key=None, name="My phone", ip="10.0.0.1"):
    key = key or signing.new_key()[0]
    body = {"code": code if code is not None else code_of(a), "publicKey": signing.pubkey_b64(key), "deviceName": name}
    return a.public("POST", "/pair/claim", body, {"X-Real-Ip": ip}), key


# ------------------------------------------------------------------ claim

def test_unclaimed_server_writes_a_pairing_code(unclaimed):
    code = code_of(unclaimed)
    assert len(code) == 10 and code.isalnum() and code.upper() == code
    assert os.stat(unclaimed.host("/etc/helm-agent/pair-code")).st_mode & 0o777 == 0o600


def test_claim_makes_the_first_phone_owner(unclaimed):
    a = unclaimed
    r, key = claim(a, code=" " + code_of(a).lower() + " ", name="  Pixel  ")
    assert r.status == 200, r
    assert list(r.json) == ["deviceId", "role"] and r.json["role"] == "owner"
    assert len(r.json["deviceId"]) == 24 and int(r.json["deviceId"], 16) >= 0
    assert a.public("GET", "/health").json["claimed"] is True
    # The code file is gone once claimed.
    a.wait_for(lambda: not a.exists("/etc/helm-agent/pair-code"), what="code removed")
    row = a.sql("SELECT name, role, last_ip, revoked FROM devices WHERE id=?", r.json["deviceId"])[0]
    assert row == {"name": "Pixel", "role": "owner", "last_ip": "10.0.0.1", "revoked": 0}
    audit = a.audit_rows("claimed")
    assert audit[-1]["device"] == "Pixel" and audit[-1]["detail"] == f"fingerprint {fingerprint(signing.pubkey_b64(key))}"
    # The new owner signs requests with its key.
    me = a.add_device_handle(Device(r.json["deviceId"], "Pixel", "owner", key))
    assert a.get("/devices", who=me).status == 200


def test_claim_default_name_and_cut_to_60(unclaimed):
    a = unclaimed
    r, _ = claim(a, name="")
    assert a.sql("SELECT name FROM devices WHERE id=?", r.json["deviceId"])[0]["name"] == "Phone"


def test_claim_name_cut_to_60(unclaimed):
    r, _ = claim(unclaimed, name="x" * 80)
    assert unclaimed.sql("SELECT name FROM devices WHERE id=?", r.json["deviceId"])[0]["name"] == "x" * 60


def test_claim_twice_is_409(unclaimed):
    a = unclaimed
    assert claim(a)[0].status == 200
    r, _ = claim(a, code="WHATEVER00")
    assert (r.status, r.json) == (409, {"error": "This server already has an owner. Ask them to approve this phone."})


def test_wrong_code(unclaimed):
    a = unclaimed
    code_of(a)
    r, _ = claim(a, code="WRONGCODE1")
    assert (r.status, r.json) == (401, {"error": "Wrong pairing code"})
    rows = a.audit_rows("claim_failed")
    assert rows[-1]["detail"] == "attempt 1" and rows[-1]["ip"] == "10.0.0.1"
    assert a.public("GET", "/health").json["claimed"] is False


@pytest.mark.parametrize("body,status,error", [
    ([1], 400, "Send a JSON object"),
    (b"nope", 400, "Invalid JSON body: expected ident at line 1 column 2"),
])
def test_claim_bad_bodies(unclaimed, body, status, error):
    r = unclaimed.public("POST", "/pair/claim", body)
    assert (r.status, r.json) == (status, {"error": error})


def test_claim_needs_a_p256_key(unclaimed):
    a = unclaimed
    other = ec.generate_private_key(ec.SECP384R1()).public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    r = a.public("POST", "/pair/claim", {"code": code_of(a), "publicKey": base64.b64encode(other).decode()})
    assert (r.status, r.json) == (400, {"error": "Only P-256 device keys are accepted"})
    assert a.public("GET", "/health").json["claimed"] is False


def test_claim_bad_base64_key_is_400(unclaimed):
    a = unclaimed
    r = a.public("POST", "/pair/claim", {"code": code_of(a), "publicKey": "not base64!"})
    assert r.status == 400 and r.error


def test_claim_unknown_pair_route(unclaimed):
    r = unclaimed.public("GET", "/pair/claim")
    assert (r.status, r.json) == (404, {"error": "Not found"})


def test_a_revoked_phone_may_claim_again_with_the_same_key(make_agent):
    a = make_agent(devices=False)
    a.init_db()
    old = Device("old", "Old", "owner")
    a.add_device(old, revoked=1)
    a.start()
    r, _ = claim(a, key=old.key)
    assert r.status == 200
    assert [d["id"] for d in a.sql("SELECT id FROM devices")] == [r.json["deviceId"]]


# ------------------------------------------------------------------ request / status / approve / deny

def request_pairing(a, key=None, name="Second phone", ip="10.0.0.2"):
    key = key or signing.new_key()[0]
    return a.public("POST", "/pair/request", {"publicKey": signing.pubkey_b64(key), "deviceName": name}, {"X-Real-Ip": ip}), key


def test_request_needs_an_owner(unclaimed):
    r, _ = request_pairing(unclaimed)
    assert (r.status, r.json) == (409, {"error": "No owner yet. Use the pairing code from the server."})


def test_request_approve_flow(agent):
    a = agent
    r, key = request_pairing(a)
    assert r.status == 200, r
    rid, fp = r.json["requestId"], r.json["fingerprint"]
    assert list(r.json) == ["requestId", "fingerprint"] and len(rid) == 32
    assert fp == fingerprint(signing.pubkey_b64(key))
    assert a.audit_rows("pair_requested")[-1]["detail"] == f"fingerprint {fp}"
    st = a.public("GET", f"/pair/status?requestId={rid}")
    assert (st.status, st.json) == (200, {"status": "pending"})
    pending = a.get("/devices").json["pending"]
    assert pending == [{"requestId": rid, "deviceName": "Second phone", "ip": "10.0.0.2", "requestedAt": pending[0]["requestedAt"], "fingerprint": fp}]
    assert a.post("/devices/approve", {"requestId": rid}).json == {"ok": True}
    st = a.public("GET", f"/pair/status?requestId={rid}")
    assert st.status == 200 and st.json["status"] == "approved" and len(st.json["deviceId"]) == 24
    rows = a.get("/devices").json["devices"]
    me = next(d for d in rows if d["deviceId"] == st.json["deviceId"])
    assert (me["name"], me["role"], me["lastIp"], me["lastSeenAt"]) == ("Second phone", "member", "10.0.0.2", None)
    new = a.add_device_handle(Device(st.json["deviceId"], "Second phone", "member", key))
    assert a.get("/stats", who=new).status == 200
    assert a.get("/devices", who=new).status == 403
    assert a.audit_rows("device_approved")[-1]["detail"] == f"Second phone {fp}"
    # Approving twice: the request is no longer pending.
    r = a.post("/devices/approve", {"requestId": rid})
    assert (r.status, r.json) == (404, {"error": "That request expired or was already handled"})


def test_deny(agent):
    r, _ = request_pairing(agent)
    rid = r.json["requestId"]
    assert agent.post("/devices/deny", {"requestId": rid}).json == {"ok": True}
    assert agent.public("GET", f"/pair/status?requestId={rid}").json == {"status": "denied"}
    assert agent.audit_rows("device_denied")


def test_request_twice_and_already_paired(agent):
    a = agent
    r, key = request_pairing(a)
    r2, _ = request_pairing(a, key=key)
    assert (r2.status, r2.json) == (409, {"error": "This phone is already waiting for approval"})
    r3 = a.public("POST", "/pair/request", {"publicKey": a.member.pubkey})
    assert (r3.status, r3.json) == (409, {"error": "This phone is already paired"})


def test_at_most_three_waiting_requests(make_agent):
    a = make_agent()
    now = int(time.time())
    for i in range(3):
        a.sql("INSERT INTO pair_requests VALUES(?,?,?,?,?,'pending',NULL)", f"r{i}", signing.new_key()[1], f"p{i}", "10.0.0.9", now)
    a.start()
    r, _ = request_pairing(a)
    assert (r.status, r.json) == (429, {"error": "Too many phones waiting for approval"})


def test_requests_expire_after_ten_minutes(make_agent):
    a = make_agent()
    a.sql("INSERT INTO pair_requests VALUES(?,?,?,?,?,'pending',NULL)", "old", signing.new_key()[1], "p", "10.0.0.9", int(time.time()) - 601)
    a.start()
    assert a.public("GET", "/pair/status?requestId=old").json == {"status": "expired"}
    assert a.get("/devices").json["pending"] == []
    r = a.post("/devices/approve", {"requestId": "old"})
    assert r.status == 404


def test_status_of_an_unknown_request(agent):
    for target in ("/pair/status?requestId=nope", "/pair/status"):
        r = agent.public("GET", target)
        assert (r.status, r.json) == (404, {"error": "Unknown request"})


def test_pair_request_event_reaches_owners_only_and_not_history(agent):
    a = agent
    import threading
    got = {}

    def listen(who):
        got[who] = a.stream("/events", who=who, until=lambda f: any(e == "system" for e, _ in f), timeout=4)

    threads = [threading.Thread(target=listen, args=(w,)) for w in ("owner", "member")]
    for t in threads:
        t.start()
    time.sleep(1.0)
    r, key = request_pairing(a, name="Intruder")
    for t in threads:
        t.join()
    frames = [d for e, d in got["owner"][1] if e == "system"]
    assert frames and frames[0]["kind"] == "pair_request"
    fp = fingerprint(signing.pubkey_b64(key))
    assert frames[0]["title"] == "Intruder asks for root access"
    assert frames[0]["message"] == f"Code {fp} · from 10.0.0.2. Approve only if this is your phone."
    assert frames[0]["titleFr"] == "Intruder demande un accès root"
    assert [d for e, d in got["member"][1] if e == "system"] == []
    assert all(e.get("kind") != "pair_request" for e in a.get("/events/history").json)


# ------------------------------------------------------------------ devices

def test_devices_lists_active_phones(agent):
    r = agent.get("/devices")
    assert r.status == 200
    assert [d["deviceId"] for d in r.json["devices"]] == ["owner", "member"]
    assert r.json["devices"][0] == {"deviceId": "owner", "name": "Owner phone", "role": "owner", "addedAt": 0,
                                    "lastSeenAt": r.json["devices"][0]["lastSeenAt"], "lastIp": "127.0.0.1", "primary": True}
    assert r.json["pending"] == []


def test_revoke(agent):
    a = agent
    r = a.post("/devices/revoke", {"deviceId": "member"})
    assert (r.status, r.json) == (200, {"ok": True})
    assert a.get("/stats", who="member").json == {"error": "revoked"}
    assert [d["deviceId"] for d in a.get("/devices").json["devices"]] == ["owner"]
    assert a.audit_rows("device_revoked")[-1]["detail"] == "Member phone"


@pytest.mark.parametrize("body", [{"deviceId": "owner"}, {"deviceId": "nobody"}, {}])
def test_revoke_self_or_unknown(agent, body):
    r = agent.post("/devices/revoke", body)
    assert (r.status, r.json) == (400, {"error": "You cannot revoke this phone from itself"})


@pytest.mark.parametrize("path", ["/devices/shout", "/devices/", "/devices/x/approve/more"])
def test_device_unknown_action(agent, path):
    r = agent.post(path, {"requestId": "x"}, validate=False)
    assert (r.status, r.json) == (404, {"error": "Not found"})


def test_device_action_body_must_be_an_object(agent):
    r = agent.post("/devices/approve", [1])
    assert (r.status, r.json) == (400, {"error": "Send a JSON object"})
    r = agent.post("/devices/approve", [1], who="member")
    assert (r.status, r.json) == (400, {"error": "Send a JSON object"})  # Python parsed the body before the owner check


# ------------------------------------------------------------------ names and co-owners

FIRST = "The first owner cannot be removed or demoted"


def listed(a, who="owner"):
    return {d["deviceId"]: d for d in a.get("/devices", who=who).json["devices"]}


def test_rename(agent):
    a = agent
    r = a.post("/devices/rename", {"deviceId": "member", "name": "  Poche  " + "x" * 80})
    assert (r.status, r.json) == (200, {"ok": True})
    assert listed(a)["member"]["name"] == ("Poche  " + "x" * 80)[:60]
    assert a.audit_rows("device_renamed")[-1]["detail"].startswith("Member phone -> Poche")


@pytest.mark.parametrize("body,status,error", [
    ({"deviceId": "member", "name": "   "}, 400, "Give the phone a name"),
    ({"deviceId": "member"}, 400, "Give the phone a name"),
    ({"deviceId": "nobody", "name": "A"}, 404, "That phone is not paired"),
])
def test_rename_refused(agent, body, status, error):
    r = agent.post("/devices/rename", body)
    assert (r.status, r.json) == (status, {"error": error})


def test_promote_then_demote(agent):
    a = agent
    assert a.post("/devices/promote", {"deviceId": "member"}).json == {"ok": True}
    assert listed(a, "member")["member"]["role"] == "owner"  # an owner-only route now answers it
    assert a.audit_rows("device_promoted")[-1]["detail"] == "Member phone"
    assert a.post("/devices/demote", {"deviceId": "member"}).json == {"ok": True}
    assert a.get("/devices", who="member").status == 403
    assert a.audit_rows("device_demoted")[-1]["detail"] == "Member phone"


def test_only_the_first_owner_is_primary(agent):
    agent.post("/devices/promote", {"deviceId": "member"})
    assert {i: d["primary"] for i, d in listed(agent).items()} == {"owner": True, "member": False}


@pytest.mark.parametrize("action", ["demote", "revoke"])
def test_a_co_owner_cannot_touch_the_first_owner(agent, action):
    agent.post("/devices/promote", {"deviceId": "member"})
    r = agent.post(f"/devices/{action}", {"deviceId": "owner"}, who="member")
    assert (r.status, r.json) == (400, {"error": FIRST})
    assert listed(agent)["owner"]["role"] == "owner"


def test_nobody_demotes_themself(agent):
    agent.post("/devices/promote", {"deviceId": "member"})
    r = agent.post("/devices/demote", {"deviceId": "member"}, who="member")
    assert (r.status, r.json) == (400, {"error": "You cannot change your own rights"})


@pytest.mark.parametrize("action", ["promote", "demote"])
@pytest.mark.parametrize("body", [{"deviceId": "nobody"}, {}])
def test_rights_of_an_unknown_phone(agent, action, body):
    r = agent.post(f"/devices/{action}", body)
    assert (r.status, r.json) == (404, {"error": "That phone is not paired"})


@pytest.mark.parametrize("action", ["rename", "promote", "demote"])
def test_members_cannot_manage_phones(agent, action):
    r = agent.post(f"/devices/{action}", {"deviceId": "member", "name": "A"}, who="member")
    assert r.status == 403
    assert listed(agent)["member"]["role"] == "member"


def test_capabilities_tells_each_phone_its_role(agent):
    a = agent
    assert a.get("/capabilities").json["role"] == "owner"
    assert a.get("/capabilities", who="member").json["role"] == "member"  # not from the shared cache
    a.post("/devices/promote", {"deviceId": "member"})
    assert a.get("/capabilities", who="member").json["role"] == "owner"


# ------------------------------------------------------------------ audit

def test_audit_newest_first_and_limit(agent):
    for i in range(5):
        agent.sql("INSERT INTO audit VALUES(?,?,?,?,?)", 1000 + i, "dev", f"act{i}", f"d{i}", "1.2.3.4")
    r = agent.get("/audit?limit=2")
    assert r.json == [{"at": 1004, "deviceName": "dev", "action": "act4", "detail": "d4", "ip": "1.2.3.4"},
                      {"at": 1003, "deviceName": "dev", "action": "act3", "detail": "d3", "ip": "1.2.3.4"}]
    assert len(agent.get("/audit?limit=0").json) == 1
    assert len(agent.get("/audit?limit=-5").json) == 1
    assert len(agent.get("/audit").json) == 5


def test_audit_limit_not_a_number(agent):
    r = agent.get("/audit?limit=1.5")
    assert (r.status, r.json) == (400, {"error": "invalid literal for int() with base 10: '1.5'"})


# ------------------------------------------------------------------ logins

def test_logins(make_agent):
    a = make_agent()
    now = int(time.time())
    a.tools.on("journalctl", regex="Accepted", stdout=(
        f"{now - 100}.000000 host sshd[1]: Accepted publickey for root from 10.0.0.7 port 22 ssh2: ED25519\n"
        f"{now - 50}.000000 host sshd[1]: Accepted publickey for root from 10.0.0.7 port 22 ssh2: ED25519\n"
        f"{now - 10}.000000 host sshd[1]: Accepted password for bob from 192.168.1.4 port 22 ssh2\n"
        "garbage line\n"))
    a.start()
    r = a.get("/logins")
    assert r.status == 200
    ssh = [x for x in r.json if x["kind"] == "ssh"]
    assert ssh[0] == {"at": now - 10, "kind": "ssh", "user": "bob", "method": "password", "ip": "192.168.1.4", "count": 1, "firstAt": now - 10, "country": "LAN"}
    assert ssh[1]["count"] == 2 and ssh[1]["firstAt"] == now - 100 and ssh[1]["at"] == now - 50
    app = [x for x in r.json if x["kind"] == "app"]
    assert {x["user"] for x in app} == {"Owner phone", "Member phone"}
    assert all(x["method"] == "device key" and x["country"] == "LAN" for x in app)
    ats = [x["at"] for x in r.json]
    assert ats == sorted(ats, reverse=True)


# ------------------------------------------------------------------ capabilities

def test_capabilities_nothing_installed(agent):
    r = agent.get("/capabilities")
    assert r.status == 200
    assert r.json == {"platform": "none", "dokploy": False, "coolify": False, "docker": False, "fail2ban": False, "crowdsec": False,
                      "traefik": False, "stalwart": False, "ssh": False, "version": "3", "role": "owner"}


def test_capabilities_dokploy_and_docker(make_agent):
    a = make_agent(env={"HELM_SSH_ALLOW_COUNTRIES": "FR"})
    a.web.dokploy("settings.getDokployVersion", body="v0.25")
    a.tools.docker(version="27.0.0", containers=[])
    os.makedirs(a.host("/etc/dokploy/traefik/dynamic"), exist_ok=True)
    a.start()
    r = a.get("/capabilities")
    assert r.json["platform"] == "dokploy" and r.json["dokploy"] is True and r.json["docker"] is True
    assert r.json["traefik"] is True and r.json["ssh"] is True
    req = a.web.seen("/api/settings.getDokployVersion")[0]
    assert req["headers"].get("x-api-key") == "dokploy-key-for-tests"


def test_capabilities_coolify(make_agent):
    a = make_agent(env={"HELM_COOLIFY_TOKEN": "tok"})
    a.web.coolify("version", body="4.0")
    a.start()
    r = a.get("/capabilities")
    assert (r.json["platform"], r.json["coolify"]) == ("coolify", True)
    assert a.web.seen("/coolify/api/v1/version")[0]["headers"]["authorization"] == "Bearer tok"


# ------------------------------------------------------------------ notify (Dokploy hook)

def hook(a, body, secret=HOOK_SECRET, extra=None):
    return a.public("POST", "/notify", body, {"X-Helm-Hook": secret, **(extra or {})})


def test_notify_publishes_a_dokploy_event(agent):
    r = hook(agent, {"title": "Build error", "message": "Application name: web failed"})
    assert (r.status, r.json) == (200, {"ok": True})
    ev = agent.get("/events/history").json[0]
    assert ev["type"] == "dokploy" and ev["kind"] == "build_error"
    assert (ev["title"], ev["message"]) == ("Build error", "Application name: web failed")
    assert ev["id"].startswith("dokploy-") and isinstance(ev["at"], int)


@pytest.mark.parametrize("payload,kind,title,message", [
    ({"event": "Backup failed"}, "backup_error", "Backup failed", ""),
    ({"title": "Deploy", "description": "ok"}, "deploy", "Deploy", "ok"),
    ({"title": "CPU threshold"}, "threshold", "CPU threshold", ""),
    ({"title": "Docker cleanup"}, "cleanup", "Docker cleanup", ""),
    ({"title": "Restarted"}, "restart", "Restarted", ""),
    ({"title": "Backup done"}, "backup", "Backup done", ""),
    ({}, "other", "Dokploy", ""),
    ({"title": "x" * 300, "message": "y" * 1200}, "other", "x" * 200, "y" * 1000),
])
def test_notify_kinds(agent, payload, kind, title, message):
    assert hook(agent, payload).status == 200
    ev = agent.get("/events/history").json[0]
    assert (ev["kind"], ev["title"], ev["message"]) == (kind, title, message)


def test_notify_empty_body_is_an_empty_object(agent):
    r = agent.raw("POST", "/notify", b"", {"X-Helm-Hook": HOOK_SECRET})
    assert (r.status, r.json) == (200, {"ok": True})


@pytest.mark.parametrize("secret", ["wrong", "", HOOK_SECRET + "x"])
def test_notify_bad_secret(agent, secret):
    r = hook(agent, {"title": "x"}, secret=secret)
    assert (r.status, r.json) == (401, {"error": "Bad hook secret"})


def test_notify_without_a_configured_secret_refuses_everything(make_agent):
    a = make_agent(env={"HELM_HOOK_SECRET": None})
    a.start()
    r = hook(a, {"title": "x"}, secret="")
    assert (r.status, r.json) == (401, {"error": "Bad hook secret"})


def test_notify_through_a_proxy_is_forbidden(agent):
    r = hook(agent, {"title": "x"}, extra={"X-Forwarded-For": "1.2.3.4"})
    assert (r.status, r.json) == (403, {"error": "Forbidden"})


def test_notify_needs_an_object(agent):
    r = hook(agent, [1])
    assert (r.status, r.json) == (400, {"error": "Send a JSON object"})
    r = hook(agent, b"{")
    assert r.status == 400


def test_notify_get_is_not_the_hook(agent):
    r = agent.raw("GET", "/notify")
    assert (r.status, r.json) == (401, {"error": "missing signature"})


# ------------------------------------------------------------------ CLI reset

def test_reset_cli(agent):
    a = agent
    rc, out, err = a.cli("reset")
    assert rc == 0, err
    assert out.startswith("All phones removed. New pairing code: ")
    code = out.strip().rsplit(" ", 1)[1]
    assert len(code) == 10
    assert a.get("/stats").json == {"error": "revoked"}
    assert a.public("GET", "/health").json["claimed"] is False
    assert a.audit_rows("reset")[-1] == {**a.audit_rows("reset")[-1], "device": "root", "detail": "all phones removed", "ip": "local"}
    assert a.read("/etc/helm-agent/pair-code").strip() == code


def test_usage(agent):
    rc, out, err = agent.cli("bogus")
    assert rc == 2 and err.strip() == "Usage: helm-agent [reset | selftest | reboot-if-safe | --check | --version]"


def test_version_and_check(agent):
    rc, out, _ = agent.cli("--version")
    assert rc == 0 and re.fullmatch(r"helm-agent \d+\.\d+\.\d+", out.strip()), out
    rc, out, _ = agent.cli("--check")
    lines = out.splitlines()
    assert rc == 0 and lines[-1] == "check: ok", out
    assert "database: ok" in lines and any(line.startswith("tool nft: /") for line in lines), out
    assert "dokploy: configured" in lines, out


def test_check_fails_when_the_state_cannot_be_opened(make_agent):
    a = make_agent()
    state = os.path.join(a.root, "var/lib/helm-agent")
    shutil.rmtree(state, ignore_errors=True)
    os.makedirs(os.path.dirname(state), exist_ok=True)
    with open(state, "w") as f:
        f.write("not a directory")
    rc, out, _ = a.cli("--check")
    assert rc == 1 and out.splitlines()[-1] == "check: FAILED", out
    assert any(line.startswith("database: FAILED") for line in out.splitlines()), out
