"""Watch crate: /certs, /dns, /incidents, /uptime, /mail, /mail/activity, and the Stalwart bans shield shows.
run.sh maps shop.example.test to 93.184.216.34 and cf.example.test to 104.16.0.1 (a Cloudflare address) in /etc/hosts."""
import base64
import datetime
import json
import time

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from helmc.fakes import container


def pem_cert(cn, days, issuer="R3"):
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
            .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer)])).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=days)).sign(key, hashes.SHA256()))
    return cert, base64.b64encode(cert.public_bytes(serialization.Encoding.PEM)).decode()


ROUTES = "http:\n  routers:\n    shop:\n      rule: Host(`shop.example.test`)\n    cf:\n      rule: Host(`CF.example.test`, `www.cf.example.test`)\n"


# ------------------------------------------------------------------ certs

def test_certs(make_agent):
    a = make_agent()
    c1, pem1 = pem_cert("shop.example.test", 80)
    c2, pem2 = pem_cert("old.example.test", 10, issuer="E5")
    a.write("/etc/dokploy/traefik/dynamic/acme.json", json.dumps({
        "letsencrypt": {"Certificates": [
            {"domain": {"main": "shop.example.test", "sans": ["a.example.test"]}, "certificate": pem1, "key": "x"},
            {"domain": {"main": "old.example.test"}, "certificate": pem2},
            {"domain": {"main": "broken"}, "certificate": "!!!"}]},
        "other": "not a resolver"}))
    a.write("/etc/dokploy/traefik/dynamic/routes.yml", ROUTES)
    a.start()
    r = a.get("/certs", who="member")
    assert r.status == 200
    assert [c["domain"] for c in r.json] == ["old.example.test", "shop.example.test"]
    old, shop = r.json
    assert (old["issuer"], old["daysLeft"], old["renewsInDays"], old["routed"], old["autoRenew"], old["sans"]) == ("E5", 9, -21, False, True, [])
    assert (shop["issuer"], shop["routed"], shop["sans"]) == ("R3", True, ["a.example.test"])
    assert shop["notAfter"] == int(c1.not_valid_after.replace(tzinfo=datetime.timezone.utc).timestamp())


def test_certs_without_acme(agent):
    assert agent.get("/certs").json == []


# ------------------------------------------------------------------ dns

def test_dns(make_agent):
    a = make_agent()
    a.write("/etc/dokploy/traefik/dynamic/routes.yml", ROUTES)
    a.tools.on("ip", ["route", "get", "1.1.1.1"], stdout="1.1.1.1 via 93.184.216.1 dev eth0 src 93.184.216.34 uid 0\n")
    a.start()
    r = a.get("/dns", who="member")
    rows = {d["host"]: d for d in r.json}
    assert [d["host"] for d in r.json] == sorted(rows)
    assert rows["shop.example.test"] == {"host": "shop.example.test", "a": ["93.184.216.34"], "aaaa": [], "status": "ok", "serverIp": "93.184.216.34"}
    assert rows["cf.example.test"]["status"] == "proxied"
    assert rows["www.cf.example.test"]["status"] == "missing"


def test_originlock_on_through_cloudflare(make_agent):
    a = make_agent()
    a.write("/etc/dokploy/traefik/dynamic/routes.yml", ROUTES)
    a.write("/etc/perimeter/origin-lock.nft", "table inet origin-lock {\n chain gate {\n }\n}\n")
    a.start()
    r = a.post("/shield/originlock", {"enabled": True}, headers={"Host": "cf.example.test:443"})
    assert (r.status, r.json) == (200, {"wanted": True, "active": True})
    assert a.exists("/etc/perimeter/origin-lock.on")
    assert a.audit_rows("originlock")[-1]["detail"] == "on"
    r = a.post("/shield/originlock", {"enabled": False})
    assert r.json == {"wanted": False, "active": False} and not a.exists("/etc/perimeter/origin-lock.on")


# ------------------------------------------------------------------ uptime and incidents

def test_uptime_and_incidents_from_containers(make_agent):
    a = make_agent()
    crashed = container("worker", running=False)
    crashed["State"].update(Status="exited", ExitCode=1)
    a.tools.docker(containers=[container("api"), crashed])
    a.start()
    r = a.wait_for(lambda: (lambda x: x if len(x.json["services"]) == 2 else None)(a.get("/uptime", who="member")), what="uptime pass")
    by = {s["name"]: s for s in r.json["services"]}
    assert by["api"]["current"] == "up" and by["api"]["kind"] == "container" and by["api"]["uptimePercent"] == 100.0
    assert by["worker"]["current"] == "down" and by["worker"]["uptimePercent"] == 0.0
    assert by["worker"]["incidents"][0]["reason"] == "exited (1)" and by["worker"]["incidents"][0]["end"] is None
    today = datetime.datetime.now(datetime.timezone.utc).date().isoformat()
    assert by["api"]["days"] == [{"date": today, "upPercent": 100.0, "downMinutes": 0}]
    assert isinstance(r.json["since"], int)
    inc = a.get("/incidents").json
    assert len(inc) == 1 and inc[0]["services"] == ["worker"] and inc[0]["cause"] == "down" and inc[0]["end"] is None
    assert inc[0]["timeline"][0]["title"] == "worker is down" and inc[0]["timeline"][0]["titleFr"] == "worker est hors service"


@pytest.mark.parametrize("q", ["days=x", "days=1.5"])
def test_uptime_days_not_a_number(agent, q):
    r = agent.get(f"/uptime?{q}")
    assert r.status == 400 and r.error.startswith("invalid literal for int() with base 10")


def test_uptime_empty(agent):
    r = agent.get("/uptime?days=500")
    assert r.status == 200 and r.json["services"] == [] and abs(r.json["since"] - time.time()) < 60


def test_incidents_cluster_and_causes(make_agent):
    a = make_agent()
    now = int(time.time())
    a.sql("INSERT INTO incidents VALUES(?,?,?,?)", "web", now - 3000, now - 2900, "HTTP 502")
    a.sql("INSERT INTO incidents VALUES(?,?,?,?)", "old", now - 40 * 86400, now - 40 * 86400 + 60, "x")
    a.write("/var/lib/helm-agent/events.json", json.dumps([
        {"type": "system", "id": "e1", "at": now - 3100, "kind": "config_changed", "title": "traefik.yml changed", "titleFr": "traefik.yml modifié"},
        {"type": "system", "id": "e2", "at": now - 100, "kind": "oom", "title": "db ran out of memory", "titleFr": "x", "service": "db"},
        {"type": "system", "id": "e3", "at": now - 50, "kind": "disk_high", "title": "Disk 95% full"}]))
    a.start()
    r = a.get("/incidents")
    assert r.status == 200
    assert [(i["services"], i["cause"]) for i in r.json] == [(["db"], "oom"), (["web"], "config_change")]
    web = r.json[1]
    assert web["start"] == now - 3100 and web["end"] == now - 2900 and web["durationSec"] == 200 and web["id"] == f"inc-{now - 3100}"
    assert [t["kind"] for t in web["timeline"]] == ["config_changed", "service_down", "service_up"]
    assert len(a.get("/incidents?days=90").json) == 3
    assert a.get("/incidents?days=0").json == r.json  # clamped to 1 day


def test_incidents_days_not_a_number(agent):
    r = agent.get("/incidents?days=abc")
    assert (r.status, r.json) == (400, {"error": "invalid literal for int() with base 10: 'abc'"})


def test_an_empty_query_value_counts_as_missing(agent):
    # Python parse_qs drops blank values: `days=` is the default, not int('').
    r = agent.get("/incidents?days=")
    assert (r.status, r.json) == (200, [])
    assert agent.get("/audit?limit=").status == 200


# ------------------------------------------------------------------ mail (Stalwart)

def stalwart(a, domains=(), queue_ids=(), bans=()):
    a.write("/etc/stalwart.env", 'STALWART_ADMIN_KEY="admin-key"\n')

    def jmap(req):
        call = json.loads(req["body"])["methodCalls"][0]
        method, args = call[0], call[1]
        answers = {"x:Domain/get": {"list": [{"name": d, "dnsZoneFile": ""} for d in domains]},
                   "x:QueuedMessage/query": {"ids": list(queue_ids), "total": len(queue_ids)},
                   "x:QueuedMessage/get": {"list": [{"recipients": {"a": {"retryCount": 1}}} for _ in queue_ids]},
                   "x:BlockedIp/get": {"list": list(bans)}}
        assert args["accountId"] == "c"
        return 200, {"methodResponses": [[method, answers.get(method, {"type": "unknownMethod"}), "0"]]}

    a.web.route("/jmap/", jmap)


def test_mail_health(make_agent):
    a = make_agent(env={"HELM_STALWART_ENV": "/etc/stalwart.env"})
    stalwart(a, domains=["example.test", "bad domain"], queue_ids=["q1", "q2"])
    a.start()
    r = a.get("/mail", who="member")
    assert r.status == 200
    assert r.json["queue"] == {"size": 2, "deferred": 2, "sampled": 2}
    assert [d["name"] if isinstance(d, dict) and "name" in d else d.get("domain") for d in r.json["domains"]] in (["example.test"], [None])
    req = a.web.seen("/jmap/")[0]
    assert req["headers"]["authorization"] == "Bearer admin-key"


def test_mail_without_stalwart(agent):
    r = agent.get("/mail")
    assert (r.status, r.json) == (200, {"queue": None, "domains": []})


def test_stalwart_bans_show_in_shield(make_agent):
    a = make_agent(env={"HELM_STALWART_ENV": "/etc/stalwart.env"})
    stalwart(a, bans=[{"id": "b1", "address": "9.9.9.9", "createdAt": "2026-12-01T10:00:00Z", "reason": "portScanning"},
                      {"id": "b2", "address": "10.0.0.1", "createdAt": "2026-12-01T10:00:00Z"},
                      {"id": "b3", "address": "8.8.8.8", "createdAt": "bad"}])
    a.start()
    r = a.get("/shield")
    assert r.json["bySource"]["mail"] == 1
    b = r.json["recent"][0]
    assert (b["ip"], b["source"], b["reason"], b["reasonFr"]) == ("9.9.9.9", "mail", "Port scan on mail", "Scan de ports sur le mail")
    assert "stalwartId" not in b


def test_mail_activity_without_a_log(agent):
    r = agent.get("/mail/activity")
    assert r.status == 200
    assert r.json == {"logFound": False, "lastInboundAt": None, "accepted24h": 0, "rejected24h": 0, "attempts24h": 0, "delivered24h": 0,
                      "outboundFailed24h": 0, "authBans24h": 0, "authFailures24h": 0, "topRejections": [], "recentRejections": [], "recentFailures": []}
