"""Web crate: /web, /web/host, /probes, /security, /security/live, /security/log (Traefik JSON access log)."""
import json
import time

import pytest

ROUTES = "http:\n  routers:\n    shop:\n      rule: Host(`shop.example.test`)\n"


def entry(ip, path, status=200, host="shop.example.test", ago=0, ms=12.5, **extra):
    stamp = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(time.time() - ago))
    return json.dumps({"ClientHost": ip, "RequestHost": host, "RequestMethod": "GET", "RequestPath": path, "DownstreamStatus": status,
                       "Duration": int(ms * 1e6), "StartUTC": stamp + ".123Z", "time": stamp + "Z", **extra})


@pytest.fixture
def traffic(make_agent):
    a = make_agent()
    a.write("/etc/dokploy/traefik/dynamic/routes.yml", ROUTES)
    lines = [entry("9.9.9.9", "/.env", 404, ago=60), entry("9.9.9.9", "/wp-login.php", 404, ago=50),
             entry("8.8.8.8", "/", 200, ago=40), entry("8.8.8.8", "/api", 502, ago=30, ms=100),
             entry("8.8.4.4", "/", 200, ago=20, request_User_Agent="curl/8"), "not json", entry("1.1.1.1", "/", host="other.test", ago=10)]
    a.write("/var/log/traefik/access.log", "\n".join(lines) + "\n")
    return a.start()


def test_web_sites(traffic):
    r = traffic.get("/web", who="member")
    assert r.status == 200
    assert [s["host"] for s in r.json] == ["shop.example.test"]
    s = r.json[0]
    assert (s["requests"], s["errors5xx"], s["errorRate"], s["uniqueVisitors"]) == (5, 1, 20.0, 3)
    assert len(s["requestsPerMin"]) == 60 and sum(s["requestsPerMin"]) == 5
    assert s["topPaths"][0] == {"path": "/", "count": 2, "avgMs": 12.5, "errors5xx": 0}


def test_web_host(traffic):
    r = traffic.get("/web/host?name=SHOP.example.test")
    assert r.status == 200 and r.json["host"] == "shop.example.test"


def test_web_host_without_traffic(traffic):
    r = traffic.get("/web/host?name=nothing.example.test")
    assert (r.status, r.json) == (404, {"error": "Not found"})


@pytest.mark.parametrize("q", ["", "?name=", "?name=localhost", "?name=a_b.example.test", "?name=1.2.3.4", "?name=-x.example.test"])
def test_web_host_bad_name(agent, q):
    r = agent.get("/web/host" + q)
    assert (r.status, r.json) == (400, {"error": "Bad host name"})


def test_live_attackers(traffic):
    r = traffic.get("/security/live", who="member")
    assert r.status == 200
    assert [x["ip"] for x in r.json] == ["9.9.9.9"]
    x = r.json[0]
    assert (x["hits"], x["probes"], x["banned"], x["probablyYou"], x["flags"]) == (2, 2, False, False, [])
    assert x["statuses"] == {"404": 2} and {"path": "/.env", "count": 1} in x["topPaths"]


def test_live_attackers_shows_bans(traffic):
    assert traffic.post("/shield/ban", {"ip": "9.9.9.9"}).status == 200
    time.sleep(0.1)
    r = traffic.get("/security/live")
    # Cached 10 s under `live`, but a ban drops the cache.
    assert r.json[0]["banned"] is True


def test_security_overview(traffic):
    r = traffic.get("/security", who="member")
    assert r.status == 200
    assert r.json["panic"] == {"active": False, "enforced": False, "until": None}
    # The host path as the phone sees it, never the test's HELM_ROOT prefix.
    assert r.json["accessLog"] == "/var/log/traefik/access.log"


def test_security_log(agent):
    a = agent
    a.post("/shield/allow", {"ip": "8.8.8.8"})
    a.sql("INSERT INTO audit VALUES(?,?,?,?,?)", int(time.time()) - 5, "Owner phone", "note_set", "x", "1.2.3.4")  # not a security action
    r = a.get("/security/log")
    assert r.status == 200
    helm = [e for e in r.json if e["source"] == "helm"]
    assert helm[0] == {"at": helm[0]["at"], "source": "helm", "ip": "127.0.0.1", "country": "", "what": "allow 8.8.8.8", "count": 1, "by": "Owner phone"}
    assert all("note_set" not in e["what"] for e in r.json)
    assert a.get("/security/log", who="member").status == 403


def test_probes(make_agent):
    a = make_agent()
    day = time.strftime("%Y-%m-%d", time.gmtime())
    old = time.strftime("%Y-%m-%d", time.gmtime(time.time() - 10 * 86400))
    a.sql("INSERT INTO probe_hits VALUES(?,?,?,?,?,?)", day, "env", "/.env", 404, "CN", 5)
    a.sql("INSERT INTO probe_hits VALUES(?,?,?,?,?,?)", day, "env", "/.env.local", 200, "US", 1)
    a.sql("INSERT INTO probe_hits VALUES(?,?,?,?,?,?)", old, "git", "/.git/config", 404, "RU", 3)
    a.sql("INSERT INTO probe_ips VALUES(?,?,?)", day, "env", "9.9.9.9")
    a.sql("INSERT INTO probe_exposed VALUES(?,?,?,?,?,?)", "shop.example.test", "/.env.local", "env", 200, 321, int(time.time()) - 100)
    a.start()
    r = a.get("/probes", who="member")
    assert r.status == 200
    assert r.json["total"] == 6 and r.json["exposedCount"] == 1
    env = r.json["categories"][0]
    assert (env["id"], env["nameEn"], env["nameFr"], env["hits"], env["ips"]) == ("env", "Environment files", "Fichiers d’environnement", 6, 1)
    assert env["topPaths"][0] == {"path": "/.env", "hits": 5, "statuses": {"404": 5}}
    assert env["topCountries"] == [{"code": "CN", "hits": 5}, {"code": "US", "hits": 1}]
    assert env["exposed"][0]["bytes"] == 321
    assert a.get("/probes?days=30").json["total"] == 9
    assert a.get("/probes?days=100").json["total"] == 9  # clamped to 30


def test_probes_days_not_a_number(agent):
    r = agent.get("/probes?days=week")
    assert (r.status, r.json) == (400, {"error": "invalid literal for int() with base 10: 'week'"})
