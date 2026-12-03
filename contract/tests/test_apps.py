"""Apps crate: /containers, /containers/history, /logs/container/{name}, /logs/deployment, /notes, /logwatch,
/logwatch/settings, /secrets/findings."""
import time

import pytest

from helmc.fakes import container

WEB = container("web.1.abcdefghijklmnopqrstuvwxy", image="ghcr.io/me/web:1", labels={"com.docker.swarm.service.name": "web-x"})
PG = container("dokploy-postgres.1.x", image="postgres:16")


# ------------------------------------------------------------------ containers

def test_containers(make_agent):
    a = make_agent()
    a.tools.docker(containers=[WEB, PG], stats=[
        {"Name": "web.1.abcdefghijklmnopqrstuvwxy", "MemUsage": "100MiB / 1GiB", "NetIO": "1kB / 2kB", "CPUPerc": "1.50%"},
        {"Name": "dokploy-postgres.1.x", "MemUsage": "200MiB / 1GiB", "NetIO": "0B / 0B", "CPUPerc": "--"},
        {"Name": ""}, "not an object"])
    a.start()
    r = a.get("/containers", who="member")
    assert r.status == 200
    assert [c["name"] for c in r.json] == ["dokploy-postgres.1.x", "web.1.abcdefghijklmnopqrstuvwxy"]
    web = r.json[1]
    assert web == {"name": "web.1.abcdefghijklmnopqrstuvwxy", "service": "web-x", "image": "ghcr.io/me/web:1", "state": "running", "health": None,
                   "cpuPercent": 1.5, "memBytes": 100 * 2**20, "memLimitBytes": 2**30, "netRxBytes": 1000, "netTxBytes": 2000, "restarts": 0,
                   "startedAt": "2026-01-01T00:00:00Z", "appName": "web-x", "history": []}
    assert r.json[0]["cpuPercent"] == 0.0 and r.json[0]["appName"] is None


def test_containers_without_docker(agent):
    assert agent.get("/containers").json == []


def test_container_history(make_agent):
    a = make_agent()
    now = int(time.time())
    a.sql("INSERT INTO container_samples VALUES(?,?,?,?)", now - 3600, "web", 12.345, 1000)
    a.sql("INSERT INTO container_samples VALUES(?,?,?,?)", now - 60, "web", 1.0, 2000)
    a.sql("INSERT INTO container_samples VALUES(?,?,?,?)", now - 49 * 3600, "web", 1.0, 2000)
    a.sql("INSERT INTO container_samples VALUES(?,?,?,?)", now - 60, "other", 1.0, 2000)
    a.start()
    r = a.get("/containers/history?name=web.1.abcdefghijklmnopqrstuvwxy&hours=100")
    assert r.json == [{"t": now - 3600, "cpuPercent": 12.3, "memBytes": 1000}, {"t": now - 60, "cpuPercent": 1.0, "memBytes": 2000}]
    assert len(a.get("/containers/history?name=web&hours=0").json) == 1  # clamped to 1 hour
    assert len(a.get("/containers/history?name=web").json) == 2


@pytest.mark.parametrize("q", ["", "?name=", "?name=-x", "?name=a%2Fb", "?name=" + "a" * 129])
def test_container_history_bad_name(agent, q):
    r = agent.get("/containers/history" + q)
    assert (r.status, r.json) == (400, {"error": "Bad container name"})


def test_container_history_hours_not_a_number(agent):
    r = agent.get("/containers/history?name=web&hours=x")
    assert (r.status, r.json) == (400, {"error": "invalid literal for int() with base 10: 'x'"})


# ------------------------------------------------------------------ container logs (SSE)

def logs_agent(make_agent):
    a = make_agent()
    a.tools.docker(containers=[container("web"), container("dokploy-postgres.1.x", image="postgres:16", id="abc123" + "0" * 58)],
                   logs={"web": ["2026-12-01T10:00:00.123456789Z hello from web", "2026-12-01T10:00:01.000000000Z second line"],
                         "abc123": ["2026-12-01T10:00:00.000000000Z secret stuff"]})
    return a.start()


def test_container_logs_stream(make_agent):
    a = logs_agent(make_agent)
    head, frames, _ = a.stream("/logs/container/web?tail=5000", who="member", timeout=5)
    assert head.status == 200
    assert head.headers["content-type"] == "text/event-stream"
    assert head.headers["cache-control"] == "no-store"
    assert head.headers["x-accel-buffering"] == "no"
    assert frames == [("line", {"t": "2026-12-01T10:00:00Z", "line": "hello from web"}),
                      ("line", {"t": "2026-12-01T10:00:01Z", "line": "second line"})]
    argv = a.tools.calls("docker", ["logs"])[-1]["argv"]
    assert argv == ["logs", "-f", "--timestamps", "--tail", "2000", "web"]


@pytest.mark.parametrize("tail,sent", [("0", "1"), ("-3", "1"), ("50", "50")])
def test_container_logs_tail_is_clamped(make_agent, tail, sent):
    a = logs_agent(make_agent)
    a.stream(f"/logs/container/web?tail={tail}", timeout=5)
    assert a.tools.calls("docker", ["logs"])[-1]["argv"][4] == sent


@pytest.mark.parametrize("name", ["dokploy-postgres.1.x", "abc123", "coolify-db", "Stalwart", "traefik", "crowdsec", "helm-x"])
def test_members_cannot_read_platform_logs(make_agent, name):
    a = logs_agent(make_agent)
    head, frames, _ = a.stream(f"/logs/container/{name}", who="member", timeout=5)
    assert (head.status, head.json) == (403, {"error": "Only the owner phone can read this container's logs"})
    head, frames, _ = a.stream(f"/logs/container/{name}", timeout=5)
    assert head.status == 200


@pytest.mark.parametrize("name", ["..%2fetc", "-rf", ".hidden", "a" * 129])
def test_container_logs_bad_name(agent, name):
    head, _, _ = agent.stream(f"/logs/container/{name}", who="member", timeout=5)
    assert (head.status, head.json) == (400, {"error": "Bad container name"})


def test_container_logs_bare_prefix(agent):
    head, _, _ = agent.stream("/logs/container/", timeout=5)
    assert (head.status, head.json) == (400, {"error": "Bad container name"})


def test_container_logs_tail_not_a_number(agent):
    head, _, _ = agent.stream("/logs/container/web?tail=x", timeout=5)
    assert (head.status, head.json) == (400, {"error": "invalid literal for int() with base 10: 'x'"})


# ------------------------------------------------------------------ deployment logs (SSE)

def test_deployment_log_stream(make_agent):
    a = make_agent()
    path = a.write("/etc/dokploy/logs/web/web-2026.log", "Building\nDone\n")
    a.start()
    head, frames, _ = a.stream(f"/logs/deployment?path={path}", who="member", max_events=2, timeout=8)
    assert head.status == 200
    assert [f[1]["line"] for f in frames] == ["Building", "Done"]
    assert all(f[0] == "line" and f[1]["t"].endswith("Z") and len(f[1]["t"]) == 20 for f in frames)


@pytest.mark.parametrize("which", ["missing", "outside", "dotdot", "folder", "empty"])
def test_deployment_log_unknown(make_agent, which):
    a = make_agent()
    a.write("/etc/dokploy/logs/web/web.log", "x\n")
    outside = a.write("/etc/passwd-like", "root\n")
    a.start()
    path = {"missing": a.host("/etc/dokploy/logs/web/nope.log"), "outside": outside,
            "dotdot": a.host("/etc/dokploy/logs/../passwd-like"), "folder": a.host("/etc/dokploy/logs/web"), "empty": ""}[which]
    head, _, _ = a.stream(f"/logs/deployment?path={path}", timeout=5)
    assert (head.status, head.json) == (400, {"error": "Unknown deployment log"})


# ------------------------------------------------------------------ notes

def test_notes(agent):
    a = agent
    assert a.get("/notes", who="member").json == []
    assert a.post("/notes", {"serviceId": "app-1", "text": "  Restart weekly  "}).json == {"ok": True}
    notes = a.get("/notes", who="member").json
    assert notes == [{"serviceId": "app-1", "text": "Restart weekly", "author": "Owner phone", "at": notes[0]["at"]}]
    assert a.audit_rows("note_set")[-1]["detail"] == "app-1"
    assert a.post("/notes", {"serviceId": "app-1", "text": "   "}).json == {"ok": True}
    assert a.get("/notes").json == []


@pytest.mark.parametrize("body,error", [
    ({"serviceId": "", "text": "x"}, "Bad service id"),
    ({"text": "x"}, "Bad service id"),
    ({"serviceId": "a b", "text": "x"}, "Bad service id"),
    ({"serviceId": "a", "text": "x" * 501}, "Notes are limited to 500 characters"),
])
def test_notes_refused(agent, body, error):
    r = agent.post("/notes", body)
    assert (r.status, r.json) == (400, {"error": error})


def test_notes_lenient_body(agent):
    # extra_routes: a JSON value that is not an object counts as {}.
    r = agent.post("/notes", [1, 2])
    assert (r.status, r.json) == (400, {"error": "Bad service id"})
    r = agent.post("/notes", b"{")
    assert r.status == 400 and r.error == "Invalid JSON body: EOF while parsing an object at line 1 column 1"


def test_notes_member(agent):
    r = agent.post("/notes", {"serviceId": "a", "text": "x"}, who="member")
    assert (r.status, r.json) == (403, {"error": "Only the owner phone can do this"})


# ------------------------------------------------------------------ logwatch

def test_logwatch_defaults(agent):
    assert agent.get("/logwatch", who="member").json == {"settings": {"burst": 20, "enabled": True}, "detections": []}


def test_logwatch_settings(agent):
    a = agent
    r = a.put("/logwatch/settings", {"burst": 50})
    assert (r.status, r.json) == (200, {"burst": 50, "enabled": True})
    assert a.audit_rows("logwatch_settings")[-1]["detail"] == "burst=50 enabled=True"
    r = a.put("/logwatch/settings", {"enabled": False})
    assert r.json == {"burst": 50, "enabled": False}
    assert a.state_json("logwatch.json") == {"burst": 50, "enabled": False}
    assert a.get("/logwatch").json["settings"] == {"burst": 50, "enabled": False}


@pytest.mark.parametrize("body", [{"burst": 2}, {"burst": 1001}, {"burst": True}, {"burst": "20"}, {"burst": 20.0}, {"enabled": 1}])
def test_logwatch_settings_refused(agent, body):
    r = agent.put("/logwatch/settings", body)
    assert (r.status, r.json) == (400, {"error": "Burst must be a number from 3 to 1000, enabled true or false"})


def test_logwatch_settings_member(agent):
    assert agent.put("/logwatch/settings", {"burst": 5}, who="member").status == 403


def test_logwatch_post_is_not_a_route(agent):
    r = agent.post("/logwatch/settings", {"burst": 5}, validate=False)
    assert (r.status, r.json) == (404, {"error": "Not found"})


# ------------------------------------------------------------------ secret findings

def test_secret_findings(make_agent):
    a = make_agent()
    a.sql("INSERT INTO secret_findings VALUES(?,?,?,?,?,?)", "web", "aws_key", "AKIA…XYZ", 100, 200, 3)
    a.sql("INSERT INTO secret_findings VALUES(?,?,?,?,?,?)", "api", "jwt", "eyJ…", 100, 300, 1)
    a.start()
    r = a.get("/secrets/findings")
    assert r.json == [{"container": "api", "pattern": "jwt", "sample": "eyJ…", "firstSeen": 100, "lastSeen": 300, "count": 1},
                      {"container": "web", "pattern": "aws_key", "sample": "AKIA…XYZ", "firstSeen": 100, "lastSeen": 200, "count": 3}]
    assert a.get("/secrets/findings", who="member").status == 403
