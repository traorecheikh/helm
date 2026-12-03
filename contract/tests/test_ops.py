"""Ops crate: /stats, /host, /disk/preview, /disk/clean, /db/{container}, /db/{container}/query, /watchdog,
/watchdog/diff, /events (SSE), /events/history."""
import hashlib
import json
import socket
import threading
import time

import pytest

from helmc.agent import HOOK_SECRET
from helmc.fakes import container
from helmc.marks import python_bug


# ------------------------------------------------------------------ stats and host

def test_stats(agent):
    r = agent.get("/stats", who="member")
    assert r.status == 200
    s = r.json
    assert s["memTotalBytes"] == 4000000 * 1024 and s["memUsedBytes"] == (4000000 - 3000000) * 1024
    assert s["uptimeSeconds"] == 12345 and s["hostname"] == socket.gethostname()
    assert s["diskTotalBytes"] > 0 and 0 <= s["diskUsedBytes"] <= s["diskTotalBytes"]
    assert isinstance(s["memHistory"], list) and isinstance(s["diskHistory"], list)


def test_host(make_agent):
    a = make_agent()
    a.tools.docker(df=[{"Type": "Images", "Size": "1.5GB", "Reclaimable": "1GB"}, {"Type": "Build Cache", "Size": "10MB", "TotalCount": 2, "Active": 0, "Reclaimable": "10MB"}])
    a.tools.on("apt", ["list", "--upgradable"], stdout="Listing...\nopenssl/stable-security 2 amd64 [upgradable from: 1]\n")
    a.tools.on("journalctl", regex="-24h", stdout="sshd: Invalid user x from 1.2.3.4\nsshd: Accepted key\nsshd: Failed password for root\n")
    a.write("/var/run/reboot-required", "")
    a.start()
    r = a.get("/host", who="member")
    assert r.status == 200
    h = r.json
    assert h["load"] == [0.5, 0.25, 0.1]
    assert (h["pendingUpdates"], h["securityUpdates"], h["rebootRequired"], h["failedSshLogins24h"]) == (1, 1, True, 2)
    assert h["dockerDisk"] == {"imagesBytes": 1500000000, "buildCacheBytes": 10000000}


def test_host_uses_apt_check_when_present(make_agent):
    a = make_agent()
    a.tools.install_at(a.host("/usr/lib/update-notifier/apt-check"), 'sys.stderr.write("7;3"); sys.exit(0)')
    a.start()
    h = a.get("/host").json
    assert (h["pendingUpdates"], h["securityUpdates"]) == (7, 3)


# ------------------------------------------------------------------ disk

def test_disk_preview(make_agent):
    a = make_agent()
    a.tools.docker(containers=[container("web", image="sha256:used")],
                   df=[{"Type": "Build Cache", "TotalCount": "5", "Active": "1", "Reclaimable": "2GB (100%)"},
                       {"Type": "Containers", "Reclaimable": "1kB (10%)"}],
                   images=[{"ID": "sha256:dangling", "Size": "100MB", "dangling": True}, {"ID": "sha256:used", "Size": "1GB"},
                           {"ID": "sha256:old", "Size": "300MB"}, {"ID": "sha256:old", "Size": "300MB"}])
    a.start()
    r = a.get("/disk/preview", who="member")
    assert r.json == {"items": [{"id": "build_cache", "count": 4, "bytes": 2000000000},
                                {"id": "dangling_images", "count": 1, "bytes": 100000000},
                                {"id": "unused_images", "count": 1, "bytes": 300000000},
                                {"id": "stopped_containers", "count": 0, "bytes": 0}],
                      "totalBytes": 2400000000}


@pytest.mark.parametrize("items", [None, [], ["everything"], "build_cache", [1], ["build_cache", "nope"]])
def test_disk_clean_refused(agent, items):
    r = agent.post("/disk/clean", {} if items is None else {"items": items})
    assert (r.status, r.json) == (400, {"error": "Choose what to clean"})


def test_disk_clean(make_agent):
    a = make_agent()
    a.tools.docker(prune={"image": "1.5GB", "builder": "500MB", "container": "0B"})
    a.start()
    r = a.post("/disk/clean", {"items": ["unused_images", "dangling_images", "build_cache", "build_cache"]})
    assert (r.status, r.json) == (200, {"freedBytes": 2000000000})
    prunes = [c["argv"] for c in a.tools.calls("docker") if "prune" in c["argv"]]
    assert prunes == [["image", "prune", "-f", "-a"], ["builder", "prune", "-f", "-a"]]
    assert a.audit_rows("disk_clean")[-1]["detail"] == "unused_images,dangling_images,build_cache,build_cache"
    ev = a.get("/events/history").json[0]
    assert (ev["kind"], ev["title"], ev["message"], ev["messageFr"], ev["freedBytes"]) == (
        "cleanup_done", "Cleanup done", "Freed 2.0 GB", "2,0 Go libérés", 2000000000)
    assert a.post("/disk/clean", {"items": ["stopped_containers"]}, who="member").status == 403


# ------------------------------------------------------------------ Postgres

PG = container("pg", image="postgres:16", env={"POSTGRES_USER": "app", "POSTGRES_DB": "shop"})
PSQL = [
    {"regex": "BEGIN TRANSACTION READ ONLY.*nope", "stderr": 'ERROR:  relation "nope" does not exist\nLINE 1: SELECT * FROM nope\n', "rc": 1},
    {"regex": "BEGIN TRANSACTION READ ONLY", "stdout": 'BEGIN\nid,name\n1,"a,b"\n2,"two\nlines"\nROLLBACK\n'},
    {"regex": "NOT datistemplate", "stdout": "datname\tpg_database_size\nshop\t1000\npostgres\t500\n(2 rows)\n"},
    {"regex": r"pg_database_size\(current_database\(\)\),", "stdout": "a\tb\tc\td\n8000\t3\t100\t16.4\n(1 row)\n"},
    {"regex": "pg_stat_user_tables", "stdout": "relname\tsize\trows\norders\t4096\t12\n(1 row)\n"},
]


@pytest.fixture
def pg(make_agent):
    a = make_agent()
    a.tools.docker(containers=[PG, container("nginx"), container("dokploy-postgres.1.x", image="postgres:16")], psql=PSQL)
    return a.start()


def test_db_info(pg):
    r = pg.get("/db/pg")
    assert r.json == {"container": "pg", "database": "shop", "databases": [{"name": "shop", "sizeBytes": 1000}, {"name": "postgres", "sizeBytes": 500}],
                      "sizeBytes": 8000, "activeConnections": 3, "maxConnections": 100, "version": "16.4",
                      "largestTables": [{"name": "orders", "bytes": 4096, "rows": 12}]}
    execs = [c["argv"] for c in pg.tools.calls("docker", ["exec"])]
    assert execs[0][:4] == ["exec", "-e", "PGOPTIONS=-c statement_timeout=5000 -c default_transaction_read_only=on", "pg"]
    assert execs[0][4:12] == ["psql", "-U", "app", "-d", "shop", "-X", "-A", "-F"]
    assert pg.get("/db/pg/anything?database=postgres").json["database"] == "postgres"


@pytest.mark.parametrize("target,error", [
    ("/db/-x", "Bad container name"),
    ("/db/", "Bad container name"),
    ("/db/nginx", "That container is not a Postgres database"),
    ("/db/missing", "That container is not a Postgres database"),
    ("/db/dokploy-postgres.1.x", "The platform's own database holds its secrets and is not available from the app"),
    ("/db/pg?database=nope", "Unknown database"),
])
def test_db_info_errors(pg, target, error):
    r = pg.get(target)
    assert (r.status, r.json) == (400, {"error": error})


def test_db_is_owner_only(pg):
    assert pg.get("/db/pg", who="member").json == {"error": "Only the owner phone can do this"}
    assert pg.post("/db/pg/query", {"sql": "select 1"}, who="member").json == {"error": "Only the owner phone can do this"}


def test_db_query(pg):
    r = pg.post("/db/pg/query", {"sql": "  SELECT id, name FROM orders;  "})
    assert r.json == {"columns": ["id", "name"], "rows": [["1", "a,b"], ["2", "two\nlines"]], "truncated": False, "summary": "(2 rows)"}
    stmts = [x for c in pg.tools.calls("docker", ["exec"]) if "--csv" in c["argv"] for x in c["argv"]]
    assert "SELECT id, name FROM orders" in stmts and "ROLLBACK" in stmts
    assert pg.audit_rows("sql_query")[-1]["detail"] == "  SELECT id, name FROM orders;  "


@pytest.mark.parametrize("sql,error", [
    ("", "Write one query, under 4000 characters"),
    (" ; ", "Write one query, under 4000 characters"),
    ("select " + "1" * 4000, "Write one query, under 4000 characters"),
    ("DELETE FROM orders", "Only one read-only query: SELECT, WITH, SHOW, EXPLAIN, TABLE or VALUES"),
    ("select 1; drop table x", "Only one read-only query: SELECT, WITH, SHOW, EXPLAIN, TABLE or VALUES"),
    ("selectx 1", "Only one read-only query: SELECT, WITH, SHOW, EXPLAIN, TABLE or VALUES"),
    ("SELECT pg_sleep(10)", "This function reads server files, ends sessions or changes settings: it is not available from the app"),
    ("select pg_read_file('/etc/passwd')", "This function reads server files, ends sessions or changes settings: it is not available from the app"),
    ("EXPLAIN ANALYZE select 1", "This function reads server files, ends sessions or changes settings: it is not available from the app"),
])
def test_db_query_refused(pg, sql, error):
    r = pg.post("/db/pg/query", {"sql": sql})
    assert (r.status, r.json) == (400, {"error": error})
    assert pg.audit_rows("sql_query") == []


def test_db_query_postgres_error(pg):
    r = pg.post("/db/pg/query", {"sql": "SELECT * FROM nope"})
    assert (r.status, r.json) == (400, {"error": 'ERROR:  relation "nope" does not exist'})


def test_db_query_sql_not_a_string(pg):
    r = pg.post("/db/pg/query", {"sql": 5})
    assert (r.status, r.json) == (400, {"error": "Only one read-only query: SELECT, WITH, SHOW, EXPLAIN, TABLE or VALUES"})


def test_db_post_elsewhere_falls_back(pg):
    r = pg.post("/db/pg/other", {"sql": "select 1"}, validate=False)
    assert (r.status, r.json) == (403, {"error": "Only the owner phone can do this"})


# ------------------------------------------------------------------ watchdog

def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


A = "a: 1\nb: 2\nc: 3\n"
B = "a: 1\nb: 20\nc: 3\nd: 4\n"


@pytest.fixture
def watched(make_agent):
    a = make_agent()
    for at, text in ((100, A), (200, B)):
        a.sql("INSERT INTO config_versions VALUES(?,?,?,?)", "/srv/app.yml", at, sha(text), text)
    return a.start()


def test_watchdog_list(watched):
    r = watched.get("/watchdog", who="member")
    mine = next(w for w in r.json if w["path"] == "/srv/app.yml")
    assert mine == {"path": "/srv/app.yml", "changes": [{"at": 200, "sha": sha(B)[:12], "prevSha": sha(A)[:12], "added": 2, "removed": 1}]}


def test_watchdog_diff(watched):
    r = watched.get(f"/watchdog/diff?path=/srv/app.yml&a={sha(A)[:8]}&b={sha(B)[:12]}")
    assert r.json == [{"type": "hunk", "text": "@@ -1,3 +1,4 @@", "oldLine": None, "newLine": None},
                      {"type": "ctx", "text": "a: 1", "oldLine": 1, "newLine": 1},
                      {"type": "del", "text": "b: 2", "oldLine": 2, "newLine": None},
                      {"type": "add", "text": "b: 20", "oldLine": None, "newLine": 2},
                      {"type": "ctx", "text": "c: 3", "oldLine": 3, "newLine": 3},
                      {"type": "add", "text": "d: 4", "oldLine": None, "newLine": 4}]
    assert watched.get(f"/watchdog/diff?path=/srv/app.yml&a={sha(A)[:8]}&b={sha(A)[:8]}").json == []


@pytest.mark.parametrize("q,error", [("a=xyz123&b=abcdef", "Bad version"), ("a=abc&b=abcdef", "Bad version"), ("", "Bad version"),
                                     ("a=abcdef&b=abcdef", "Unknown version")])
def test_watchdog_diff_errors(watched, q, error):
    r = watched.get(f"/watchdog/diff?path=/srv/app.yml&{q}")
    assert (r.status, r.json) == (400, {"error": error})


def test_watchdog_diff_member(watched):
    assert watched.get("/watchdog/diff?path=x&a=abcdef&b=abcdef", who="member").status == 403


# ------------------------------------------------------------------ events

def notify(a, title="Deploy done"):
    return a.public("POST", "/notify", {"title": title}, {"X-Helm-Hook": HOOK_SECRET})


def test_event_stream_frames(agent):
    a = agent
    result = {}
    t = threading.Thread(target=lambda: result.update(s=a.stream("/events", who="member", max_events=2, timeout=8)))
    t.start()
    time.sleep(1.0)
    notify(a, "Deploy one")
    notify(a, "Build two")
    t.join()
    head, frames, _ = result["s"]
    assert head.status == 200
    assert head.headers["content-type"] == "text/event-stream" and head.headers["x-accel-buffering"] == "no"
    assert head.headers["cache-control"] == "no-store" and head.headers["connection"].lower() == "close"
    assert [e for e, _ in frames] == ["dokploy", "dokploy"]
    first = frames[0][1]
    assert list(first) == ["id", "at", "kind", "title", "message"] and "type" not in first
    assert first["title"] == "Deploy one" and first["kind"] == "deploy"


def test_event_stream_raw_bytes(agent):
    a = agent
    h = a.signed_headers("owner", "GET", "/events")
    s = a.connect(10)
    try:
        s.sendall(("GET /events HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n" + "".join(f"{k}: {v}\r\n" for k, v in h.items()) + "\r\n").encode())
        time.sleep(0.8)
        notify(a, "Ünïcode")
        data = b""
        deadline = time.time() + 5
        while b"\n\n" not in dechunk(data.partition(b"\r\n\r\n")[2]) and time.time() < deadline:
            s.settimeout(max(0.1, deadline - time.time()))
            data += s.recv(65536)
    finally:
        s.close()
    head, _, raw = data.partition(b"\r\n\r\n")
    # HTTP/1.1 framing: the stream is chunked (the connection stays usable and the end of a stream is explicit).
    assert b"transfer-encoding: chunked" in head.lower()
    body = dechunk(raw)
    assert body.startswith(b"event: dokploy\ndata: {\"id\": \"dokploy-")
    assert b'"title": "\\u00dcn\\u00efcode"' in body and body.endswith(b"}\n\n")


def dechunk(raw):
    """The payload of complete chunks in `raw` (Transfer-Encoding: chunked)."""
    out = b""
    while True:
        size_line, sep, rest = raw.partition(b"\r\n")
        if not sep:
            return out
        try:
            size = int(size_line.split(b";")[0], 16)
        except ValueError:
            return out
        if size == 0 or len(rest) < size + 2:
            return out
        out += rest[:size]
        raw = rest[size + 2:]


def test_twenty_live_streams_at_most(agent):
    a = agent
    socks = []
    try:
        for _ in range(20):
            h = a.signed_headers("owner", "GET", "/events")
            s = a.connect(10)
            s.sendall(("GET /events HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n" + "".join(f"{k}: {v}\r\n" for k, v in h.items()) + "\r\n").encode())
            s.recv(4096)
            socks.append(s)
        head, _, _ = a.stream("/events", timeout=3)
        assert (head.status, head.json) == (503, {"error": "Too many live connections"})
    finally:
        for s in socks:
            s.close()
    # A closed stream is noticed at its next write (an event or the 25 s keepalive).
    def freed():
        notify(a)
        return a.stream("/events", timeout=1)[0].status == 200

    a.wait_for(freed, timeout=15, interval=0.5, what="a free stream")


def test_a_revoked_phone_stream_ends(agent):
    a = agent
    result = {}
    t = threading.Thread(target=lambda: result.update(s=a.stream("/events", who="member", max_events=10, timeout=10)))
    t.start()
    time.sleep(1.0)
    assert a.post("/devices/revoke", {"deviceId": "member"}).status == 200
    notify(a)
    t0 = time.time()
    t.join()
    assert time.time() - t0 < 9, "the stream ended once the phone was revoked"
    assert [e for e, _ in result["s"][1] if e == "dokploy"] == []


@python_bug("Handler.still_allowed raised TypeError once the device row was gone, and the generic 500 handler wrote "
            "a second HTTP response into the open event stream (CONTRACT.md 16)")
def test_a_deleted_phone_stream_ends_cleanly(agent):
    a = agent
    target = "/events"
    h = a.signed_headers("member", "GET", target)
    crlf = "\r\n"
    sock = a.connect(12)
    try:
        lines = [f"GET {target} HTTP/1.1", f"Host: 127.0.0.1:{a.port}", "Content-Length: 0"] + [f"{k}: {v}" for k, v in h.items()]
        sock.sendall((crlf.join(lines) + crlf + crlf).encode())
        end = (crlf + crlf).encode()
        head = b""
        while end not in head:
            chunk = sock.recv(4096)
            assert chunk, head
            head += chunk
        assert head.startswith(b"HTTP/1.1 200") and b"text/event-stream" in head
        time.sleep(0.5)
        a.sql("DELETE FROM devices WHERE id=?", "member")
        notify(a)
        rest, t0 = head.split(end, 1)[1], time.time()
        while time.time() - t0 < 9:
            try:
                chunk = sock.recv(4096)
            except (socket.timeout, TimeoutError):
                break
            if not chunk:
                break
            rest += chunk
        assert time.time() - t0 < 9, "the stream ended"
        assert b"HTTP/1.1" not in rest and b"internal error" not in rest, rest
        assert b"event: dokploy" not in rest, rest
    finally:
        sock.close()


def test_owner_only_events_reach_owners(agent):
    a = agent
    result = {}
    t = threading.Thread(target=lambda: result.update(s=a.stream("/events", who="owner", until=lambda f: any(e == "system" for e, _ in f), timeout=6)))
    t.start()
    time.sleep(1.0)
    a.post("/devices/revoke", {"deviceId": "member"})
    t.join()
    sys_events = [d for e, d in result["s"][1] if e == "system"]
    assert sys_events and sys_events[0]["kind"] == "device_revoked"
    assert (sys_events[0]["title"], sys_events[0]["message"]) == ("Member phone was removed", "By Owner phone")
    assert all(e.get("kind") != "device_revoked" for e in a.get("/events/history").json)


@pytest.mark.slow
def test_keepalive_after_25_seconds(agent):
    _, frames, comments = agent.stream("/events", timeout=28)
    assert frames == [] and comments == [": keepalive"]


def test_history(make_agent):
    a = make_agent()
    old = [{"type": "system", "id": f"e{i}", "at": 1000 + i, "kind": "x"} for i in range(305)]
    a.write("/var/lib/helm-agent/events.json", json.dumps(old))
    a.start()
    r = a.get("/events/history", who="member")
    assert len(r.json) == 100 and r.json[0]["id"] == "e304"
    assert len(a.get("/events/history?limit=1000").json) == 300
    assert a.get("/events/history?limit=0").json == [old[-1]]
    assert a.get("/events/history?limit=2").json == [old[-1], old[-2]]
    notify(a)
    assert a.get("/events/history?limit=1").json[0]["type"] == "dokploy"
    saved = a.wait_for(lambda: a.state_json("events.json"), what="events.json")
    assert saved[-1]["type"] == "dokploy" and len(saved) <= 300


def test_history_limit_not_a_number(agent):
    r = agent.get("/events/history?limit=ten")
    assert (r.status, r.json) == (400, {"error": "invalid literal for int() with base 10: 'ten'"})
