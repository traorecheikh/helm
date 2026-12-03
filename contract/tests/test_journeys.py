"""User journeys end to end, the way the phone app drives them: every step over HTTP with real keys."""
import threading
import time

from helmc import signing
from helmc.agent import Device
from helmc.fakes import container

PG = container("shop-db", image="postgres:16", env={"POSTGRES_USER": "app", "POSTGRES_DB": "shop"})
PSQL = [
    {"regex": "BEGIN TRANSACTION READ ONLY", "stdout": "BEGIN\ncount\n42\nROLLBACK\n"},
    {"regex": "NOT datistemplate", "stdout": "datname\tsize\nshop\t1000\n(1 row)\n"},
    {"regex": r"pg_database_size\(current_database\(\)\),", "stdout": "a\tb\tc\td\n8000\t1\t100\t16.4\n(1 row)\n"},
    {"regex": "pg_stat_user_tables", "stdout": "relname\tsize\trows\n(0 rows)\n"},
]


class Listener:
    """An SSE /events reader running in the background."""

    def __init__(self, a, who):
        self.frames = []
        self.thread = threading.Thread(target=self.run, args=(a, who), daemon=True)
        self.thread.start()
        time.sleep(1.0)

    def run(self, a, who):
        _, frames, _ = a.stream("/events", who=who, max_events=50, timeout=60, until=lambda f: any(d and d.get("kind") == "panic_on" for _, d in f)
                                and any(e == "dokploy" for e, _ in f))
        self.frames = frames


def test_claim_pair_approve_ban_unban_panic_query_events(make_agent):
    a = make_agent(devices=False)
    a.tools.docker(containers=[PG], psql=PSQL)
    a.start()
    assert a.public("GET", "/health").json == {"ok": True, "version": "3", "claimed": False}

    # 1. The first phone claims the server with the code printed on it.
    code = a.wait_for(lambda: a.exists("/etc/helm-agent/pair-code") and a.read("/etc/helm-agent/pair-code").strip(), what="code")
    owner_key = signing.new_key()[0]
    r = a.public("POST", "/pair/claim", {"code": code, "publicKey": signing.pubkey_b64(owner_key), "deviceName": "Pixel"})
    assert r.status == 200 and r.json["role"] == "owner"
    owner = a.add_device_handle(Device(r.json["deviceId"], "Pixel", "owner", owner_key))
    events = Listener(a, owner)

    # 2. A second phone asks to join; the owner sees it and approves.
    second_key = signing.new_key()[0]
    r = a.public("POST", "/pair/request", {"publicKey": signing.pubkey_b64(second_key), "deviceName": "Tablet"})
    assert r.status == 200
    rid = r.json["requestId"]
    pending = a.get("/devices", who=owner).json["pending"]
    assert [p["requestId"] for p in pending] == [rid] and pending[0]["fingerprint"] == r.json["fingerprint"]
    assert a.post("/devices/approve", {"requestId": rid}, who=owner).json == {"ok": True}
    st = a.public("GET", f"/pair/status?requestId={rid}").json
    assert st["status"] == "approved"
    member = a.add_device_handle(Device(st["deviceId"], "Tablet", "member", second_key))
    assert a.get("/stats", who=member).status == 200
    assert a.post("/shield/ban", {"ip": "5.6.7.8"}, who=member).status == 403

    # 3. Ban an attacker, see it everywhere, unban it.
    r = a.post("/shield/ban", {"ip": "5.6.7.8"}, who=owner)
    assert r.status == 200 and r.json["firewall"] is True
    assert a.get("/shield/ip/5.6.7.8", who=member).json["banned"] is True
    r = a.post("/shield/unban", {"ip": "5.6.7.8"}, who=owner)
    assert r.status == 200 and r.json["firewall"] is False
    assert a.get("/shield/ip/5.6.7.8", who=member).json["banned"] is False

    # 4. Lockdown on, then off.
    r = a.post("/shield/panic", {"minutes": 5}, who=owner)
    assert r.json["active"] is True and r.json["enforced"] is True
    assert a.get("/shield/panic", who=member).json["active"] is True
    assert a.post("/shield/panic", {"minutes": 0}, who=owner).json["active"] is False

    # 5. A read-only database query.
    r = a.post("/db/shop-db/query", {"sql": "select count(*) from orders"}, who=owner)
    assert r.json == {"columns": ["count"], "rows": [["42"]], "truncated": False, "summary": "(1 row)"}

    # 6. A Dokploy hook arrives; the live stream saw everything in order.
    assert a.public("POST", "/notify", {"title": "Deploy done"}, {"X-Helm-Hook": "hook-secret-for-tests"}).status == 200
    events.thread.join(15)
    kinds = [(e, d.get("kind")) for e, d in events.frames]
    assert kinds == [("system", "pair_request"), ("ban", None), ("system", "panic_on"), ("dokploy", "deploy")]
    ban = events.frames[1][1]
    assert (ban["ip"], ban["source"], ban["reason"]) == ("5.6.7.8", "manual", "Banned by Pixel")

    # 7. The history (what a phone sees after reconnecting) has the same events minus the owner-only one.
    history = a.get("/events/history", who=member).json
    assert [(e["type"], e.get("kind")) for e in history] == [("dokploy", "deploy"), ("system", "panic_on"), ("ban", None)]

    # 8. The audit trail, newest first.
    rows = a.get("/audit", who=owner).json
    actions = [r["action"] for r in rows]
    for expected in ("claimed", "pair_requested", "device_approved", "manual_ban", "unban", "panic_on", "panic_off", "sql_query"):
        assert expected in actions, expected
    # Newest first by second; rows of the same second have no defined order.
    stamps = [r["at"] for r in rows]
    assert stamps == sorted(stamps, reverse=True)

    # 9. The owner removes the second phone; it is signed out at its next request.
    assert a.post("/devices/revoke", {"deviceId": member.id}, who=owner).json == {"ok": True}
    assert a.get("/stats", who=member).json == {"error": "revoked"}


def test_a_removed_phone_pairs_again(agent):
    a = agent
    assert a.post("/devices/revoke", {"deviceId": "member"}).status == 200
    r = a.public("POST", "/pair/request", {"publicKey": a.member.pubkey, "deviceName": "Member again"})
    assert r.status == 200
    assert a.post("/devices/approve", {"requestId": r.json["requestId"]}).status == 200
    st = a.public("GET", f"/pair/status?requestId={r.json['requestId']}").json
    again = a.add_device_handle(Device(st["deviceId"], "Member again", "member", a.member.key))
    assert a.get("/stats", who=again).status == 200
    assert len(a.sql("SELECT * FROM devices WHERE pubkey=?", a.member.pubkey)) == 1
