"""Shield crate: /shield, /shield/ip/{ip}, ban, unban, allow, panic, originlock, /geo, /geo/block, /geo/lowtrust.
The firewall is real nftables in the test container's own network namespace."""
import json
import subprocess
import time

import pytest


PUBLIC = "5.6.7.8"


def nft(*args):
    return subprocess.run(["nft", *args], capture_output=True, text=True)


def table_live(table):
    return nft("list", "table", "inet", table).returncode == 0


def ban_set():
    out = nft("-j", "list", "table", "inet", "helm-ban")
    if out.returncode:
        return set()
    found = set()
    for block in json.loads(out.stdout)["nftables"]:
        for e in (block.get("set") or {}).get("elem") or []:
            found.add(e if isinstance(e, str) else e["elem"]["val"])
    return found


# ------------------------------------------------------------------ GET /shield

def test_shield_overview_empty(agent):
    r = agent.get("/shield")
    assert r.status == 200
    assert r.json["total"] == 0 and r.json["recent"] == []
    assert r.json["bySource"] == {"ssh": 0, "web": 0, "mail": 0, "manual": 0}
    assert {"label": "Cloudflare", "detail": "Proxies your sites"} in r.json["allowed"]


def test_shield_lists_manual_bans_and_allowed_ips(make_agent):
    a = make_agent()
    now = int(time.time())
    a.sql("INSERT INTO manual_bans VALUES(?,?,?,?)", "9.9.9.9", now + 3600, "Owner phone", now)
    a.sql("INSERT INTO manual_bans VALUES(?,?,?,?)", "9.9.9.8", now - 10, "Owner phone", now - 100)  # expired
    a.sql("INSERT INTO allowed_ips VALUES(?,?,?)", "8.8.4.4", "Owner phone", now)
    a.start()
    r = a.get("/shield")
    assert r.json["bySource"]["manual"] == 1 and r.json["total"] == 1
    b = r.json["recent"][0]
    assert (b["ip"], b["source"], b["reason"], b["reasonFr"], b["until"], b["jail"]) == (
        "9.9.9.9", "manual", "Banned by Owner phone", "Banni par Owner phone", now + 3600, "helm-ban")
    assert "evidence" not in b
    assert {"label": "Allowed IP", "detail": "8.8.4.4"} in r.json["allowed"]


# ------------------------------------------------------------------ GET /shield/ip/{ip}

@pytest.mark.parametrize("text", ["abc", "1.2.3", "999.1.1.1", "1.2.3.4%25x", "::1%"])
def test_ip_detail_bad_address(agent, text):
    r = agent.get(f"/shield/ip/{text}")
    assert (r.status, r.json) == (400, {"error": f"'{text}' does not appear to be an IPv4 or IPv6 address"})


def test_ip_detail_bare_prefix(agent):
    r = agent.get("/shield/ip/")
    assert (r.status, r.json) == (400, {"error": "'' does not appear to be an IPv4 or IPv6 address"})


def test_ip_detail_last_segment_is_the_address(agent):
    r = agent.get(f"/shield/ip/whatever/{PUBLIC}")
    assert r.status == 200 and r.json["ip"] == PUBLIC


def test_ip_detail(make_agent):
    a = make_agent()
    now = int(time.time())
    a.sql("INSERT INTO manual_bans VALUES(?,?,?,?)", PUBLIC, 0, "Owner phone", now)
    a.write("/var/log/traefik/access.log", json.dumps({"ClientHost": PUBLIC, "RequestHost": "shop.example.com", "RequestMethod": "GET",
                                                        "RequestPath": "/.env", "DownstreamStatus": 404, "time": "2026-12-01T10:11:12Z"}) + "\n")
    a.tools.on("journalctl", regex="--grep", stdout=f"2026-12-01T10:00:00+0000 host sshd[1]: Invalid user x from {PUBLIC} port 2\n")
    a.start()
    r = a.get(f"/shield/ip/{PUBLIC}")
    assert r.status == 200
    j = r.json
    assert (j["ip"], j["banned"], j["allowed"], j["probablyYou"], j["source"], j["reason"]) == (PUBLIC, True, False, False, "manual", "Banned by Owner phone")
    assert j["webRequestCount"] == 1 and j["webRequests"] == ["12-01 10:11  GET shop.example.com/.env  404"]
    assert j["sshLines"] == [f"2026-12-01T10:00:00+0000 host sshd[1]: Invalid user x from {PUBLIC} port 2"]
    assert j["bannedAt"] == now and j["evidence"] == []


def test_ip_detail_keeps_an_ipv6_scope(agent):
    # The path is not percent-decoded and Python's ipaddress accepts a scope id on IPv6.
    r = agent.get("/shield/ip/fe80::1%25eth0")
    assert r.status == 200 and r.json["ip"] == "fe80::1%25eth0"


def test_ip_detail_ipv6_is_canonical(agent):
    r = agent.get("/shield/ip/2001:DB8:0:0::1")
    assert r.status == 200 and r.json["ip"] == "2001:db8::1"


# ------------------------------------------------------------------ ban

def ban(a, ip=PUBLIC, **body):
    return a.post("/shield/ban", {"ip": ip, **body})


@pytest.mark.parametrize("ip", ["", "nope", "1.2.3.4/24", None, 5])
def test_ban_not_an_ip(agent, ip):
    r = ban(agent, ip)
    assert (r.status, r.json) == (400, {"error": "Not an IP address"})


@pytest.mark.parametrize("ip,why", [
    ("10.1.2.3", "a private or reserved address"),
    ("127.0.0.1", "a private or reserved address"),
    ("173.245.48.10", "Cloudflare, which carries your sites"),
])
def test_ban_protected(agent, ip, why):
    r = ban(agent, ip)
    assert (r.status, r.json) == (400, {"error": f"This IP is protected ({why}) and cannot be banned"})


def test_ban_protects_the_caller_and_the_phones(agent):
    r = agent.post("/shield/ban", {"ip": "5.6.7.9"}, headers={"X-Real-Ip": "5.6.7.9"})
    assert r.json == {"error": "This IP is protected (one of your phones) and cannot be banned"}
    agent.sql("INSERT INTO device_ips VALUES('member', '8.8.8.8', ?)", int(time.time()))
    assert ban(agent, "8.8.8.8").json == {"error": "This IP is protected (one of your phones) and cannot be banned"}


def test_ban_protects_allowed_ips(agent):
    agent.sql("INSERT INTO allowed_ips VALUES('4.4.4.4', 'x', 0)")
    assert ban(agent, "4.4.4.4").json == {"error": "This IP is protected (on the allowed list) and cannot be banned"}


def test_ban_protects_always_allowed_countries(make_agent):
    a = make_agent(env={"HELM_SSH_ALLOW_COUNTRIES": "FR"})
    a.write("/var/lib/helm-agent/zones/fr.zone", "90.0.0.0/8\n")
    a.start()
    r = ban(a, "90.1.2.3")
    assert r.json == {"error": "This IP is protected (in an always-allowed country) and cannot be banned"}


def test_ban_next_to_the_owner_needs_a_confirmation(agent):
    # The owner's address is the one of this very request.
    r = agent.post("/shield/ban", {"ip": PUBLIC}, headers={"X-Real-Ip": "5.6.7.1"})
    assert (r.status, r.json) == (400, {"error": "This IP is on the same network as one of your devices. Confirm on the IP screen to ban it anyway."})
    r = agent.post("/shield/ban", {"ip": PUBLIC, "confirmOwnNetwork": 1}, headers={"X-Real-Ip": "5.6.7.1"})
    assert r.json["error"].startswith("This IP is on the same network")


def test_ban_next_to_the_owner_confirmed(make_agent):
    a = make_agent()
    a.start()
    a.sql("UPDATE devices SET last_ip='5.6.8.1' WHERE id='member'")  # members do not count
    a.sql("INSERT INTO device_ips VALUES('owner','5.6.7.1',?)", int(time.time()))
    a.sql("UPDATE devices SET last_ip='5.6.7.1' WHERE id='owner'")
    r = a.post("/shield/ban", {"ip": PUBLIC, "confirmOwnNetwork": True}, headers={"X-Real-Ip": "5.6.7.1"})
    assert r.status == 200, r


@pytest.mark.parametrize("body,error", [
    ({"duration": "permanent"}, "A permanent ban needs a confirmation on the IP screen"),
    ({"duration": "permanent", "confirmPermanent": "yes"}, "A permanent ban needs a confirmation on the IP screen"),
    ({"duration": "1h"}, "Choose 24h or permanent"),
    ({"duration": 24}, "Choose 24h or permanent"),
])
def test_ban_duration(agent, body, error):
    r = ban(agent, **body)
    assert (r.status, r.json) == (400, {"error": error})
    assert not table_live("helm-ban") or PUBLIC not in ban_set()


def test_ban_24h_then_unban(agent):
    a = agent
    r = ban(a)
    assert r.status == 200, r
    assert r.json == {"ip": PUBLIC, "jails": [], "firewall": True, "crowdsec": None}
    assert PUBLIC in ban_set()
    row = a.sql("SELECT ip, until, by FROM manual_bans")[0]
    assert row["by"] == "Owner phone" and abs(row["until"] - (time.time() + 86400)) < 30
    assert a.audit_rows("manual_ban")[-1]["detail"] == PUBLIC
    ev = a.get("/events/history").json[0]
    assert (ev["type"], ev["ip"], ev["source"], ev["reason"], ev["reasonFr"]) == ("ban", PUBLIC, "manual", "Banned by Owner phone", "Banni par Owner phone")
    shield = a.get("/shield").json
    assert shield["bySource"]["manual"] == 1
    detail = a.get(f"/shield/ip/{PUBLIC}").json
    assert detail["banned"] is True and detail["source"] == "manual"
    r = a.post("/shield/unban", {"ip": PUBLIC})
    assert (r.status, r.json) == (200, {"ip": PUBLIC, "jails": [], "firewall": False, "crowdsec": None})
    assert PUBLIC not in ban_set()
    assert a.sql("SELECT * FROM manual_bans") == []
    assert a.audit_rows("unban")[-1]["detail"] == PUBLIC
    assert a.get("/shield").json["bySource"]["manual"] == 0


def test_ban_permanent_ipv6(agent):
    r = ban(agent, "2001:4860::8888", duration="permanent", confirmPermanent=True)
    assert r.status == 200 and r.json["firewall"] is True
    assert agent.sql("SELECT until FROM manual_bans")[0]["until"] == 0


def test_ban_through_the_perimeter_script(make_agent):
    a = make_agent()
    a.tools.install_at(a.host("/usr/local/sbin/perimeter-ban"))
    a.start()
    r = ban(a)
    assert (r.status, r.json) == (400, {"error": f"Not applied by the firewall: {PUBLIC}"})
    calls = [c for c in a.tools.calls("perimeter-ban")]
    assert calls[-1]["argv"] == [PUBLIC, "24h"]


def test_ban_perimeter_script_failure(make_agent):
    a = make_agent()
    a.tools.install_at(a.host("/usr/local/sbin/perimeter-ban"))
    a.tools.on("perimeter-ban", stderr="no ipset\n", rc=3)
    a.start()
    r = ban(a, duration="permanent", confirmPermanent=True)
    assert (r.status, r.json) == (400, {"error": "Command failed: " + a.host("/usr/local/sbin/perimeter-ban") + ": no ipset"})
    assert a.tools.calls("perimeter-ban")[-1]["argv"] == [PUBLIC, "perm"]


def test_member_cannot_ban(agent):
    r = agent.post("/shield/ban", {"ip": PUBLIC}, who="member")
    assert (r.status, r.json) == (403, {"error": "Only the owner phone can do this"})


# ------------------------------------------------------------------ unban / allow

def test_unban_not_an_ip(agent):
    r = agent.post("/shield/unban", {"ip": "x"})
    assert (r.status, r.json) == (400, {"error": "Not an IP address"})


def test_unban_still_banned_by_fail2ban(make_agent):
    a = make_agent()
    a.tools.install("fail2ban-client")
    a.tools.on("fail2ban-client", ["banned", PUBLIC], stdout=f"[{{'{PUBLIC}': ['sshd']}}]\n".replace("{'", "{'").replace("': ['sshd']}", "': ['sshd']}"))
    a.tools.on("fail2ban-client", ["banned", PUBLIC], stdout="[['sshd']]\n" if False else "['sshd']\n")
    a.start()
    r = a.post("/shield/unban", {"ip": PUBLIC})
    assert (r.status, r.json) == (400, {"error": f"Still banned after unban: {PUBLIC} (sshd)"})
    assert [c["argv"] for c in a.tools.calls("fail2ban-client", ["set"])] == [["set", "sshd", "unbanip", PUBLIC]]


def test_allow(agent):
    a = agent
    r = a.post("/shield/allow", {"ip": "8.8.8.8"})
    assert (r.status, r.json) == (200, {"ip": "8.8.8.8", "jails": [], "firewall": False, "crowdsec": None})
    assert a.sql("SELECT ip, by FROM allowed_ips") == [{"ip": "8.8.8.8", "by": "Owner phone"}]
    assert a.audit_rows("allow")[-1]["detail"] == "8.8.8.8"
    assert {"label": "Allowed IP", "detail": "8.8.8.8"} in a.get("/shield").json["allowed"]
    assert ban(a, "8.8.8.8").json == {"error": "This IP is protected (on the allowed list) and cannot be banned"}


def test_allow_writes_fail2ban_ignoreip(make_agent):
    a = make_agent()
    a.tools.install("fail2ban-client")
    a.tools.on("fail2ban-client", ["status"], stdout="Status\n|- Number of jail: 1\n`- Jail list: sshd\n")
    a.write("/etc/fail2ban/jail.local", "[DEFAULT]\nbantime = 1h\n[sshd]\nenabled = true\n")
    a.start()
    assert a.post("/shield/allow", {"ip": "8.8.8.8"}).status == 200
    assert a.read("/etc/fail2ban/jail.local") == "[DEFAULT]\nignoreip = 127.0.0.1/8 ::1 8.8.8.8\nbantime = 1h\n[sshd]\nenabled = true\n"
    assert ["set", "sshd", "addignoreip", "8.8.8.8"] in [c["argv"] for c in a.tools.calls("fail2ban-client")]


@pytest.mark.parametrize("ip,error", [("x", "Not an IP address"), ("192.168.1.1", "Only a public IP address can be allowed")])
def test_allow_refused(agent, ip, error):
    r = agent.post("/shield/allow", {"ip": ip})
    assert (r.status, r.json) == (400, {"error": error})


# ------------------------------------------------------------------ panic

@pytest.mark.parametrize("minutes", [-1, 721, True, "5", 1.5, None])
def test_panic_minutes(agent, minutes):
    r = agent.post("/shield/panic", {"minutes": minutes})
    assert (r.status, r.json) == (400, {"error": "Choose between 0 and 720 minutes"})


def test_panic_on_and_off(agent):
    a = agent
    assert a.get("/shield/panic").json == {"active": False, "enforced": False, "until": None}
    before = time.time()
    r = a.post("/shield/panic", {"minutes": 10}, headers={"X-Real-Ip": "5.6.7.20"})
    assert r.status == 200, r
    assert r.json["active"] is True and r.json["enforced"] is True
    assert before + 600 - 5 <= r.json["until"] <= time.time() + 600
    assert table_live("helm-panic")
    assert "5.6.7.20" in nft("list", "table", "inet", "helm-panic").stdout
    assert a.state_json("panic.json") == {"until": r.json["until"], "extra": "5.6.7.20"}
    assert a.get("/shield/panic", who="member").json == r.json
    assert a.audit_rows("panic_on")[-1]["detail"] == "10 min"
    ev = a.get("/events/history").json[0]
    assert (ev["kind"], ev["title"], ev["message"]) == ("panic_on", "Lockdown on", "Only allowed IPs for 10 min, by Owner phone")
    assert ev["titleFr"] == "Verrouillage activé"
    assert "helm-panic-expire.timer" in a.tools.systemd["units"]
    r = a.post("/shield/panic", {"minutes": 0})
    assert r.json == {"active": False, "enforced": False, "until": None}
    assert not table_live("helm-panic")
    assert a.audit_rows("panic_off")[-1]["detail"] == "0 min"
    assert a.state_json("panic.json") == {}


def test_panic_default_is_60_minutes(agent):
    r = agent.post("/shield/panic", {})
    assert r.status == 200 and r.json["until"] >= time.time() + 3590


# ------------------------------------------------------------------ originlock / lowtrust

@pytest.mark.parametrize("path", ["/shield/originlock", "/geo/lowtrust"])
@pytest.mark.parametrize("enabled", [None, 1, "true"])
def test_perimeter_needs_a_boolean(agent, path, enabled):
    r = agent.post(path, {} if enabled is None else {"enabled": enabled})
    assert (r.status, r.json) == (400, {"error": "Send enabled as true or false"})


@pytest.mark.parametrize("path,file,action", [("/shield/originlock", "origin-lock.nft", "originlock"), ("/geo/lowtrust", "web-limit.nft", "lowtrust")])
def test_perimeter_missing_rules(agent, path, file, action):
    r = agent.post(path, {"enabled": False})
    expected = "Missing on the server: " + agent.host(f"/etc/perimeter/{file}")
    assert (r.status, r.json) == (400, {"error": expected})
    assert agent.audit_rows(f"{action}_failed")[-1]["detail"] == expected


def test_lowtrust_on_and_off(agent):
    a = agent
    a.write("/etc/perimeter/web-limit.nft", "table inet web-limit {\n chain low_trust {\n }\n}\n")
    r = a.post("/geo/lowtrust", {"enabled": True})
    assert (r.status, r.json) == (200, {"wanted": True, "active": True})
    assert table_live("web-limit") and not a.exists("/etc/perimeter/web-limit.off")
    assert a.audit_rows("lowtrust")[-1]["detail"] == "on"
    r = a.post("/geo/lowtrust", {"enabled": False})
    assert (r.status, r.json) == (200, {"wanted": False, "active": False})
    assert a.exists("/etc/perimeter/web-limit.off") and not table_live("web-limit")
    assert a.audit_rows("lowtrust")[-1]["detail"] == "off"


def test_lowtrust_the_firewall_did_not_take_it(agent):
    a = agent
    a.write("/etc/perimeter/web-limit.nft", "table inet web-limit {\n chain other {\n }\n}\n")
    r = a.post("/geo/lowtrust", {"enabled": True})
    assert (r.status, r.json) == (400, {"error": "The firewall did not take the change, check the agent log"})


def test_lowtrust_bad_rules(agent):
    agent.write("/etc/perimeter/web-limit.nft", "this is not nft\n")
    r = agent.post("/geo/lowtrust", {"enabled": True})
    assert r.status == 400 and r.error.startswith("Command failed: nft: ")


def test_originlock_refuses_to_cut_the_phone_off(agent):
    a = agent
    a.write("/etc/perimeter/origin-lock.nft", "table inet origin-lock {\n chain gate {\n }\n}\n")
    r = a.post("/shield/originlock", {"enabled": True})
    assert r.status == 400
    assert r.error == ("This phone reaches the server through 127.0.0.1 without Cloudflare: origin lock would cut it off. "
                       "Turn on the Cloudflare proxy for it first.")
    r = a.post("/shield/originlock", {"enabled": True}, headers={"Host": "agent.example.com"})
    assert r.error.startswith("This phone reaches the server through agent.example.com without Cloudflare")
    r = a.post("/shield/originlock", {"enabled": False})
    assert (r.status, r.json) == (200, {"wanted": False, "active": False})
    assert a.audit_rows("originlock")[-1]["detail"] == "off"


# ------------------------------------------------------------------ geo

def test_geo_overview(agent):
    r = agent.get("/geo")
    assert r.status == 200
    assert r.json["applied"] == {"active": False, "ranges": 0, "requested": 0, "ipv6": False, "openPorts": [25, 80]}
    assert r.json["yourCountry"] is None


@pytest.mark.parametrize("body", [{"countries": ["ZZ"]}, {"continents": ["Atlantis"]}, {"countries": "RU"}, {"continents": {"a": 1}}])
def test_geo_block_unknown(agent, body):
    r = agent.post("/geo/block", body)
    assert (r.status, r.json) == (400, {"error": "Unknown country or continent"})


def test_geo_block_always_allowed(make_agent):
    a = make_agent(env={"HELM_SSH_ALLOW_COUNTRIES": "fr,de"})
    a.start()
    r = a.post("/geo/block", {"countries": ["de", "FR", "RU"]})
    assert (r.status, r.json) == (400, {"error": "Always allowed, cannot be blocked: DE, FR"})


def test_geo_block_without_zone_lists(agent):
    r = agent.post("/geo/block", {"countries": ["RU"]})
    assert (r.status, r.json) == (400, {"error": "The country IP lists are not downloaded yet, nothing was blocked. Try again in a few minutes."})
    assert agent.audit_rows("geo_block_failed")[-1]["detail"] == r.error


def test_geo_block_and_unblock(make_agent):
    a = make_agent()
    a.write("/var/lib/helm-agent/zones/ru.zone", "45.0.0.0/16\n46.0.0.0/16\n")
    a.write("/var/lib/helm-agent/zones6/ru.zone", "2a00:1::/32\n")
    a.start()
    r = a.post("/geo/block", {"countries": ["ru", "RU"]})
    assert r.status == 200, r
    assert r.json == {"ok": True, "blockedCountries": ["RU"], "ranges": 3,
                      "applied": {"active": True, "ranges": 3, "requested": 1, "ipv6": True, "openPorts": [25, 80]}}
    assert table_live("helm-geo")
    assert a.state_json("geo.json") == {"countries": ["RU"], "continents": []}
    assert a.audit_rows("geo_block")[-1]["detail"] == "countries=RU continents="
    ev = a.get("/events/history").json[0]
    assert (ev["kind"], ev["title"], ev["message"]) == ("geo_changed", "Region blocking updated", "1 countries blocked, 3 IP ranges, by Owner phone")
    assert ev["messageFr"] == "1 pays bloqués, 3 plages d’IP, par Owner phone"
    assert a.get("/geo").json["applied"]["active"] is True
    r = a.post("/geo/block", {"countries": [], "continents": []})
    assert r.json == {"ok": True, "blockedCountries": [], "ranges": 0,
                      "applied": {"active": False, "ranges": 0, "requested": 0, "ipv6": False, "openPorts": [25, 80]}}
    assert not table_live("helm-geo")


def test_geo_block_would_cut_the_phone_off(make_agent):
    a = make_agent()
    a.write("/var/lib/helm-agent/zones/ru.zone", "45.0.0.0/16\n")
    a.start()
    r = a.post("/geo/block", {"countries": ["RU"]}, headers={"X-Real-Ip": "45.0.1.1"})
    assert (r.status, r.json) == (400, {"error": "Your phones are in RU: blocking it would cut them off"})
    assert a.get("/geo", headers={"X-Real-Ip": "45.0.1.2"}).json["yourCountry"] == "RU"


OCEANIA = "AS AU CK FJ PF GU KI MH FM NR NC NZ NU NF MP PW PG PN WS SB TK TO TV UM VU WF"


def test_geo_nothing_to_block(make_agent):
    a = make_agent(env={"HELM_SSH_ALLOW_COUNTRIES": OCEANIA})
    a.start()
    r = a.post("/geo/block", {"continents": ["Oceania"]})
    assert (r.status, r.json) == (400, {"error": "Nothing to block: every country chosen is always allowed"})


def test_selftest_cli(agent):
    rc, out, err = agent.cli("selftest")
    lines = out.strip().splitlines()
    assert [l.split(":")[0] for l in lines] == ["PASS geo, every continent blocked", "PASS panic"] or rc == 1
    # Without any zone list the geo rules cannot be built: FAIL, exit 1.
    assert rc == 1 and lines[0].startswith("FAIL geo, every continent blocked: The country IP lists are not downloaded yet")
    assert lines[1].startswith("PASS panic: nft -c rc=0")
