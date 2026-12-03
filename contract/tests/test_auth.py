"""Signed requests (CONTRACT.md sections 2 and 3): every check, its order, its message, its audit row, and what a
verified request records. Uses GET /nope (fallback 404) so only the signature layer is exercised."""
import base64
import secrets
import time

import pytest

from helmc import signing
from helmc.agent import Device

TARGET = "/nope"


def send(agent, headers, target=TARGET, method="GET", body=b""):
    return agent.raw(method, target, body, headers)


def good(agent, who="owner", method="GET", target=TARGET, body=b"", **kw):
    return agent.signed_headers(who, method, target, body, **kw)


def test_a_good_signature_reaches_the_route(agent):
    r = send(agent, good(agent))
    assert (r.status, r.json) == (404, {"error": "Not found"})


@pytest.mark.parametrize("drop", ["X-Helm-Device", "X-Helm-Time", "X-Helm-Nonce", "X-Helm-Signature"])
def test_any_missing_header(agent, drop):
    h = good(agent)
    del h[drop]
    r = send(agent, h)
    assert (r.status, r.json) == (401, {"error": "missing signature"})


@pytest.mark.parametrize("header,value", [
    ("X-Helm-Device", ""),
    ("X-Helm-Time", "12a"),
    ("X-Helm-Time", "-5"),
    ("X-Helm-Time", "1.5"),
    ("X-Helm-Time", ""),
    ("X-Helm-Nonce", "A" * 32),
    ("X-Helm-Nonce", "a" * 31),
    ("X-Helm-Nonce", "a" * 33),
    ("X-Helm-Nonce", "g" * 32),
    ("X-Helm-Signature", ""),
])
def test_malformed_header(agent, header, value):
    h = good(agent)
    h[header] = value
    r = send(agent, h)
    assert (r.status, r.json) == (401, {"error": "missing signature"})


@pytest.mark.parametrize("offset,ok", [(-61, False), (61, False), (-55, True), (55, True)])
def test_clock_skew(agent, offset, ok):
    r = send(agent, good(agent, stamp=int(time.time()) + offset))
    if ok:
        assert r.status == 404
    else:
        assert (r.status, r.json) == (401, {"error": "clock skew, check the phone's time"})


def test_skew_is_checked_before_the_device(agent):
    h = good(agent, stamp=int(time.time()) - 3600)
    h["X-Helm-Device"] = "nobody"
    assert send(agent, h).json == {"error": "clock skew, check the phone's time"}


def test_unknown_device_is_checked_before_the_signature(agent):
    h = good(agent)
    h["X-Helm-Device"] = "nobody"
    h["X-Helm-Signature"] = "AAAA"
    assert send(agent, h).json == {"error": "unknown device"}


def test_revoked_device(make_agent):
    a = make_agent()
    gone = a.add_device(Device("gone", "Old phone", "member"), revoked=1)
    a.start()
    r = a.raw("GET", TARGET, b"", a.signed_headers(gone, "GET", TARGET))
    assert (r.status, r.json) == (401, {"error": "revoked"})


def test_signed_by_another_key(agent):
    stranger = Device("owner", "x", "owner")
    r = send(agent, signing.headers("owner", stranger.key, "GET", TARGET))
    assert (r.status, r.json) == (401, {"error": "bad signature"})


@pytest.mark.parametrize("what", ["method", "path", "query", "body", "time", "nonce"])
def test_every_part_of_the_message_is_signed(agent, what):
    stamp, nonce = str(int(time.time())), secrets.token_hex(16)
    h = good(agent, method="POST", target="/nope?a=1", body=b"{}", stamp=stamp, nonce=nonce)
    method, target, body = "POST", "/nope?a=1", b"{}"
    if what == "method":
        method = "PUT"
    elif what == "path":
        target = "/nopf?a=1"
    elif what == "query":
        target = "/nope?a=2"
    elif what == "body":
        body = b"{ }"
    elif what == "time":
        h["X-Helm-Time"] = str(int(stamp) - 1)
    elif what == "nonce":
        h["X-Helm-Nonce"] = secrets.token_hex(16)
    r = send(agent, h, target, method, body)
    assert (r.status, r.json) == (401, {"error": "bad signature"})


def test_the_raw_target_is_signed_not_a_decoded_one(agent):
    target = "/nope?x=a%20b&y=%2F"
    r = send(agent, good(agent, target=target), target)
    assert r.status == 404
    h = good(agent, target="/nope?x=a b&y=/")
    assert send(agent, h, target).json == {"error": "bad signature"}


def test_webcrypto_raw_signature_is_refused(agent):
    d = agent.owner
    stamp, nonce = str(int(time.time())), secrets.token_hex(16)
    der = signing.sign_der(d.key, signing.message("GET", TARGET, stamp, nonce))
    raw = signing.der_to_raw(der)
    h = {"X-Helm-Device": d.id, "X-Helm-Time": stamp, "X-Helm-Nonce": nonce, "X-Helm-Signature": base64.b64encode(raw).decode()}
    assert send(agent, h).json == {"error": "bad signature"}
    # The same signature converted to DER is accepted (what the PWA must send).
    h["X-Helm-Signature"] = base64.b64encode(signing.raw_to_der(raw)).decode()
    h["X-Helm-Nonce"] = nonce
    assert send(agent, h).status == 404


@pytest.mark.parametrize("form", ["low", "high"])
def test_high_and_low_s_are_both_accepted(agent, form):
    d = agent.owner
    stamp, nonce = str(int(time.time())), secrets.token_hex(16)
    der = signing.sign_der(d.key, signing.message("GET", TARGET, stamp, nonce))
    der = signing.low_s(der) if form == "low" else signing.high_s(der)
    h = {"X-Helm-Device": d.id, "X-Helm-Time": stamp, "X-Helm-Nonce": nonce, "X-Helm-Signature": base64.b64encode(der).decode()}
    assert send(agent, h).status == 404


@pytest.mark.parametrize("mangle", ["not base64 !", "no-padding", "urlsafe", "spaces"])
def test_signature_encoding(agent, mangle):
    h = good(agent)
    sig = h["X-Helm-Signature"]
    if mangle == "not base64 !":
        h["X-Helm-Signature"] = "!!!!"
    elif mangle == "no-padding":
        h["X-Helm-Signature"] = sig.rstrip("=") if sig.endswith("=") else sig[:-1]
    elif mangle == "urlsafe":
        raw = base64.b64decode(sig)
        while b"+" not in base64.b64encode(raw) and b"/" not in base64.b64encode(raw):
            h = good(agent)
            raw = base64.b64decode(h["X-Helm-Signature"])
        h["X-Helm-Signature"] = base64.urlsafe_b64encode(raw).decode()
    elif mangle == "spaces":
        h["X-Helm-Signature"] = sig[:8] + " " + sig[8:]
    assert send(agent, h).json == {"error": "bad signature"}


def test_replayed_nonce(agent):
    nonce = secrets.token_hex(16)
    assert send(agent, good(agent, nonce=nonce)).status == 404
    r = send(agent, good(agent, nonce=nonce))
    assert (r.status, r.json) == (401, {"error": "replayed request"})
    # The nonce is spent for every phone and every route, not only this request.
    r = send(agent, good(agent, who="member", target="/stats", nonce=nonce), "/stats")
    assert r.json == {"error": "replayed request"}


def test_a_bad_signature_does_not_spend_the_nonce(agent):
    nonce = secrets.token_hex(16)
    h = good(agent, nonce=nonce)
    h["X-Helm-Signature"] = good(agent, who="member", nonce=nonce)["X-Helm-Signature"]
    assert send(agent, h).json == {"error": "bad signature"}
    assert send(agent, good(agent, nonce=nonce)).status == 404


def test_failures_are_audited_twenty_a_minute(agent):
    for _ in range(25):
        assert send(agent, {"X-Helm-Device": "x"}).status == 401
    rows = agent.audit_rows("auth_failed")
    assert len(rows) == 20
    assert rows[0]["device"] == "-" and rows[0]["detail"] == "missing signature" and rows[0]["ip"] == "127.0.0.1"
    # Another address has its own audit budget.
    send(agent, {"X-Real-Ip": "10.9.8.7"})
    assert agent.audit_rows("auth_failed")[-1]["ip"] == "10.9.8.7"


def test_audit_detail_is_the_message(agent):
    h = good(agent)
    h["X-Helm-Device"] = "nobody"
    send(agent, h)
    assert [r["detail"] for r in agent.audit_rows("auth_failed")] == ["unknown device"]


def test_a_verified_request_records_where_the_phone_was(agent):
    before = int(time.time())
    assert send(agent, {**good(agent), "X-Real-Ip": "10.1.2.3"}).status == 404
    row = agent.sql("SELECT last_seen_at, last_ip FROM devices WHERE id='owner'")[0]
    assert row["last_ip"] == "10.1.2.3" and row["last_seen_at"] >= before
    ips = agent.sql("SELECT ip, seen_at FROM device_ips WHERE device_id='owner'")
    assert [r["ip"] for r in ips] == ["10.1.2.3"]
    send(agent, {**good(agent), "X-Real-Ip": "10.1.2.3"})
    assert len(agent.sql("SELECT * FROM device_ips WHERE device_id='owner'")) == 1


def test_old_device_ips_are_forgotten(agent):
    agent.sql("INSERT INTO device_ips VALUES('owner', '10.0.0.77', ?)", int(time.time()) - 31 * 86400)
    agent.sql("INSERT INTO device_ips VALUES('member', '10.0.0.78', ?)", int(time.time()) - 29 * 86400)
    send(agent, good(agent))
    assert {r["ip"] for r in agent.sql("SELECT ip FROM device_ips")} == {"127.0.0.1", "10.0.0.78"}


@pytest.mark.parametrize("headers,expected", [
    ({"X-Real-Ip": "10.0.0.5"}, "10.0.0.5"),
    ({"X-Real-Ip": "not an ip"}, "127.0.0.1"),
    ({"X-Forwarded-For": "10.7.7.7"}, "127.0.0.1"),
    ({"X-Real-Ip": "10.0.0.5", "Cf-Connecting-Ip": "10.9.9.9"}, "10.0.0.5"),
    ({"X-Real-Ip": "173.245.48.1", "Cf-Connecting-Ip": "10.9.9.9"}, "10.9.9.9"),
    ({"X-Real-Ip": "173.245.48.1", "Cf-Connecting-Ip": "bogus"}, "173.245.48.1"),
    ({"X-Real-Ip": "::ffff:10.0.0.6"}, "10.0.0.6"),
])
def test_client_address(agent, headers, expected):
    assert send(agent, {**good(agent), **headers}).status == 404
    assert agent.sql("SELECT last_ip FROM devices WHERE id='owner'")[0]["last_ip"] == expected


def test_cloudflare_ranges_come_from_the_perimeter_file(make_agent):
    a = make_agent()
    a.write("/etc/perimeter/cloudflare.txt", "# ours\n100.100.0.0/16\n2400:cb00::/32\n")
    a.start()
    send(a, {**good(a), "X-Real-Ip": "100.100.1.1", "Cf-Connecting-Ip": "10.9.9.9"})
    assert a.sql("SELECT last_ip FROM devices WHERE id='owner'")[0]["last_ip"] == "10.9.9.9"
    send(a, {**good(a), "X-Real-Ip": "173.245.48.1", "Cf-Connecting-Ip": "10.9.9.8"})
    assert a.sql("SELECT last_ip FROM devices WHERE id='owner'")[0]["last_ip"] == "173.245.48.1"


def test_the_signature_check_comes_after_the_body_rules(agent):
    h = good(agent, method="POST")
    r = agent.raw("POST", TARGET, b"", {**h, "Transfer-Encoding": "chunked"})
    assert r.json == {"error": "Chunked bodies are not accepted"}
