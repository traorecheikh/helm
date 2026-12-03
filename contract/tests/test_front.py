"""Transport and front pipeline (CONTRACT.md sections 1, 4 and 5): methods, body rules, headers, JSON bytes, French,
budgets, slots and the fallback."""
import json
import socket
import time

import pytest



def recv_all(s):
    data = b""
    while True:
        chunk = s.recv(65536)
        if not chunk:
            return data
        data += chunk


def test_health_bytes_are_python_json(agent):
    r = agent.public("GET", "/health")
    assert r.status == 200
    assert r.body == b'{"ok": true, "version": "3", "claimed": true}'
    assert r.headers["content-type"] == "application/json"
    assert r.headers["cache-control"] == "no-store"
    assert r.headers["content-length"] == str(len(r.body))
    assert r.headers.get("connection", "").lower() != "close"


def test_health_ignores_the_query_and_needs_no_signature(agent):
    r = agent.public("GET", "/health?x=1&y")
    assert r.status == 200 and r.json["ok"] is True


def test_health_unclaimed(unclaimed):
    assert unclaimed.public("GET", "/health").json == {"ok": True, "version": "3", "claimed": False}


@pytest.mark.parametrize("method", ["DELETE", "HEAD", "OPTIONS", "PATCH"])
def test_unsupported_methods_get_501(agent, method):
    r = agent.raw(method, "/stats")
    assert r.status == 501
    # A reply to HEAD has no body (RFC 9110 9.3.2).
    if method != "HEAD":
        assert r.json == {"error": f"Unsupported method ('{method}')"}


def test_errors_close_the_connection_and_are_not_cached(agent):
    r = agent.public("GET", "/stats")
    assert r.status == 401
    assert r.headers["connection"].lower() == "close"
    assert r.headers["cache-control"] == "no-store"
    assert r.headers["content-type"] == "application/json"
    assert r.body == b'{"error": "missing signature"}'


# ------------------------------------------------------------------ body rules (Python read_body), before any auth

def test_chunked_bodies_are_refused_before_auth(agent):
    r = agent.raw("POST", "/stats", b"2\r\n{}\r\n0\r\n\r\n", {"Transfer-Encoding": "chunked"})
    assert (r.status, r.json) == (400, {"error": "Chunked bodies are not accepted"})


@pytest.mark.parametrize("value", ["abc", "-1", "1.5", "0x10", ""])
def test_bad_content_length(agent, value):
    # Refused by the HTTP parser before any routing (RFC 9112 6.3: an invalid Content-Length is unrecoverable), so
    # the answer is a bare 400 and the connection is closed. An empty header is invalid too.
    r = agent.raw("POST", "/notes", b"", {"Content-Length": value})
    assert r.status == 400


def test_content_length_with_spaces_is_stripped(agent):
    r = agent.raw("GET", "/health", b"", {"Content-Length": " 0 "})
    assert r.status == 200


def test_body_too_large_is_refused_without_reading_it(agent):
    r = agent.raw("POST", "/notes", b"", {"Content-Length": "262145"})
    assert (r.status, r.json) == (400, {"error": "Body too large"})


def test_body_of_exactly_256_kib_is_read(agent):
    body = b" " * 262144
    r = agent.raw("POST", "/notify", body, {"X-Helm-Hook": "wrong"})
    assert (r.status, r.json) == (401, {"error": "Bad hook secret"})


def test_body_cut_short(agent):
    s = agent.connect()
    try:
        s.sendall(b"POST /notes HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\n12345")
        s.shutdown(socket.SHUT_WR)
        data = recv_all(s)
    finally:
        s.close()
    head, _, body = data.partition(b"\r\n\r\n")
    assert head.startswith(b"HTTP/1.1 400")
    assert json.loads(body) == {"error": "The request body was cut short"}


@pytest.mark.slow
def test_body_too_slow(agent):
    s = agent.connect(timeout=40)
    try:
        s.sendall(b"POST /notes HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\n12345")
        started = time.time()
        data = recv_all(s)
    finally:
        s.close()
    assert 13 <= time.time() - started <= 25
    head, _, body = data.partition(b"\r\n\r\n")
    assert head.startswith(b"HTTP/1.1 400")
    assert json.loads(body) == {"error": "The request body came too slowly"}


# ------------------------------------------------------------------ budgets
# Token buckets refill continuously (budget per minute): count the successes before the first 429 and allow for what
# refilled meanwhile.

def exhaust(send, budget, limit=None):
    started, n = time.time(), 0
    for _ in range(limit or budget * 3):
        r = send()
        if r.status == 429:
            elapsed = time.time() - started
            assert budget <= n <= budget + int(elapsed * budget / 60) + 1, (n, elapsed)
            return r
        n += 1
    raise AssertionError(f"no 429 after {n} requests")


def test_ip_budget_600_per_minute(agent):
    ip = {"X-Real-Ip": "10.55.0.1"}
    r = exhaust(lambda: agent.raw("GET", "/health", headers=ip), 600)
    assert r.json == {"error": "Too many requests, slow down"}
    assert r.headers["connection"].lower() == "close"
    # The budget is per client address: a header from the loopback proxy names another client.
    assert agent.raw("GET", "/health", headers={"X-Real-Ip": "10.55.0.2"}).status == 200
    # Requests from the exhausted address are refused before the signature is even checked. The budget is a token
    # bucket refilling 10 a second, so probe with short bursts: most of each burst must be refused.
    signed = [agent.get("/notes", headers=ip, validate=False) for _ in range(20)]
    assert {r.status for r in signed} <= {200, 429}
    assert sum(r.status == 429 for r in signed) >= 10
    assert next(r for r in signed if r.status == 429).json == {"error": "Too many requests, slow down"}
    unsigned = [agent.raw("GET", "/notes", headers=ip) for _ in range(20)]
    assert {r.status for r in unsigned} <= {401, 429}
    assert sum(r.status == 429 for r in unsigned) >= 10


def test_device_budget_300_per_minute(agent):
    r = exhaust(lambda: agent.get("/nope", validate=False), 300)
    assert r.json == {"error": "Too many requests, slow down"}
    # Another phone has its own budget.
    assert agent.get("/nope", who="member", validate=False).status == 404


def test_pair_status_budget_40_per_minute(unclaimed):
    ip = {"X-Real-Ip": "10.55.0.3"}
    r = exhaust(lambda: unclaimed.public("GET", "/pair/status?requestId=x", headers=ip), 40)
    assert r.json == {"error": "Too many pairing attempts, wait a minute"}


def test_pair_post_budget_is_3_per_minute_for_all_addresses(unclaimed):
    for i in range(3):
        r = unclaimed.public("POST", "/pair/request", {}, {"X-Real-Ip": f"10.0.0.{i + 1}"})
        assert (r.status, r.json) == (409, {"error": "No owner yet. Use the pairing code from the server."})
    r = unclaimed.public("POST", "/pair/claim", {}, {"X-Real-Ip": "10.0.0.99"})
    assert (r.status, r.json) == (429, {"error": "Too many pairing attempts, wait a minute"})


def test_pair_budget_6_per_minute_per_address(unclaimed):
    ip = {"X-Real-Ip": "10.55.0.4"}
    r = exhaust(lambda: unclaimed.public("GET", "/pair/other", headers=ip), 6)
    assert r.json == {"error": "Too many pairing attempts, wait a minute"}
    r = unclaimed.public("GET", "/pair/other", headers={"X-Real-Ip": "10.55.0.5"})
    assert (r.status, r.json) == (404, {"error": "Not found"})


# ------------------------------------------------------------------ slots

def test_64_requests_in_flight_then_503(agent):
    held = []
    try:
        for _ in range(64):
            s = agent.connect(timeout=30)
            s.sendall(b"POST /notes HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\n")
            held.append(s)
        time.sleep(1.0)
        s = agent.connect(timeout=10)
        try:
            s.sendall(b"GET /health HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n")
            data = b""
            while True:
                chunk = s.recv(65536)
                if not chunk:
                    break
                data += chunk
        finally:
            s.close()
        head, _, body = data.partition(b"\r\n\r\n")
        assert head.split(b"\r\n")[0].startswith(b"HTTP/1.1 503")
        assert b"content-length: 0" in head.lower()
        assert body == b""
    finally:
        for s in held:
            s.close()
    agent.wait_for(lambda: agent.raw("GET", "/health").status == 200, what="slots released")


# ------------------------------------------------------------------ fallback (no route matched)

def test_unknown_get_is_404_after_the_signature(agent):
    assert agent.get("/nope").json == {"error": "Not found"}
    assert agent.get("/nope").status == 404
    assert agent.public("GET", "/nope").status == 401


@pytest.mark.parametrize("path", ["/devicesx", "/audit/x", "/shield/nope", "/geo/x", "/security/x", "/logins/x"])
def test_guarded_prefixes_answer_403_even_to_the_owner(agent, path):
    r = agent.get(path, validate=False)
    assert (r.status, r.json) == (403, {"error": "Only the owner phone can do this"})


def test_post_fallback_wants_a_json_object(agent):
    r = agent.post("/nope", b"not json", validate=False)
    assert (r.status, r.json) == (400, {"error": "Invalid JSON body: expected ident at line 1 column 2"})
    r = agent.post("/nope", [1, 2], validate=False)
    assert (r.status, r.json) == (400, {"error": "Send a JSON object"})
    r = agent.post("/nope", {}, validate=False)
    assert (r.status, r.json) == (404, {"error": "Not found"})
    r = agent.post("/shield/nope", {}, validate=False)
    assert (r.status, r.json) == (403, {"error": "Only the owner phone can do this"})


def test_post_fallback_empty_body_is_an_empty_object(agent):
    r = agent.call("POST", "/nope", body=b"", validate=False)
    assert (r.status, r.json) == (404, {"error": "Not found"})


def test_put_fallback_parses_json_but_accepts_any_value(agent):
    r = agent.put("/nope", b"{", validate=False)
    assert r.status == 400
    assert r.json == {"error": "Invalid JSON body: EOF while parsing an object at line 1 column 1"}
    r = agent.put("/nope", [1], validate=False)
    assert (r.status, r.json) == (404, {"error": "Not found"})


@pytest.mark.parametrize("body,message", [
    (b"[1,", "Invalid JSON body: EOF while parsing a value at line 1 column 3"),
    (b"{} x", "Invalid JSON body: trailing characters at line 1 column 4"),
    (b'"abc', "Invalid JSON body: EOF while parsing a string at line 1 column 4"),
    (b"\n\n  x", "Invalid JSON body: expected value at line 3 column 3"),
])
def test_json_error_messages_say_where(agent, body, message):
    r = agent.post("/nope", body, validate=False)
    assert (r.status, r.json) == (400, {"error": message})
    r = agent.post("/nope", body, validate=False, headers={"Accept-Language": "fr"})
    assert r.json == {"error": message.replace("Invalid JSON body: ", "Corps JSON invalide : ")}


# ------------------------------------------------------------------ French

def test_french_errors(agent):
    r = agent.get("/devices", who="member", headers={"Accept-Language": "fr-FR,fr;q=0.9"})
    assert r.status == 403
    assert r.body == b'{"error": "Seul le t\\u00e9l\\u00e9phone propri\\u00e9taire peut faire \\u00e7a"}'
    r = agent.get("/nope", headers={"Accept-Language": "FR"})
    assert r.json == {"error": "Introuvable"}
    r = agent.get("/nope", headers={"Accept-Language": "en-US,fr;q=0.5"})
    assert r.json == {"error": "Not found"}


def test_french_unsigned_and_apostrophe(agent):
    r = agent.raw("GET", "/stats", headers={"Accept-Language": "fr"})
    assert r.json == {"error": "signature manquante"}
    r = agent.raw("GET", "/stats", headers={"Accept-Language": "fr", "X-Helm-Device": "owner", "X-Helm-Time": "1",
                                            "X-Helm-Nonce": "0" * 32, "X-Helm-Signature": "AA=="})
    assert r.json == {"error": "l’heure du téléphone est décalée, vérifiez-la"}
    assert "\\u2019" in r.body.decode()


def test_french_never_translates_revoked(make_agent):
    from helmc.agent import Device
    a = make_agent()
    gone = a.add_device(Device("gone", "Old phone", "member"), revoked=1)
    a.start()
    r = a.get("/stats", who=gone, headers={"Accept-Language": "fr"})
    assert (r.status, r.json) == (401, {"error": "revoked"})


def test_french_prefix_rule_and_ip_error(agent):
    r = agent.get("/shield/ip/abc", headers={"Accept-Language": "fr"})
    assert (r.status, r.json) == (400, {"error": "Ce n’est pas une adresse IP valide"})
    r = agent.post("/dokploy/application.update", {"applicationId": "a", "env": "X=1"}, headers={"Accept-Language": "fr"}, validate=False)
    assert (r.status, r.json) == (403, {"error": "Ces champs ne peuvent pas être modifiés depuis l’app : env"})


def test_french_leaves_unknown_messages_alone(agent):
    r = agent.get("/audit?limit=x", headers={"Accept-Language": "fr"})
    assert (r.status, r.json) == (400, {"error": "invalid literal for int() with base 10: 'x'"})
