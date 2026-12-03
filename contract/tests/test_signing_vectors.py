"""The WebCrypto signing vectors (vectors/webcrypto-p256.json) the PWA reuses: a browser's `crypto.subtle.sign` returns
raw `r || s`; the agent wants DER. These tests pin the conversion, the message format and the fingerprint, then prove
a converted signature is accepted by the agent under test."""
import base64
import hashlib
import json
import os
import secrets
import time

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from helmc import signing
from helmc.agent import Device

VECTORS = json.load(open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "vectors", "webcrypto-p256.json")))


def public_key():
    return serialization.load_der_public_key(base64.b64decode(VECTORS["publicKeySpkiBase64"]))


def test_key_material_is_consistent():
    key = signing.key_from_scalar(int(VECTORS["privateKeyScalarHex"], 16))
    assert signing.pubkey_b64(key) == VECTORS["publicKeySpkiBase64"]
    nums = key.public_key().public_numbers()
    assert (f"{nums.x:064x}", f"{nums.y:064x}") == (VECTORS["publicKeyX"], VECTORS["publicKeyY"])
    digest = hashlib.sha256(base64.b64decode(VECTORS["publicKeySpkiBase64"])).hexdigest()[:10].upper()
    assert VECTORS["fingerprint"] == f"{digest[:5]}-{digest[5:]}"


@pytest.mark.parametrize("case", VECTORS["signatures"], ids=[c["target"] for c in VECTORS["signatures"]])
def test_signature_vector(case):
    body = case["body"].encode()
    assert hashlib.sha256(body).hexdigest() == case["bodySha256"]
    msg = signing.message(case["method"], case["target"], case["time"], case["nonce"], body)
    assert msg.decode() == case["message"]
    raw = bytes.fromhex(case["rawSignatureHex"])
    der = signing.raw_to_der(raw)
    assert base64.b64encode(der).decode() == case["derSignatureBase64"]
    assert signing.der_to_raw(der) == raw
    public_key().verify(der, msg, ec.ECDSA(hashes.SHA256()))
    with pytest.raises(InvalidSignature):
        public_key().verify(der, msg + b"x", ec.ECDSA(hashes.SHA256()))


@pytest.mark.parametrize("case", VECTORS["rawToDer"], ids=[c["case"] for c in VECTORS["rawToDer"]])
def test_raw_to_der_edges(case):
    assert signing.raw_to_der(bytes.fromhex(case["rawSignatureHex"])).hex() == case["derHex"]


def test_raw_to_der_needs_64_bytes():
    with pytest.raises(ValueError):
        signing.raw_to_der(b"\x01" * 63)


def test_a_webcrypto_style_signature_is_accepted(make_agent):
    """The whole browser flow: pair the vector key, sign raw r||s, convert to DER, call the agent."""
    a = make_agent()
    d = Device("pwa", "Browser", "owner", key=signing.key_from_scalar(int(VECTORS["privateKeyScalarHex"], 16)))
    a.add_device(d)
    a.start()
    stamp, nonce, target = str(int(time.time())), secrets.token_hex(16), "/events/history?limit=5&x=a%20b"
    raw = signing.der_to_raw(signing.sign_der(d.key, signing.message("GET", target, stamp, nonce)))
    headers = {"X-Helm-Device": "pwa", "X-Helm-Time": stamp, "X-Helm-Nonce": nonce,
               "X-Helm-Signature": base64.b64encode(signing.raw_to_der(raw)).decode()}
    r = a.raw("GET", target, b"", headers)
    assert r.status == 200 and isinstance(r.json, list)
    # The same raw signature without the conversion is refused.
    nonce2 = secrets.token_hex(16)
    raw2 = signing.der_to_raw(signing.sign_der(d.key, signing.message("GET", target, stamp, nonce2)))
    r = a.raw("GET", target, b"", {**headers, "X-Helm-Nonce": nonce2, "X-Helm-Signature": base64.b64encode(raw2).decode()})
    assert (r.status, r.json) == (401, {"error": "bad signature"})
