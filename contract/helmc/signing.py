"""Request signing exactly as the phone does it (CONTRACT.md section 3).

The message is `METHOD \\n target \\n time \\n nonce \\n sha256hex(body)` where `target` is the raw request target (path
and `?query` exactly as sent). The signature is ECDSA P-256 / SHA-256, DER encoded, standard base64 with padding.

Browsers (WebCrypto `crypto.subtle.sign({name: "ECDSA", hash: "SHA-256"}, ...)`) return the raw 64-byte `r || s`
form, which the agent refuses: `raw_to_der` is the conversion the PWA must apply. `der_to_raw` is its inverse.
"""
import base64
import hashlib
import secrets
import time

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature

CURVE_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def new_key():
    """A fresh P-256 key and its base64 DER SubjectPublicKeyInfo (what the phone sends when pairing)."""
    key = ec.generate_private_key(ec.SECP256R1())
    return key, pubkey_b64(key)


def pubkey_b64(key):
    der = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return base64.b64encode(der).decode()


def key_from_scalar(d):
    return ec.derive_private_key(d, ec.SECP256R1())


def message(method, target, stamp, nonce, body=b""):
    return "\n".join([method, target, str(stamp), nonce, hashlib.sha256(body).hexdigest()]).encode()


def sign_der(key, msg):
    return key.sign(msg, ec.ECDSA(hashes.SHA256()))


def sign(key, method, target, body=b"", stamp=None, nonce=None):
    """(stamp, nonce, base64 DER signature)."""
    stamp = str(int(time.time()) if stamp is None else stamp)
    nonce = nonce or secrets.token_hex(16)
    return stamp, nonce, base64.b64encode(sign_der(key, message(method, target, stamp, nonce, body))).decode()


def headers(device_id, key, method, target, body=b"", stamp=None, nonce=None):
    stamp, nonce, signature = sign(key, method, target, body, stamp, nonce)
    return {"X-Helm-Device": device_id, "X-Helm-Time": stamp, "X-Helm-Nonce": nonce, "X-Helm-Signature": signature}


# ---------------------------------------------------------------- WebCrypto raw (r || s) <-> DER

def _der_int(n):
    raw = n.to_bytes((n.bit_length() + 7) // 8 or 1, "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return b"\x02" + bytes([len(raw)]) + raw


def raw_to_der(raw):
    """WebCrypto's 64-byte `r || s` -> ASN.1 DER `SEQUENCE { INTEGER r, INTEGER s }` (minimal integers).

    The same algorithm in TypeScript: strip leading zero bytes of each 32-byte half (keep one), prefix 0x00 when the
    high bit is set, then `30 len 02 lenR R 02 lenS S`. For P-256 the total length is always < 128, so every length
    is a single byte.
    """
    if len(raw) != 64:
        raise ValueError("a P-256 raw signature is 64 bytes")
    r, s = int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big")
    body = _der_int(r) + _der_int(s)
    return b"\x30" + bytes([len(body)]) + body


def der_to_raw(der):
    r, s = decode_dss_signature(der)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def low_s(der):
    r, s = decode_dss_signature(der)
    return encode_dss_signature(r, min(s, CURVE_ORDER - s))


def high_s(der):
    r, s = decode_dss_signature(der)
    return encode_dss_signature(r, max(s, CURVE_ORDER - s))
