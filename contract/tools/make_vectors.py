"""Writes vectors/webcrypto-p256.json: the signed-request test vectors the PWA (and any client) can check its WebCrypto
code against. Run once; the file is checked by tests/test_signing_vectors.py.

    docker run --rm -v "$PWD/contract:/c" -w /c helm-contract:1 python3 tools/make_vectors.py
"""
import base64
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from helmc import signing  # noqa: E402

D = 0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721  # RFC 6979 A.2.5 private key
key = signing.key_from_scalar(D)
pub = signing.pubkey_b64(key)
nums = key.public_key().public_numbers()
cases = []
for method, target, stamp, nonce, body in (
        ("GET", "/stats", "1764547200", "00112233445566778899aabbccddeeff", b""),
        ("POST", "/shield/ban", "1764547201", "0123456789abcdef0123456789abcdef", b'{"ip": "5.6.7.8", "duration": "24h"}'),
        ("GET", "/events/history?limit=5&x=a%20b", "1764547202", "ffeeddccbbaa99887766554433221100", b"")):
    msg = signing.message(method, target, stamp, nonce, body)
    der = signing.sign_der(key, msg)
    raw = signing.der_to_raw(der)
    der_min = signing.raw_to_der(raw)
    cases.append({"method": method, "target": target, "time": stamp, "nonce": nonce, "body": body.decode(),
                  "bodySha256": hashlib.sha256(body).hexdigest(), "message": msg.decode(),
                  "rawSignatureHex": raw.hex(), "derSignatureBase64": base64.b64encode(der_min).decode()})
edges = []
for name, r, s in (("r and s with the high bit set (0x00 prefix)", "ff" * 32, "80" + "00" * 31),
                   ("leading zero bytes stripped", "00" * 31 + "01", "0000" + "7f" * 30),
                   ("r = 1, s = 1", "00" * 31 + "01", "00" * 31 + "01")):
    raw = bytes.fromhex(r + s)
    edges.append({"case": name, "rawSignatureHex": raw.hex(), "derHex": signing.raw_to_der(raw).hex()})
out = {"curve": "P-256", "hash": "SHA-256",
       "privateKeyScalarHex": f"{D:064x}", "publicKeyX": f"{nums.x:064x}", "publicKeyY": f"{nums.y:064x}",
       "publicKeySpkiBase64": pub, "fingerprint": (lambda h: f"{h[:5]}-{h[5:10]}")(hashlib.sha256(base64.b64decode(pub)).hexdigest()[:10].upper()),
       "messageFormat": "METHOD\nTARGET\nTIME\nNONCE\nsha256hex(body)", "signatures": cases, "rawToDer": edges}
path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "vectors", "webcrypto-p256.json")
with open(path, "w") as f:
    json.dump(out, f, indent=2)
    f.write("\n")
print(path)
