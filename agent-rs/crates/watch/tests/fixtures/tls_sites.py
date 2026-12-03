"""Local HTTPS sites for helm-watch's live probe tests (the Python suite's `Pki` and `Site`).

Usage: python3 -I tls_sites.py <folder>
Writes certificates and a request log (`seen.log`) in <folder>, prints one JSON line
{"ca": <pem>, "ports": {"valid": n, "soon": n, "expired": n}, "notAfter": {"valid": t, "soon": t}}
then serves until stdin is closed (the test process exits).
"""
import json, os, ssl, sys, threading
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

FOLDER = sys.argv[1]
SITES = {"missing.helm.test": 404, "broken.helm.test": 503, "garbage.helm.test": "garbage", "hangup.helm.test": "hangup"}
LOCK = threading.Lock()


def name(cn=None, org=None):
    return x509.Name(([x509.NameAttribute(NameOID.ORGANIZATION_NAME, org)] if org else []) +
                     ([x509.NameAttribute(NameOID.COMMON_NAME, cn)] if cn else []))


class Pki:
    def __init__(self):
        self.key = ec.generate_private_key(ec.SECP256R1())
        now = datetime.now(timezone.utc)
        subject = name("Helm Test Root", "Helm Tests")
        usage = x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False, data_encipherment=False,
                              key_agreement=False, key_cert_sign=True, crl_sign=True, encipher_only=False, decipher_only=False)
        self.cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(self.key.public_key())
                     .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=3650))
                     .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                     .add_extension(usage, critical=True)
                     .add_extension(x509.SubjectKeyIdentifier.from_public_key(self.key.public_key()), critical=False)
                     .sign(self.key, hashes.SHA256()))

    def leaf(self, hosts, not_after, not_before=None):
        key = ec.generate_private_key(ec.SECP256R1())
        cert = (x509.CertificateBuilder().subject_name(name(hosts[0])).issuer_name(self.cert.subject).public_key(key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(not_before or datetime.now(timezone.utc) - timedelta(days=30)).not_valid_after(not_after)
                .add_extension(x509.SubjectAlternativeName([x509.DNSName(h) for h in hosts]), critical=False)
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(self.key.public_key()), critical=False)
                .sign(self.key, hashes.SHA256()))
        return key, cert


class Site(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def answer(self):
        host = (self.headers.get("Host") or "").split(":")[0]
        with LOCK, open(os.path.join(FOLDER, "seen.log"), "a") as f:
            f.write(f"{self.command} {host} {self.headers.get('User-Agent')}\n")
        mode = SITES.get(host, 200)
        if mode == "garbage":       # something that is not HTTP answers on 443
            self.wfile.write(b"SSH-2.0-OpenSSH_9.2p1 Debian-2\r\n")
            return
        if mode == "hangup":        # the backend accepts and closes without a word
            return
        body = b"ok"
        self.send_response(mode)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    do_GET = do_HEAD = answer


def serve(label, key, cert):
    certfile, keyfile = os.path.join(FOLDER, f"{label}.crt"), os.path.join(FOLDER, f"{label}.key")
    with open(certfile, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(keyfile, "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile, keyfile)
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Site)
    srv.daemon_threads = True
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv.server_port


def stamp(cert):
    return int(cert.not_valid_after.replace(tzinfo=timezone.utc).timestamp())


def main():
    pki = Pki()
    now = datetime.now(timezone.utc).replace(microsecond=0)
    names = ["shop.helm.test", "missing.helm.test", "broken.helm.test", "garbage.helm.test", "hangup.helm.test",
             "head.helm.test", "get.helm.test"]
    certs = {"valid": pki.leaf(names, now + timedelta(days=60)),
             "soon": pki.leaf(["soon.helm.test"], now + timedelta(days=5, hours=1)),
             "expired": pki.leaf(["expired.helm.test"], now - timedelta(days=1), not_before=now - timedelta(days=90))}
    ports = {label: serve(label, *kc) for label, kc in certs.items()}
    print(json.dumps({"ca": pki.cert.public_bytes(serialization.Encoding.PEM).decode(), "ports": ports,
                      "notAfter": {"valid": stamp(certs["valid"][1]), "soon": stamp(certs["soon"][1])}}), flush=True)
    sys.stdin.read()


main()
