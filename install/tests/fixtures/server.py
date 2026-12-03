"""The internet, as far as the installer knows: https on 127.0.0.1:8443 (fixtures.nft sends local :443 there) for github.com, www.cloudflare.com, get.trivy.dev.

A request for https://HOST/PATH answers the file /srv/fixtures/HOST/PATH. Next to it:
  PATH.redirect  a 302 to the URL it holds (GitHub's releases/latest)
  PATH.status    an HTTP status to answer instead (e.g. 500)
Missing: 404. Every request is appended to /srv/fixtures/requests.log as "HOST PATH STATUS".
"""
import os, ssl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = "/srv/fixtures"


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        host = (self.headers.get("Host") or "").split(":")[0]
        path = self.path.split("?")[0]
        base = os.path.normpath(f"{ROOT}/{host}/{path.lstrip('/')}")
        status = 404
        try:
            if not base.startswith(ROOT + "/"):
                raise FileNotFoundError
            if os.path.exists(base + ".status"):
                status = int(open(base + ".status").read())
                self.send_response(status)
                self.send_header("Content-Length", "0")
                self.end_headers()
            elif os.path.exists(base + ".redirect"):
                status = 302
                self.send_response(302)
                self.send_header("Location", open(base + ".redirect").read().strip())
                self.send_header("Content-Length", "0")
                self.end_headers()
            else:
                body = open(base, "rb").read()
                status = 200
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
        except (FileNotFoundError, IsADirectoryError):
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
        os.makedirs(ROOT, exist_ok=True)
        with open(f"{ROOT}/requests.log", "a") as f:
            f.write(f"{host} {path} {status}\n")

    def log_message(self, *a):
        pass


ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain("/fixtures/tls/server.crt", "/fixtures/tls/server.key")
server = ThreadingHTTPServer(("127.0.0.1", 8443), Handler)
server.socket = ctx.wrap_socket(server.socket, server_side=True)
server.serve_forever()
