"""One local HTTP server standing in for Dokploy (`/api/`), Coolify (`/coolify/api/v1/`), Stalwart (`/jmap/`), ipinfo
(`/ipinfo/`) and the alert outbox (`/outbox`). Every request is recorded; answers are scripted per path."""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse


class FakeWeb:
    def __init__(self):
        self.requests = []
        self.routes = {}  # (method or "*", "/api/project.all") -> (status, body) or callable(req) -> (status, body)
        self.lock = threading.Lock()
        owner = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                pass

            def handle_any(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else b""
                url = urlparse(self.path)
                req = {"method": self.command, "path": url.path, "query": url.query, "headers": {k.lower(): v for k, v in self.headers.items()}, "body": body}
                with owner.lock:
                    owner.requests.append(req)
                    route = owner.routes.get((self.command, url.path)) or owner.routes.get(("*", url.path))
                if callable(route):
                    route = route(req)
                status, data = route if route else (404, {"message": "no fake route for " + url.path})
                if not isinstance(data, (bytes, str)):
                    data = json.dumps(data)
                if isinstance(data, str):
                    data = data.encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            do_GET = do_POST = do_PUT = do_DELETE = do_HEAD = handle_any

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_port
        self.base = f"http://127.0.0.1:{self.port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def route(self, path, status=200, body=None, method="*"):
        with self.lock:
            self.routes[(method, path)] = (status, body if body is not None else {}) if not callable(status) else status

    def dokploy(self, procedure, status=200, body=None, method="*"):
        self.route(f"/api/{procedure}", status, body, method)

    def coolify(self, path, status=200, body=None, method="*"):
        self.route(f"/coolify/api/v1/{path}", status, body, method)

    def seen(self, prefix="/api/"):
        with self.lock:
            return [r for r in self.requests if r["path"].startswith(prefix)]

    def close(self):
        self.server.shutdown()
        self.server.server_close()
