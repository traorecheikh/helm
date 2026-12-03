"""The Helm agent under test (the Rust helm-agent binary), started on a fresh
HELM_ROOT with fake host tools on PATH and a fake Dokploy/Coolify server, driven over HTTP only."""
import base64
import http.client
import json
import os
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time

from . import openapi, signing
from .fakes import Tools
from .fakeweb import FakeWeb

HERE = os.path.dirname(os.path.abspath(__file__))
CONTRACT = os.path.dirname(HERE)
KIND = "rust"
RUST_BIN = os.environ.get("HELM_CONTRACT_BIN", "/target/debug/helm-agent")
HOOK_SECRET = "hook-secret-for-tests"
DOKPLOY_KEY = "dokploy-key-for-tests"
COOLIFY_TOKEN = "coolify-token-for-tests"


class Device:
    def __init__(self, id, name, role, key=None):
        self.id, self.name, self.role = id, name, role
        self.key = key or signing.new_key()[0]

    @property
    def pubkey(self):
        return signing.pubkey_b64(self.key)

    @property
    def fingerprint(self):
        digest = __import__("hashlib").sha256(base64.b64decode(self.pubkey)).hexdigest()[:10].upper()
        return f"{digest[:5]}-{digest[5:]}"


class Response:
    def __init__(self, status, headers, body):
        self.status = status
        self.headers = {k.lower(): v for k, v in headers}
        self.body = body
        try:
            self.json = json.loads(body) if body else None
        except ValueError:
            self.json = None

    @property
    def error(self):
        return self.json.get("error") if isinstance(self.json, dict) else None

    def __repr__(self):
        return f"<{self.status} {self.body[:300]!r}>"


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Agent:
    """Not started yet: write files, seed the database and script tools, then `start()`."""

    def __init__(self, devices=True, env=None, validate=True):
        self.kind = KIND
        self.tmp = tempfile.mkdtemp(prefix="helm-contract-")
        self.root = self.tmp
        self.port = free_port()
        self.validate = validate
        self.proc = None
        self.web = FakeWeb()
        for d in ("var/lib/helm-agent", "etc/helm-agent", "run/systemd/system", "proc/sys/kernel", "etc/dokploy/logs",
                  "var/log/traefik", "etc/perimeter", "var/run"):
            os.makedirs(self.host(d), exist_ok=True)
        os.chmod(self.host("/var/lib/helm-agent"), 0o700)
        self.tools = Tools(self.root)
        self.write_proc()
        self.env = {
            "PATH": f"{self.root}/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "HOME": self.root,
            "LANG": "C.UTF-8",
            "HELM_ROOT": self.root,
            "HELM_PORT": str(self.port),
            "HELM_BIND": "127.0.0.1",
            "HELM_NO_EXTERNAL_LOOKUPS": "1",
            "HELM_DOKPLOY_BASE": f"{self.web.base}/api/",
            "HELM_DOKPLOY_KEY": DOKPLOY_KEY,
            "HELM_COOLIFY_BASE": f"{self.web.base}/coolify/api/v1/",
            "HELM_HOOK_SECRET": HOOK_SECRET,
            "HELM_STALWART_URL": f"{self.web.base}/jmap/",
            "HELM_IPINFO_URL": f"{self.web.base}/ipinfo/",
            "HELM_ZONES_V4_URL": f"{self.web.base}/zones4.tar.gz",
            "HELM_ZONES_V6_URL": f"{self.web.base}/zones6.tar.gz",
            "HELM_AGENT_BIN": "/usr/local/bin/helm-agent",
            "HELM_LOG": "warn",
            **(env or {}),
        }
        self.env = {k: v for k, v in self.env.items() if v is not None}
        self.owner = Device("owner", "Owner phone", "owner")
        self.member = Device("member", "Member phone", "member")
        self.devices = {"owner": self.owner, "member": self.member}
        if devices:
            self.seed_devices()

    # ------------------------------------------------------------------ files and state

    def host(self, path):
        return os.path.join(self.root, path.lstrip("/"))

    def write(self, path, content, mode=None):
        p = self.host(path)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb" if isinstance(content, bytes) else "w") as f:
            f.write(content)
        if mode is not None:
            os.chmod(p, mode)
        return p

    def read(self, path):
        with open(self.host(path)) as f:
            return f.read()

    def exists(self, path):
        return os.path.exists(self.host(path))

    def state_json(self, name, default=None):
        try:
            with open(self.host(f"/var/lib/helm-agent/{name}")) as f:
                return json.load(f)
        except (OSError, ValueError):
            return default

    def write_proc(self, mem_total_kb=4000000, mem_available_kb=3000000, uptime=12345.67, load=(0.5, 0.25, 0.1)):
        self.write("/proc/meminfo", f"MemTotal:       {mem_total_kb} kB\nMemFree:        1000 kB\nMemAvailable:   {mem_available_kb} kB\n")
        self.write("/proc/uptime", f"{uptime} 1000.00\n")
        self.write("/proc/loadavg", f"{load[0]} {load[1]} {load[2]} 1/100 4242\n")
        self.write("/proc/stat", "cpu  100 0 100 800 0 0 0 0 0 0\ncpu0 100 0 100 800 0 0 0 0 0 0\n")
        self.write("/proc/net/dev", "Inter-|   Receive                                                |  Transmit\n"
                                    " face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n"
                                    "    lo: 100 1 0 0 0 0 0 0 100 1 0 0 0 0 0 0\n"
                                    "  eth0: 5000 10 0 0 0 0 0 0 7000 10 0 0 0 0 0 0\n")
        self.write("/proc/sys/kernel/hostname", socket.gethostname() + "\n")

    @property
    def db_path(self):
        return self.host("/var/lib/helm-agent/helm.db")

    def db(self):
        con = sqlite3.connect(self.db_path, timeout=10, isolation_level=None)
        con.row_factory = sqlite3.Row
        return con

    def init_db(self):
        with open(os.path.join(HERE, "schema.sql")) as f:
            schema = f.read()
        con = self.db()
        try:
            con.executescript(schema)
        finally:
            con.close()

    def sql(self, statement, *args):
        if not os.path.exists(self.db_path):
            self.init_db()
        con = self.db()
        try:
            return [dict(r) for r in con.execute(statement, args).fetchall()]
        finally:
            con.close()

    def seed_devices(self):
        self.init_db()
        for d in (self.owner, self.member):
            self.add_device(d)

    def add_device(self, d, revoked=0, last_ip="127.0.0.1"):
        self.sql("INSERT INTO devices VALUES(?,?,?,?,?,?,?,?)", d.id, d.name, d.role, d.pubkey, 0, 0, last_ip, revoked)
        self.devices[d.id] = d
        return d

    def add_device_handle(self, d):
        """A phone the agent paired itself (claim, approve): only its key is needed to sign."""
        self.devices[d.id] = d
        return d

    def audit_rows(self, action=None):
        rows = self.sql("SELECT at, device, action, detail, ip FROM audit ORDER BY rowid")
        return [r for r in rows if action is None or r["action"] == action]

    # ------------------------------------------------------------------ process

    def command(self, *args):
        return [RUST_BIN, *args]

    def start(self, wait=True):
        log = open(self.host("/agent.log"), "ab")
        self.proc = subprocess.Popen(self.command(), env=self.env, stdin=subprocess.DEVNULL, stdout=log, stderr=log, cwd=self.root)
        log.close()
        if wait:
            self.wait_ready()
        return self

    def wait_ready(self, timeout=30):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError(f"agent exited with {self.proc.returncode}:\n{self.log()[-3000:]}")
            try:
                self.raw("GET", "/health")
                return
            except OSError:
                time.sleep(0.05)
        raise RuntimeError(f"agent did not answer in {timeout} s:\n{self.log()[-3000:]}")

    def log(self):
        try:
            with open(self.host("/agent.log"), errors="replace") as f:
                return f.read()
        except OSError:
            return ""

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
            try:
                self.proc.wait(10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(5)
        return self.proc.returncode if self.proc else None

    def close(self):
        try:
            self.stop()
        finally:
            self.web.close()
            subprocess.run(["nft", "flush", "ruleset"], capture_output=True)
            shutil.rmtree(self.tmp, ignore_errors=True)

    def cli(self, *args, timeout=120):
        p = subprocess.run(self.command(*args), env=self.env, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                           timeout=timeout, cwd=self.root)
        return p.returncode, p.stdout, p.stderr

    # ------------------------------------------------------------------ HTTP

    def connect(self, timeout=60):
        return socket.create_connection(("127.0.0.1", self.port), timeout=timeout)

    def raw(self, method, target, body=b"", headers=None, content_length=True, timeout=60):
        """One request on a fresh connection; headers are sent exactly as given."""
        if isinstance(body, str):
            body = body.encode()
        hdrs = dict(headers or {})
        lines = [f"{method} {target} HTTP/1.1"]
        if not any(k.lower() == "host" for k in hdrs):
            lines.append(f"Host: 127.0.0.1:{self.port}")
        if content_length and not any(k.lower() in ("content-length", "transfer-encoding") for k in hdrs):
            hdrs["Content-Length"] = str(len(body))
        lines += [f"{k}: {v}" for k, v in hdrs.items()]
        data = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + body
        sock = self.connect(timeout)
        try:
            sock.sendall(data)
            resp = http.client.HTTPResponse(sock, method=method)
            resp.begin()
            payload = resp.read()
            return Response(resp.status, resp.getheaders(), payload)
        finally:
            sock.close()

    def device(self, who):
        if isinstance(who, Device):
            return who
        return self.devices[who]

    def signed_headers(self, who, method, target, body=b"", stamp=None, nonce=None):
        d = self.device(who)
        return signing.headers(d.id, d.key, method, target, body, stamp, nonce)

    def call(self, method, target, who="owner", body=None, headers=None, validate=None):
        """A signed request. `body` may be bytes/str (sent as is) or a dict/list (JSON)."""
        if body is None:
            body = b""
        elif isinstance(body, (dict, list, int, bool)) and not isinstance(body, (bytes, str)):
            body = json.dumps(body).encode()
        elif isinstance(body, str):
            body = body.encode()
        h = {}
        if who is not None:
            h.update(self.signed_headers(who, method, target, body))
        h.update(headers or {})
        r = self.raw(method, target, body, h)
        if (self.validate if validate is None else validate):
            self.check_schema(method, target, r)
        return r

    def get(self, target, who="owner", **kw):
        return self.call("GET", target, who, **kw)

    def post(self, target, body=None, who="owner", **kw):
        return self.call("POST", target, who, body if body is not None else {}, **kw)

    def put(self, target, body=None, who="owner", **kw):
        return self.call("PUT", target, who, body if body is not None else {}, **kw)

    def public(self, method, target, body=None, headers=None):
        if isinstance(body, (dict, list)):
            body = json.dumps(body).encode()
        r = self.raw(method, target, body or b"", headers)
        if self.validate:
            self.check_schema(method, target, r)
        return r

    def check_schema(self, method, target, r):
        if r.headers.get("content-type", "").startswith("text/event-stream"):
            return
        from .known_gaps import filter_problems
        problems = filter_problems(openapi.validate(method, target, r.status, r.json if r.json is not None else r.body))
        assert not problems, "reply does not match agent-rs/openapi.json:\n  " + "\n  ".join(problems) + f"\nbody: {r.body[:600]!r}"

    # ------------------------------------------------------------------ SSE

    def stream(self, target, who="owner", until=None, max_events=50, timeout=10, headers=None):
        """Read an SSE stream. Returns (Response-like head, list of (event, data) frames, list of comments).
        Stops after `max_events` frames, when `until(frames)` is true, at end of stream, or after `timeout` s."""
        h = self.signed_headers(who, "GET", target) if who is not None else {}
        h.update(headers or {})
        lines = [f"GET {target} HTTP/1.1", f"Host: 127.0.0.1:{self.port}", "Content-Length: 0"] + [f"{k}: {v}" for k, v in h.items()]
        sock = self.connect(timeout)
        frames, comments = [], []
        try:
            sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())
            resp = http.client.HTTPResponse(sock, method="GET")
            resp.begin()
            head = Response(resp.status, resp.getheaders(), b"")
            if not resp.getheader("Content-Type", "").startswith("text/event-stream"):
                head = Response(resp.status, resp.getheaders(), resp.read())
                return head, frames, comments
            deadline = time.time() + timeout
            event, data = None, []
            while time.time() < deadline and len(frames) < max_events:
                sock.settimeout(max(0.05, deadline - time.time()))
                try:
                    line = resp.fp.readline()
                except (socket.timeout, TimeoutError):
                    break
                if not line:
                    break
                line = line.decode("utf-8", "replace").rstrip("\n")
                if line.startswith(":"):
                    comments.append(line)
                elif line.startswith("event: "):
                    event = line[7:]
                elif line.startswith("data: "):
                    data.append(line[6:])
                elif line == "":
                    if event is not None or data:
                        frames.append((event, json.loads("\n".join(data)) if data else None))
                        event, data = None, []
                        if until and until(frames):
                            break
            return head, frames, comments
        finally:
            sock.close()

    # ------------------------------------------------------------------ helpers

    def wait_for(self, fn, timeout=10, interval=0.1, what="condition"):
        deadline = time.time() + timeout
        last = None
        while time.time() < deadline:
            last = fn()
            if last:
                return last
            time.sleep(interval)
        raise AssertionError(f"timed out waiting for {what} (last: {last!r})")
