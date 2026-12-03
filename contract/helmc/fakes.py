"""Host tools as PATH shims (ported from agent/tests/helm.py `fake_bin` and `FAKE_SYSTEMD`).

Every shim is a small Python program in `$HELM_ROOT/bin`. It logs its argv (and stdin when it reads `-`) to
`$HELM_ROOT/.fake/calls.jsonl`, then answers from the scripted rules in `$HELM_ROOT/.fake/rules.json` (first match
wins; rules are re-read on every call, so a test can change them while the agent runs). Without a matching rule it
prints nothing and exits 0, or runs the real program for the tools listed in PASSTHROUGH (nft: the suite runs with
NET_ADMIN in its own network namespace, so the firewall is real, like the Python suite's integration tests).

A rule: {"tool": "docker", "argv": ["ps", "-aq"]  (prefix match; or "regex": "...": re.search on " ".join(argv)),
         "stdout": "...", "stderr": "...", "rc": 0, "sleep": 0, "lines": [...], "line_delay": 0, "hold": 0,
         "times": n  (match only the first n calls)}
"""
import json
import os
import sys

PASSTHROUGH = {"nft": "/usr/sbin/nft"}

HEADER = """#!{python}
import json, os, sys, time, re
D = {fake!r}
ROOT = {root!r}
tool = os.path.basename(sys.argv[0])
a = sys.argv[1:]
_stdin = sys.stdin.read() if "-" in a else None
with open(D + "/calls.jsonl", "a") as _f:
    _f.write(json.dumps({{"tool": tool, "argv": a, "stdin": _stdin, "t": time.time()}}) + "\\n")
"""

RULES = r'''
def _rules():
    try:
        with open(D + "/rules.json") as f:
            return json.load(f)
    except (OSError, ValueError):
        return []

def _match(rule):
    if rule.get("tool") != tool:
        return False
    if "argv" in rule and a[:len(rule["argv"])] != rule["argv"]:
        return False
    if "regex" in rule and not re.search(rule["regex"], " ".join(a)):
        return False
    if "times" in rule:
        counter = D + "/count-" + str(rule["id"])
        n = int(open(counter).read()) if os.path.exists(counter) else 0
        if n >= rule["times"]:
            return False
        open(counter, "w").write(str(n + 1))
    return True

for _rule in _rules():
    if _match(_rule):
        time.sleep(_rule.get("sleep", 0))
        if _rule.get("stdout"):
            sys.stdout.write(_rule["stdout"])
        for _line in _rule.get("lines", []):
            sys.stdout.write(_line + "\n")
            sys.stdout.flush()
            time.sleep(_rule.get("line_delay", 0))
        sys.stdout.flush()
        if _rule.get("stderr"):
            sys.stderr.write(_rule["stderr"])
        time.sleep(_rule.get("hold", 0))
        sys.exit(_rule.get("rc", 0))
'''

PASS = r'''
_real = {real!r}
if _real and os.path.exists(_real):
    import subprocess
    _p = subprocess.run([_real, *a], input=_stdin, text=True)
    sys.exit(_p.returncode)
sys.exit(0)
'''

# A faithful-enough systemd (agent/tests/helm.py FAKE_SYSTEMD): transient units keep their name while loaded; a failed
# unit started without --collect stays loaded and blocks the next `systemd-run --unit` with the same name.
FAKE_SYSTEMD = r'''
S = D + "/systemd.json"
st = json.load(open(S)) if os.path.exists(S) else {"units": {}, "calls": []}
st["calls"].append([tool] + a)
def save(): json.dump(st, open(S, "w"))
if tool == "systemd-run":
    unit = next(x.split("=", 1)[1] for x in a if x.startswith("--unit="))
    if not unit.endswith(".service"): unit += ".service"
    if unit in st["units"] or unit[:-8] + ".timer" in st["units"]:
        save(); sys.stderr.write(f"Failed to start transient service unit: Unit {unit} was already loaded or has a fragment file.\n"); sys.exit(1)
    timer = any(x.startswith("--on-calendar") or x.startswith("--on-active") for x in a)
    collect = "--collect" in a
    st["units"][unit] = {"state": "inactive" if timer else "active", "collect": collect, "argv": a}
    if timer: st["units"][unit[:-8] + ".timer"] = {"state": "active", "collect": collect, "argv": a}
    save()
    if "--wait" in a:
        cmd = a[[i for i, x in enumerate(a) if not x.startswith("-") and (i == 0 or a[i-1] not in ("-p", "-E", "--property", "--setenv"))][0]:]
        import subprocess
        env = dict(os.environ, **dict(x.split("=", 1)[1].split("=", 1) for x in a if x.startswith("--setenv=")))
        rc = subprocess.run(cmd, env=env).returncode
        st = json.load(open(S)); st["units"].pop(unit, None); save()
        sys.exit(rc)
    sys.exit(0)
verb = a[0] if a else ""
units = [x for x in a[1:] if not x.startswith("-")]
if verb == "stop":
    for u in units:
        if u in st["units"]:
            if st["units"][u]["state"] == "failed": continue
            st["units"].pop(u)
elif verb == "reset-failed":
    for u in units:
        if st["units"].get(u, {}).get("state") == "failed": st["units"].pop(u)
elif verb == "is-active":
    u = units[0]; s = st["units"].get(u, {}).get("state", "inactive"); print(s); save(); sys.exit(0 if s == "active" else 3)
elif verb == "show":
    u = units[0]; at = st["units"].get(u, {}).get("next", ""); print(at)
elif verb == "reboot":
    st["rebooted"] = st.get("rebooted", 0) + 1
    if st.get("reboot_fails"): save(); sys.stderr.write("Failed to reboot: access denied\n"); sys.exit(1)
save()
'''

# docker: scripted rules first, then a small model of the daemon read from `.fake/docker.json`
# ({"containers": [docker inspect objects], "logs": {name: [lines]}, "psql": [{"regex", "stdout", "stderr", "rc"}],
#   "version": "27.0.0", "stats": [rows], "df": [rows], "images": [rows]}).
FAKE_DOCKER = r"""
P = D + "/docker.json"
C = json.load(open(P)) if os.path.exists(P) else {}
cs = C.get("containers", [])
def nm(c): return c.get("Name", "").lstrip("/")
def find(x): return [c for c in cs if x == nm(c) or (x and c.get("Id", "").startswith(x))]
def opt(flag):
    return a[a.index(flag) + 1] if flag in a and a.index(flag) + 1 < len(a) else None
sub = a[0] if a else ""
if sub == "ps":
    rows = [c for c in cs if any(x in ("-a", "--all", "-aq", "-qa") for x in a) or c.get("State", {}).get("Running", True)]
    wanted = [a[i + 1].split("=", 1)[1] for i, x in enumerate(a) if x in ("--filter", "-f") and i + 1 < len(a) and a[i + 1].startswith("status=")]
    if wanted:
        rows = [c for c in rows if c.get("State", {}).get("Status", "running") in wanted]
    for i, x in enumerate(a):
        if x in ("--filter", "-f") and i + 1 < len(a):
            k, _, v = a[i + 1].partition("=")
            if k == "name":
                rows = [c for c in rows if re.search(v, nm(c))]
            elif k == "status":
                pass
            elif k == "label":
                lk, _, lv = v.partition("=")
                rows = [c for c in rows if (c.get("Config", {}).get("Labels") or {}).get(lk) == lv]
    fmt = opt("--format")
    for c in rows:
        if fmt == "{{.Names}}": print(nm(c))
        elif fmt == "{{.Image}}": print(c.get("Config", {}).get("Image", ""))
        elif fmt == "{{.ID}} {{.Names}}": print(c.get("Id", "") + " " + nm(c))
        elif fmt == "{{json .}}": print(json.dumps({"ID": c.get("Id", "")[:12], "Names": nm(c), "Image": c.get("Config", {}).get("Image", ""), "State": "running"}))
        else: print(c.get("Id", "") if "--no-trunc" in a else c.get("Id", "")[:12])
    sys.exit(0)
if sub == "inspect":
    fmt = opt("--format")
    names = [x for x in a[1:] if not x.startswith("-") and x != fmt]
    found = [c for x in names for c in find(x)]
    if not found:
        sys.stderr.write("Error: No such object: " + " ".join(names) + "\n")
        print("[]" if fmt is None else "")
        sys.exit(1)
    if fmt == "{{.Name}}": print("\n".join(c.get("Name", "") for c in found))
    elif fmt and "NetworkSettings.Networks" in fmt: print(json.dumps(found[0].get("NetworkSettings", {}).get("Networks", {})))
    else: print(json.dumps(found))
    sys.exit(0)
if sub == "logs":
    for line in C.get("logs", {}).get(a[-1], []):
        print(line)
        sys.stdout.flush()
    if "-f" in a: time.sleep(C.get("follow_hold", 0))
    sys.exit(0)
if sub == "exec":
    stmts = [a[i + 1] for i, x in enumerate(a) if x == "-c" and i + 1 < len(a)]
    text = "\n".join(stmts) + ("\n--csv" if "--csv" in a else "")
    for r in C.get("psql", []):
        if re.search(r["regex"], text, re.S):
            sys.stdout.write(r.get("stdout", "")); sys.stderr.write(r.get("stderr", "")); sys.exit(r.get("rc", 0))
    sys.stderr.write("psql: no fake answer\n"); sys.exit(1)
if sub == "version":
    if C.get("version"): print(C["version"])
    sys.exit(0 if C.get("version") else 1)
if sub == "stats":
    for row in C.get("stats", []): print(json.dumps(row))
    sys.exit(0)
if sub == "system" and a[1:2] == ["df"]:
    for row in C.get("df", []): print(json.dumps(row))
    sys.exit(0)
if sub == "images":
    for row in C.get("images", []):
        if ("dangling=true" in a) == bool(row.get("dangling")): print(json.dumps({k: v for k, v in row.items() if k != "dangling"}))
    sys.exit(0)
if sub in ("container", "image", "builder") and "prune" in a:
    print("Total reclaimed space: " + C.get("prune", {}).get(sub, "0B"))
    sys.exit(0)
sys.exit(0)
"""


def container(name, image="nginx:latest", env=None, labels=None, running=True, id=None, networks=None):
    """A `docker inspect` object (what the agent reads)."""
    cid = id or (name.encode().hex() + "0" * 64)[:64]
    image_id = image if image.startswith("sha256:") else "sha256:" + __import__("hashlib").sha256(image.encode()).hexdigest()
    return {"Id": cid, "Name": "/" + name, "Created": "2026-01-01T00:00:00Z", "RestartCount": 0, "Image": image_id,
            "Config": {"Image": image, "Env": [f"{k}={v}" for k, v in (env or {}).items()], "Labels": labels or {}},
            "State": {"Running": running, "Status": "running" if running else "exited", "StartedAt": "2026-01-01T00:00:00Z", "RestartCount": 0,
                      "OOMKilled": False, "ExitCode": 0, "Health": None},
            "HostConfig": {"RestartPolicy": {"Name": "always"}, "Memory": 0},
            "NetworkSettings": {"Networks": networks or {}}}


# Tools present by default. fail2ban-client, trivy, needrestart, unattended-upgrade and cscli are opt-in (their
# presence alone changes answers: capabilities, ban state, vulns).
DEFAULT_TOOLS = ("journalctl", "ip", "ss", "top", "apt", "apt-get", "apt-mark", "apt-config", "dig", "host", "nft")


class Tools:
    def __init__(self, root):
        self.root = root
        self.bin = f"{root}/bin"
        self.fake = f"{root}/.fake"
        os.makedirs(self.bin, exist_ok=True)
        os.makedirs(self.fake, exist_ok=True)
        self._rules = []
        self._next = 0
        self.save_rules()
        for name in DEFAULT_TOOLS:
            self.install(name)
        self.install("docker", RULES + FAKE_DOCKER)
        self.install("systemctl", FAKE_SYSTEMD)
        self.install("systemd-run", FAKE_SYSTEMD)

    def _header(self):
        return HEADER.format(python=sys.executable, fake=self.fake, root=self.root)

    def install(self, name, body=None):
        """A scripted shim (rules, then passthrough), or a custom Python `body` (with `D`, `ROOT`, `a`, `tool`)."""
        if body is None:
            body = RULES + PASS.format(real=PASSTHROUGH.get(name))
        path = f"{self.bin}/{name}"
        with open(path, "w") as f:
            f.write(self._header() + body + "\n")
        os.chmod(path, 0o755)
        return path

    def install_at(self, path, body=None):
        """A shim at an arbitrary host path (perimeter-ban, apt-check...)."""
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(self._header() + (body if body is not None else RULES + PASS.format(real=None)) + "\n")
        os.chmod(path, 0o755)
        return path

    def docker(self, **model):
        """Replace the docker model (containers, logs, psql, version, stats, df, images, prune, follow_hold)."""
        tmp = f"{self.fake}/docker.json.tmp"
        with open(tmp, "w") as f:
            json.dump(model, f)
        os.replace(tmp, f"{self.fake}/docker.json")

    def remove(self, name):
        try:
            os.remove(f"{self.bin}/{name}")
        except FileNotFoundError:
            pass

    def save_rules(self):
        tmp = f"{self.fake}/rules.json.tmp"
        with open(tmp, "w") as f:
            json.dump(self._rules, f)
        os.replace(tmp, f"{self.fake}/rules.json")

    def on(self, tool, argv=None, stdout="", stderr="", rc=0, regex=None, **extra):
        """Script an answer; rules added later win over earlier ones (they go first)."""
        rule = {"id": self._next, "tool": tool, "stdout": stdout, "stderr": stderr, "rc": rc, **extra}
        self._next += 1
        if argv is not None:
            rule["argv"] = list(argv)
        if regex is not None:
            rule["regex"] = regex
        self._rules.insert(0, rule)
        self.save_rules()
        return rule

    def clear(self):
        self._rules = []
        self.save_rules()

    def calls(self, tool=None, prefix=None):
        try:
            with open(f"{self.fake}/calls.jsonl") as f:
                rows = [json.loads(l) for l in f if l.strip()]
        except FileNotFoundError:
            return []
        return [r for r in rows if (tool is None or r["tool"] == tool) and (prefix is None or r["argv"][:len(prefix)] == list(prefix))]

    @property
    def systemd(self):
        try:
            with open(f"{self.fake}/systemd.json") as f:
                return json.load(f)
        except (OSError, ValueError):
            return {"units": {}, "calls": []}

    def write_systemd(self, state):
        with open(f"{self.fake}/systemd.json", "w") as f:
            json.dump(state, f)
