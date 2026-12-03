"""Throwaway Debian 12 servers (real systemd, no network) for installer tests, driven from the host with docker.

Each test gets its own container. The internet hosts the installer talks to are served inside it
(fixtures/server.py). `apt-get` is a shim that logs and pretends: every package the installer may need is in the image.

INSTALL_COVERAGE=1 runs every installer under `bash --posix -x` and appends the traced line numbers to
tests/.coverage/trace (dash, the real /bin/sh, has no LINENO inside functions). Default: dash.
"""
import atexit, hashlib, io, json, os, shlex, subprocess, tarfile, time, unittest, uuid

HERE = os.path.dirname(os.path.abspath(__file__))
INSTALL = os.path.dirname(HERE)
REPO = os.path.dirname(INSTALL)
IMAGE = "helm-install-test"
COVERAGE = os.environ.get("INSTALL_COVERAGE") == "1"
TRACE = os.path.join(HERE, ".coverage", "trace")
VERSION = "9.9"
HOSTS = ("github.com", "www.cloudflare.com", "get.trivy.dev", "releases.test")
CF_V4 = "173.245.48.0/20\n103.21.244.0/22"  # no trailing newline, like cloudflare.com
CF_V6 = "2400:cb00::/32\n2606:4700::/32"

# Logs every call; `install` of a package the image lacks creates a stand-in command for it.
APT_SHIM = r'''#!/bin/sh
printf '%s\n' "$*" >> /var/log/apt-shim.log
[ -e /etc/apt-shim.fail ] && grep -qxF -e "$*" /etc/apt-shim.fail && exit 100  # -e: calls start with -o
for a in "$@"; do
  case $a in
    trivy|trivy=*) printf '#!/bin/sh\necho "Version: 0.99.0"\n' > /usr/local/bin/trivy; chmod +x /usr/local/bin/trivy ;;
    crowdsec) printf '#!/bin/sh\n' > /usr/local/bin/cscli; chmod +x /usr/local/bin/cscli ;;
  esac
done
exit 0
'''
APT_MARK_SHIM = '#!/bin/sh\nprintf "apt-mark %s\\n" "$*" >> /var/log/apt-shim.log\n'


# What `checkpoint()`/`changes()` watch: the whole disk but logs, caches, the tests' own files and runtime state.
FS_SCOPE = (r"\( -path /proc -o -path /sys -o -path /dev -o -path /run -o -path /tmp -o -path /var/tmp -o -path /var/log"
            r" -o -path /var/cache -o -path /var/lib/systemd -o -path /root -o -path /srv \) -prune -o")

# Runs a command with a new pty as its controlling terminal (so /dev/tty works), answers prompts, prints a JSON result.
PTY_DRIVER = r'''
import fcntl, json, os, re, select, sys, termios, time
spec = json.load(open(sys.argv[1]))
master, slave = os.openpty()
pid = os.fork()
if pid == 0:
    os.setsid()
    fcntl.ioctl(slave, termios.TIOCSCTTY, 0)
    null = os.open("/dev/null", os.O_RDONLY)  # stdin is the pipe from curl, the answers come from /dev/tty
    os.dup2(null, 0); os.dup2(slave, 1); os.dup2(slave, 2)
    os.close(master)
    os.execvpe("sh", ["sh", "-c", spec["cmd"]], dict(os.environ, **spec["env"]))
out, pos, prompts, status = b"", 0, [], None
deadline = time.time() + spec["timeout"]
prompt = re.compile(rb"([^\n]*(\[y/N\] |input hidden\): ))$")
while time.time() < deadline:
    r, _, _ = select.select([master], [], [], 0.2)
    if r:
        try:
            out += os.read(master, 65536)
        except OSError:
            pass
    m = prompt.search(out[pos:])
    if m:
        text = m.group(1).decode(errors="replace").strip()
        prompts.append(text)
        reply = next((a for p, a in spec["answers"] if re.search(p, text)), "\n")
        time.sleep(0.3)  # the installer turns echo off right after printing the key prompt
        os.write(master, reply.encode())
        pos = len(out)
    done, st = os.waitpid(pid, os.WNOHANG)
    if done:
        status = st
        while select.select([master], [], [], 0.3)[0]:
            try:
                chunk = os.read(master, 65536)
            except OSError:
                break
            if not chunk:
                break
            out += chunk
        break
if status is None:
    os.kill(pid, 9)
    os.waitpid(pid, 0)
rc = None if status is None else (os.WEXITSTATUS(status) if os.WIFEXITED(status) else -os.WTERMSIG(status))
echo = bool(termios.tcgetattr(slave)[3] & termios.ECHO)
print(json.dumps({"rc": rc, "out": out.decode(errors="replace").replace("\r\n", "\n"), "prompts": prompts, "echo": echo}))
'''


AGENT_BIN = os.path.join(REPO, "agent-rs", "dist", "helm-agent-x86_64-linux-musl")
UNIT_FILE = os.path.join(REPO, "agent-rs", "packaging", "helm-agent.service")
# Passes the installer's checks (--version, --check), then never serves: a release that dies at start.
DEAD_AGENT = b'#!/bin/sh\n# dead agent\ncase "$1" in --version | --check) exit 0 ;; esac\nexit 3\n'


def agent_owned(path):
    state = "/var/lib/helm-agent"
    return path == state or (path.startswith(state + "/") and path != state + "/reboot.json")


def agent_source():
    """The real agent: the static x86_64 release binary (sh agent-rs/build-release.sh builds it)."""
    if not os.path.exists(AGENT_BIN):
        raise SystemExit(f"{AGENT_BIN} is missing: run `sh agent-rs/build-release.sh` first")
    with open(AGENT_BIN, "rb") as f:
        return f.read()


def unit_source():
    with open(UNIT_FILE, "rb") as f:
        return f.read()


def tarball(agent=None, unit=None):
    """The release tarball install.sh downloads: helm-agent and helm-agent.service at its root."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, data in (("helm-agent", agent if agent is not None else agent_source()), ("helm-agent.service", unit if unit is not None else unit_source())):
            info = tarfile.TarInfo(name)
            info.size, info.mode = len(data), 0o644
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def docker(*args, input=None, check=True, timeout=300):
    p = subprocess.run(["docker", *args], input=input, capture_output=True, timeout=timeout)
    if check and p.returncode != 0:
        raise RuntimeError(f"docker {' '.join(args[:3])}: {p.stderr.decode(errors='replace')[-2000:]}")
    return p


class Server:
    """One container booted with systemd. `sh` runs a command as root and returns (rc, stdout+stderr)."""

    def __init__(self, image=IMAGE):
        self.name = f"hit-{uuid.uuid4().hex[:10]}"
        docker("run", "-d", "--name", self.name, "--hostname", "atlas-01", "--privileged", "--cgroupns=host", "-v", "/sys/fs/cgroup:/sys/fs/cgroup:rw",
               "--tmpfs", "/run", "--tmpfs", "/run/lock", "--network", "none", *[a for h in HOSTS for a in ("--add-host", f"{h}:127.0.0.1")], image)
        deadline = time.time() + 60
        while time.time() < deadline:
            state = self.sh("systemctl is-system-running", check=False)[1].strip()
            if state in ("running", "degraded"):
                break
            time.sleep(0.3)
        else:
            raise RuntimeError(f"systemd did not boot: {state}")
        self.sh("mkdir -p /run/sshd /srv/fixtures")
        self.write("/usr/local/sbin/apt-get", APT_SHIM, mode="755")
        self.write("/usr/local/sbin/apt-mark", APT_MARK_SHIM, mode="755")
        self.write(f"/srv/fixtures/www.cloudflare.com/ips-v4", CF_V4)
        self.write(f"/srv/fixtures/www.cloudflare.com/ips-v6", CF_V6)
        self.wait_for("curl -fsS -o /dev/null https://www.cloudflare.com/ips-v4", "fixture server")

    def close(self):
        docker("rm", "-f", self.name, check=False)

    def sh(self, cmd, check=True, input=None, env=None, timeout=300):
        argv = ["exec", "-i"] if input is not None else ["exec"]
        for k, v in (env or {}).items():
            argv += ["-e", f"{k}={v}"]
        p = docker(*argv, self.name, "sh", "-c", cmd, input=input.encode() if isinstance(input, str) else input, check=False, timeout=timeout)
        out = (p.stdout + p.stderr).decode(errors="replace")
        if check and p.returncode != 0:
            raise AssertionError(f"`{cmd}` exited {p.returncode}:\n{out[-3000:]}")
        return p.returncode, out

    def ok(self, cmd):
        return self.sh(cmd, check=False)[0] == 0

    def read(self, path):
        return self.sh(f"cat {shlex.quote(path)}")[1]

    def exists(self, path):
        return self.ok(f"test -e {shlex.quote(path)}")

    def write(self, path, data, mode="644"):
        data = data.encode() if isinstance(data, str) else data
        q = shlex.quote(path)
        self.sh(f"mkdir -p \"$(dirname {q})\" && cat > {q} && chmod {mode} {q}", input=data)

    def replace(self, path, data, mode="644"):
        """Write `path` through a rename, like an update does: a running binary cannot be written in place (ETXTBSY)."""
        self.write(path + ".new", data, mode=mode)
        self.sh(f"mv -f {shlex.quote(path + '.new')} {shlex.quote(path)}")

    def wait_for(self, cmd, what, timeout=30):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self.ok(cmd):
                return
            time.sleep(0.3)
        raise AssertionError(f"timed out waiting for {what}")

    # ---- the release and the installer
    def publish(self, version=VERSION, agent=None, unit=None, host="releases.test", path=None):
        """Serve a release tarball; returns (url, sha256)."""
        data = tarball(agent, unit)
        path = path or f"helm-agent-{version}.tar.gz"
        self.write(f"/srv/fixtures/{host}/{path}", data)
        return f"https://{host}/{path}", hashlib.sha256(data).hexdigest()

    def put_installer(self, text=None, path="/root/install.sh"):
        if text is None:
            with open(os.path.join(INSTALL, "install.sh"), "rb") as f:
                text = f.read()
        self.write(path, text, mode="755")
        return path

    def installer_cmd(self, path, args, prefix=""):
        """The shell command running the installer at `path` (under `bash -x` when collecting coverage).
        `prefix` runs it through another command, e.g. "runuser -u nobody --"."""
        quoted = " ".join(shlex.quote(a) for a in args)
        if COVERAGE:
            # \$LINENO: expanded each time a line is traced, not once when PS4 is set.
            return (f"{prefix} bash --posix -c 'PS4=\"+\\${{LINENO}}|\"; BASH_XTRACEFD=7; set -x; . {path} \"$@\"' install.sh {quoted} 7>>/tmp/install.trace").lstrip()
        return f"{prefix} sh {path} {quoted}".lstrip()

    def release_env(self, env=None):
        url, sha = self.publish()
        return {"HELM_VERSION": VERSION, "HELM_URL": url, "HELM_SHA256": sha, **(env or {})}

    def install(self, *args, env=None, check=True, script=None, input=None, timeout=300, path="/root/install.sh", prefix=""):
        """Run install.sh with the local release (HELM_URL/HELM_SHA256 point at releases.test)."""
        env = self.release_env(env)
        path = self.put_installer(script, path=path)
        cmd = self.installer_cmd(path, args, prefix)
        try:
            return self.sh(cmd, check=check, env=env, input=input, timeout=timeout)
        finally:
            if COVERAGE:
                self.collect_trace()

    def interactive(self, *args, answers=(), env=None, script=None, timeout=300):
        """Run install.sh on a terminal (a pty, like `curl | sudo sh` typed in an SSH session) and answer its prompts.

        `answers`: [(regex, reply)]; a prompt gets the reply of the first regex found in it ("\x03" is Ctrl-C).
        A prompt no regex matches gets Enter (the default: no). Returns a dict: rc, out (what the terminal showed),
        prompts (in order), echo (whether the terminal still echoes input once the installer is gone)."""
        env = self.release_env(env)
        path = self.put_installer(script)
        spec = {"cmd": self.installer_cmd(path, args), "env": env, "answers": list(answers), "timeout": timeout}
        self.write("/root/pty_driver.py", PTY_DRIVER)
        self.write("/root/pty_spec.json", json.dumps(spec))
        try:
            rc, out = self.sh("python3 /root/pty_driver.py /root/pty_spec.json", timeout=timeout + 30)
        finally:
            if COVERAGE:
                self.collect_trace()
        return json.loads(out.strip().splitlines()[-1])

    def pretend_missing(self, *packages):
        """dpkg-query answers "not installed" for these packages (their files stay: the apt-get shim installs nothing)."""
        cases = "|".join(packages)
        self.write("/usr/local/bin/dpkg-query",
                   f'#!/bin/sh\nfor a in "$@"; do case $a in {cases}) printf un; exit 1 ;; esac; done\nexec /usr/bin/dpkg-query "$@"\n', mode="755")

    def checkpoint(self):
        """Remember the server as it is now; `changes()` then lists what was written or removed since."""
        self.sh("touch /tmp/checkpoint && sleep 0.05 && find / -xdev " + FS_SCOPE + " -print | sort > /tmp/checkpoint.files; nft list tables > /tmp/checkpoint.tables")

    def changes(self):
        """Files created, modified or removed, and nftables tables added or deleted, since `checkpoint()`."""
        out = self.sh("find / -xdev " + FS_SCOPE + " -newer /tmp/checkpoint -print; find / -xdev " + FS_SCOPE + " -print | sort | comm -3 - /tmp/checkpoint.files;"
                      " nft list tables | diff - /tmp/checkpoint.tables | grep '^[<>]'", check=False)[1]
        # A running agent keeps its own samples (disk.json, mem.json, helm.db...) in its state folder: not the
        # installer's doing. reboot.json stays watched (the installer writes it), and the agent only writes it on change.
        return sorted(set(l.strip() for l in out.splitlines() if l.strip() and not agent_owned(l.strip())))

    def docker_shim(self, names=(), images=None, gwbridge=None):
        """A `docker` command answering what the installer asks: `info`, `ps --format {{.Names}}`, `inspect NAME -f`,
        `network inspect docker_gwbridge`. Anything else (the agent's own calls) answers nothing."""
        images = images or {}
        inspect = "".join(f'    "inspect {n} "*) echo {shlex.quote(i)}; exit 0 ;;\n' for n, i in images.items())
        gw = f'    "network inspect docker_gwbridge"*) echo {gwbridge}; exit 0 ;;\n' if gwbridge else ""
        self.write("/usr/local/bin/docker", '#!/bin/sh\ncase "$*" in\n    info) exit 0 ;;\n'
                   f'    "ps --format {{{{.Names}}}}") printf "%s\\n" {" ".join(shlex.quote(n) for n in names) or "''"} | grep . ; exit 0 ;;\n'
                   f'{inspect}{gw}esac\necho "docker shim: $*" >&2\nexit 1\n', mode="755")

    def collect_trace(self):
        rc, out = self.sh("cat /tmp/install.trace 2>/dev/null; rm -f /tmp/install.trace", check=False)
        lines = sorted({l.split("|", 1)[0].lstrip("+") for l in out.splitlines() if "|" in l and l.lstrip("+").split("|", 1)[0].isdigit()})
        if lines:
            os.makedirs(os.path.dirname(TRACE), exist_ok=True)
            with open(TRACE, "a") as f:
                f.write("\n".join(lines) + "\n")

    def apt_calls(self):
        return self.sh("cat /var/log/apt-shim.log 2>/dev/null", check=False)[1].splitlines()

    def requests(self):
        return self.sh("cat /srv/fixtures/requests.log 2>/dev/null", check=False)[1].splitlines()

    def health(self):
        rc, out = self.sh("curl -fsS -m 3 http://127.0.0.1:9311/health", check=False)
        return json.loads(out) if rc == 0 else None

    def tables(self):
        return set(self.sh("nft list tables")[1].split("\n")) - {""}

    def active(self, unit):
        return self.sh(f"systemctl is-active {unit}", check=False)[1].strip()

    def commit(self, tag):
        docker("commit", self.name, f"{IMAGE}:{tag}")
        return f"{IMAGE}:{tag}"


_installed = None


def installed_image():
    """An image of a server where `install.sh --yes --no-update` already ran (built once per test run)."""
    global _installed
    if _installed is None:
        s = Server()
        try:
            s.install("--yes", "--no-update", "--no-trivy")
            s.sh("systemctl stop helm-agent fail2ban")
            _installed = s.commit(f"installed-{os.getpid()}")
        finally:
            s.close()
    return _installed


@atexit.register
def cleanup_images():
    """Once, when the test run ends: every module may use the installed image."""
    if _installed:
        docker("rmi", "-f", _installed, check=False)


class Case(unittest.TestCase):
    image = None  # None: a fresh server; "installed": one where the installer already ran

    def setUp(self):
        self.s = Server(installed_image() if self.image == "installed" else IMAGE)
        self.addCleanup(self.s.close)
