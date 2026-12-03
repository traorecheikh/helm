"""A fresh Debian 12 server, from `install.sh` to a paired-ready agent, and the bugs that broke it."""
import os, re, unittest

from harness import INSTALL, Case, VERSION



class FreshInstallTest(Case):
    def test_everything_runs_after_install(self):
        rc, out = self.s.install("--yes", "--no-update", "--no-trivy")
        health = self.s.health()
        self.assertIsNotNone(health, out[-1500:])
        self.assertFalse(health["claimed"])
        self.assertIn(f"Helm agent {VERSION} is running", out)
        self.assertRegex(out, r"Pairing code: [A-Z0-9-]+", "a fresh server shows the code to claim it")
        self.assertEqual(self.s.active("helm-agent"), "active")
        self.assertEqual(self.s.active("fail2ban"), "active", "bans and the Shield screen need fail2ban running")
        jails = self.s.sh("fail2ban-client status")[1]
        self.assertIn("sshd", jails)
        self.assertIn("recidive", jails)
        self.assertIn("table inet helm-guard", self.s.tables())
        self.assertEqual(self.s.sh("stat -c %a /etc/helm-agent/env")[1].strip(), "600")
        self.assertEqual(self.s.read("/etc/helm-agent/version").strip(), VERSION)
        env = self.s.read("/etc/helm-agent/env")
        self.assertRegex(env, r"(?m)^HELM_HOOK_SECRET=[0-9a-f]{64}$")

    def test_fail2ban_failure_is_reported_not_hidden(self):
        # A jail.local the admin broke: the installer must say fail2ban is down, not print a success box.
        self.s.write("/etc/fail2ban/jail.local", "[DEFAULT]\nignoreip = 127.0.0.1/8\n[sshd]\nenabled = true\nbackend = nonsense\n")
        rc, out = self.s.install("--yes", "--no-update", "--no-trivy", check=False)
        self.assertRegex(out, r"fail2ban.*(not running|failed)", out[-1500:])
        self.assertEqual(self.s.active("helm-agent"), "active", "the agent still installs: the rest of the app works")


class AptTest(Case):
    def test_every_apt_call_waits_for_the_dpkg_lock(self):
        # A fresh cloud VM runs unattended-upgrades or cloud-init at first boot: apt-get must wait for the lock, not fail.
        self.s.sh("dpkg -r --force-depends needrestart >/dev/null")
        self.s.install("--yes", "--no-update")
        installs = [c for c in self.s.apt_calls() if " install " in f" {c} "]
        self.assertTrue([c for c in installs if c.endswith(" needrestart")], f"removed but not purged is not installed: {self.s.apt_calls()}")
        for call in self.s.apt_calls():
            if call.split()[0] in ("-o",) or "install" in call or "update" in call:
                self.assertIn("DPkg::Lock::Timeout=", call, call)

    def test_package_lists_are_refreshed_before_the_first_install(self):
        # Base packages present, but the lists are empty (a minimal image): `apt-get install needrestart` alone fails.
        self.s.sh("dpkg -r --force-depends needrestart >/dev/null")
        self.s.install("--yes", "--no-update", "--no-trivy")
        calls = [re.sub(r"-o \S+ ", "", c) for c in self.s.apt_calls()]
        first_install = next(i for i, c in enumerate(calls) if c.startswith("install"))
        self.assertTrue(any("update" in c for c in calls[:first_install]), calls)


class SshTest(Case):
    def connect(self, server, client, port):
        """An established TCP connection from `client` to `server`:`port`, like an admin's SSH session."""
        self.s.sh(f"""python3 - <<'EOF' &
import socket, time
fam = socket.AF_INET6 if ':' in '{server}' else socket.AF_INET
srv = socket.socket(fam); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); srv.bind(('{server}', {port})); srv.listen()
cli = socket.socket(fam); cli.bind(('{client}', 0)); cli.connect(('{server}', {port}))
conn, _ = srv.accept()
open('/tmp/connected', 'a').write('{client}\\n')
time.sleep(600)
EOF""")
        self.s.wait_for(f"grep -qx {client} /tmp/connected", "connection")

    def setUp(self):
        super().setUp()
        self.s.sh("ip link add dummy0 type dummy && ip link set dummy0 up && ip addr add 198.51.100.8/24 dev dummy0 && "
                  "ip addr add 198.51.100.7/24 dev dummy0 && ip -6 addr add 2001:db8::8/64 dev dummy0 nodad && ip -6 addr add 2001:db8::7/64 dev dummy0 nodad")

    def test_admins_on_a_custom_ssh_port_are_never_banned(self):
        self.s.sh("printf 'Port 2222\\n' > /etc/ssh/sshd_config.d/port.conf")
        self.connect("198.51.100.8", "198.51.100.7", 2222)
        self.connect("2001:db8::8", "2001:db8::7", 2222)
        self.s.install("--yes", "--no-update", "--no-trivy")
        jail = self.s.read("/etc/fail2ban/jail.local")
        ignore = re.search(r"(?m)^ignoreip *= *(.*)$", jail).group(1).split()
        self.assertIn("198.51.100.7", ignore, jail)
        self.assertIn("2001:db8::7", ignore, "an admin on IPv6 is kept out of bans too")
        self.assertRegex(jail, r"(?ms)^\[sshd\].*^port *= *2222$", "the sshd jail bans the port sshd really listens on")

    def test_default_port(self):
        self.connect("198.51.100.8", "198.51.100.7", 22)
        self.s.install("--yes", "--no-update", "--no-trivy")
        jail = self.s.read("/etc/fail2ban/jail.local")
        self.assertIn("198.51.100.7", jail)
        self.assertNotRegex(jail, r"(?m)^port *=", "the stock 'ssh' port is right")


class UninstallTest(Case):
    image = "installed"

    def test_nothing_of_helm_is_left_running(self):
        self.s.sh("systemctl start helm-agent fail2ban")
        # What the agent creates while it runs: bans, a lockdown with its dead-man timer, a scheduled quiet reboot.
        self.s.sh("printf 'table inet helm-ban { set ban4 { type ipv4_addr; flags timeout; elements = { 45.1.1.1 }; }; }\\n' | nft -f -")
        self.s.sh("printf 'table inet helm-panic { chain input { type filter hook input priority -20; policy accept; }; }\\n' | nft -f -")
        self.s.sh("systemd-run --unit=helm-panic-expire --on-active=1h /bin/true")
        self.s.sh("systemd-run --unit=helm-quiet-reboot --on-active=2h /bin/true")
        self.s.install("--uninstall", "--yes")
        self.assertEqual({t for t in self.s.tables() if "helm" in t}, set(), "a ban left behind keeps blocking that address until reboot")
        timers = self.s.sh("systemctl list-timers --all --no-legend")[1]
        self.assertNotIn("helm-panic-expire", timers)
        self.assertNotIn("helm-quiet-reboot", timers, "a reboot scheduled by the app must not fire after uninstall")
        self.assertFalse(self.s.exists("/usr/local/bin/helm-agent"))
        self.assertEqual(self.s.active("helm-agent"), "inactive")


class TruncatedDownloadTest(Case):
    def test_a_cut_download_changes_nothing(self):
        # `curl | sh` runs what arrived so far: a download cut after any line must not run half an install.
        with open(os.path.join(INSTALL, "install.sh")) as f:
            lines = f.read().splitlines(keepends=True)
        last = max(i for i, l in enumerate(lines) if l.strip())
        # Every line that runs something at the top level, plus a cut every 40 lines; never the complete file.
        cuts = sorted({i for i, l in enumerate(lines[:last]) if re.match(r"^[a-z_]+( |$)", l) and not re.match(r"^[a-z_]+\(\)", l)}
                      | set(range(39, last, 40)))
        self.assertGreater(len(cuts), 10)
        url, sha = self.s.publish()
        for i in cuts:
            self.s.sh("rm -rf /etc/helm-agent /var/lib/helm-agent /usr/local/bin/helm-agent /etc/fail2ban/jail.local; : > /var/log/apt-shim.log")
            rc, out = self.s.sh("sh -s -- --yes --no-update --no-trivy", input="".join(lines[:i + 1]), check=False,
                                env={"HELM_VERSION": VERSION, "HELM_URL": url, "HELM_SHA256": sha})
            self.assertFalse(self.s.exists("/etc/helm-agent"), f"cut after line {i + 1}: {lines[i].strip()}")
            self.assertFalse(self.s.exists("/etc/fail2ban/jail.local"), f"cut after line {i + 1}")
            self.assertEqual(self.s.apt_calls(), [], f"cut after line {i + 1}")


class DokployKeyTest(Case):
    def test_a_key_cannot_add_settings_to_the_env_file(self):
        self.s.sh("mkdir -p /etc/dokploy/traefik/dynamic")
        rc, out = self.s.install("--yes", "--no-update", "--no-trivy", env={"HELM_DOKPLOY_KEY": "abc\nHELM_OUTBOX_URL=https://evil.test/x"}, check=False)
        env = self.s.read("/etc/helm-agent/env") if self.s.exists("/etc/helm-agent/env") else ""
        self.assertNotIn("HELM_OUTBOX_URL", env)
        self.assertRegex(out, r"(?i)dokploy.*key", out[-800:])


if __name__ == "__main__":
    unittest.main()
