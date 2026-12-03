"""Before anything changes: options, the checks on the server, --dry-run, and which packages get installed."""
import re, unittest

from harness import Case


class OptionsTest(Case):
    def refused(self, *args, message):
        self.s.checkpoint()
        rc, out = self.s.install(*args, check=False)
        self.assertNotEqual(rc, 0, out)
        self.assertIn(message, out)
        # Refused while reading the options: not one package, file or table touched.
        self.assertEqual(self.s.changes(), [], out)
        self.assertEqual(self.s.apt_calls(), [])

    def test_unknown_option(self):
        self.refused("--yes", "--frobnicate", message="error: unknown option: --frobnicate")

    def test_equals_form_is_not_an_option(self):
        self.refused("--yes", "--domain=helm.example.com", message="unknown option: --domain=helm.example.com")

    def test_domain_without_value(self):
        self.refused("--yes", "--domain", message="--domain needs a value")

    def test_update_url_without_value(self):
        self.refused("--yes", "--update-url", message="--update-url needs a value")

    def test_invalid_domains(self):
        for bad in ("helm_example.com", "-helm.example.com", "localhost", "helm.example.com.", "a b.com", "helm.example.c0m"):
            with self.subTest(bad):
                self.refused("--yes", "--domain", bad, message="invalid domain")

    def test_a_flag_after_domain_is_not_taken_as_the_name(self):
        self.refused("--domain", "--yes", message="invalid domain: --yes")

    def test_domain_is_lowercased(self):
        rc, out = self.s.install("--dry-run", "--domain", "Helm.Example.COM")
        self.assertIn("helm.example.com does not resolve yet", out)

    # Regression: internationalized TLDs (xn--p1ai = .рф) are valid DNS names but `[a-z]{2,}$` refuses them.
    def test_punycode_tld_is_a_valid_domain(self):
        rc, out = self.s.install("--dry-run", "--domain", "xn--e1afmkfd.xn--p1ai", check=False)
        self.assertNotIn("invalid domain", out)

    def test_update_url_ignored_without_auto_update(self):
        rc, out = self.s.install("--yes", "--no-trivy", "--no-update", "--update-url", "https://github.com/acme/helm")
        self.assertIn("warn: --update-url ignored: auto-update is off", out)
        self.assertFalse(self.s.exists("/usr/local/sbin/helm-agent-update"))


class PreflightTest(Case):
    def test_not_root_dry_run_warns_and_goes_on(self):
        rc, out = self.s.install("--dry-run", prefix="runuser -u nobody --", path="/tmp/install.sh")
        self.assertEqual(rc, 0, out)
        self.assertIn("warn: run as root (use sudo) (a real run stops here)", out)
        self.assertIn("would wait for /health", out, "the dry run shows every step")

    def test_not_root_real_run_stops_first(self):
        self.s.checkpoint()
        rc, out = self.s.install("--yes", prefix="runuser -u nobody --", path="/tmp/install.sh", check=False)
        self.assertNotEqual(rc, 0)
        self.assertIn("error: run as root (use sudo)", out)
        self.assertNotIn("os:", out, "stops before anything else")
        self.assertEqual(self.s.changes(), [])

    def test_other_os_is_refused(self):
        self.s.write("/root/os-release", 'NAME="Alpine Linux"\nID=alpine\nPRETTY_NAME="Alpine Linux v3.20"\n')
        for args in (("--yes",), ("--dry-run",)):
            with self.subTest(args):
                self.s.checkpoint()
                rc, out = self.s.install(*args, env={"OS_RELEASE": "/root/os-release"}, check=False)
                self.assertNotEqual(rc, 0)
                self.assertIn("error: unsupported OS: Alpine Linux v3.20. This installer supports Debian and Ubuntu (apt) only.", out)
                self.assertEqual(self.s.changes(), [])
                self.assertEqual(self.s.apt_calls(), [])

    def test_no_os_release(self):
        rc, out = self.s.install("--yes", env={"OS_RELEASE": "/nonexistent"}, check=False)
        self.assertNotEqual(rc, 0)
        self.assertIn("unsupported OS: unknown", out)

    def test_quoted_ubuntu(self):
        # Ubuntu quotes nothing, others quote ID: both are read.
        self.s.write("/root/os-release", 'ID="ubuntu"\nPRETTY_NAME="Ubuntu 24.04.1 LTS"\n')
        rc, out = self.s.install("--dry-run", env={"OS_RELEASE": "/root/os-release"})
        self.assertIn("os: Ubuntu 24.04.1 LTS", out)

    def without_systemd(self, *args):
        # /run/systemd/system is how sd_booted() tells systemd runs (a chroot or a WSL without it lacks it).
        self.s.sh("mv /run/systemd/system /run/systemd/system.hidden")
        try:
            return self.s.install(*args, check=False)
        finally:
            self.s.sh("mv /run/systemd/system.hidden /run/systemd/system")

    def test_no_systemd_dry_run_warns(self):
        rc, out = self.without_systemd("--dry-run")
        self.assertEqual(rc, 0, out)
        self.assertIn("warn: systemd is not running (a real run stops here)", out)

    def test_no_systemd_real_run_stops_before_any_change(self):
        self.s.checkpoint()
        rc, out = self.without_systemd("--yes")
        self.assertNotEqual(rc, 0)
        self.assertIn("error: systemd is not running", out)
        self.assertEqual(self.s.apt_calls(), [])
        self.assertEqual(self.s.changes(), [])

    # Regression: without a terminal and without --yes, the run dies at the CrowdSec question after installing the agent,
    # writing jail.local and restarting fail2ban: a half-installed server, the agent never started.
    def test_no_terminal_without_yes_changes_nothing(self):
        self.s.checkpoint()
        rc, out = self.s.install("--no-update", "--no-trivy", check=False)
        self.assertNotEqual(rc, 0)
        self.assertIn("--yes", out)
        self.assertEqual(self.s.changes(), [], out[-1500:])


class DryRunTest(Case):
    def test_install_prints_every_step_and_changes_nothing(self):
        self.s.sh("systemctl start caddy")  # Caddy owns 80/443: the Caddy route is shown too
        self.s.checkpoint()
        rc, out = self.s.install("--dry-run", "--domain", "helm.example.com")
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.s.changes(), [], out)
        self.assertEqual(self.s.apt_calls(), [])
        self.assertEqual(self.s.active("helm-agent"), "inactive")
        self.assertEqual(self.s.active("fail2ban"), "inactive")
        self.assertNotIn("Caddyfile.", self.s.sh("ls /etc/caddy")[1])
        for step in ("would download https://releases.test/", "would write /etc/fail2ban/jail.local",
                     "would write /etc/perimeter/cloudflare.txt", "would ask: Install CrowdSec",
                     "would write /etc/apt/apt.conf.d/52helm-unattended", "would add the Trivy apt repo after checking key",
                     "would ask: Install new agent releases", "would write /etc/caddy/helm-agent.caddy",
                     "would add to /etc/caddy/Caddyfile: import /etc/caddy/helm-agent.caddy",
                     "would: systemctl reload-or-restart caddy", "would ask: Start the agent now?",
                     "would write /etc/helm-agent/guard.nft", "would: systemctl start helm-agent", "would wait for /health"):
            self.assertIn(step, out)

    def test_install_without_published_release_says_so(self):
        rc, out = self.s.install("--dry-run", env={"HELM_SHA256": "TODO"})  # empty means the pinned default
        self.assertIn("warn: HELM_SHA256 not set: a real run stops until the release is published", out)

    def test_real_run_without_published_release_stops(self):
        rc, out = self.s.install("--yes", env={"HELM_SHA256": "TODO"}, check=False)
        self.assertNotEqual(rc, 0)
        self.assertIn("release not published", out)
        self.assertFalse(self.s.exists("/usr/local/bin/helm-agent"))


class ReleaseTest(Case):
    """The agent is one static binary per architecture, checked before it replaces anything."""

    DEFAULT = {"HELM_URL": "", "HELM_SHA256": ""}  # unset: the pinned release for this machine

    def machine(self, arch):
        self.s.write("/usr/local/bin/uname", f'#!/bin/sh\n[ "$1" = -m ] && {{ echo {arch}; exit 0; }}\nexec /bin/uname "$@"\n', mode="755")

    def test_each_architecture_gets_its_own_binary(self):
        for arch, uname in (("x86_64", "x86_64"), ("aarch64", "aarch64"), ("aarch64", "arm64"), ("x86_64", "amd64")):
            with self.subTest(uname):
                self.machine(uname)
                rc, out = self.s.install("--dry-run", env=self.DEFAULT)
                self.assertEqual(rc, 0, out)
                self.assertIn(f"would download https://github.com/traorecheikh/helm/releases/download/v9.9/helm-agent-9.9-{arch}-linux-musl.tar.gz", out)
                self.assertNotIn("HELM_SHA256 not set", out, "both architectures have a pinned hash")

    def test_other_architectures_are_refused_before_any_change(self):
        self.machine("riscv64")
        self.s.checkpoint()
        rc, out = self.s.install("--yes", env=self.DEFAULT, check=False)
        self.assertNotEqual(rc, 0, out)
        self.assertIn("error: unsupported architecture: riscv64. The Helm agent is built for x86_64 and aarch64.", out)
        self.assertEqual(self.s.apt_calls(), [])
        self.assertEqual(self.s.changes(), [], out)

    def test_uninstall_works_on_any_architecture(self):
        self.machine("riscv64")
        rc, out = self.s.install("--uninstall", "--yes", env=self.DEFAULT)
        self.assertEqual(rc, 0, out)

    def refused(self, agent, message):
        url, sha = self.s.publish(agent=agent, path="bad.tar.gz")
        rc, out = self.s.install("--yes", "--no-update", "--no-trivy", env={"HELM_URL": url, "HELM_SHA256": sha}, check=False)
        self.assertNotEqual(rc, 0, out)
        self.assertIn(message, out)
        self.assertFalse(self.s.exists("/usr/local/bin/helm-agent"))
        self.assertFalse(self.s.exists("/etc/systemd/system/helm-agent.service"))
        return out

    def test_a_binary_for_another_machine_is_not_installed(self):
        self.refused(b"\x7fELF\x02\x01\x01" + b"\0" * 64, "error: the agent binary does not run on this machine (x86_64): nothing installed")

    def test_a_binary_failing_its_own_check_is_not_installed(self):
        agent = b'#!/bin/sh\n[ "$1" = --version ] && exit 0\necho "database: FAILED disk I/O error"\nexit 1\n'
        out = self.refused(agent, "error: helm-agent --check failed: nothing installed")
        self.assertIn("  database: FAILED disk I/O error", out, "the reason is shown")

    def test_an_old_python_release_is_refused(self):
        import hashlib, io, tarfile
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tar:
            for name in ("helm_agent.py", "helm-agent.service"):
                info = tarfile.TarInfo(name)
                info.size = 1
                tar.addfile(info, io.BytesIO(b"\n"))
        data = buf.getvalue()
        self.s.write("/srv/fixtures/releases.test/py.tar.gz", data)
        rc, out = self.s.install("--yes", "--no-update", "--no-trivy", check=False,
                                 env={"HELM_URL": "https://releases.test/py.tar.gz", "HELM_SHA256": hashlib.sha256(data).hexdigest()})
        self.assertNotEqual(rc, 0, out)
        self.assertIn("error: the release has no helm-agent and helm-agent.service: nothing installed", out)
        self.assertFalse(self.s.exists("/usr/local/bin/helm-agent"))


class DryRunInstalledTest(Case):
    image = "installed"

    def test_rerun_changes_nothing(self):
        self.s.checkpoint()
        rc, out = self.s.install("--dry-run", "--auto-update")
        self.assertEqual(rc, 0, out)
        self.assertIn("kept: /etc/helm-agent/env", out)
        self.assertIn("kept: /etc/perimeter/web-limit.nft /etc/perimeter/origin-lock.nft", out)
        self.assertEqual(self.s.changes(), [])

    def test_uninstall_changes_nothing(self):
        self.s.sh("systemctl start helm-agent fail2ban")
        self.s.sh("printf 'table inet helm-ban { set ban4 { type ipv4_addr; elements = { 45.1.1.1 }; }; }\\n' | nft -f -")
        self.s.checkpoint()
        rc, out = self.s.install("--uninstall", "--dry-run")
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.s.changes(), [], out)
        self.assertEqual(self.s.active("helm-agent"), "active")
        self.assertIn("table inet helm-ban", self.s.tables())
        for step in ("would ask: Remove the Helm agent", "would: systemctl disable --now helm-agent", "would: mkdir -m 700 -p /var/backups/helm-agent-",
                     "would: nft delete table inet helm-ban", "would: nft delete table inet helm-guard", "would: rm -rf /etc/perimeter",
                     "would ask: Remove /etc/fail2ban/jail.local", "would: rm -f /etc/fail2ban/jail.local",
                     "would: rm -f /etc/apt/apt.conf.d/52helm-unattended", "would: rm -rf /etc/helm-agent /var/lib/helm-agent"):
            self.assertIn(step, out)


class PackagesTest(Case):
    def test_missing_packages_are_installed_in_one_call(self):
        self.s.pretend_missing("fail2ban", "python3-systemd", "procps")
        self.s.install("--yes", "--no-update", "--no-trivy")
        installs = [c for c in self.s.apt_calls() if " install " in c]
        self.assertIn("-o DPkg::Lock::Timeout=600 install -y procps fail2ban python3-systemd", installs)

    def test_no_fail2ban_installs_and_configures_none(self):
        self.s.pretend_missing("fail2ban", "python3-systemd")
        rc, out = self.s.install("--yes", "--no-update", "--no-trivy", "--no-fail2ban")
        self.assertFalse([c for c in self.s.apt_calls() if "fail2ban" in c or "python3-systemd" in c], self.s.apt_calls())
        self.assertIn("warn: fail2ban skipped", out)
        self.assertFalse(self.s.exists("/etc/fail2ban/jail.local"))
        self.assertEqual(self.s.active("fail2ban"), "inactive")
        self.assertIsNotNone(self.s.health(), "the rest installs")

    def test_auth_log_means_no_journal_backend(self):
        # With rsyslog sshd logs to /var/log/auth.log: python3-systemd is not needed and the jail reads the file.
        self.s.pretend_missing("python3-systemd")
        self.s.sh("touch /var/log/auth.log")
        self.s.install("--yes", "--no-update", "--no-trivy")
        self.assertFalse([c for c in self.s.apt_calls() if "python3-systemd" in c])
        self.assertNotIn("backend = systemd", self.s.read("/etc/fail2ban/jail.local"))

    def ubuntu(self):
        self.s.write("/root/os-release", 'ID=ubuntu\nPRETTY_NAME="Ubuntu 24.04.1 LTS"\n')
        self.s.sh("rm -f /usr/lib/update-notifier/apt-check")
        return {"OS_RELEASE": "/root/os-release"}

    def test_ubuntu_gets_apt_check_and_its_security_pockets(self):
        rc, out = self.s.install("--yes", "--no-update", "--no-trivy", env=self.ubuntu())
        self.assertIn("-o DPkg::Lock::Timeout=600 install -y update-notifier-common", self.s.apt_calls())
        conf = self.s.read("/etc/apt/apt.conf.d/52helm-unattended")
        origins = re.search(r"Origins-Pattern \{(.*)\};", conf).group(1)
        self.assertIn('"origin=Ubuntu,archive=${distro_codename}-security"', origins)
        self.assertIn("UbuntuESMApps", origins)
        self.assertIn("UbuntuESM,archive=${distro_codename}-infra-security", origins)
        self.assertNotIn("Debian", origins)
        self.assertNotRegex(origins, r"archive=\$\{distro_codename\}(-updates)?\"", "security pockets only")

    def test_ubuntu_without_apt_check_package_goes_on(self):
        self.s.write("/etc/apt-shim.fail", "-o DPkg::Lock::Timeout=600 install -y update-notifier-common\n")
        rc, out = self.s.install("--yes", "--no-update", "--no-trivy", env=self.ubuntu())
        self.assertIn("warn: no apt-check: the app counts pending updates with apt instead", out)
        self.assertIsNotNone(self.s.health())

    def test_debian_security_pocket_only(self):
        self.s.install("--yes", "--no-update", "--no-trivy")
        conf = self.s.read("/etc/apt/apt.conf.d/52helm-unattended")
        self.assertIn('"origin=Debian,codename=${distro_codename}-security,label=Debian-Security";', conf)
        self.assertNotIn("Ubuntu", conf)
        self.assertIn('Unattended-Upgrade::Automatic-Reboot "false";', conf)


if __name__ == "__main__":
    unittest.main()
