"""The optional parts around the agent: the perimeter files (Cloudflare ranges), Trivy's apt repository and its pinned
key, CrowdSec, fail2ban that will not start, and the pairing box at the end."""
import os, re, unittest

from harness import DEAD_AGENT, INSTALL, Case

YES = ("--yes", "--no-update", "--no-trivy")
PIN = "TRIVY_KEY=825AD9036F7C850E6A6FED4935B8ACA44FD9CA9F"


class PerimeterTest(Case):
    def files(self):
        return self.s.sh("ls /etc/perimeter 2>/dev/null", check=False)[1].split()

    def test_rules_are_valid_load_and_exempt_cloudflare_private_and_admins(self):
        self.s.write("/etc/fail2ban/jail.local", "[DEFAULT]\nignoreip = 127.0.0.1/8 ::1 203.0.113.9, 2001:db8::9 office.example.com\n[sshd]\nenabled = true\nbackend = systemd\n")
        rc, out = self.s.install(*YES)
        self.assertIn("perimeter: slow mode and origin lock are off", out)
        self.assertEqual(sorted(self.files()), ["cloudflare.txt", "origin-lock.nft", "web-limit.nft", "web-limit.off"])
        self.assertEqual(self.s.read("/etc/perimeter/cloudflare.txt").split(), ["173.245.48.0/20", "103.21.244.0/22", "2400:cb00::/32", "2606:4700::/32"])
        self.assertIn("perimeter=created", self.s.read("/etc/helm-agent/install.state"))
        # Off at install: the agent's start loads neither.
        self.assertFalse({"table inet web-limit", "table inet origin-lock"} & self.s.tables())
        for f in ("web-limit", "origin-lock"):
            self.s.sh(f"nft -f /etc/perimeter/{f}.nft && nft -f /etc/perimeter/{f}.nft")  # loads, and reloads in place
        web = self.s.sh("nft list set inet web-limit allow4")[1]
        lock4 = self.s.sh("nft list set inet origin-lock allow4")[1]
        lock6 = self.s.sh("nft list set inet origin-lock allow6")[1]
        for ip in ("173.245.48.0/20", "103.21.244.0/22", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "203.0.113.9", "127.0.0.0/8"):
            self.assertIn(ip, web)
            self.assertIn(ip, lock4)
        for ip in ("2400:cb00::/32", "2606:4700::/32", "::1", "2001:db8::9"):
            self.assertIn(ip, lock6)
        self.assertNotIn("office", lock4 + lock6)

    def test_owner_turns_them_on_and_a_restart_restores_them(self):
        self.s.install(*YES)
        self.s.sh("rm /etc/perimeter/web-limit.off && touch /etc/perimeter/origin-lock.on && systemctl restart helm-agent")
        tables = self.s.tables()
        self.assertIn("table inet web-limit", tables)
        self.assertIn("table inet origin-lock", tables)

    def test_cloudflare_down_skips_the_perimeter_and_the_next_run_retries(self):
        self.s.write("/srv/fixtures/www.cloudflare.com/ips-v6.status", "500")
        rc, out = self.s.install(*YES)
        self.assertIn("warn: perimeter: Cloudflare ranges download failed, slow mode and origin lock stay unavailable", out)
        self.assertEqual(self.files(), [])
        self.assertNotIn("perimeter=created", self.s.read("/etc/helm-agent/install.state"))
        self.assertIsNotNone(self.s.health(), "the agent installs without it")
        self.s.sh("rm /srv/fixtures/www.cloudflare.com/ips-v6.status")
        rc, out = self.s.install(*YES)
        self.assertIn("web-limit.nft", self.files())

    def test_unexpected_ranges_write_nothing(self):
        for v4, v6 in (("<html>blocked</html>", "2400:cb00::/32"), ("173.245.48.0/20", ""), ("", "2400:cb00::/32"), ("173.245.48.0/20; drop", "2400:cb00::/32")):
            with self.subTest(v4=v4, v6=v6):
                self.s.write("/srv/fixtures/www.cloudflare.com/ips-v4", v4)
                self.s.write("/srv/fixtures/www.cloudflare.com/ips-v6", v6)
                rc, out = self.s.install(*YES)
                self.assertIn("warn: perimeter: unexpected Cloudflare ranges, nothing written", out)
                self.assertEqual(self.files(), [])

    def test_existing_ranges_are_reused_and_the_folder_is_not_ours(self):
        self.s.write("/etc/perimeter/cloudflare.txt", "198.41.128.0/17\n2a06:98c0::/29\n")
        rc, out = self.s.install(*YES)  # no request check: the agent, once started, fetches the ranges for itself
        web = self.s.read("/etc/perimeter/web-limit.nft")
        self.assertIn("198.41.128.0/17", web)
        self.assertNotIn("173.245.48.0/20", web)
        self.assertIn("2a06:98c0::/29", self.s.read("/etc/perimeter/origin-lock.nft"))
        self.assertNotIn("perimeter=created", self.s.read("/etc/helm-agent/install.state"), "uninstall must not delete a folder it did not create")
        self.s.sh("nft -c -f /etc/perimeter/web-limit.nft && nft -c -f /etc/perimeter/origin-lock.nft")

    def test_one_file_missing_is_written_the_other_kept(self):
        self.s.install(*YES)
        self.s.sh("echo '# owner tuned' >> /etc/perimeter/web-limit.nft && rm /etc/perimeter/origin-lock.nft /etc/perimeter/web-limit.off")
        rc, out = self.s.install(*YES)
        self.assertIn("kept: /etc/perimeter/web-limit.nft", out)
        self.assertIn("# owner tuned", self.s.read("/etc/perimeter/web-limit.nft"))
        self.assertFalse(self.s.exists("/etc/perimeter/web-limit.off"), "slow mode the owner turned on stays on")
        self.assertTrue(self.s.exists("/etc/perimeter/origin-lock.nft"))


class PerimeterRerunTest(Case):
    image = "installed"

    def test_rerun_keeps_every_file(self):
        self.s.sh("rm /etc/perimeter/web-limit.off && touch /etc/perimeter/origin-lock.on")
        before = self.s.sh("cd /etc/perimeter && ls && md5sum *")[1]
        rc, out = self.s.install(*YES)
        self.assertIn("kept: /etc/perimeter/web-limit.nft /etc/perimeter/origin-lock.nft", out)
        self.assertEqual(self.s.sh("cd /etc/perimeter && ls && md5sum *")[1], before, "the owner's slow mode and origin lock stay as set")


class TrivyTest(Case):
    def keys(self, n=1):
        """n fresh OpenPGP keys served as get.trivy.dev/deb/public.key; returns their fingerprints."""
        fprs = []
        for i in range(n):
            self.s.sh(f"gpg --batch --passphrase '' --quick-gen-key 'Trivy test {i} <t{i}@test>' ed25519 sign never >/dev/null 2>&1")
        out = self.s.sh("gpg --with-colons --list-keys 2>/dev/null")[1]
        fprs = re.findall(r"(?m)^fpr:+([0-9A-F]{40}):", out)
        self.s.sh("mkdir -p /srv/fixtures/get.trivy.dev/deb && gpg --armor --export 2>/dev/null > /srv/fixtures/get.trivy.dev/deb/public.key")
        return fprs

    def script(self, fpr):
        with open(os.path.join(INSTALL, "install.sh")) as f:
            text = f.read()
        self.assertIn(PIN, text)
        return text.replace(PIN, f"TRIVY_KEY={fpr}")

    def assert_nothing_added(self):
        self.assertFalse(self.s.exists("/usr/share/keyrings/trivy.gpg"))
        self.assertFalse(self.s.exists("/etc/apt/sources.list.d/trivy.list"))
        self.assertFalse([c for c in self.s.apt_calls() if "trivy" in c], self.s.apt_calls())
        self.assertNotIn("pkg_trivy", self.s.read("/etc/helm-agent/install.state"))

    def test_pinned_key_adds_the_repo_and_holds_trivy(self):
        [fpr] = self.keys()
        rc, out = self.s.install("--yes", "--no-update", script=self.script(fpr), env={"TRIVY_VERSION": "0.58.1"})
        self.assertEqual(self.s.sh("sha256sum < /usr/share/keyrings/trivy.gpg")[1],
                         self.s.sh("gpg --dearmor < /srv/fixtures/get.trivy.dev/deb/public.key | sha256sum")[1], "the keyring is that key, dearmored")
        self.assertEqual(self.s.sh("stat -c %a /usr/share/keyrings/trivy.gpg")[1].strip(), "644")
        self.assertEqual(self.s.read("/etc/apt/sources.list.d/trivy.list"), "deb [signed-by=/usr/share/keyrings/trivy.gpg] https://get.trivy.dev/deb generic main\n")
        calls = self.s.apt_calls()
        self.assertEqual([c for c in calls if "trivy" in c or "update" in c][-3:],
                         ["-o DPkg::Lock::Timeout=600 update -qq", "-o DPkg::Lock::Timeout=600 install -y trivy=0.58.1", "apt-mark hold trivy"],
                         "the new repo's lists first, the pinned version, then held")
        self.assertIn("pkg_trivy=1", self.s.read("/etc/helm-agent/install.state"))
        self.assertIn("trivy: 0.99.0, held (upgrade it deliberately: apt-mark unhold trivy)", out)
        rc, out = self.s.install("--yes", "--no-update", script=self.script(fpr))
        self.assertIn("trivy: already installed, left as is", out)

    def test_another_key_installs_nothing(self):
        self.keys()
        rc, out = self.s.install("--yes", "--no-update")
        self.assertIn("warn: trivy: signing key is not 825AD9036F7C850E6A6FED4935B8ACA44FD9CA9F, nothing installed", out)
        self.assert_nothing_added()
        self.assertIsNotNone(self.s.health())

    def test_pinned_key_next_to_another_installs_nothing(self):
        # A second key in the file would be trusted by apt too (signed-by takes the whole keyring).
        first, second = self.keys(2)
        rc, out = self.s.install("--yes", "--no-update", script=self.script(first))
        self.assertIn("signing key is not", out)
        self.assert_nothing_added()

    def test_key_download_failure(self):
        self.s.write("/srv/fixtures/get.trivy.dev/deb/public.key.status", "503")
        rc, out = self.s.install("--yes", "--no-update")
        self.assertIn("warn: trivy: key download failed, audit stays off", out)
        self.assert_nothing_added()

    def test_gnupg_is_installed_first_when_missing(self):
        self.s.pretend_missing("gnupg")
        self.s.install("--yes", "--no-update")
        self.assertIn("-o DPkg::Lock::Timeout=600 install -y gnupg", self.s.apt_calls())

    # Regression: Trivy is optional (a failed key download only warns), but a failed `apt-get update`/`install trivy` kills the
    # installer through set -e before the agent is started: no message, no agent, half a server.
    def test_trivy_package_failure_does_not_stop_the_install(self):
        [fpr] = self.keys()
        self.s.write("/etc/apt-shim.fail", "-o DPkg::Lock::Timeout=600 install -y trivy\n")
        rc, out = self.s.install("--yes", "--no-update", script=self.script(fpr), check=False)
        self.assertEqual(rc, 0, out[-1500:])
        self.assertRegex(out, r"warn: trivy")
        self.assertIsNotNone(self.s.health())


class CrowdsecTest(Case):
    def test_yes_never_opts_in(self):
        rc, out = self.s.install(*YES)
        self.assertIn("crowdsec: skipped (optional, asked only in interactive runs)", out)
        self.assertFalse([c for c in self.s.apt_calls() if "crowdsec" in c])

    def test_already_installed(self):
        self.s.write("/usr/local/bin/cscli", "#!/bin/sh\n", mode="755")
        rc, out = self.s.install(*YES)
        self.assertIn("crowdsec: already installed", out)

    # Regression: CrowdSec is optional, but when its package fails to install set -e kills the run before the agent starts.
    def test_crowdsec_package_failure_does_not_stop_the_install(self):
        self.s.write("/etc/apt-shim.fail", "-o DPkg::Lock::Timeout=600 install -y crowdsec\n")
        r = self.s.interactive("--no-update", "--no-trivy", answers=[("CrowdSec", "y\n"), ("Start the agent", "y\n")])
        self.assertEqual(r["rc"], 0, r["out"][-1500:])
        self.assertIsNotNone(self.s.health())


class Fail2banTest(Case):
    def test_fail2ban_that_never_answers_is_reported(self):
        # A valid configuration, but the server never comes up (here: a unit that runs something else).
        self.s.write("/etc/systemd/system/fail2ban.service.d/broken.conf", "[Service]\nExecStart=\nExecStart=/bin/sleep infinity\n")
        self.s.sh("systemctl daemon-reload")
        rc, out = self.s.install(*YES)
        self.assertIn("warn: fail2ban not running: see journalctl -u fail2ban -n 20", out)
        self.assertNotIn("fail2ban: running", out)
        self.assertIsNotNone(self.s.health(), "the agent still installs")


class ReportTest(Case):
    image = "installed"

    def test_agent_that_never_answers(self):
        url, sha = self.s.publish(agent=DEAD_AGENT, path="dead.tar.gz")
        rc, out = self.s.install("--yes", "--no-update", "--no-trivy", env={"HELM_URL": url, "HELM_SHA256": sha}, check=False)
        self.assertNotEqual(rc, 0)
        self.assertIn("error: agent did not answer on 127.0.0.1:9311. See: journalctl -u helm-agent -n 50", out)
        self.assertNotIn("is running", out)
        self.assertTrue(self.s.exists("/usr/local/bin/helm-agent.bak"), "the previous agent is kept to go back to")

    def test_claimed_server_shows_no_code(self):
        self.s.sh("systemctl start helm-agent")
        self.s.wait_for("test -s /etc/helm-agent/pair-code", "pair code")
        self.s.sh("""python3 -c "import sqlite3; c = sqlite3.connect('/var/lib/helm-agent/helm.db'); c.execute(\\"INSERT INTO devices(id, name, role, pubkey, added_at) VALUES ('d1', 'phone', 'owner', 'k', 0)\\"); c.commit()" """)
        code = self.s.read("/etc/helm-agent/pair-code").strip()
        rc, out = self.s.install(*YES)
        self.assertIn("Pairing code: none, already claimed (approve phones from the owner phone)", out)
        self.assertNotIn("valid 30 minutes", out)
        self.assertNotIn(code, out, "a code left on disk is never shown once the server has an owner")


if __name__ == "__main__":
    unittest.main()
