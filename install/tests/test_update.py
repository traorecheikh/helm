"""The daily auto-update: what it installs, what it refuses, and that a bad release never leaves the server without its agent."""
import re, unittest

from harness import DEAD_AGENT, Case, VERSION, agent_source, tarball

BASE = "https://github.com/acme/helm"



class UpdateCase(Case):
    image = "installed"

    def setUp(self):
        super().setUp()
        self.s.sh("systemctl start helm-agent fail2ban")
        self.s.install("--yes", "--auto-update", "--update-url", BASE, "--no-trivy")
        self.assertEqual(self.s.active("helm-agent-update.timer"), "active")
        self.s.sh(": > /srv/fixtures/requests.log")

    def release(self, version, agent=None, sha=None, installer=None):
        """Publish `version` the way GitHub serves it: releases/latest redirects, install.sh at the tag pins the hash."""
        data = tarball(agent)
        self.s.write(f"/srv/fixtures/github.com/acme/helm/releases/download/v{version}/helm-agent-{version}-x86_64-linux-musl.tar.gz", data)
        if sha is None:
            import hashlib
            sha = hashlib.sha256(data).hexdigest()
        script = installer if installer is not None else f': "${{HELM_VERSION:={version}}}"\n: "${{HELM_SHA256_X86_64:={sha}}}"\n'
        self.s.write(f"/srv/fixtures/github.com/acme/helm/raw/v{version}/install/install.sh", script)
        self.s.write("/srv/fixtures/github.com/acme/helm/releases/latest.redirect", f"{BASE}/releases/tag/v{version}")

    def update(self):
        rc, out = self.s.sh("systemctl start helm-agent-update.service", check=False)
        log = self.s.sh("journalctl -u helm-agent-update --no-pager -o cat")[1]
        return rc, log

    def agent_marker(self):
        return self.s.sh("tail -n 1 /usr/local/bin/helm-agent")[1].strip()


class UpdateTest(UpdateCase):
    def test_a_newer_release_is_installed_and_runs(self):
        self.release("9.10", agent=agent_source() + b"\n# release 9.10\n")
        rc, log = self.update()
        self.assertEqual(rc, 0, log)
        self.assertIn(f"helm-agent {VERSION} -> 9.10", log)
        self.assertEqual(self.s.read("/etc/helm-agent/version").strip(), "9.10")
        self.assertEqual(self.agent_marker(), "# release 9.10")
        self.s.wait_for("curl -fsS -m 2 http://127.0.0.1:9311/health", "the new agent")

    def test_up_to_date_downloads_nothing(self):
        self.release(VERSION)
        rc, log = self.update()
        self.assertEqual(rc, 0, log)
        self.assertIn("up to date", log)
        self.assertFalse([r for r in self.s.requests() if r.endswith(".tar.gz 200")])

    def test_an_older_release_is_never_installed(self):
        self.release("9.8", agent=agent_source() + b"\n# old\n")
        rc, log = self.update()
        self.assertEqual(rc, 0, log)
        self.assertNotEqual(self.agent_marker(), "# old")

    def test_a_tarball_that_does_not_match_the_pinned_hash_is_refused(self):
        self.release("9.10", agent=agent_source() + b"\n# tampered\n", sha="0" * 64)
        rc, log = self.update()
        self.assertNotEqual(rc, 0)
        self.assertIn("SHA-256 mismatch", log)
        self.assertNotEqual(self.agent_marker(), "# tampered")
        self.assertEqual(self.s.read("/etc/helm-agent/version").strip(), VERSION)

    def test_no_pinned_hash_installs_nothing(self):
        self.release("9.10", agent=agent_source() + b"\n# unpinned\n", installer="#!/bin/sh\necho hi\n")
        rc, log = self.update()
        self.assertNotEqual(rc, 0)
        self.assertIn("no HELM_SHA256", log)
        self.assertNotEqual(self.agent_marker(), "# unpinned")

    def test_a_release_that_does_not_start_is_rolled_back(self):
        # Passes --check, dies at start: the server must not stay without its agent until the next release.
        self.release("9.10", agent=DEAD_AGENT)
        rc, log = self.update()
        self.assertNotEqual(rc, 0, log)
        self.assertRegex(log, r"(?i)rolled back|restored")
        self.s.wait_for("curl -fsS -m 2 http://127.0.0.1:9311/health", "the previous agent, back", timeout=60)
        self.assertEqual(self.s.read("/etc/helm-agent/version").strip(), VERSION)
        self.assertNotIn("dead agent", self.s.sh("head -n 2 /usr/local/bin/helm-agent")[1])
        rc, log = self.update()
        self.assertEqual(rc, 0, log)
        self.assertIn("9.10 did not start here before: skipped", log, "the next day it is not tried again")
        self.assertEqual(self.s.read("/etc/helm-agent/version").strip(), VERSION)

    def test_no_release_at_all(self):
        self.s.sh("rm -f /srv/fixtures/github.com/acme/helm/releases/latest.redirect")
        rc, log = self.update()
        self.assertNotEqual(rc, 0)
        self.assertIn("no release", log)


class TimerTest(UpdateCase):
    def test_no_update_removes_the_timer(self):
        self.s.install("--yes", "--no-update", "--no-trivy")
        self.assertFalse(self.s.exists("/etc/systemd/system/helm-agent-update.timer"))
        self.assertFalse(self.s.exists("/usr/local/sbin/helm-agent-update"))
        self.assertNotIn("helm-agent-update", self.s.sh("systemctl list-timers --all --no-legend")[1])

    def test_rerun_keeps_the_timer(self):
        rc, out = self.s.install("--yes", "--no-trivy")
        self.assertIn("kept: /etc/systemd/system/helm-agent-update.timer", out)
        self.assertEqual(self.s.active("helm-agent-update.timer"), "active")

    def test_update_url_must_be_https(self):
        for bad in ("http://github.com/acme/helm", "https://github.com/acme/helm;id", "file:///etc/passwd"):
            rc, out = self.s.install("--yes", "--auto-update", "--update-url", bad, check=False)
            self.assertNotEqual(rc, 0, bad)
            self.assertIn("invalid --update-url", out)


if __name__ == "__main__":
    unittest.main()
