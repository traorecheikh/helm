"""--uninstall removes what install.state says this installer added, asks before what may be the admin's, keeps a
backup, and leaves alone what was there before."""
import os, re, unittest

from harness import INSTALL, Case

DOMAIN = "helm.example.com"
ROUTE = "/etc/dokploy/traefik/dynamic/helm-agent.yml"
YES = ("--yes", "--no-update", "--no-trivy")


class UninstallInstalledTest(Case):
    image = "installed"

    def test_everything_it_created_goes_and_a_backup_stays(self):
        self.s.sh("systemctl start helm-agent fail2ban")
        self.s.wait_for("curl -fsS -m 2 http://127.0.0.1:9311/health", "agent")
        self.s.sh("rm /etc/perimeter/web-limit.off && systemctl restart helm-agent")
        self.assertIn("table inet web-limit", self.s.tables())
        env = self.s.read("/etc/helm-agent/env")
        rc, out = self.s.install("--uninstall", "--yes")
        self.assertIn("removed. Other packages (fail2ban, nftables...) were left in place.", out)
        bk = re.search(r"backup \(contains secrets, root only\): (\S+)", out).group(1)
        self.assertEqual(self.s.sh(f"stat -c %a {bk}")[1].strip(), "700")
        self.assertEqual(self.s.read(f"{bk}/etc/env"), env, "the secrets can be restored")
        self.assertTrue(self.s.exists(f"{bk}/state/helm.db"))
        self.assertIn("ignoreip", self.s.read(f"{bk}/jail.local"))
        for path in ("/etc/fail2ban/jail.local", "/etc/perimeter", "/etc/apt/apt.conf.d/52helm-unattended",
                     "/etc/needrestart/conf.d/50-helm.conf", "/etc/helm-agent", "/var/lib/helm-agent",
                     "/usr/local/bin/helm-agent", "/etc/systemd/system/helm-agent.service"):
            self.assertFalse(self.s.exists(path), path)
        self.assertFalse({"table inet web-limit", "table inet origin-lock", "table inet helm-guard"} & self.s.tables())
        self.assertTrue(self.s.exists("/etc/needrestart/conf.d"), "the folder is the package's")

    # Regression: removing jail.local leaves Debian 12's stock sshd jail, which has no log file without rsyslog: the
    # `systemctl restart fail2ban || true` fails quietly and fail2ban stays failed, "removed." says nothing.
    def test_fail2ban_is_not_left_failed(self):
        self.s.sh("systemctl start fail2ban")
        rc, out = self.s.install("--uninstall", "--yes")
        state = self.s.active("fail2ban")
        self.assertTrue(state == "active" or re.search(r"warn: .*fail2ban", out), f"fail2ban is {state}, output says nothing")

    def test_admin_declines_jail_removal(self):
        r = self.s.interactive("--uninstall", answers=[("Remove the Helm agent", "y\n"), ("jail.local", "n\n")])
        self.assertEqual(r["rc"], 0, r["out"][-1500:])
        self.assertEqual(r["prompts"], ["Remove the Helm agent and its files from this server? [y/N]",
                                        "Remove /etc/fail2ban/jail.local created by this installer (copy kept in backup)? [y/N]"])
        self.assertTrue(self.s.exists("/etc/fail2ban/jail.local"))
        self.assertFalse(self.s.exists("/usr/local/bin/helm-agent"))

    def test_admin_declines_everything(self):
        self.s.checkpoint()
        r = self.s.interactive("--uninstall", answers=[("Remove the Helm agent", "n\n")])
        self.assertNotEqual(r["rc"], 0)
        self.assertIn("error: cancelled", r["out"])
        self.assertEqual(self.s.changes(), [])

    def test_no_terminal_without_yes(self):
        self.s.checkpoint()
        rc, out = self.s.install("--uninstall", check=False)
        self.assertNotEqual(rc, 0)
        self.assertIn("error: confirmation needed: Remove the Helm agent and its files from this server? (re-run with --yes)", out)
        self.assertEqual(self.s.changes(), [])

    def test_files_that_were_there_before_stay(self):
        # No mark for them: the admin's own jail.local and /etc/perimeter predate the installer.
        self.s.sh("sed -i '/^jail_local=created$/d; /^perimeter=created$/d; /^patching=1$/d' /etc/helm-agent/install.state")
        rc, out = self.s.install("--uninstall", "--yes")
        self.assertTrue(self.s.exists("/etc/fail2ban/jail.local"))
        self.assertTrue(self.s.exists("/etc/perimeter/web-limit.nft"))
        self.assertTrue(self.s.exists("/etc/apt/apt.conf.d/52helm-unattended"))
        self.assertNotIn("jail.local", out)


class UninstallFreshTest(Case):
    def test_nothing_installed(self):
        self.s.checkpoint()
        rc, out = self.s.install("--uninstall", "--yes")
        self.assertEqual(rc, 0, out)
        self.assertNotIn("backup", out, "nothing to back up")
        self.assertEqual(self.s.changes(), [], "nothing to remove, nothing created")
        self.assertEqual(self.s.apt_calls(), [])

    def test_dokploy_route(self):
        self.s.sh("mkdir -p /etc/dokploy/traefik/dynamic")
        self.s.install(*YES, "--domain", DOMAIN)
        self.assertTrue(self.s.exists(ROUTE))
        r = self.s.interactive("--uninstall", answers=[("Remove the Helm agent", "y\n"), ("Traefik route", "n\n"), ("jail.local", "y\n")])
        self.assertIn(f"Remove Traefik route {ROUTE}? [y/N]", r["prompts"])
        self.assertTrue(self.s.exists(ROUTE), "declined: the route stays")
        self.assertFalse(self.s.exists("/etc/fail2ban/jail.local"))

    def test_dokploy_route_removed_with_yes(self):
        self.s.sh("mkdir -p /etc/dokploy/traefik/dynamic")
        self.s.install(*YES, "--domain", DOMAIN)
        self.s.install("--uninstall", "--yes")
        self.assertFalse(self.s.exists(ROUTE))
        self.assertTrue(self.s.exists("/etc/dokploy/traefik/dynamic"))

    def test_caddy_site_and_package(self):
        self.s.pretend_missing("caddy")
        self.s.sh(f"echo '127.0.0.1 {DOMAIN}' >> /etc/hosts")
        self.s.write(f"/srv/fixtures/{DOMAIN}/helm/health", "{}")
        self.s.install(*YES, "--domain", DOMAIN)
        self.assertEqual(self.s.active("caddy"), "active")
        rc, out = self.s.install("--uninstall", "--yes")
        self.assertNotIn("helm-agent", self.s.read("/etc/caddy/Caddyfile"))
        self.assertFalse(self.s.exists("/etc/caddy/helm-agent.caddy"))
        self.assertIn("-o DPkg::Lock::Timeout=600 purge -y caddy", self.s.apt_calls())

    def test_caddy_that_was_there_is_kept_and_still_serves(self):
        self.s.sh("systemctl start caddy")
        self.s.sh(f"echo '127.0.0.1 {DOMAIN}' >> /etc/hosts")
        self.s.write(f"/srv/fixtures/{DOMAIN}/helm/health", "{}")
        self.s.install(*YES, "--domain", DOMAIN)
        rc, out = self.s.install("--uninstall", "--yes")
        self.assertFalse([c for c in self.s.apt_calls() if "purge" in c])
        self.assertNotIn("helm-agent", self.s.read("/etc/caddy/Caddyfile"))
        self.s.sh("caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile")
        self.assertEqual(self.s.active("caddy"), "active")
        self.assertNotIn(DOMAIN, self.s.sh("curl -fsS http://localhost:2019/config/")[1], "the reload dropped the site")

    # Regression: if the admin purged Caddy (the Caddyfile is gone), `sed -i` on it fails and set -e stops the uninstall half
    # way: the agent's files, timers and /etc/helm-agent stay.
    def test_uninstall_after_caddy_was_purged_by_hand(self):
        self.s.sh(f"echo '127.0.0.1 {DOMAIN}' >> /etc/hosts")
        self.s.write(f"/srv/fixtures/{DOMAIN}/helm/health", "{}")
        self.s.install(*YES, "--domain", DOMAIN)
        self.s.sh("systemctl stop caddy && rm -rf /etc/caddy")
        rc, out = self.s.install("--uninstall", "--yes", check=False)
        self.assertEqual(rc, 0, out)
        self.assertFalse(self.s.exists("/usr/local/bin/helm-agent"))
        self.assertFalse(self.s.exists("/etc/helm-agent"))

    def trivy(self):
        self.s.sh("gpg --batch --passphrase '' --quick-gen-key 'Trivy test <t@test>' ed25519 sign never >/dev/null 2>&1")
        fpr = re.search(r"(?m)^fpr:+([0-9A-F]{40}):", self.s.sh("gpg --with-colons --list-keys 2>/dev/null")[1]).group(1)
        self.s.sh("mkdir -p /srv/fixtures/get.trivy.dev/deb && gpg --armor --export 2>/dev/null > /srv/fixtures/get.trivy.dev/deb/public.key")
        with open(os.path.join(INSTALL, "install.sh")) as f:
            return f.read().replace("TRIVY_KEY=825AD9036F7C850E6A6FED4935B8ACA44FD9CA9F", f"TRIVY_KEY={fpr}")

    def test_trivy_repo_and_package(self):
        self.s.install("--yes", "--no-update", script=self.trivy())
        self.assertTrue(self.s.exists("/etc/apt/sources.list.d/trivy.list"))
        r = self.s.interactive("--uninstall", answers=[("Remove the Helm agent", "y\n"), ("Purge package trivy", "n\n")])
        self.assertIn("Purge package trivy installed by this installer? [y/N]", r["prompts"])
        calls = self.s.apt_calls()
        self.assertIn("apt-mark unhold trivy", calls)
        self.assertFalse([c for c in calls if "purge" in c], "declined")
        self.assertFalse(self.s.exists("/etc/apt/sources.list.d/trivy.list"))
        self.assertFalse(self.s.exists("/usr/share/keyrings/trivy.gpg"))

    def test_crowdsec_purge_is_asked(self):
        self.s.interactive("--no-trivy", "--no-update", answers=[("CrowdSec", "y\n"), ("Start the agent", "y\n")])
        r = self.s.interactive("--uninstall", answers=[("Remove the Helm agent", "y\n"), ("Purge package crowdsec", "y\n"), ("jail.local", "n\n")])
        self.assertIn("Purge package crowdsec installed by this installer? [y/N]", r["prompts"])
        self.assertIn("-o DPkg::Lock::Timeout=600 purge -y crowdsec", self.s.apt_calls())

    def test_update_timer(self):
        self.s.install("--yes", "--no-trivy", "--auto-update")
        self.assertEqual(self.s.active("helm-agent-update.timer"), "active")
        self.s.install("--uninstall", "--yes")
        self.assertEqual(self.s.active("helm-agent-update.timer"), "inactive")
        for path in ("/etc/systemd/system/helm-agent-update.timer", "/etc/systemd/system/helm-agent-update.service", "/usr/local/sbin/helm-agent-update"):
            self.assertFalse(self.s.exists(path), path)


if __name__ == "__main__":
    unittest.main()
