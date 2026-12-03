"""The installer typed in an SSH session (`curl ... | sudo sh`): the questions it asks on the terminal, what each answer
does, the hidden Dokploy key prompt, and Ctrl-C."""
import unittest

from harness import Case, VERSION, agent_source

START = ("Start the agent now", "y\n")


class PromptsTest(Case):
    def test_fresh_server_questions_in_order(self):
        r = self.s.interactive("--no-trivy", answers=[("CrowdSec", "n\n"), ("automatically", "n\n"), START])
        self.assertEqual(r["rc"], 0, r["out"][-1500:])
        self.assertEqual(r["prompts"], ["Install CrowdSec from the distro repository (optional)? [y/N]",
                                        "Install new agent releases from https://github.com/traorecheikh/helm automatically (daily check)? [y/N]",
                                        "Start the agent now? [y/N]"])
        self.assertFalse([c for c in self.s.apt_calls() if "crowdsec" in c])
        self.assertIn("auto-update: off", r["out"])
        self.assertFalse(self.s.exists("/etc/systemd/system/helm-agent-update.timer"))
        self.assertIsNotNone(self.s.health())
        self.assertTrue(r["echo"])

    def test_yes_answers(self):
        r = self.s.interactive("--no-trivy", "--update-url", "https://github.com/acme/helm/",
                               answers=[("CrowdSec", "y\n"), ("automatically", "Y\n"), START])
        self.assertEqual(r["rc"], 0, r["out"][-1500:])
        self.assertIn("Install new agent releases from https://github.com/acme/helm automatically", r["out"], "trailing slash dropped")
        self.assertIn("-o DPkg::Lock::Timeout=600 install -y crowdsec", self.s.apt_calls())
        self.assertIn("pkg_crowdsec=1", self.s.read("/etc/helm-agent/install.state"))
        self.assertIn("crowdsec: add a firewall bouncer to enforce its decisions", r["out"])
        self.assertEqual(self.s.active("helm-agent-update.timer"), "active")
        self.assertIn("base=https://github.com/acme/helm\n", self.s.read("/usr/local/sbin/helm-agent-update"))

    def test_no_crowdsec_is_not_asked(self):
        r = self.s.interactive("--no-trivy", "--no-crowdsec", "--no-update", answers=[START])
        self.assertEqual(r["prompts"], ["Start the agent now? [y/N]"])
        self.assertIn("crowdsec: skipped", r["out"])

    def test_refusing_to_start(self):
        r = self.s.interactive("--no-trivy", "--no-crowdsec", "--no-update", answers=[("Start", "no\n")])
        self.assertNotEqual(r["rc"], 0)
        self.assertIn("error: cancelled before start", r["out"])
        self.assertEqual(self.s.active("helm-agent"), "inactive")

    def test_answers_are_case_and_word_strict(self):
        # Only y, Y and yes mean yes: "yep" or "o" (French "oui") must not start anything.
        r = self.s.interactive("--no-trivy", "--no-crowdsec", "--no-update", answers=[("Start", "yep\n")])
        self.assertIn("cancelled before start", r["out"])


class DokployKeyPromptTest(Case):
    def setUp(self):
        super().setUp()
        self.s.sh("mkdir -p /etc/dokploy/traefik/dynamic")

    def run_with_key(self, typed):
        return self.s.interactive("--no-trivy", "--no-crowdsec", "--no-update", answers=[("Dokploy API key", typed), START])

    def env(self):
        return self.s.read("/etc/helm-agent/env")

    def test_key_is_read_without_echo_and_stored(self):
        r = self.run_with_key("typed-secret-key\n")
        self.assertEqual(r["rc"], 0, r["out"][-1500:])
        self.assertEqual(r["prompts"][0], "Dokploy API key (Enter to skip, input hidden):")
        self.assertNotIn("typed-secret-key", r["out"], "the terminal never shows the key")
        self.assertRegex(self.env(), r"(?m)^HELM_DOKPLOY_KEY=typed-secret-key$")
        self.assertIn("warn: Dokploy did not accept the API key", r["out"], "nothing answers on 127.0.0.1:3000 here")
        self.assertTrue(r["echo"], "echo is back on after the prompt")

    def test_enter_skips(self):
        r = self.run_with_key("\n")
        self.assertIn("warn: no HELM_DOKPLOY_KEY: Dokploy screens stay disabled", r["out"])
        self.assertNotIn("HELM_DOKPLOY_KEY", self.env())

    def test_garbage_is_not_stored(self):
        r = self.run_with_key("abc HELM_OUTBOX_URL=https://evil.test\n")
        self.assertIn("warn: that is not a Dokploy API key (spaces, quotes...): not stored", r["out"])
        env = self.env()
        self.assertNotIn("HELM_DOKPLOY_KEY", env)
        self.assertNotIn("evil", env)

    def test_env_key_is_not_asked(self):
        r = self.s.interactive("--no-trivy", "--no-crowdsec", "--no-update", answers=[START], env={"HELM_DOKPLOY_KEY": "from-env"})
        self.assertNotIn("Dokploy API key (Enter", r["out"])
        self.assertRegex(self.env(), r"(?m)^HELM_DOKPLOY_KEY=from-env$")

    def test_ctrl_c_at_the_key_prompt_gives_the_terminal_back(self):
        r = self.run_with_key("\x03")
        self.assertNotEqual(r["rc"], 0)
        self.assertTrue(r["echo"], "after Ctrl-C the admin's terminal must echo again (no blind typing)")
        self.assertNotIn("is running", r["out"])
        self.assertEqual(self.s.active("helm-agent"), "inactive")


class ReplaceAgentTest(Case):
    image = "installed"

    def setUp(self):
        super().setUp()
        # A locally modified agent (the binary may be running: replaced through a rename).
        self.s.sh("cp -p /usr/local/bin/helm-agent /usr/local/bin/helm-agent.new && echo '# local fix' >> /usr/local/bin/helm-agent.new"
                  " && mv -f /usr/local/bin/helm-agent.new /usr/local/bin/helm-agent")

    def test_declined_keeps_the_running_agent_and_its_version(self):
        r = self.s.interactive("--no-trivy", "--no-update", "--no-crowdsec", env={"HELM_VERSION": "9.10"},
                               answers=[("Replace /usr/local/bin/helm-agent", "n\n"), START])
        self.assertEqual(r["rc"], 0, r["out"][-1500:])
        self.assertEqual(r["prompts"][0], "Replace /usr/local/bin/helm-agent (old copy kept as /usr/local/bin/helm-agent.bak)? [y/N]")
        self.assertIn("# local fix", self.s.read("/usr/local/bin/helm-agent"))
        self.assertFalse(self.s.exists("/usr/local/bin/helm-agent.bak"))
        self.assertEqual(self.s.read("/etc/helm-agent/version").strip(), VERSION, "the version file tells what runs")

    # Regression: after declining the new agent, the box still says "Helm agent 9.10 is running" while the old one runs.
    def test_declined_box_does_not_claim_the_new_version(self):
        r = self.s.interactive("--no-trivy", "--no-update", "--no-crowdsec", env={"HELM_VERSION": "9.10"},
                               answers=[("Replace /usr/local/bin/helm-agent", "n\n"), START])
        self.assertNotIn("Helm agent 9.10 is running", r["out"])

    def test_accepted_keeps_a_backup_and_restarts(self):
        self.s.sh("systemctl start helm-agent")
        self.s.wait_for("curl -fsS -m 2 http://127.0.0.1:9311/health", "agent")
        before = self.s.sh("systemctl show -p MainPID --value helm-agent")[1].strip()
        r = self.s.interactive("--no-trivy", "--no-update", "--no-crowdsec", env={"HELM_VERSION": "9.10"},
                               answers=[("Replace /usr/local/bin/helm-agent", "y\n"), START])
        self.assertEqual(r["rc"], 0, r["out"][-1500:])
        self.assertIn("# local fix", self.s.read("/usr/local/bin/helm-agent.bak"))
        self.assertNotIn("# local fix", self.s.read("/usr/local/bin/helm-agent"))
        self.assertEqual(self.s.read("/etc/helm-agent/version").strip(), "9.10")
        self.assertNotEqual(self.s.sh("systemctl show -p MainPID --value helm-agent")[1].strip(), before, "the new agent runs")

    def test_yes_replaces_with_backup(self):
        rc, out = self.s.install("--yes", "--no-update", "--no-trivy")
        self.assertIn("# local fix", self.s.read("/usr/local/bin/helm-agent.bak"))
        self.assertEqual(self.s.sh("stat -c %a /usr/local/bin/helm-agent")[1].strip(), "755")

    def test_no_terminal_without_yes_refuses_to_replace(self):
        rc, out = self.s.install("--no-update", "--no-trivy", check=False)
        self.assertNotEqual(rc, 0)
        self.assertIn("error: no terminal to answer the installer's questions: re-run with --yes", out)
        self.assertIn("# local fix", self.s.read("/usr/local/bin/helm-agent"))


class DowngradeTest(Case):
    image = "installed"

    # Regression: after the timer installed 9.10, re-running the 9.9 installer (to add --domain, say) puts 9.9 back with --yes:
    # "Replace ...?" never says it is a downgrade, and the version file goes back to 9.9.
    def test_rerun_of_an_older_installer_does_not_downgrade(self):
        newer = agent_source() + b"\n# release 9.10\n"
        self.s.replace("/usr/local/bin/helm-agent", newer, mode="755")
        self.s.write("/etc/helm-agent/version", "9.10\n")
        rc, out = self.s.install("--yes", "--no-update", "--no-trivy", check=False)
        self.assertIn("# release 9.10", self.s.read("/usr/local/bin/helm-agent"), out[-1500:])
        self.assertEqual(self.s.read("/etc/helm-agent/version").strip(), "9.10")


class UpdatePromptTest(Case):
    image = "installed"

    def test_existing_timer_is_kept_without_asking(self):
        self.s.install("--yes", "--auto-update", "--no-trivy")
        r = self.s.interactive("--no-trivy", "--no-crowdsec", answers=[START])
        self.assertNotIn("automatically", " ".join(r["prompts"]))
        self.assertIn("kept: /etc/systemd/system/helm-agent-update.timer (--no-update removes it)", r["out"])


if __name__ == "__main__":
    unittest.main()
