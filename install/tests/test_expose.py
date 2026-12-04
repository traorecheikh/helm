"""How https reaches the agent: a Traefik route on Dokploy or Coolify, Caddy when the ports are free or Caddy owns them,
instructions when another proxy does; the DNS check, the Dokploy API key, and what a re-run does to all of it."""
import re, unittest

from harness import Case

DOMAIN = "helm.example.com"
ROUTE = "/etc/dokploy/traefik/dynamic/helm-agent.yml"
COOLIFY_ROUTE = "/data/coolify/proxy/dynamic/helm-agent.yml"
YES = ("--yes", "--no-update", "--no-trivy")

# Dokploy's API on 127.0.0.1:3000: project.all answers 200 for "good-key" only. Every key it receives is logged.
DOKPLOY_API = r'''
import http.server
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        key = self.headers.get("x-api-key")
        with open("/tmp/dokploy.log", "a") as f:
            f.write(f"{self.path} {key}\n")
        ok = self.path == "/api/project.all" and key == "good-key"
        self.send_response(200 if ok else 401)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"[]")
    def log_message(self, *a):
        pass
http.server.HTTPServer(("127.0.0.1", 3000), H).serve_forever()
'''


class ExposeCase(Case):
    def network(self, default_route=False):
        """A public-looking address (without one getaddrinfo's AI_ADDRCONFIG hides every IPv4 answer, /etc/hosts too);
        with `default_route`, `ip route get` names it as this server's address."""
        self.s.sh("ip link show dummy0 >/dev/null 2>&1 || { ip link add dummy0 type dummy && ip link set dummy0 up && ip addr add 198.51.100.8/24 dev dummy0; }")
        if default_route:
            self.s.sh("ip route add default via 198.51.100.1")

    def resolve(self, ip="127.0.0.1", reachable=True):
        """DOMAIN resolves (getent and curl read /etc/hosts); `reachable`: https://DOMAIN/helm/health answers."""
        self.network()
        self.s.sh(f"echo '{ip} {DOMAIN}' >> /etc/hosts")
        if reachable:  # 127.0.0.1:443 is the fixture server, which answers for any Host it has files for
            self.s.write(f"/srv/fixtures/{DOMAIN}/helm/health", '{"ok": true}')

    def dokploy(self, api=True, resolver=True):
        self.s.sh("mkdir -p /etc/dokploy/traefik/dynamic")
        if resolver:
            self.s.write("/etc/dokploy/traefik/traefik.yml", "certificatesResolvers:\n  letsencrypt:\n    acme:\n      httpChallenge:\n        entryPoint: web\n")
        if api:
            self.s.write("/root/dokploy.py", DOKPLOY_API)
            self.s.sh("systemd-run --unit=dokploy-api python3 /root/dokploy.py")
            self.s.wait_for("curl -s -o /dev/null http://127.0.0.1:3000/", "Dokploy API")

    def keys_sent(self):
        return self.s.sh("cat /tmp/dokploy.log 2>/dev/null", check=False)[1].split()

    def env(self):
        return self.s.read("/etc/helm-agent/env")

    def listens_on(self):
        return self.s.sh("ss -Htln 'sport = :9311' | awk '{print $4}'")[1].split()


class DokployTest(ExposeCase):
    def test_route_key_and_bind(self):
        self.s.docker_shim(gwbridge="172.18.0.1")
        self.dokploy()
        self.resolve()
        rc, out = self.s.install(*YES, "--domain", DOMAIN, env={"HELM_DOKPLOY_KEY": "good-key"})
        self.assertIn("docker: yes", out)
        self.assertIn("dokploy: yes (Traefik route, upstream 172.18.0.1)", out)
        route = self.s.read(ROUTE)
        self.assertIn(f"rule: Host(`{DOMAIN}`) && PathPrefix(`/helm`)", route)
        self.assertIn("entryPoints: [websecure]", route)
        self.assertIn("middlewares: [helm-agent-strip]", route)
        self.assertRegex(route, r"stripPrefix:\s+prefixes: \[/helm\]")
        self.assertIn("certResolver: letsencrypt", route)
        self.assertIn("- url: http://172.18.0.1:9311", route, "Traefik's containers reach the host through docker_gwbridge")
        self.assertNotIn("no letsencrypt resolver", out)
        self.assertIn(f"route={ROUTE}", self.s.read("/etc/helm-agent/install.state"))
        env = self.env()
        self.assertRegex(env, r"(?m)^HELM_BIND=0\.0\.0\.0$")
        self.assertRegex(env, r"(?m)^HELM_DOKPLOY_KEY=good-key$")
        self.assertIn("/api/project.all good-key", self.s.sh("cat /tmp/dokploy.log")[1], "the key was checked against Dokploy")
        self.assertNotIn("Dokploy did not accept", out)
        self.assertNotIn("good-key", out, "the key is never printed")
        self.assertNotIn("good-key", self.s.sh("cat /proc/*/cmdline 2>/dev/null | tr '\\0' ' '")[1])
        self.assertEqual(self.listens_on(), ["0.0.0.0:9311"], "Traefik runs in a container: the agent listens beyond loopback")
        self.assertIn("table inet helm-guard", self.s.tables(), "and the guard closes 9311 to everything but local and Docker")
        self.assertIn(f"App address : https://{DOMAIN}/helm", out)
        self.assertNotIn("not reachable yet", out)

    def test_without_docker_or_resolver_or_key(self):
        self.dokploy(api=False, resolver=False)
        rc, out = self.s.install(*YES, "--domain", DOMAIN)
        self.assertIn("docker: no", out)
        self.assertIn("upstream 172.17.0.1", out)
        self.assertIn("- url: http://172.17.0.1:9311", self.s.read(ROUTE))
        self.assertIn(f"warn: no letsencrypt resolver found in /etc/dokploy/traefik/traefik.yml: check certResolver in {ROUTE}", out)
        self.assertIn("warn: no HELM_DOKPLOY_KEY: Dokploy screens stay disabled", out)
        self.assertNotIn("HELM_DOKPLOY_KEY", self.env())
        self.assertIsNotNone(self.s.health())

    def test_refused_key_is_stored_with_a_warning(self):
        self.dokploy()
        rc, out = self.s.install(*YES, env={"HELM_DOKPLOY_KEY": "wrong-key"})
        self.assertIn("warn: Dokploy did not accept the API key at 127.0.0.1:3000 (stored anyway)", out)
        self.assertRegex(self.env(), r"(?m)^HELM_DOKPLOY_KEY=wrong-key$")
        self.assertIn("/api/project.all wrong-key", self.s.sh("cat /tmp/dokploy.log")[1])

    def test_dokploy_down_key_is_stored_with_a_warning(self):
        self.dokploy(api=False)
        rc, out = self.s.install(*YES, env={"HELM_DOKPLOY_KEY": "good-key"})
        self.assertIn("warn: Dokploy did not accept the API key", out)
        self.assertRegex(self.env(), r"(?m)^HELM_DOKPLOY_KEY=good-key$")

    def test_no_domain_no_route(self):
        self.dokploy()
        rc, out = self.s.install(*YES)
        self.assertFalse(self.s.exists(ROUTE))
        self.assertIn("re-run with --domain <name>", out)
        self.assertIn("App address : none yet (re-run with --domain)", out)

    def test_rerun_keeps_the_route(self):
        self.dokploy()
        self.resolve()
        self.s.install(*YES, "--domain", DOMAIN)
        self.s.sh(f"echo '# edited by the admin' >> {ROUTE}")
        rc, out = self.s.install(*YES, "--domain", DOMAIN)
        self.assertIn(f"kept: {ROUTE}", out)
        self.assertIn("# edited by the admin", self.s.read(ROUTE))
        self.assertEqual(self.s.read("/etc/helm-agent/install.state").count("route="), 1)

    # Regression: a re-run with a corrected --domain keeps the old route ("kept: ...") and prints the new address as the
    # app address, which Traefik does not route: the phone gets a 404 and nothing says why.
    def test_rerun_with_another_domain_moves_our_route(self):
        self.dokploy()
        self.resolve()
        self.s.install(*YES, "--domain", "old.example.com")
        rc, out = self.s.install(*YES, "--domain", DOMAIN)
        route = self.s.read(ROUTE)
        self.assertIn(f"Host(`{DOMAIN}`)", route)
        self.assertNotIn("old.example.com", route)
        self.assertIn(f"route: {ROUTE} moves from old.example.com to {DOMAIN}", out)
        self.assertEqual(self.s.read("/etc/helm-agent/install.state").count("route="), 1)

    def test_admins_own_route_for_another_domain_is_left_alone(self):
        self.dokploy()
        self.resolve()
        self.s.write(ROUTE, "http:\n  routers:\n    helm-agent:\n      rule: Host(`admin.example.com`) && PathPrefix(`/helm`)\n")
        rc, out = self.s.install(*YES, "--domain", DOMAIN)
        self.assertIn("admin.example.com", self.s.read(ROUTE))
        self.assertIn(f"warn: {ROUTE} routes admin.example.com, not {DOMAIN}: edit or delete it, then re-run", out)
        self.assertNotIn("route=", self.s.read("/etc/helm-agent/install.state"), "never marked: uninstall leaves it")

    # Regression: a re-run without HELM_DOKPLOY_KEY on a server whose env file has one warns that the Dokploy screens are disabled.
    def test_rerun_does_not_claim_a_stored_key_is_missing(self):
        self.dokploy()
        self.s.install(*YES, env={"HELM_DOKPLOY_KEY": "good-key"})
        rc, out = self.s.install(*YES)
        self.assertRegex(self.env(), r"(?m)^HELM_DOKPLOY_KEY=good-key$")
        self.assertNotIn("no HELM_DOKPLOY_KEY", out)
        self.assertIn("kept: HELM_DOKPLOY_KEY in /etc/helm-agent/env", out)

    def test_rerun_with_the_same_key_keeps_it(self):
        self.dokploy()
        self.s.install(*YES, env={"HELM_DOKPLOY_KEY": "good-key"})
        rc, out = self.s.install(*YES, env={"HELM_DOKPLOY_KEY": "good-key"})
        self.assertIn("kept: HELM_DOKPLOY_KEY in /etc/helm-agent/env", out)
        self.assertEqual(len(re.findall(r"(?m)^HELM_DOKPLOY_KEY=", self.env())), 1)

    # Regression: a new HELM_DOKPLOY_KEY (rotated key) was checked against Dokploy, then silently dropped.
    def test_rerun_with_a_rotated_key_replaces_it(self):
        self.dokploy()
        self.s.install(*YES, env={"HELM_DOKPLOY_KEY": "wrong-key"})
        rc, out = self.s.install(*YES, env={"HELM_DOKPLOY_KEY": "good-key"})
        env = self.env()
        self.assertRegex(env, r"(?m)^HELM_DOKPLOY_KEY=good-key$")
        self.assertNotIn("wrong-key", env)
        self.assertIn("HELM_DOKPLOY_KEY replaced in /etc/helm-agent/env", out)
        self.assertEqual(self.s.sh("stat -c %a /etc/helm-agent/env")[1].strip(), "600", "still root only")
        pid = self.s.sh("systemctl show -p MainPID --value helm-agent")[1].strip()
        self.assertIn("HELM_DOKPLOY_KEY=good-key", self.s.sh(f"tr '\\0' '\\n' < /proc/{pid}/environ")[1], "the agent restarted with it")

    def test_rotated_key_refused_by_dokploy_keeps_the_stored_one(self):
        self.dokploy()
        self.s.install(*YES, env={"HELM_DOKPLOY_KEY": "good-key"})
        rc, out = self.s.install(*YES, env={"HELM_DOKPLOY_KEY": "wrong-key"})
        self.assertRegex(self.env(), r"(?m)^HELM_DOKPLOY_KEY=good-key$")
        self.assertIn("warn: Dokploy did not accept the new HELM_DOKPLOY_KEY at 127.0.0.1:3000: the stored key is kept", out)


class DokployLaterTest(ExposeCase):
    image = "installed"

    # Regression: a re-run that adds settings to the env file (HELM_BIND, HELM_DOKPLOY_KEY) only `systemctl start`s the running
    # agent: it keeps listening on 127.0.0.1 without the key, so the new Traefik route answers 502 until a restart.
    def test_rerun_after_dokploy_applies_the_new_settings(self):
        self.s.sh("systemctl start helm-agent fail2ban")
        self.s.wait_for("curl -fsS -m 2 http://127.0.0.1:9311/health", "agent")
        self.dokploy()
        self.resolve()
        rc, out = self.s.install(*YES, "--domain", DOMAIN, env={"HELM_DOKPLOY_KEY": "good-key"})
        self.assertRegex(self.env(), r"(?m)^HELM_BIND=0\.0\.0\.0$")
        self.assertTrue(self.s.exists(ROUTE))
        pid = self.s.sh("systemctl show -p MainPID --value helm-agent")[1].strip()
        self.assertIn("HELM_DOKPLOY_KEY=good-key", self.s.sh(f"tr '\\0' '\\n' < /proc/{pid}/environ")[1])
        self.assertEqual(self.listens_on(), ["0.0.0.0:9311"])


class CoolifyTest(ExposeCase):
    def coolify(self, image="traefik:v3.1", running=True):
        self.s.sh("mkdir -p /data/coolify/proxy/dynamic")
        self.s.write("/data/coolify/proxy/docker-compose.yml", "services:\n  traefik:\n    command:\n      - '--certificatesresolvers.letsencrypt.acme.httpchallenge=true'\n")
        self.s.docker_shim(names=["coolify", "coolify-proxy"] if running else ["coolify"], images={"coolify-proxy": image})

    def test_traefik_route(self):
        self.coolify()
        self.resolve()
        rc, out = self.s.install(*YES, "--domain", DOMAIN)
        self.assertIn("coolify: yes (Traefik route)", out)
        route = self.s.read(COOLIFY_ROUTE)
        self.assertIn(f"rule: Host(`{DOMAIN}`) && PathPrefix(`/helm`)", route)
        self.assertIn("entryPoints: [https]", route)
        self.assertIn("- url: http://host.docker.internal:9311", route)
        self.assertNotIn("no letsencrypt resolver", out)
        self.assertRegex(self.env(), r"(?m)^HELM_BIND=0\.0\.0\.0$")
        self.assertNotIn("HELM_DOKPLOY_KEY", out, "the Dokploy key is a Dokploy thing")
        self.assertFalse(self.s.exists("/etc/caddy/helm-agent.caddy"))
        self.assertEqual(self.listens_on(), ["0.0.0.0:9311"])

    def test_coolify_with_caddy_proxy_is_not_traefik(self):
        self.coolify(image="lucaslorentz/caddy-docker-proxy:2.8-alpine")
        rc, out = self.s.install(*YES)
        self.assertNotIn("coolify: yes", out)
        self.assertNotIn("HELM_BIND", self.env())

    def test_coolify_proxy_stopped_is_not_traefik(self):
        self.coolify(running=False)
        rc, out = self.s.install(*YES)
        self.assertNotIn("coolify: yes", out)


class OtherProxyTest(ExposeCase):
    def test_manual_routing_is_printed(self):
        # nginx or HAProxy on 443: the installer cannot route for it, it says what to route.
        self.s.sh("systemd-run --unit=other-proxy python3 -m http.server --bind 0.0.0.0 443")
        self.s.wait_for("ss -Htln | grep -q ':443 '", "the other proxy")
        self.resolve()
        rc, out = self.s.install(*YES, "--domain", DOMAIN)
        self.assertIn("proxy: ports 80/443 in use (other)", out)
        self.assertIn(f"warn: ports 80/443 belong to another service. Route https://{DOMAIN}/helm to 127.0.0.1:9311,", out)
        self.assertIn("warn: strip the /helm prefix and send the client address in X-Real-Ip.", out)
        self.assertFalse(self.s.exists("/etc/caddy/helm-agent.caddy"))
        self.assertNotIn("helm-agent", self.s.read("/etc/caddy/Caddyfile"))
        self.assertEqual(self.s.active("caddy"), "inactive")
        self.assertEqual(self.listens_on(), ["127.0.0.1:9311"])


class CaddyTest(ExposeCase):
    IMPORT = "import /etc/caddy/helm-agent.caddy"

    def check_caddy(self):
        site = self.s.read("/etc/caddy/helm-agent.caddy")
        self.assertIn(f"{DOMAIN} {{", site)
        self.assertIn("handle_path /helm/* {", site)
        self.assertIn("reverse_proxy 127.0.0.1:9311 {", site)
        self.assertIn("header_up X-Real-Ip {remote_host}", site)
        self.assertIn("header_up X-Forwarded-Prefix /helm", site, "the agent serves the web app behind the stripped prefix")
        self.assertEqual(self.s.read("/etc/caddy/Caddyfile").splitlines().count(self.IMPORT), 1)
        self.s.sh("caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile")
        self.assertEqual(self.s.active("caddy"), "active")
        self.assertEqual(self.s.sh("systemctl is-enabled caddy", check=False)[1].strip(), "enabled", "https survives a reboot")
        # Caddy serves the site: its config has the domain, stripped /helm, the agent upstream.
        config = self.s.sh("curl -fsS http://localhost:2019/config/")[1]
        self.assertIn(DOMAIN, config)
        self.assertIn("127.0.0.1:9311", config)

    def test_caddy_already_serving_gets_the_site_added(self):
        self.s.sh("systemctl start caddy")
        self.resolve()
        rc, out = self.s.install(*YES, "--domain", DOMAIN)
        self.assertIn("proxy: ports 80/443 in use (caddy)", out)
        self.check_caddy()
        state = self.s.read("/etc/helm-agent/install.state")
        self.assertIn("caddy_conf=1", state)
        self.assertNotIn("pkg_caddy", state, "Caddy was there before: uninstall must not purge it")
        self.assertFalse([c for c in self.s.apt_calls() if "caddy" in c])
        self.assertIn("root * /usr/share/caddy", self.s.read("/etc/caddy/Caddyfile"), "the admin's own site stays")
        rc, out = self.s.install(*YES, "--domain", DOMAIN)
        self.check_caddy()  # a re-run adds no second import line

    def test_free_ports_get_caddy(self):
        self.resolve(reachable=False)
        rc, out = self.s.install(*YES, "--domain", DOMAIN)
        self.assertIn("proxy: none, Caddy will be used with --domain", out)
        self.check_caddy()
        self.assertIn(f"warn: https://{DOMAIN}/helm not reachable yet (certificate may still be issuing)", out)

    def test_caddy_package_is_installed_when_missing(self):
        self.s.pretend_missing("caddy")
        self.resolve()
        rc, out = self.s.install(*YES, "--domain", DOMAIN)
        self.assertIn("-o DPkg::Lock::Timeout=600 install -y caddy", self.s.apt_calls())
        self.assertIn("pkg_caddy=1", self.s.read("/etc/helm-agent/install.state"))
        self.check_caddy()

    def test_no_domain_leaves_caddy_alone(self):
        rc, out = self.s.install(*YES)
        self.assertIn("expose: agent listens on 127.0.0.1:9311 only", out)
        self.assertFalse(self.s.exists("/etc/caddy/helm-agent.caddy"))
        self.assertNotIn(self.IMPORT, self.s.read("/etc/caddy/Caddyfile"))
        self.assertEqual(self.s.active("caddy"), "inactive")

    # Regression: when the admin's Caddyfile already has a site for the domain, `caddy validate` fails and set -e kills the
    # installer silently, leaving the import line in the Caddyfile: Caddy keeps its old config until the next restart
    # or reboot, then refuses to start and every site on the server goes down. The agent is never started either.
    def test_a_conflicting_site_never_leaves_caddy_broken(self):
        self.s.sh(f"printf '{DOMAIN} {{\\n\\trespond hi\\n}}\\n' >> /etc/caddy/Caddyfile && systemctl start caddy")
        self.resolve()
        rc, out = self.s.install(*YES, "--domain", DOMAIN, check=False)
        valid = self.s.ok("caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile")
        self.s.sh("systemctl restart caddy", check=False)  # what the next reboot does
        self.assertTrue(valid, "Caddyfile left invalid: " + self.s.read("/etc/caddy/Caddyfile")[-200:])
        self.assertEqual(self.s.active("caddy"), "active")
        self.assertRegex(out, r"(?i)(warn|error): .*caddy")


class DnsTest(ExposeCase):
    def test_not_resolving(self):
        rc, out = self.s.install("--dry-run", "--domain", DOMAIN)
        self.assertIn(f"warn: {DOMAIN} does not resolve yet: point its A record to this server", out)

    def test_resolving_elsewhere(self):
        self.resolve("203.0.113.50", reachable=False)
        rc, out = self.s.install("--dry-run", "--domain", DOMAIN)
        self.assertIn(f"warn: {DOMAIN} resolves to 203.0.113.50, this server is unknown (fine behind Cloudflare)", out)

    def test_resolving_elsewhere_with_a_known_address(self):
        self.network(default_route=True)
        self.resolve("203.0.113.50", reachable=False)
        rc, out = self.s.install("--dry-run", "--domain", DOMAIN)
        self.assertIn("resolves to 203.0.113.50, this server is 198.51.100.8", out)

    def test_resolving_here(self):
        self.network(default_route=True)
        self.resolve("198.51.100.8", reachable=False)
        rc, out = self.s.install("--dry-run", "--domain", DOMAIN)
        self.assertNotIn(f"warn: {DOMAIN}", out)


if __name__ == "__main__":
    unittest.main()
