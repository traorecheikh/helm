# Helm agent installer

Debian and Ubuntu (apt, systemd) on x86_64 or arm64 (aarch64) only. Other systems are refused.
The agent is one static binary (no Python, no runtime) that also serves the web app at `/helm/`.

    curl -fsSL <url>/install.sh | sudo sh -s -- --domain helm.example.com

Without `--domain` the agent listens on 127.0.0.1 only. The app needs https,
so a domain is required to use it from a phone.

## Flags

    --dry-run       print every step, change nothing
    --uninstall     remove the agent (see below)
    --domain NAME   public name for https://NAME/helm (A record must point here)
    --no-fail2ban   do not install or configure fail2ban
    --no-crowdsec   do not offer CrowdSec
    --no-trivy      do not install Trivy (the vulnerability audit stays off)
    --auto-update   daily timer installs a newer agent release (SHA-256 checked), restarts it;
                    if it does not answer /health it is rolled back and not retried
    --no-update     no auto-update, removes an existing timer (no flag: asked if interactive, else off)
    --update-url URL releases of another repo (default https://github.com/traorecheikh/helm)
    --yes           answer yes to confirmations (never opts in to CrowdSec)

`HELM_DOKPLOY_KEY=<key>` (env, never printed) sets the Dokploy API key:
`sudo HELM_DOKPLOY_KEY=... sh -s -- ...`. On a Dokploy server it is asked
silently if missing and the terminal is interactive. A re-run with another
key replaces the stored one only if Dokploy accepts it.

Re-runs are safe: without a terminal they need `--yes` and stop before
changing anything; an agent newer than the installer is kept (no downgrade);
the Traefik route the installer wrote follows a new `--domain` (one the admin
wrote is left alone, with a warning); Caddy is validated with the new site
before it is added, so a domain Caddy already serves leaves Caddy untouched;
new settings in the env file restart the agent; Trivy and CrowdSec package
failures only warn.

## Agent settings

All optional, in `/etc/helm-agent/env` (mode 0600), then
`systemctl restart helm-agent`. Unset means off.

| Variable | Default | Effect |
| --- | --- | --- |
| `HELM_BIND` | `127.0.0.1` | Listen address. The installer writes `0.0.0.0` when it adds a Traefik route. |
| `HELM_DOKPLOY_KEY` | unset | Dokploy API key. Unset: Dokploy calls answer 503 "Dokploy is not configured". |
| `HELM_COOLIFY_TOKEN` | unset | Coolify API token (abilities `read` and `deploy`; logs also need `read:sensitive`, which shows secrets to every paired phone). |
| `HELM_COOLIFY_BASE` | `http://127.0.0.1:8000/api/v1/` | Coolify API address. |
| `HELM_SSH_ALLOW_COUNTRIES` | unset | Comma list (`SN`, `SN,FR`). Port 22 then only accepts these countries, `ignoreip`, paired phones and private ranges. These countries can never be geo-blocked or banned. |
| `HELM_NO_EXTERNAL_LOOKUPS` | unset | `1`: no ipinfo.io lookups, no ipdeny.com country lists (so no country lock or geo-blocking). |
| `HELM_STALWART_ENV` | unset | Stalwart compose `.env` holding `*_STALWART_ADMIN_KEY`. Unset: mail features stay empty. |
| `HELM_PUBLIC_IP` | unset | Public IP when `ip route` cannot tell (DNS and mail checks). |
| `HELM_SERVER_IPS` | unset | Extra addresses of this server, never counted as visitors. |
| `HELM_OWN_HOSTS` | unset | Your own hostnames, never counted as probes. |
| `HELM_NO_AUTOFIX` | unset | `1`: kill switch, no automatic redeploy for any service, whatever the app says. |
| `HELM_OUTBOX_URL` | unset | Webhook address (ntfy topic, Slack, Telegram bridge…). Events are POSTed straight out, never through Traefik, so a dead proxy cannot swallow the alert. Unset: off. |
| `HELM_OUTBOX_KINDS` | see below | Comma list of event kinds sent there. Unset: `service_down,service_up,server_unreachable,docker_restarted,disk_high,oom,panic_on,updates_failed,vuln_critical`. |

`TRIVY_VERSION=<x.y.z>` (installer env) pins the Trivy package version.

By default the agent asks ipinfo.io for the country of unknown IPs and
downloads country lists from ipdeny.com once a day.

## How https is exposed

1. Dokploy found (`/etc/dokploy/traefik/dynamic`): writes
   `helm-agent.yml` there (strip `/helm`, forward to the agent).
2. Coolify with Traefik found: same, in `/data/coolify/proxy/dynamic`.
3. Ports 80/443 free: installs the distro `caddy` package, writes
   `/etc/caddy/helm-agent.caddy` and one `import` line in the Caddyfile.
   Certificates come from Let's Encrypt automatically.
4. Another service owns 80/443: prints what to route by hand.

## What it changes

- Packages: nftables, curl, ca-certificates, iproute2, procps, fail2ban, python3-systemd (when sshd logs only to the
  journal), update-notifier-common (Ubuntu). apt waits up to 10 minutes for
  the dpkg lock (cloud-init or unattended-upgrades on a fresh VM) and refreshes
  its lists once before the first install.
  Caddy and CrowdSec only when needed or accepted. unattended-upgrades,
  needrestart; Trivy and gnupg unless `--no-trivy`.
- `/etc/apt/apt.conf.d/52helm-unattended`: daily install of security
  updates only (Debian-Security, Ubuntu -security and ESM pockets; docker.io,
  containerd and runc excluded), never reboots.
  `/etc/needrestart/conf.d/50-helm.conf`: services restart after updates
  (needrestart never restarts Docker). Reboots stay with the app.
- Trivy: apt repo `get.trivy.dev` only if its key is
  `825AD9036F7C850E6A6FED4935B8ACA44FD9CA9F`; the package is held, upgrade it
  by hand. Scans run daily at the quiet hour, results in
  `/var/lib/helm-agent/audit.json`, cache in `/var/lib/helm-agent/trivy`.
- `/usr/local/bin/helm-agent`, `/etc/systemd/system/helm-agent.service`.
- `/etc/helm-agent/` (env with fresh secrets, mode 0600; guard.nft;
  install.state) and `/var/lib/helm-agent/` (state, auto-reboot off).
- `/etc/fail2ban/jail.local` only if absent: sshd and recidive jails
  (recidive bans are permanent, `bantime = -1`), nftables ban action,
  ignoreip with the SSH clients connected now (IPv4 and IPv6). The sshd jail
  closes the port(s) `sshd -T` reports, and reads the journal when there is no
  `/var/log/auth.log` (Debian 12 has no rsyslog). The configuration is tested
  with `fail2ban-client -t` and the installer says when fail2ban is not
  running instead of carrying on silently. Permanent bans from the app
  are refused when recidive is not `bantime = -1`.
- nftables table `helm-guard`: port 9311 is reachable from localhost and
  Docker networks only. Kept even with `HELM_BIND=0.0.0.0`: on Coolify or
  before Dokploy's Traefik is up, it is the only rule closing the port.
- `/etc/perimeter/` only for missing files: `cloudflare.txt` (from
  cloudflare.com/ips-v4 and ips-v6), `web-limit.nft` (slow mode: 2 new
  connections/s, burst 30, per IPv4 on 80/443) and `origin-lock.nft` (443
  tcp/udp from Cloudflare only). Both exempt Cloudflare, private ranges and
  the `ignoreip` addresses present at install time, and start off; the app
  turns them on, the agent restores them at start.
- Existing files are never overwritten without confirmation. The env file
  only gets missing keys.

The SSH country lock is off unless `HELM_SSH_ALLOW_COUNTRIES` is set. Before
setting it, put every IP you use in `ignoreip` in `/etc/fail2ban/jail.local`.
Removing the variable removes the lock at the next restart.

## Release tarball

The script downloads `helm-agent-<version>-<arch>-linux-musl.tar.gz` for this
machine (`x86_64` or `aarch64`), checks it against `HELM_SHA256_X86_64` or
`HELM_SHA256_AARCH64` pinned at the top of `install.sh`, and extracts
`helm-agent` (the static binary) and `helm-agent.service`. The binary must
answer `helm-agent --version` and `helm-agent --check` before it replaces
anything. `HELM_URL` with `HELM_SHA256` installs another tarball.

    sh agent-rs/build-release.sh                 # agent-rs/dist/helm-agent-<v>-x86_64-linux-musl.tar.gz
    ARCH=aarch64 sh agent-rs/build-release.sh    # same for arm64 (emulated: slow on an x86 host)

`helm-release.sh` builds both, pins both hashes in `install.sh` and uploads
them.

Upgrading from the 2.x (Python) agent: run `install.sh` once by hand. The 2.x
auto-update script cannot install the binary release and stops without
changing anything. The Rust agent keeps the same database, env file, pair
code and paired phones.

## Uninstall

    sudo sh install.sh --uninstall

Stops the service, backs up `/var/lib/helm-agent` and `/etc/helm-agent` to
`/var/backups/helm-agent-<timestamp>` (root only, contains secrets), removes
every `inet helm-*` nftables table (bans, region block, SSH lock,
lockdown, guard), a quiet reboot or lockdown expiry the app had scheduled,
the route or Caddy file it added,
`jail.local` and `/etc/perimeter` if this installer created them, and the agent files. Caddy and
CrowdSec are purged only if this installer added them and you confirm.
Other packages stay.

## Tests

    python install/tests/run.py              # every test, dash like a real `curl | sh`
    python install/tests/run.py --coverage   # same under `bash -x`, then statement coverage of install.sh
    sh install/test.sh                       # shellcheck, then the above

Each test boots its own Debian 12 container with systemd and no network
(`install/tests/Dockerfile`): real fail2ban, nftables, sshd configuration and
Caddy; github.com, www.cloudflare.com and get.trivy.dev are served locally
over https by a test CA; apt-get is a logging shim. Needs Docker and Python 3.
