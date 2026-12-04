#!/bin/sh
# Helm agent installer for Debian and Ubuntu. See install/README.md.
set -eu

: "${HELM_VERSION:=3.0.2}"
# One static agent binary per architecture; helm-release.sh pins both hashes.
: "${HELM_SHA256_X86_64:=a64470dc42e68281b49f7794cc9ac2ec3efc40a61a53fc3aca34b7d8d516db75}"
: "${HELM_SHA256_AARCH64:=5c89e5a7185e3fea842c4cf8b5a3810cee952666ba822afbe692fc6c39781fcc}"
# Set both to install another release (the default is the one for this machine's architecture).
: "${HELM_URL:=}"
: "${HELM_SHA256:=}"
: "${APK_URL:=https://github.com/traorecheikh/helm/releases/latest/download/helm.apk}"
: "${TRIVY_VERSION:=}"
# Trivy repo key rotated after the March 2026 incident, see github.com/aquasecurity/trivy/discussions/10549.
TRIVY_KEY=825AD9036F7C850E6A6FED4935B8ACA44FD9CA9F

CONF=/etc/helm-agent
DATA=/var/lib/helm-agent
BIN=/usr/local/bin/helm-agent
UNIT=/etc/systemd/system/helm-agent.service
UPD_BIN=/usr/local/sbin/helm-agent-update
UPD_SVC=/etc/systemd/system/helm-agent-update.service
UPD_TIMER=/etc/systemd/system/helm-agent-update.timer
MARK=$CONF/install.state
JAIL=/etc/fail2ban/jail.local
PORT=9311

DRY=0
YES=0
UNINSTALL=0
DOMAIN=
F2B=1
CS=ask
TRIVY=1
UPD=ask
UPDATE_URL=
CHANGED=0
TMP=
PROXY=none
ROUTE_DIR=
ENTRY=
STATIC=
UPSTREAM=
DOCKER=0
APT_FRESH=0
ECHO_OFF=0
export DEBIAN_FRONTEND=noninteractive

say() { printf '%s\n' "$*"; }
warn() { printf 'warn: %s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }
act() { if [ "$DRY" = 1 ]; then say "would: $*"; else "$@"; fi; }
need() { if [ "$DRY" = 1 ]; then warn "$1 (a real run stops here)"; else die "$1"; fi; }
listening() { have ss && ss -Htln | awk '{print $4}' | grep -Eq "[:.]$1\$"; }
running() { [ "$DOCKER" = 1 ] && docker ps --format '{{.Names}}' | grep -qx "$1"; }

ask() {
  if [ "$YES" = 1 ]; then return 0; fi
  if [ "$DRY" = 1 ]; then say "would ask: $1"; return 0; fi
  ( : </dev/tty ) 2>/dev/null || die "confirmation needed: $1 (re-run with --yes)"
  printf '%s [y/N] ' "$1" >/dev/tty
  read -r reply </dev/tty
  case $reply in y | Y | yes) return 0 ;; *) return 1 ;; esac
}

put() {
  if [ "$DRY" = 1 ]; then cat >/dev/null; say "would write $2"; return 0; fi
  tmp=$(mktemp "$2.XXXXXX")
  cat >"$tmp"
  chmod "$1" "$tmp"
  mv "$tmp" "$2"
}

line_in() {
  if grep -qsx "$2" "$1"; then return 0; fi
  if [ "$DRY" = 1 ]; then say "would add to $1: $2"; else printf '%s\n' "$2" >>"$1"; fi
}

mark() { line_in "$MARK" "$1"; }

# On a fresh VM cloud-init or unattended-upgrades hold the dpkg lock for minutes: wait for it instead of failing.
apt_get() { act apt-get -o DPkg::Lock::Timeout=600 "$@"; }

apt_install() {
  if [ "$APT_FRESH" = 0 ]; then
    apt_get update -qq || warn "apt-get update failed, trying with the package lists already here"
    APT_FRESH=1
  fi
  apt_get install -y "$@"
}

installed() { [ "$(dpkg-query -W -f='${db:Status-Abbrev}' "$1" 2>/dev/null | cut -c1-2)" = ii ]; }

# What a Dokploy API key is made of: anything else (a newline, a quote) would end up in the env file as a setting.
valid_key() {
  case $1 in '' | *[!A-Za-z0-9._~+/=-]*) return 1 ;; esac
}

addkey() {
  if grep -qs "^$1=" "$CONF/env"; then
    grep -qsxF "$1=$2" "$CONF/env" || [ "$1" = HELM_HOOK_SECRET ] || warn "$1 already set in $CONF/env: kept (edit it there, then restart helm-agent)"
    return 0
  fi
  if [ "$DRY" = 1 ]; then say "would add $1 to $CONF/env"; return 0; fi
  if [ -s "$CONF/env" ] && [ -n "$(tail -c1 "$CONF/env")" ]; then echo >>"$CONF/env"; fi
  printf '%s=%s\n' "$1" "$2" >>"$CONF/env"
  # A running agent only reads its env file when it starts.
  CHANGED=1
}

install_file() {
  if [ -f "$3" ] && cmp -s "$2" "$3"; then say "unchanged: $3"; return 0; fi
  if [ -f "$3" ]; then
    ask "Replace $3 (old copy kept as $3.bak)?" || return 0
    cp -p "$3" "$3.bak"
  fi
  install -m "$1" "$2" "$3"
  CHANGED=1
}

preflight() {
  [ "$(id -u)" = 0 ] || need "run as root (use sudo)"
  osr=${OS_RELEASE:-/etc/os-release}
  ID=$(sed -n 's/^ID=//p' "$osr" 2>/dev/null | tr -d '"')
  PRETTY_NAME=$(sed -n 's/^PRETTY_NAME=//p' "$osr" 2>/dev/null | tr -d '"')
  case $ID in
    debian | ubuntu) say "os: $PRETTY_NAME" ;;
    *) die "unsupported OS: ${PRETTY_NAME:-unknown}. This installer supports Debian and Ubuntu (apt) only." ;;
  esac
  [ -d /run/systemd/system ] || need "systemd is not running"
}

release() {
  m=$(uname -m)
  case $m in
    x86_64 | amd64) arch=x86_64 sha=$HELM_SHA256_X86_64 ;;
    aarch64 | arm64) arch=aarch64 sha=$HELM_SHA256_AARCH64 ;;
    *) die "unsupported architecture: $m. The Helm agent is built for x86_64 and aarch64." ;;
  esac
  [ -n "$HELM_SHA256" ] || HELM_SHA256=$sha
  [ -n "$HELM_URL" ] || HELM_URL=https://github.com/traorecheikh/helm/releases/download/v$HELM_VERSION/helm-agent-$HELM_VERSION-$arch-linux-musl.tar.gz
}

install_packages() {
  set --
  for p in nftables curl ca-certificates iproute2 procps; do
    installed "$p" || set -- "$@" "$p"
  done
  if [ "$F2B" = 1 ] && ! installed fail2ban; then set -- "$@" fail2ban; fi
  # Without rsyslog (Debian 12) sshd logs only to the journal, which fail2ban reads through python3-systemd.
  if [ "$F2B" = 1 ] && [ ! -e /var/log/auth.log ] && ! installed python3-systemd; then set -- "$@" python3-systemd; fi
  if [ $# -eq 0 ]; then
    say "packages: all present"
  else
    apt_install "$@"
  fi
  # Ubuntu only: Debian has no apt-check, the agent counts pending updates with apt itself.
  if [ "$ID" = ubuntu ] && [ ! -x /usr/lib/update-notifier/apt-check ]; then
    apt_install update-notifier-common || warn "no apt-check: the app counts pending updates with apt instead"
  fi
}

detect() {
  if have docker && docker info >/dev/null 2>&1; then DOCKER=1; fi
  say "docker: $([ "$DOCKER" = 1 ] && echo yes || echo 'no (container screens stay empty)')"
  if [ -d /etc/dokploy/traefik/dynamic ]; then
    PROXY=traefik ROUTE_DIR=/etc/dokploy/traefik/dynamic ENTRY=websecure STATIC=/etc/dokploy/traefik/traefik.yml
    UPSTREAM=$(docker network inspect docker_gwbridge -f '{{(index .IPAM.Config 0).Gateway}}' 2>/dev/null || true)
    [ -n "$UPSTREAM" ] || UPSTREAM=172.17.0.1
    say "dokploy: yes (Traefik route, upstream $UPSTREAM)"
  elif [ -d /data/coolify/proxy/dynamic ] && running coolify-proxy \
    && docker inspect coolify-proxy -f '{{.Config.Image}}' | grep -q traefik; then
    PROXY=traefik ROUTE_DIR=/data/coolify/proxy/dynamic ENTRY=https STATIC=/data/coolify/proxy/docker-compose.yml UPSTREAM=host.docker.internal
    say "coolify: yes (Traefik route)"
  elif listening 80 || listening 443; then
    if systemctl is-active --quiet caddy 2>/dev/null; then PROXY=caddy; else PROXY=other; fi
    say "proxy: ports 80/443 in use ($PROXY)"
  else
    PROXY=caddy
    say "proxy: none, Caddy will be used with --domain"
  fi
}

write_env() {
  if [ -f "$CONF/env" ]; then say "kept: $CONF/env"; else act install -m 600 /dev/null "$CONF/env"; fi
  addkey HELM_HOOK_SECRET "$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')"
  # Traefik runs in a container: the agent must listen beyond loopback (guard.nft limits who reaches it).
  if [ "$PROXY" = traefik ]; then addkey HELM_BIND 0.0.0.0; fi
  if [ "$PROXY" = traefik ] && [ "$ROUTE_DIR" = /etc/dokploy/traefik/dynamic ]; then
    if [ -z "${HELM_DOKPLOY_KEY:-}" ] && ! grep -qs '^HELM_DOKPLOY_KEY=' "$CONF/env" && [ "$YES" = 0 ] && [ "$DRY" = 0 ] && ( : </dev/tty ) 2>/dev/null; then
      printf 'Dokploy API key (Enter to skip, input hidden): ' >/dev/tty
      ECHO_OFF=1
      stty -echo </dev/tty
      read -r HELM_DOKPLOY_KEY </dev/tty || HELM_DOKPLOY_KEY=
      stty echo </dev/tty
      ECHO_OFF=0
      echo >/dev/tty
      if [ -n "$HELM_DOKPLOY_KEY" ] && ! valid_key "$HELM_DOKPLOY_KEY"; then
        warn "that is not a Dokploy API key (spaces, quotes...): not stored"
        HELM_DOKPLOY_KEY=
      fi
    fi
    if [ -n "${HELM_DOKPLOY_KEY:-}" ]; then
      accepted=1
      if [ "$DRY" = 0 ] && ! printf 'header = "x-api-key: %s"\n' "$HELM_DOKPLOY_KEY" | curl -fsS -m 10 -o /dev/null -K - http://127.0.0.1:3000/api/project.all 2>/dev/null; then
        accepted=0
      fi
      if ! grep -qs '^HELM_DOKPLOY_KEY=' "$CONF/env"; then
        [ "$accepted" = 1 ] || warn "Dokploy did not accept the API key at 127.0.0.1:3000 (stored anyway)"
        addkey HELM_DOKPLOY_KEY "$HELM_DOKPLOY_KEY"
      elif grep -qsxF "HELM_DOKPLOY_KEY=$HELM_DOKPLOY_KEY" "$CONF/env"; then
        say "kept: HELM_DOKPLOY_KEY in $CONF/env"
      elif [ "$accepted" = 1 ]; then
        # A rotated key: valid_key allows no '#', '&' or '\', so it is a plain sed replacement.
        act sed -i "s#^HELM_DOKPLOY_KEY=.*#HELM_DOKPLOY_KEY=$HELM_DOKPLOY_KEY#" "$CONF/env"
        CHANGED=1
        say "HELM_DOKPLOY_KEY replaced in $CONF/env"
      else
        warn "Dokploy did not accept the new HELM_DOKPLOY_KEY at 127.0.0.1:3000: the stored key is kept"
      fi
    elif grep -qs '^HELM_DOKPLOY_KEY=' "$CONF/env"; then
      say "kept: HELM_DOKPLOY_KEY in $CONF/env"
    else
      warn "no HELM_DOKPLOY_KEY: Dokploy screens stay disabled. Add it to $CONF/env, then restart helm-agent."
    fi
  fi
}

ssh_ports() {
  ports=$(sshd -T 2>/dev/null | awk '$1 == "port" {print $2}' | sort -un | tr '\n' ' ')
  ports=${ports% }
  printf '%s' "${ports:-22}"
}

setup_fail2ban() {
  if [ "$F2B" = 0 ]; then warn "fail2ban skipped: the app's bans and Shield screens will fail"; return 0; fi
  ports=$(ssh_ports)
  filter=$(for p in $ports; do printf 'sport = :%s or ' "$p"; done | sed 's/ or $//')
  # The addresses connected over SSH right now (IPv4 and IPv6) are the admins: never ban them.
  admins=$(ss -Htn state established "( $filter )" 2>/dev/null | awk '{print $4}' \
    | sed -n -E -e 's/^\[?(::ffff:)?([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)\]?:[0-9]+$/\2/p;t' -e 's/^\[([0-9a-fA-F:]+)\]:[0-9]+$/\1/p' \
    | sort -u | tr '\n' ' ' || true)
  if [ -f "$JAIL" ]; then
    say "kept: $JAIL"
    grep -q '^ignoreip *=' "$JAIL" || warn "$JAIL has no ignoreip line: the app cannot allow-list IPs"
  else
    sshd_conf=
    # sshd on another port: the jail must close that port, not 22.
    [ "$ports" = 22 ] || sshd_conf="port = $(printf '%s' "$ports" | tr ' ' ',' | sed 's/,$//')"
    # No /var/log/auth.log (Debian 12 has no rsyslog): read sshd from the journal, or fail2ban does not start at all.
    [ -e /var/log/auth.log ] || sshd_conf="${sshd_conf:+$sshd_conf
}backend = systemd"
    mark jail_local=created
    put 644 "$JAIL" <<EOF
[DEFAULT]
ignoreip = 127.0.0.1/8 ::1 $admins
banaction = nftables
banaction_allports = nftables[type=allports]

[sshd]
enabled = true
$sshd_conf

[recidive]
enabled = true
bantime = -1
EOF
    [ -z "$admins" ] || say "ssh peers added to ignoreip: $admins"
  fi
  act systemctl enable fail2ban
  if [ "$DRY" = 1 ]; then say "would test the fail2ban configuration and restart it"; return 0; fi
  # systemctl restart says nothing when fail2ban dies on its configuration a second later: test it, then ask it.
  if ! why=$(fail2ban-client -t 2>&1); then
    why=$(printf '%s\n' "$why" | grep -m 1 'ERROR' | sed 's/.*ERROR *//')
    warn "fail2ban not running: invalid configuration (${why:-see fail2ban-client -t}). Fix it, then: systemctl restart fail2ban"
    return 0
  fi
  systemctl restart fail2ban
  for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
    if fail2ban-client ping >/dev/null 2>&1; then say "fail2ban: running, jails: $(fail2ban-client status 2>/dev/null | sed -n 's/.*Jail list:[[:space:]]*//p')"; return 0; fi
    sleep 0.5
  done
  warn "fail2ban not running: see journalctl -u fail2ban -n 20"
}

# The agent's slow mode and origin lock load these files; both start off.
setup_perimeter() {
  p=/etc/perimeter
  if [ -f "$p/web-limit.nft" ] && [ -f "$p/origin-lock.nft" ]; then say "kept: $p/web-limit.nft $p/origin-lock.nft"; return 0; fi
  if [ "$DRY" = 1 ]; then say "would write $p/cloudflare.txt, web-limit.nft (slow mode, off) and origin-lock.nft (off)"; return 0; fi
  TMP=${TMP:-$(mktemp -d)}
  if [ ! -f "$p/cloudflare.txt" ]; then
    if ! { curl -fsS --proto '=https' --tlsv1.2 -m 30 https://www.cloudflare.com/ips-v4 && echo \
      && curl -fsS --proto '=https' --tlsv1.2 -m 30 https://www.cloudflare.com/ips-v6 && echo; } >"$TMP/cf.raw" 2>/dev/null; then
      warn "perimeter: Cloudflare ranges download failed, slow mode and origin lock stay unavailable"; return 0
    fi
    grep -v '^$' "$TMP/cf.raw" >"$TMP/cf" || true
    if grep -Evq '^[0-9a-fA-F.:]+/[0-9]+$' "$TMP/cf" || ! grep -qv : "$TMP/cf" || ! grep -q : "$TMP/cf"; then
      warn "perimeter: unexpected Cloudflare ranges, nothing written"; return 0
    fi
  else
    cp "$p/cloudflare.txt" "$TMP/cf"
  fi
  owner=$(sed -n 's/^ignoreip *=//p' "$JAIL" 2>/dev/null | head -n 1 | tr ',' ' ' | tr -s ' ' '\n' | grep -E '^[0-9a-fA-F.:]+(/[0-9]+)?$' || true)
  { grep -E '^[0-9a-fA-F.:]+/[0-9]+$' "$TMP/cf"; printf '%s\n' 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 100.64.0.0/10 ::1 "$owner"; } | grep -v '^$' >"$TMP/allow"
  allow4=$(grep -v : "$TMP/allow" | paste -sd, - | sed 's/,/, /g')
  allow6=$(grep : "$TMP/allow" | paste -sd, - | sed 's/,/, /g')
  cat >"$TMP/web-limit.nft" <<EOF
table inet web-limit
delete table inet web-limit
table inet web-limit {
  set allow4 { type ipv4_addr; flags interval; auto-merge; elements = { $allow4 } }
  set flood4 { type ipv4_addr; size 65536; flags dynamic,timeout; timeout 1m; }
  chain low_trust {
    tcp dport { 80, 443 } ct state new ip saddr != @allow4 update @flood4 { ip saddr limit rate over 2/second burst 30 packets } drop
  }
  chain input { type filter hook input priority filter - 2; policy accept; iif lo accept; jump low_trust; }
  chain forward { type filter hook forward priority filter - 2; policy accept; ct status dnat jump low_trust; }
}
EOF
  # 443 only, tcp and QUIC: port 80 stays open for Let's Encrypt http-01 renewals.
  cat >"$TMP/origin-lock.nft" <<EOF
table inet origin-lock
delete table inet origin-lock
table inet origin-lock {
  set allow4 { type ipv4_addr; flags interval; auto-merge; elements = { $allow4 } }
  set allow6 { type ipv6_addr; flags interval; auto-merge; elements = { $allow6 } }
  chain gate {
    meta l4proto { tcp, udp } th dport 443 ct state new ip saddr != @allow4 drop
    meta l4proto { tcp, udp } th dport 443 ct state new ip6 saddr != @allow6 drop
  }
  chain input { type filter hook input priority filter - 3; policy accept; iif lo accept; jump gate; }
  chain forward { type filter hook forward priority filter - 3; policy accept; ct status dnat jump gate; }
}
EOF
  for f in web-limit origin-lock; do nft -c -f "$TMP/$f.nft" || die "$f.nft rejected by nft"; done
  [ -d "$p" ] || mark perimeter=created
  install -d -m 755 "$p"
  [ -f "$p/cloudflare.txt" ] || put 644 "$p/cloudflare.txt" <"$TMP/cf"
  if [ -f "$p/web-limit.nft" ]; then say "kept: $p/web-limit.nft"; else
    put 644 "$p/web-limit.nft" <"$TMP/web-limit.nft"
    : >"$p/web-limit.off"
  fi
  if [ -f "$p/origin-lock.nft" ]; then say "kept: $p/origin-lock.nft"; else put 644 "$p/origin-lock.nft" <"$TMP/origin-lock.nft"; fi
  say "perimeter: slow mode and origin lock are off, the owner turns them on from the app"
}

setup_patching() {
  set --
  for p in unattended-upgrades needrestart; do installed "$p" || set -- "$@" "$p"; done
  [ $# -eq 0 ] || apt_install "$@"
  case $ID in
    debian) origins='"origin=Debian,codename=${distro_codename}-security,label=Debian-Security";' ;;
    *) origins='"origin=Ubuntu,archive=${distro_codename}-security"; "origin=UbuntuESMApps,archive=${distro_codename}-apps-security"; "origin=UbuntuESM,archive=${distro_codename}-infra-security";' ;;
  esac
  mark patching=1
  # #clear drops the distro's own origin list (Debian's includes stable point releases): security pockets only.
  put 644 /etc/apt/apt.conf.d/52helm-unattended <<EOF
#clear Unattended-Upgrade::Allowed-Origins;
#clear Unattended-Upgrade::Origins-Pattern;
Unattended-Upgrade::Origins-Pattern { $origins };
Unattended-Upgrade::Package-Blacklist { "^docker.io\$"; "^containerd\$"; "^runc\$"; };
Unattended-Upgrade::Automatic-Reboot "false";
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
EOF
  act install -d -m 755 /etc/needrestart/conf.d
  printf "\$nrconf{restart} = 'a';\n" | put 644 /etc/needrestart/conf.d/50-helm.conf
  [ "$DRY" = 1 ] || unattended-upgrade --dry-run >/dev/null 2>&1 || warn "unattended-upgrade --dry-run failed: check /etc/apt/apt.conf.d/52helm-unattended"
  say "patching: security updates install daily, services restart, the server never reboots on its own"
}

setup_trivy() {
  if [ "$TRIVY" = 0 ]; then say "trivy: skipped (--no-trivy), the app's vulnerability audit stays off"; return 0; fi
  if have trivy; then say "trivy: already installed, left as is"; return 0; fi
  installed gnupg || apt_install gnupg
  if [ "$DRY" = 1 ]; then say "would add the Trivy apt repo after checking key $TRIVY_KEY, install and hold trivy"; return 0; fi
  TMP=${TMP:-$(mktemp -d)}
  curl -fsSL --proto '=https' --tlsv1.2 -m 60 -o "$TMP/trivy.asc" https://get.trivy.dev/deb/public.key || { warn "trivy: key download failed, audit stays off"; return 0; }
  keys=$(gpg --show-keys --with-colons "$TMP/trivy.asc" 2>/dev/null | awk -F: '$1 == "pub" {n++} $1 == "fpr" && !f {f = $10} END {print n " " f}')
  if [ "$keys" != "1 $TRIVY_KEY" ]; then warn "trivy: signing key is not $TRIVY_KEY, nothing installed"; return 0; fi
  gpg --dearmor <"$TMP/trivy.asc" | put 644 /usr/share/keyrings/trivy.gpg
  printf 'deb [signed-by=/usr/share/keyrings/trivy.gpg] https://get.trivy.dev/deb generic main\n' | put 644 /etc/apt/sources.list.d/trivy.list
  mark pkg_trivy=1
  APT_FRESH=1
  # Optional like the key download above: a repository or package failure must not stop the agent's install.
  if ! apt_get update -qq || ! apt_get install -y "trivy${TRIVY_VERSION:+=$TRIVY_VERSION}"; then
    warn "trivy: package install failed, the vulnerability audit stays off (the next run retries)"
    return 0
  fi
  act apt-mark hold trivy
  say "trivy: $(trivy --version 2>/dev/null | sed -n 's/^Version: //p'), held (upgrade it deliberately: apt-mark unhold trivy)"
}

setup_crowdsec() {
  if have cscli; then say "crowdsec: already installed"; return 0; fi
  if [ "$CS" = 0 ] || [ "$YES" = 1 ]; then say "crowdsec: skipped (optional, asked only in interactive runs)"; return 0; fi
  ask "Install CrowdSec from the distro repository (optional)?" || return 0
  mark pkg_crowdsec=1
  apt_install crowdsec || { warn "crowdsec: package install failed, skipped"; return 0; }
  say "crowdsec: add a firewall bouncer to enforce its decisions"
}

check_dns() {
  mine=$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' || true)
  theirs=$(getent ahostsv4 "$DOMAIN" 2>/dev/null | awk '{print $1; exit}' || true)
  [ -n "$theirs" ] || warn "$DOMAIN does not resolve yet: point its A record to this server"
  [ -z "$theirs" ] || [ "$theirs" = "$mine" ] || warn "$DOMAIN resolves to $theirs, this server is ${mine:-unknown} (fine behind Cloudflare)"
}

expose_traefik() {
  f=$ROUTE_DIR/helm-agent.yml
  if [ -f "$f" ]; then
    if grep -qF "Host(\`$DOMAIN\`)" "$f"; then say "kept: $f"; return 0; fi
    old=$(sed -n 's/.*Host(`\([^`]*\)`).*/\1/p' "$f" | head -n 1)
    # The admin's own route: never rewritten. Ours (marked): it follows the new --domain.
    if ! grep -qsx "route=$f" "$MARK"; then
      warn "$f routes ${old:-another domain}, not $DOMAIN: edit or delete it, then re-run"
      say "kept: $f"
      return 0
    fi
    say "route: $f moves from ${old:-another domain} to $DOMAIN"
  fi
  mark "route=$f"
  put 644 "$f" <<EOF
http:
  routers:
    helm-agent:
      rule: Host(\`$DOMAIN\`) && PathPrefix(\`/helm\`)
      entryPoints: [$ENTRY]
      middlewares: [helm-agent-strip]
      service: helm-agent
      tls:
        certResolver: letsencrypt
  middlewares:
    helm-agent-strip:
      stripPrefix:
        prefixes: [/helm]
  services:
    helm-agent:
      loadBalancer:
        servers:
          - url: http://$UPSTREAM:$PORT
EOF
  grep -qs letsencrypt "$STATIC" || warn "no letsencrypt resolver found in $STATIC: check certResolver in $f"
}

caddy_site() {
  cat <<EOF
$DOMAIN {
	handle_path /helm/* {
		reverse_proxy 127.0.0.1:$PORT {
			header_up X-Real-Ip {remote_host}
			header_up X-Forwarded-Prefix /helm
		}
	}
}
EOF
}

expose_caddy() {
  if ! installed caddy; then
    mark pkg_caddy=1
    apt_install caddy
  fi
  mark caddy_conf=1
  site=/etc/caddy/helm-agent.caddy
  if [ "$DRY" = 0 ]; then
    # Try the new site with the admin's Caddyfile first. A domain Caddy already serves fails validation, and a
    # Caddyfile left invalid only shows at Caddy's next restart (a reboot), taking every site down with it.
    # The trial file sits next to the Caddyfile so its relative imports resolve the same way.
    TMP=${TMP:-$(mktemp -d)}
    caddy_site >"$TMP/site"
    try=/etc/caddy/helm-try.caddyfile
    { grep -vx "import $site" /etc/caddy/Caddyfile 2>/dev/null || true; printf 'import %s\n' "$TMP/site"; } >"$try"
    if ! caddy validate --config "$try" --adapter caddyfile >/dev/null 2>&1; then
      rm -f "$try"
      warn "caddy rejects a site for $DOMAIN (already in /etc/caddy/Caddyfile?): Caddy left as it was."
      warn "Route https://$DOMAIN/helm to 127.0.0.1:$PORT by hand, strip /helm and send X-Real-Ip."
      return 0
    fi
    rm -f "$try"
  fi
  caddy_site | put 644 "$site"
  line_in /etc/caddy/Caddyfile "import $site"
  act caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile
  act systemctl enable caddy
  act systemctl reload-or-restart caddy
}

expose() {
  if [ -z "$DOMAIN" ]; then
    say "expose: agent listens on 127.0.0.1:$PORT only, the app needs https"
    say "  re-run with --domain <name> once its A record points here"
    return 0
  fi
  check_dns
  case $PROXY in
    traefik) expose_traefik ;;
    caddy) expose_caddy ;;
    *)
      warn "ports 80/443 belong to another service. Route https://$DOMAIN/helm to 127.0.0.1:$PORT,"
      warn "strip the /helm prefix and send the client address in X-Real-Ip."
      ;;
  esac
}

install_agent() {
  if [ "$DRY" = 1 ]; then
    say "would download $HELM_URL, verify SHA-256, install $BIN and $UNIT"
    printf %s "$HELM_SHA256" | grep -Eq '^[0-9a-f]{64}$' || warn "HELM_SHA256 not set: a real run stops until the release is published"
    return 0
  fi
  printf %s "$HELM_SHA256" | grep -Eq '^[0-9a-f]{64}$' || die "release not published: set HELM_URL and HELM_SHA256 at the top of install.sh"
  # The update timer may have installed a newer release since this installer was downloaded: never go back.
  cur=$(cat "$CONF/version" 2>/dev/null || true)
  if [ -f "$BIN" ] && [ -n "$cur" ] && [ "$cur" != "$HELM_VERSION" ] \
    && [ "$(printf '%s\n%s\n' "$cur" "$HELM_VERSION" | sort -V | tail -n 1)" = "$cur" ]; then
    warn "agent $cur is newer than this installer's $HELM_VERSION: kept"
    return 0
  fi
  TMP=${TMP:-$(mktemp -d)}
  curl -fsSL --proto '=https' --tlsv1.2 -m 300 --retry 3 -o "$TMP/agent.tgz" "$HELM_URL" || die "download failed: $HELM_URL"
  printf '%s  %s\n' "$HELM_SHA256" "$TMP/agent.tgz" | sha256sum -c - >/dev/null || die "SHA-256 mismatch, nothing installed"
  tar -xzf "$TMP/agent.tgz" --no-same-owner -C "$TMP" helm-agent helm-agent.service || die "the release has no helm-agent and helm-agent.service: nothing installed"
  chmod 755 "$TMP/helm-agent"
  # A binary for another machine, or a broken one, never replaces the running agent.
  "$TMP/helm-agent" --version >/dev/null 2>&1 || die "the agent binary does not run on this machine ($(uname -m)): nothing installed"
  # umask 077: the state database --check may create stays private, like everything the service writes.
  (umask 077; "$TMP/helm-agent" --check) >"$TMP/check" 2>&1 || { sed 's/^/  /' "$TMP/check" >&2; die "helm-agent --check failed: nothing installed"; }
  install_file 755 "$TMP/helm-agent" "$BIN"
  install_file 644 "$TMP/helm-agent.service" "$UNIT"
  if cmp -s "$TMP/helm-agent" "$BIN"; then printf '%s\n' "$HELM_VERSION" | put 644 "$CONF/version"; fi
}

setup_update() {
  url=${UPDATE_URL:-https://github.com/traorecheikh/helm}
  if [ "$UPD" = ask ] && [ -f "$UPD_TIMER" ]; then say "kept: $UPD_TIMER (--no-update removes it)"; return 0; fi
  if [ "$UPD" = ask ]; then
    UPD=0
    if [ "$YES" = 0 ] && { [ "$DRY" = 1 ] || ( : </dev/tty ) 2>/dev/null; }; then
      if ask "Install new agent releases from $url automatically (daily check)?"; then UPD=1; fi
    fi
  fi
  if [ "$UPD" = 0 ]; then
    [ -z "$UPDATE_URL" ] || warn "--update-url ignored: auto-update is off"
    if [ -f "$UPD_TIMER" ]; then
      act systemctl disable --now helm-agent-update.timer
      act rm -f "$UPD_TIMER" "$UPD_SVC" "$UPD_BIN"
      act systemctl daemon-reload
    fi
    say "auto-update: off, re-run this script to install a new agent release"
    return 0
  fi
  { printf '#!/bin/sh\nbase=%s\n' "$url"; cat <<'EOF'; } | put 755 "$UPD_BIN"
# Written by install.sh --auto-update: installs the latest Helm agent release if it is newer.
set -eu
cur=$(cat /etc/helm-agent/version 2>/dev/null || echo 0)
case $(uname -m) in
  x86_64 | amd64) arch=x86_64 ;;
  aarch64 | arm64) arch=aarch64 ;;
  *) echo "unsupported architecture: $(uname -m)" >&2; exit 1 ;;
esac
A=$(printf %s "$arch" | tr a-z A-Z)
tag=$(curl -fsS --proto '=https' --tlsv1.2 -m 30 -o /dev/null -w '%{redirect_url}' "$base/releases/latest" || true)
v=${tag##*/v}
printf %s "$v" | grep -Eqx '[0-9]+(\.[0-9]+)*' || { echo "no release at $base/releases/latest" >&2; exit 1; }
if [ "$(printf '%s\n%s\n' "$cur" "$v" | sort -V | tail -n 1)" = "$cur" ]; then echo "helm-agent $cur is up to date"; exit 0; fi
if [ "$(cat /etc/helm-agent/update-failed 2>/dev/null)" = "$v" ]; then
  echo "helm-agent $v did not start here before: skipped (install.sh installs it by hand)"; exit 0
fi
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
# The release hash is the one helm-release.sh pins in install.sh at the release tag.
curl -fsSL --proto '=https' --tlsv1.2 -m 60 -o "$tmp/install.sh" "$base/raw/v$v/install/install.sh"
sha=$(sed -n 's/^: "\${HELM_SHA256_'"$A"':=\([0-9a-f]\{64\}\)}"$/\1/p' "$tmp/install.sh")
[ -n "$sha" ] || { echo "no HELM_SHA256_$A in install.sh at v$v, nothing installed" >&2; exit 1; }
curl -fsSL --proto '=https' --tlsv1.2 -m 300 -o "$tmp/agent.tgz" "$base/releases/download/v$v/helm-agent-$v-$arch-linux-musl.tar.gz"
printf '%s  %s\n' "$sha" "$tmp/agent.tgz" | sha256sum -c - >/dev/null || { echo "SHA-256 mismatch for v$v, nothing installed" >&2; exit 1; }
tar -xzf "$tmp/agent.tgz" --no-same-owner -C "$tmp" helm-agent helm-agent.service
chmod 755 "$tmp/helm-agent"
(umask 077; "$tmp/helm-agent" --check) >/dev/null || { echo "helm-agent $v fails --check here, nothing installed" >&2; exit 1; }
cp -p /usr/local/bin/helm-agent /usr/local/bin/helm-agent.bak
cp -p /etc/systemd/system/helm-agent.service /etc/systemd/system/helm-agent.service.bak
install -m 755 "$tmp/helm-agent" /usr/local/bin/helm-agent
install -m 644 "$tmp/helm-agent.service" /etc/systemd/system/helm-agent.service
systemctl daemon-reload
systemctl restart helm-agent
# Up means answering /health twice, 5 s apart: a crash loop answers once between restarts at best.
up=0
for _ in $(seq 30); do
  sleep 2
  if curl -fsS -m 3 -o /dev/null http://127.0.0.1:9311/health && sleep 5 && curl -fsS -m 3 -o /dev/null http://127.0.0.1:9311/health; then up=1; break; fi
done
if [ "$up" = 0 ]; then
  echo "helm-agent $v did not answer /health: restoring $cur" >&2
  install -m 755 /usr/local/bin/helm-agent.bak /usr/local/bin/helm-agent
  install -m 644 /etc/systemd/system/helm-agent.service.bak /etc/systemd/system/helm-agent.service
  systemctl daemon-reload
  systemctl restart helm-agent
  printf '%s\n' "$v" >/etc/helm-agent/update-failed
  echo "rolled back to $cur, $v will not be retried automatically" >&2
  exit 1
fi
rm -f /etc/helm-agent/update-failed
printf '%s\n' "$v" >/etc/helm-agent/version
echo "helm-agent $cur -> $v"
EOF
  put 644 "$UPD_SVC" <<EOF
[Unit]
Description=Install newer Helm agent releases
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
ExecStart=$UPD_BIN
EOF
  put 644 "$UPD_TIMER" <<EOF
[Unit]
Description=Daily Helm agent release check

[Timer]
OnCalendar=daily
RandomizedDelaySec=1h
Persistent=true

[Install]
WantedBy=timers.target
EOF
  act systemctl daemon-reload
  act systemctl enable --now helm-agent-update.timer
  say "auto-update: daily check of $url/releases/latest, log: journalctl -u helm-agent-update"
}

start_service() {
  say "ssh: country lock off. HELM_SSH_ALLOW_COUNTRIES in $CONF/env turns it on (see README)."
  ask "Start the agent now?" || die "cancelled before start"
  if [ -f "$CONF/guard.nft" ]; then say "kept: $CONF/guard.nft"; else put 600 "$CONF/guard.nft" <<EOF
table inet helm-guard
delete table inet helm-guard
table inet helm-guard {
  chain input {
    type filter hook input priority filter - 4; policy accept;
    tcp dport $PORT iifname "lo" accept
    tcp dport $PORT iifname "docker*" accept
    tcp dport $PORT iifname "br-*" accept
    tcp dport $PORT drop
  }
}
EOF
  fi
  [ "$DRY" = 1 ] || nft -c -f "$CONF/guard.nft" || die "guard.nft rejected by nft"
  act systemctl daemon-reload
  act systemctl enable helm-agent
  if [ "$CHANGED" = 1 ]; then act systemctl restart helm-agent; else act systemctl start helm-agent; fi
}

report() {
  if [ "$DRY" = 1 ]; then say "would wait for /health, then print the pairing box"; return 0; fi
  health=
  for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
    health=$(curl -fsS -m 2 "http://127.0.0.1:$PORT/health" 2>/dev/null) && break
    health=
    sleep 1
  done
  [ -n "$health" ] || die "agent did not answer on 127.0.0.1:$PORT. See: journalctl -u helm-agent -n 50"
  code=$(cat "$CONF/pair-code" 2>/dev/null || true)
  case $health in *'"claimed": true'* | *'"claimed":true'*) code= ;; esac
  # The release installed, which is not this installer's when the admin kept the old agent or a newer one was kept.
  # (/health's "version" is the API version, not the release.)
  ver=$(cat "$CONF/version" 2>/dev/null || true)
  addr="none yet (re-run with --domain)"
  if [ -n "$DOMAIN" ]; then
    addr=https://$DOMAIN/helm
    for _ in 1 2 3 4 5 6; do curl -fsS -m 5 -o /dev/null "$addr/health" 2>/dev/null && break; sleep 5; done
    curl -fsS -m 5 -o /dev/null "$addr/health" 2>/dev/null || warn "$addr not reachable yet (certificate may still be issuing)"
  fi
  say "========================================"
  say " Helm agent ${ver:-$HELM_VERSION} is running"
  say " App address : $addr"
  say " Pairing code: ${code:-none, already claimed (approve phones from the owner phone)}"
  [ -z "$code" ] || say "               valid 30 minutes, then: sudo cat $CONF/pair-code"
  say " App (APK)   : $APK_URL"
  say "========================================"
}

uninstall() {
  ask "Remove the Helm agent and its files from this server?" || die "cancelled"
  act systemctl disable --now helm-agent || true
  # A quiet reboot the app scheduled and the lockdown's dead-man timer must not fire once Helm is gone.
  act systemctl stop helm-quiet-reboot.timer helm-quiet-reboot.service helm-panic-expire.timer helm-panic-expire.service 2>/dev/null || true
  act systemctl disable --now helm-agent-update.timer 2>/dev/null || true
  bk=/var/backups/helm-agent-$(date +%Y%m%d-%H%M%S)
  if [ -d "$DATA" ] || [ -d "$CONF" ]; then
    act mkdir -m 700 -p "$bk"
    [ ! -d "$DATA" ] || act cp -a "$DATA" "$bk/state"
    [ ! -d "$CONF" ] || act cp -a "$CONF" "$bk/etc"
    say "backup (contains secrets, root only): $bk"
  fi
  if have nft; then
    # Every table the agent made (bans, geo, ssh lock, lockdown, guard...): a ban left behind keeps blocking until reboot.
    for t in $(nft list tables 2>/dev/null | awk '$2 == "inet" && $3 ~ /^helm-/ {print $3}'); do act nft delete table inet "$t" 2>/dev/null || true; done
  fi
  if grep -qsx perimeter=created "$MARK"; then
    for t in web-limit origin-lock; do act nft delete table inet "$t" 2>/dev/null || true; done
    act rm -rf /etc/perimeter
  fi
  route=$(sed -n 's/^route=//p' "$MARK" 2>/dev/null || true)
  [ -z "$route" ] || ! ask "Remove Traefik route $route?" || act rm -f "$route"
  if grep -qsx caddy_conf=1 "$MARK"; then
    # The admin may have purged Caddy by hand: no Caddyfile left to clean.
    [ ! -f /etc/caddy/Caddyfile ] || act sed -i '\#^import /etc/caddy/helm-agent.caddy$#d' /etc/caddy/Caddyfile
    act rm -f /etc/caddy/helm-agent.caddy
    act systemctl reload-or-restart caddy || true
  fi
  if grep -qsx jail_local=created "$MARK" && ask "Remove $JAIL created by this installer (copy kept in backup)?"; then
    if [ -f "$JAIL" ]; then act mkdir -m 700 -p "$bk"; act cp -a "$JAIL" "$bk/jail.local"; fi
    act rm -f "$JAIL"
    act systemctl restart fail2ban || true
    # Without jail.local Debian 12's stock sshd jail wants /var/log/auth.log, which does not exist without rsyslog.
    if [ "$DRY" = 0 ]; then
      up=0
      for _ in 1 2 3 4 5 6 7 8 9 10; do
        if fail2ban-client ping >/dev/null 2>&1; then up=1; break; fi
        sleep 0.5
      done
      [ "$up" = 1 ] || warn "fail2ban does not start without $JAIL (Debian 12 has no /var/log/auth.log): see journalctl -u fail2ban"
    fi
  fi
  if grep -qsx patching=1 "$MARK"; then act rm -f /etc/apt/apt.conf.d/52helm-unattended /etc/needrestart/conf.d/50-helm.conf; fi
  if grep -qsx pkg_trivy=1 "$MARK"; then
    act apt-mark unhold trivy || true
    act rm -f /etc/apt/sources.list.d/trivy.list /usr/share/keyrings/trivy.gpg
  fi
  for p in caddy crowdsec trivy; do
    if grep -qsx "pkg_$p=1" "$MARK" && ask "Purge package $p installed by this installer?"; then apt_get purge -y "$p"; fi
  done
  act rm -f "$UNIT" "$BIN" "$BIN.bak" "$UNIT.bak" "$UPD_TIMER" "$UPD_SVC" "$UPD_BIN"
  act rm -rf "$CONF" "$DATA"
  act systemctl daemon-reload
  say "removed. Other packages (fail2ban, nftables...) were left in place."
}

cleanup() {
  if [ "$ECHO_OFF" = 1 ]; then stty echo </dev/tty 2>/dev/null || true; fi
  [ -z "$TMP" ] || rm -rf "$TMP"
}

main() {
  while [ $# -gt 0 ]; do
    case $1 in
      --dry-run) DRY=1 ;;
      --uninstall) UNINSTALL=1 ;;
      --yes) YES=1 ;;
      --no-fail2ban) F2B=0 ;;
      --no-crowdsec) CS=0 ;;
      --no-trivy) TRIVY=0 ;;
      --auto-update) UPD=1 ;;
      --no-update) UPD=0 ;;
      --update-url)
        [ $# -ge 2 ] || die "--update-url needs a value"
        UPDATE_URL=${2%/}
        shift
        ;;
      --domain)
        [ $# -ge 2 ] || die "--domain needs a value"
        DOMAIN=$(printf %s "$2" | tr '[:upper:]' '[:lower:]')
        shift
        ;;
      *) die "unknown option: $1" ;;
    esac
    shift
  done
  [ -z "$DOMAIN" ] || printf %s "$DOMAIN" | grep -Eq '^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+([a-z]{2,}|xn--[a-z0-9-]+)$' || die "invalid domain: $DOMAIN"
  [ -z "$UPDATE_URL" ] || printf %s "$UPDATE_URL" | grep -Eqx 'https://[A-Za-z0-9.-]+(:[0-9]+)?(/[A-Za-z0-9._~-]+)*' || die "invalid --update-url (https only): $UPDATE_URL"
  case ${HELM_DOKPLOY_KEY:-} in
    '') ;;
    *) valid_key "$HELM_DOKPLOY_KEY" || die "HELM_DOKPLOY_KEY is not a Dokploy API key (spaces, quotes, newlines...): nothing changed" ;;
  esac
  trap cleanup EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM

  preflight
  if [ "$UNINSTALL" = 1 ]; then uninstall; exit 0; fi
  release
  # Questions come later (CrowdSec, start): without a terminal to answer them, stop before changing anything.
  if [ "$YES" = 0 ] && [ "$DRY" = 0 ] && ! ( : </dev/tty ) 2>/dev/null; then
    die "no terminal to answer the installer's questions: re-run with --yes"
  fi
  install_packages
  detect
  act install -d -m 700 "$CONF" "$DATA"
  install_agent
  write_env
  [ -f "$DATA/reboot.json" ] || printf '{"autoReboot": false}\n' | put 600 "$DATA/reboot.json"
  setup_fail2ban
  setup_perimeter
  setup_crowdsec
  setup_patching
  setup_trivy
  setup_update
  expose
  start_service
  report
}

# Last line on purpose: `curl | sh` with a download cut anywhere above runs nothing.
main "$@"
