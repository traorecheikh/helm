# A Debian 12 server for installer tests: real systemd, nftables, fail2ban and sshd, no network.
# Every package the installer may want is preinstalled (python3 and python3-cryptography only for the test fixtures), so tests never reach a mirror; the internet hosts
# it talks to (github.com, www.cloudflare.com, get.trivy.dev) are served locally over https (fixtures/server.py).
FROM debian:12-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
      systemd systemd-sysv dbus python3 python3-cryptography python3-systemd nftables curl ca-certificates iproute2 procps \
      fail2ban unattended-upgrades needrestart gnupg openssh-server caddy bash \
 && (apt-get install -y --no-install-recommends update-notifier-common || true) \
 && apt-get clean \
 && rm -rf /var/lib/apt/lists/*

# Units that make no sense in a container.
RUN systemctl mask systemd-firstboot.service systemd-udevd.service systemd-modules-load.service getty@tty1.service \
      apt-daily.timer apt-daily-upgrade.timer e2scrub_all.timer fstrim.timer \
 && systemctl disable caddy fail2ban ssh 2>/dev/null; true

COPY fixtures /fixtures
RUN python3 /fixtures/make_ca.py /fixtures/tls \
 && cp /fixtures/tls/ca.crt /usr/local/share/ca-certificates/helm-test-ca.crt \
 && update-ca-certificates \
 && cp /fixtures/helm-fixtures.service /etc/systemd/system/ \
 && systemctl enable helm-fixtures.service

STOPSIGNAL SIGRTMIN+3
CMD ["/lib/systemd/systemd"]
