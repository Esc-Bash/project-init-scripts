#!/usr/bin/env bash
# setup.sh: prepare a fresh escbash VM for the course
# "Security Architecture and Operations".
#
# Runs on: the learner's linux-devops-basic VM, as root.
# Touches: installs the topic's tool from Ubuntu's signed apt repository
#          (tinyproxy, suricata or wpasupplicant, with their services left
#          stopped), downloads lab.sh, checks its sha256, installs it as
#          /usr/local/sbin/sao-lab, builds the lab network of network
#          namespaces (sao-lab up) and sets up the topic's scene.
# The VM's own eth0, default route, firewall and sshd are never changed.
# Safe to run again: the lab and your own files stay as they are.
#
#   curl -fsSL https://raw.githubusercontent.com/Esc-Bash/project-init-scripts/main/security-architecture-ops/setup.sh | bash -s -- <scene>
#
# Scenes: zt, segmentation, proxy, ids, wifi, project-1, project-2
set -euo pipefail

BASE="${SAO_BASE:-https://raw.githubusercontent.com/Esc-Bash/project-init-scripts/main/security-architecture-ops}"
LAB_SHA256="92bb1f5495b1231195ce60c1b15f0167eba856001dff1ac1070cd37ad3c680c6"
SCENE="${1:-zt}"

[ "$(id -u)" = 0 ] || { echo "setup.sh: run me as root" >&2; exit 1; }

apt_install() {
  # Do not let a package start its service during the install. tinyproxy's
  # default config listens on port 8888, which the lab never uses.
  printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d
  chmod 755 /usr/sbin/policy-rc.d
  trap 'rm -f /usr/sbin/policy-rc.d' EXIT
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq --no-install-recommends "$@" >/dev/null
  rm -f /usr/sbin/policy-rc.d
  trap - EXIT
}

# Tools every scene uses. They ship with linux-devops-basic; this only fills a gap.
missing=""
for pair in ip:iproute2 nft:nftables tcpdump:tcpdump nc:netcat-openbsd curl:curl \
            openssl:openssl python3:python3 nginx:nginx logger:bsdutils rsyslogd:rsyslog; do
  command -v "${pair%%:*}" >/dev/null 2>&1 || missing="$missing ${pair##*:}"
done
case "$SCENE" in
  proxy|project-1) command -v tinyproxy >/dev/null 2>&1 || missing="$missing tinyproxy" ;;
  ids|project-2) command -v suricata >/dev/null 2>&1 || missing="$missing suricata" ;;
  wifi) command -v wpa_passphrase >/dev/null 2>&1 || missing="$missing wpasupplicant" ;;
esac
if [ -n "$missing" ]; then
  echo "==> Installing from Ubuntu's package repository:$missing (up to a minute)"
  # shellcheck disable=SC2086
  apt_install $missing
fi
# The lab runs these tools by hand, inside namespaces. Keep the stock services off.
for svc in tinyproxy suricata; do
  systemctl disable --now "$svc" >/dev/null 2>&1 || true
done

echo "==> Downloading lab.sh"
tmp=$(mktemp)
if [ -n "${SAO_LOCAL:-}" ]; then
  cp "$SAO_LOCAL/lab.sh" "$tmp"
else
  curl -fsSL "$BASE/lab.sh" -o "$tmp"
fi
echo "$LAB_SHA256  $tmp" | sha256sum -c --quiet - \
  || { rm -f "$tmp"; echo "lab.sh checksum mismatch: refusing to run it" >&2; exit 1; }
install -m 755 "$tmp" /usr/local/sbin/sao-lab
rm -f "$tmp"
mkdir -p /root/sao

/usr/local/sbin/sao-lab scene "$SCENE"
echo "==> Ready: scene $SCENE. Run 'sao-lab status' at any time."
