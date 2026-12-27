#!/usr/bin/env bash
# setup.sh: prepare a fresh escbash VM for the course "Network Security".
#
# Runs on: the learner's linux-devops-basic VM, as root.
# Touches: installs any missing lab tool from Ubuntu apt (normally none),
#          downloads lab.sh, checks its sha256, installs it as
#          /usr/local/sbin/netsec-lab, builds the lab network of network
#          namespaces (netsec-lab up) and, if you name one, starts a scene.
# The VM's own eth0, routes, firewall and sshd are never changed.
# Safe to run again: an existing lab and your firewall rules stay as they are.
#
#   curl -fsSL https://raw.githubusercontent.com/Esc-Bash/project-init-scripts/main/network-security/setup.sh | bash
#   curl -fsSL .../network-security/setup.sh | bash -s -- arp-spoof     (or bastion, ratelimit, capstone)
set -euo pipefail

BASE="${NSEC_BASE:-https://raw.githubusercontent.com/Esc-Bash/project-init-scripts/main/network-security}"
LAB_SHA256="36bfd89d592b4d89da864e53dfb39a7707f39fa602b2aecff940293547caa601"
SCENE="${1:-}"

[ "$(id -u)" = 0 ] || { echo "setup.sh: run me as root" >&2; exit 1; }

# Tools the lab uses. All of them ship with linux-devops-basic; this only
# fills a gap from Ubuntu's signed apt repository.
missing=""
for pair in ip:iproute2 nft:nftables tcpdump:tcpdump nmap:nmap dnsmasq:dnsmasq-base \
            traceroute:traceroute dig:dnsutils nc:netcat-openbsd \
            curl:curl openssl:openssl python3:python3 conntrack:conntrack; do
  command -v "${pair%%:*}" >/dev/null 2>&1 || missing="$missing ${pair##*:}"
done
if [ -n "$missing" ]; then
  echo "==> Installing from Ubuntu's package repository:$missing"
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  # shellcheck disable=SC2086
  apt-get install -y -qq $missing >/dev/null
fi

echo "==> Downloading lab.sh"
tmp=$(mktemp)
curl -fsSL "$BASE/lab.sh" -o "$tmp"
echo "$LAB_SHA256  $tmp" | sha256sum -c --quiet - \
  || { rm -f "$tmp"; echo "lab.sh checksum mismatch: refusing to run it" >&2; exit 1; }
install -m 755 "$tmp" /usr/local/sbin/netsec-lab
rm -f "$tmp"
mkdir -p /root/netsec

/usr/local/sbin/netsec-lab up
if [ -n "$SCENE" ]; then
  /usr/local/sbin/netsec-lab scene "$SCENE"
fi
echo "==> Ready: the lab network is up. Run 'netsec-lab status' at any time."
