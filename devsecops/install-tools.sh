#!/usr/bin/env bash
# install-tools.sh: install the DevSecOps scanners on an escbash VM.
#
# Runs on: the learner's linux-devops-basic VM, as root.
# Usage:   install-tools.sh [gitleaks] [bandit] [trivy] [trivy-db] [all]
#          With no argument it installs gitleaks, bandit and trivy.
#
#   gitleaks  Gitleaks v8.30.1 from github.com/gitleaks/gitleaks releases
#   bandit    bandit from Ubuntu's package repository (apt)
#   trivy     Trivy v0.77.0 from github.com/aquasecurity/trivy releases
#   trivy-db  Trivy's vulnerability database (about 2 GB on disk, under
#             /root/.cache/trivy). Trivy needs it for dependency scans.
#
# Gitleaks and Trivy are pinned to one version each. The script checks every
# download against the sha256 written below BEFORE it unpacks anything, and
# stops if one byte is different. The values come from each release's own
# checksums file (gitleaks_8.30.1_checksums.txt, trivy_0.77.0_checksums.txt).
# Binaries go to /usr/local/bin. Safe to run again.
set -euo pipefail

GITLEAKS_VERSION=8.30.1
TRIVY_VERSION=0.77.0

case "$(uname -m)" in
  x86_64)
    GITLEAKS_FILE="gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz"
    GITLEAKS_SHA256=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb
    TRIVY_FILE="trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz"
    TRIVY_SHA256=c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6
    ;;
  aarch64)
    GITLEAKS_FILE="gitleaks_${GITLEAKS_VERSION}_linux_arm64.tar.gz"
    GITLEAKS_SHA256=e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080
    TRIVY_FILE="trivy_${TRIVY_VERSION}_Linux-ARM64.tar.gz"
    TRIVY_SHA256=fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595
    ;;
  *) echo "Unsupported CPU: $(uname -m)" >&2; exit 1 ;;
esac

# fetch_verified <url> <sha256> <file>: download, then check before use.
fetch_verified() {
  curl -fsSL "$1" -o "$3"
  echo "$2  $3" | sha256sum -c --quiet - \
    || { echo "checksum mismatch for $(basename "$3"): refusing to install it" >&2; rm -f "$3"; exit 1; }
}

install_gitleaks() {
  if command -v gitleaks >/dev/null 2>&1 && [ "$(gitleaks version)" = "$GITLEAKS_VERSION" ]; then
    echo "==> gitleaks $GITLEAKS_VERSION is already installed"; return
  fi
  local tmp; tmp=$(mktemp -d)
  echo "==> Downloading gitleaks $GITLEAKS_VERSION from github.com/gitleaks/gitleaks"
  fetch_verified "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/${GITLEAKS_FILE}" \
    "$GITLEAKS_SHA256" "$tmp/$GITLEAKS_FILE"
  tar -xzf "$tmp/$GITLEAKS_FILE" -C "$tmp" gitleaks
  install -m 0755 "$tmp/gitleaks" /usr/local/bin/gitleaks
  rm -rf "$tmp"
  echo "==> Installed: gitleaks $(gitleaks version)"
}

install_trivy() {
  if command -v trivy >/dev/null 2>&1 && trivy --version | grep -q "Version: $TRIVY_VERSION"; then
    echo "==> trivy $TRIVY_VERSION is already installed"; return
  fi
  local tmp; tmp=$(mktemp -d)
  echo "==> Downloading trivy $TRIVY_VERSION from github.com/aquasecurity/trivy"
  fetch_verified "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/${TRIVY_FILE}" \
    "$TRIVY_SHA256" "$tmp/$TRIVY_FILE"
  tar -xzf "$tmp/$TRIVY_FILE" -C "$tmp" trivy
  install -m 0755 "$tmp/trivy" /usr/local/bin/trivy
  rm -rf "$tmp"
  # Fetch the small bundle of misconfiguration checks now (a few MB), so
  # the first trivy config scan does not wait for it.
  local empty; empty=$(mktemp -d)
  trivy config --quiet "$empty" >/dev/null 2>&1 || true
  rm -rf "$empty"
  echo "==> Installed: trivy $(trivy --version | head -1 | awk '{print $2}')"
}

install_bandit() {
  if command -v bandit >/dev/null 2>&1; then
    echo "==> bandit is already installed"; return
  fi
  echo "==> Installing bandit from Ubuntu's package repository"
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq bandit >/dev/null
  echo "==> Installed: $(bandit --version 2>/dev/null | head -1)"
}

install_trivy_db() {
  command -v trivy >/dev/null 2>&1 || install_trivy
  if [ -s /root/.cache/trivy/db/trivy.db ]; then
    echo "==> The trivy vulnerability database is already here"; return
  fi
  local free_kb; free_kb=$(df -Pk /root | awk 'NR==2 {print $4}')
  if [ "$free_kb" -lt 2600000 ]; then
    echo "Not enough free disk for the trivy database: it needs about 2.5 GB, $((free_kb / 1024)) MB are free." >&2
    exit 1
  fi
  echo "==> Downloading the trivy vulnerability database (about 2 GB on disk, this takes a minute)"
  trivy fs --download-db-only --quiet --cache-dir /root/.cache/trivy
  echo "==> Database ready: $(du -sh /root/.cache/trivy/db | cut -f1) in /root/.cache/trivy/db"
}

[ "$#" -eq 0 ] && set -- gitleaks bandit trivy
for tool in "$@"; do
  case "$tool" in
    gitleaks) install_gitleaks ;;
    bandit)   install_bandit ;;
    trivy)    install_trivy ;;
    trivy-db) install_trivy_db ;;
    all)      install_gitleaks; install_bandit; install_trivy; install_trivy_db ;;
    *) echo "unknown tool: $tool (use gitleaks, bandit, trivy, trivy-db or all)" >&2; exit 2 ;;
  esac
done
