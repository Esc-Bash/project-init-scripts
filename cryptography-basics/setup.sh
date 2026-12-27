#!/usr/bin/env bash
# setup.sh: prepare a fresh escbash VM for one topic of "Cryptography Basics".
#
# Runs on: the learner's linux-devops-basic VM, as root.
# Every topic starts on a new machine, so this script puts back what earlier
# topics installed or built by hand. It only installs Ubuntu packages (apt)
# and runs openssl. It downloads no data files.
#
#   curl -fsSL https://raw.githubusercontent.com/Esc-Bash/project-init-scripts/main/cryptography-basics/setup.sh | bash -s -- <topic>
#
# <topic> is one of:
#   signatures  install gnupg                         (topic 07)
#   tls         rebuild the topic 08 PKI for shop.lab.test (topic 09)
#   secrets     install age                           (topic 10)
#   project-1   install age                           (project 1)
#
# Safe to run again: it never deletes your work. With --reset after the
# topic name, the tls step throws away /root/crypto/pki and builds it again.
set -euo pipefail

TOPIC="${1:-}"
RESET="${2:-}"
WORK="${CRYPTO_WORK:-/root/crypto}"

usage() {
  echo "usage: setup.sh signatures|tls|secrets|project-1 [--reset]" >&2
  exit 2
}

apt_install() {
  local missing=()
  local pkg
  for pkg in "$@"; do
    dpkg-query -W -f='${Status}' "$pkg" 2>/dev/null | grep -q 'install ok installed' || missing+=("$pkg")
  done
  if [ "${#missing[@]}" -gt 0 ]; then
    echo "==> Installing ${missing[*]} from Ubuntu's package repository"
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y -qq "${missing[@]}" >/dev/null
  fi
}

ec_key() {
  # ec_key <path>: a new P-256 private key, readable only by root
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$1" 2>/dev/null
  chmod 600 "$1"
}

build_pki() {
  # The same commands, names and paths as topic 08, "Certificates and PKI".
  local P="$WORK/pki"
  if [ "$RESET" = "--reset" ]; then
    rm -rf "$P"
  fi
  if openssl verify -CAfile "$P/root/root.crt" -untrusted "$P/intermediate/intermediate.crt" \
       "$P/server/shop.lab.test.crt" >/dev/null 2>&1; then
    echo "==> The PKI in $P is already there and valid"
    return 0
  fi
  echo "==> Building the lab PKI in $P (root CA, intermediate CA, shop.lab.test)"
  rm -rf "$P"
  mkdir -p "$P/root" "$P/intermediate" "$P/server"
  chmod 700 "$P/root" "$P/intermediate"

  ec_key "$P/root/root.key"
  openssl req -x509 -new -key "$P/root/root.key" -sha256 -days 3650 \
    -subj "/O=Crypto Lab/CN=Crypto Lab Root CA" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -out "$P/root/root.crt"

  ec_key "$P/intermediate/intermediate.key"
  openssl req -new -key "$P/intermediate/intermediate.key" \
    -subj "/O=Crypto Lab/CN=Crypto Lab Intermediate CA" \
    -out "$P/intermediate/intermediate.csr" 2>/dev/null
  cat > "$P/intermediate/ca-ext.cnf" <<'EOF'
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
EOF
  openssl x509 -req -in "$P/intermediate/intermediate.csr" \
    -CA "$P/root/root.crt" -CAkey "$P/root/root.key" -CAcreateserial \
    -days 1825 -sha256 -extfile "$P/intermediate/ca-ext.cnf" \
    -out "$P/intermediate/intermediate.crt" 2>/dev/null

  ec_key "$P/server/shop.lab.test.key"
  openssl req -new -key "$P/server/shop.lab.test.key" -subj "/CN=shop.lab.test" \
    -out "$P/server/shop.lab.test.csr" 2>/dev/null
  cat > "$P/server/server-ext.cnf" <<'EOF'
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:shop.lab.test, DNS:www.shop.lab.test
EOF
  openssl x509 -req -in "$P/server/shop.lab.test.csr" \
    -CA "$P/intermediate/intermediate.crt" -CAkey "$P/intermediate/intermediate.key" \
    -CAcreateserial -days 90 -sha256 -extfile "$P/server/server-ext.cnf" \
    -out "$P/server/shop.lab.test.crt" 2>/dev/null
  cat "$P/server/shop.lab.test.crt" "$P/intermediate/intermediate.crt" > "$P/server/fullchain.crt"

  openssl verify -CAfile "$P/root/root.crt" -untrusted "$P/intermediate/intermediate.crt" \
    "$P/server/shop.lab.test.crt"
}

shop_site() {
  grep -q 'shop.lab.test' /etc/hosts || echo '127.0.0.1 shop.lab.test www.shop.lab.test' >> /etc/hosts
  mkdir -p /var/www/shop
  [ -s /var/www/shop/index.html ] || echo 'shop.lab.test: hello over TLS' > /var/www/shop/index.html
}

[ -n "$TOPIC" ] || usage
mkdir -p "$WORK"

case "$TOPIC" in
  signatures)
    apt_install gnupg
    echo "==> Ready: $(gpg --version | head -1)"
    ;;
  tls)
    build_pki
    shop_site
    echo "==> Ready: PKI in $WORK/pki, site files in /var/www/shop, shop.lab.test in /etc/hosts"
    ;;
  secrets|project-1)
    apt_install age
    echo "==> Ready: age $(age --version)"
    ;;
  *)
    usage
    ;;
esac
