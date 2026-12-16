#!/usr/bin/env bash
# install-duckdb.sh: install the official DuckDB command-line tool.
#
# Runs on: the learner's linux-devops-basic VM, as root.
# Touches: /usr/local/bin/duckdb only. The download comes from DuckDB's own
# GitHub release, pinned to one version and checked against its sha256 before
# anything is unpacked. Safe to run again.
set -euo pipefail

VERSION=v2.0.1
case "$(uname -m)" in
  x86_64)  ARCH=amd64; SHA256=b676268be4d39e4e41a904442c9796c9914e645cc085c7505f048f2c992b5eca ;;
  aarch64) ARCH=arm64; SHA256=84e37891fcc45c887e30220f51a4914995cd8174139e87f8efd311ac83c956a7 ;;
  *) echo "Unsupported CPU: $(uname -m)" >&2; exit 1 ;;
esac
URL="https://github.com/duckdb/duckdb/releases/download/$VERSION/duckdb-cli-linux-$ARCH.tar.gz"

if command -v duckdb >/dev/null 2>&1 && duckdb --version | grep -q "${VERSION}"; then
  echo "==> DuckDB $VERSION is already installed"
  exit 0
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
echo "==> Downloading DuckDB $VERSION from github.com/duckdb/duckdb"
curl -fsSL "$URL" -o "$tmp/duckdb.tar.gz"
echo "$SHA256  $tmp/duckdb.tar.gz" | sha256sum -c --quiet - \
  || { echo "DuckDB checksum mismatch: refusing to install" >&2; exit 1; }
tar -xzf "$tmp/duckdb.tar.gz" -C "$tmp" duckdb
install -m 0755 "$tmp/duckdb" /usr/local/bin/duckdb
echo "==> Installed: $(duckdb --version)"
