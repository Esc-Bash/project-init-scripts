#!/usr/bin/env bash
# build.sh: join src/*.sh (in name order) into setup.sh. Run it after every edit in src/.
set -euo pipefail
cd "$(dirname "$0")"
cat src/*.sh > setup.sh
chmod 755 setup.sh
bash -n setup.sh
echo "built setup.sh ($(wc -l < setup.sh) lines, sha256 $(sha256sum setup.sh | cut -c1-16)...)"
