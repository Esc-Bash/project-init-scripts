#!/usr/bin/env bash
# update-checksums.sh (author only): after any change to aisoc_lab.py, write its
# sha256 into setup.sh (LAB_SHA256) and print it for LAB-CONTRACT.md.
set -euo pipefail
cd "$(dirname "$0")"
sum=$(sha256sum aisoc_lab.py | cut -d' ' -f1)
sed -i "s/^LAB_SHA256=\".*\"/LAB_SHA256=\"$sum\"/" setup.sh
echo "aisoc_lab.py sha256: $sum (written to setup.sh; update LAB-CONTRACT.md too)"
