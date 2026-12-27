#!/usr/bin/env bash
# Author-only: after a change to generate_lab_data.py, run this to check the
# story, regenerate the data and write the new sha256 values into setup.sh.
# Then update the checksum table in skills/security-monitoring/LAB-CONTRACT.md.
set -euo pipefail
cd "$(dirname "$0")"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
python3 generate_lab_data.py --scenario training --out "$tmp/training" --check > "$tmp/training.sha"
python3 generate_lab_data.py --scenario capstone --out "$tmp/capstone" --check > "$tmp/capstone.sha"
gen=$(sha256sum generate_lab_data.py | cut -d' ' -f1)
python3 - "$gen" "$tmp/training.sha" "$tmp/capstone.sha" <<'PY'
import re, sys
gen, tr, cap = sys.argv[1], open(sys.argv[2]).read().strip(), open(sys.argv[3]).read().strip()
s = open("setup.sh").read()
s = re.sub(r'GEN_SHA256="[^"]*"', f'GEN_SHA256="{gen}"', s)
s = re.sub(r'TRAINING_SHA256="[^"]*"', f'TRAINING_SHA256="\n{tr}\n"', s)
s = re.sub(r'CAPSTONE_SHA256="[^"]*"', f'CAPSTONE_SHA256="\n{cap}\n"', s)
open("setup.sh", "w").write(s)
PY
echo "generate_lab_data.py  $gen"
cat "$tmp/training.sha" "$tmp/capstone.sha"
