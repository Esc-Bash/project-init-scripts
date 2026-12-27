#!/usr/bin/env bash
# setup.sh: prepare a fresh escbash VM for the course "AI for Security Operations".
#
# Runs on: the learner's linux-basic-ai VM, as root.
# Touches: downloads aisoc_lab.py (Python standard library only), checks its
#          sha256, installs it as /opt/aisoc-lab/aisoc_lab.py with four small
#          commands in /usr/local/bin (aisoc-lab, aisoc-ask, aisoc-validate,
#          aisoc-scan), then writes the lab files of one topic to /root/aisoc.
# Never touches: sshd, the firewall, users, services, the gateway key.
# Installs no packages. Safe to run again: it rewrites the lab input files of
# the scene and leaves your own files alone.
#
#   curl -fsSL https://raw.githubusercontent.com/Esc-Bash/project-init-scripts/main/ai-for-security-operations/setup.sh | bash -s -- <scene>
#
# Scenes: review calls redact summary triage phish rules ground eval agent project-1 project-2
set -euo pipefail

BASE="${AISOC_BASE:-https://raw.githubusercontent.com/Esc-Bash/project-init-scripts/main/ai-for-security-operations}"
LAB_SHA256="2d16b84450c98cb64797d09dbfa5dfcbe889c7965b30bb17d917cda9c5d6fd1f"
SCENE="${1:-review}"
LIB="${AISOC_LIB:-/opt/aisoc-lab}"
BIN="${AISOC_BIN:-/usr/local/bin}"

if [ -z "${AISOC_LIB:-}" ] && [ "$(id -u)" != 0 ]; then
  echo "setup.sh: run me as root" >&2; exit 1
fi
PY=$(command -v python3) || { echo "setup.sh: python3 is missing" >&2; exit 1; }

echo "==> Downloading the lab tool"
tmp=$(mktemp)
if [ -n "${AISOC_LOCAL:-}" ]; then
  cp "$AISOC_LOCAL/aisoc_lab.py" "$tmp"
else
  curl -fsSL --max-time 30 "$BASE/aisoc_lab.py" -o "$tmp"
fi
echo "$LAB_SHA256  $tmp" | sha256sum -c --quiet - \
  || { rm -f "$tmp"; echo "aisoc_lab.py checksum mismatch: refusing to run it. Run setup again." >&2; exit 1; }
install -d -m 755 "$LIB" "$BIN"
install -m 755 "$tmp" "$LIB/aisoc_lab.py"
rm -f "$tmp"

for pair in aisoc-lab: aisoc-ask:ask aisoc-validate:validate aisoc-scan:scan; do
  name=${pair%%:*}; sub=${pair#*:}
  printf '#!/bin/sh\nexec %s %s/aisoc_lab.py %s "$@"\n' "$PY" "$LIB" "$sub" > "$BIN/$name"
  chmod 755 "$BIN/$name"
done

"$BIN/aisoc-lab" scene "$SCENE"
echo "==> Ready: scene $SCENE. Lab commands: aisoc-ask, aisoc-validate, aisoc-scan."
