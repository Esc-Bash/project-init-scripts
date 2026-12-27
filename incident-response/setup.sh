#!/usr/bin/env bash
# setup.sh: prepare a fresh escbash VM for the "Incident Response" course.
#
# Runs on: the learner's linux-devops-basic VM, as root.
# Does:    creates /root/ir/, downloads compromise.sh, checks its sha256,
#          and runs it with the scenario you name. Nothing is installed
#          from the internet; compromise.sh only uses tools the image has.
#
#   curl -fsSL https://raw.githubusercontent.com/Esc-Bash/project-init-scripts/main/incident-response/setup.sh | bash -s -- server
#
# Scenarios: server (topics 03-08), ransomware (topic 09), capstone (project 2).
# Safe to run again: a machine that already holds the scenario is left as it
# is (only the lab listener is started again if it stopped).
set -euo pipefail

BASE="${IR_BASE:-https://raw.githubusercontent.com/Esc-Bash/project-init-scripts/main/incident-response}"
COMPROMISE_SHA256="53c2248870ecc738b496315fec0c766705b61f470e4853aa298d57c17e0f4fd2"
SCENARIO="${1:-}"

case "$SCENARIO" in
  server|ransomware|capstone) ;;
  *) echo "usage: setup.sh server|ransomware|capstone" >&2; exit 2 ;;
esac
[ "$(id -u)" = 0 ] || { echo "run setup.sh as root" >&2; exit 1; }

mkdir -p /root/ir

# Already set up and the lab listener still runs: nothing to do. This also
# keeps a rerun fast after a containment firewall blocks outgoing traffic.
MARK=/var/lib/escbash-lab/ir-scenario
if [ -f "$MARK" ] && [ "$(cat "$MARK")" = "$SCENARIO" ] \
   && { [ "$SCENARIO" = ransomware ] || systemctl is-active --quiet escbash-ir-c2; }; then
  echo "==> Ready: scenario $SCENARIO was already set up on this machine. Your working folder is /root/ir."
  exit 0
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

echo "==> Downloading the lab script (compromise.sh)"
curl -fsSL "$BASE/compromise.sh" -o "$tmp/compromise.sh"
echo "$COMPROMISE_SHA256  $tmp/compromise.sh" | sha256sum -c --quiet - \
  || { echo "compromise.sh checksum mismatch: refusing to run it" >&2; exit 1; }

echo "==> Building the '$SCENARIO' scenario (about 10 seconds)"
bash "$tmp/compromise.sh" "$SCENARIO"

echo "==> Ready: scenario $SCENARIO. Your working folder is /root/ir."
echo "    The case starts with /var/log/lab/alert.txt"
