#!/usr/bin/env bash
# setup.sh: prepare a fresh escbash VM for "Ethical Hacking Basics".
#
# Runs on: the learner's linux-devops-basic VM, as root.
# What it does:
#   - installs john (John the Ripper) from Ubuntu apt if it is missing
#   - downloads our lab builder target.sh and runs it
#
# The variant is passed through to target.sh ("main" by default, "capstone"
# for the final project). Everything the lab builds is ours and lives inside
# this one machine. Safe to run again.
#
#   curl -fsSL https://raw.githubusercontent.com/Esc-Bash/project-init-scripts/main/ethical-hacking-basics/setup.sh | bash
#   curl -fsSL https://raw.githubusercontent.com/Esc-Bash/project-init-scripts/main/ethical-hacking-basics/setup.sh | bash -s -- capstone
set -euo pipefail

VARIANT="${1:-main}"
BASE="${EHB_BASE:-https://raw.githubusercontent.com/Esc-Bash/project-init-scripts/main/ethical-hacking-basics}"

if ! command -v john >/dev/null 2>&1; then
  echo "==> Installing john from Ubuntu's package repository"
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq john >/dev/null
fi

mkdir -p /root/ehb
echo "==> Fetching the lab builder (target.sh)"
curl -fsSL "$BASE/target.sh" -o /root/ehb/target.sh
bash /root/ehb/target.sh "$VARIANT"
