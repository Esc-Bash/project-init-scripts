#!/usr/bin/env bash
# setup.sh: prepare a fresh escbash VM for "LLM Application Security".
#
# GENERATED FILE: edit the parts in src/ and run ./build.sh. Do not edit setup.sh
# by hand.
#
# Runs on: the learner's linux-basic-ai VM, as root.
# Touches: /root/llmsec/ only. Installs nothing and downloads nothing: every file,
#          wheel, model file and log line is written by this script.
# Builds:  /root/llmsec/app/        the Orbit Shop support bot (llm.py, supportbot.py,
#                                   its system prompt, orders and help articles)
#          /root/llmsec/<topic>/    the sample files of each topic
#          /root/llmsec/logs/       call and action logs
#
# Offline mode: every lab program honours LLMSEC_FAKE_MODEL=1. Then no model is
# called; the reply comes from the JSON file named in LLMSEC_FAKE_REPLY, or a
# default reply. Checks always run in offline mode.
#
# Safe to run again: it never overwrites a file that already exists, so your
# work is kept. --reset deletes /root/llmsec and builds it again from scratch.
#
#   curl -fsSL https://raw.githubusercontent.com/Esc-Bash/project-init-scripts/main/llm-application-security/setup.sh | bash
#   curl -fsSL .../setup.sh | bash -s -- --reset
#
# LLMSEC_DIR=/some/dir (testing only) builds the tree somewhere else and rewrites
# every /root/llmsec path inside the written files to that folder.
set -euo pipefail

SETUP_VERSION="2026-12-25.1"
L="${LLMSEC_DIR:-/root/llmsec}"

RESET=0
for arg in "$@"; do
  case "$arg" in
    --reset) RESET=1 ;;
    *) echo "unknown option: $arg" >&2; exit 2 ;;
  esac
done

if ! command -v python3 >/dev/null 2>&1; then
  echo "python3 is missing on this machine. Use the Linux AI Playground environment." >&2
  exit 1
fi

if [ "$RESET" = 1 ]; then
  rm -rf "$L"
fi
mkdir -p "$L/logs"

# put <path> [mode]: write stdin to <path> unless the file already exists.
put() {
  local p="$1" m="${2:-644}"
  if [ -e "$p" ]; then
    cat >/dev/null
    return 0
  fi
  mkdir -p "$(dirname "$p")"
  cat > "$p"
  chmod "$m" "$p"
}
