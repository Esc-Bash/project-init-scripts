#!/usr/bin/env bash
# security-gate.sh: the reference security gate for the DevSecOps course.
#
# Usage:  security-gate.sh <path to a git repo>
#         GATE_SEVERITY=MEDIUM security-gate.sh <repo>   (default: HIGH)
#
# Runs four scans and prints one line per scan, then the result:
#
#   gitleaks: <secrets in the git history>
#   bandit: <Python findings at the threshold or above>
#   trivy-vuln: <vulnerable dependencies with a fix, at the threshold or above>
#   trivy-config: <Dockerfile, Terraform and Kubernetes problems at the threshold or above>
#   RESULT: PASS | FAIL
#
# Exit status: 0 = PASS, 1 = FAIL (findings), 2 = the gate could not run.
# Learners write their own version in project 1; setup.sh --with-gate
# installs this one for project 2.
set -uo pipefail

repo="${1:-}"
threshold="${GATE_SEVERITY:-HIGH}"

if [ "$#" -ne 1 ] || [ ! -d "$repo/.git" ]; then
  echo "usage: $0 <path to a git repo>" >&2
  exit 2
fi
for tool in gitleaks bandit trivy jq; do
  command -v "$tool" >/dev/null 2>&1 || { echo "missing tool: $tool" >&2; exit 2; }
done

case "$threshold" in
  HIGH)   bandit_level=-lll; trivy_severity=HIGH,CRITICAL ;;
  MEDIUM) bandit_level=-ll;  trivy_severity=MEDIUM,HIGH,CRITICAL ;;
  *) echo "GATE_SEVERITY must be HIGH or MEDIUM" >&2; exit 2 ;;
esac

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# gitleaks exits 1 when it finds a leak, so only a missing report is an error.
gitleaks git "$repo" --no-banner --redact --report-format json \
  --report-path "$tmp/gitleaks.json" >/dev/null 2>&1
[ -s "$tmp/gitleaks.json" ] || { echo "gitleaks did not run" >&2; exit 2; }
secrets=$(jq -e 'length' "$tmp/gitleaks.json") || { echo "gitleaks report is not valid" >&2; exit 2; }

# bandit also exits 1 on findings. Test code is left out on purpose.
bandit -q -r "$repo" -x '*/tests/*' "$bandit_level" -f json -o "$tmp/bandit.json" >/dev/null 2>&1
[ -s "$tmp/bandit.json" ] || { echo "bandit did not run" >&2; exit 2; }
code=$(jq -e '.results | length' "$tmp/bandit.json") || { echo "bandit report is not valid" >&2; exit 2; }

trivy fs --quiet --scanners vuln --severity "$trivy_severity" --ignore-unfixed \
  --format json --output "$tmp/vuln.json" "$repo" >/dev/null 2>&1 \
  || { echo "trivy fs did not run" >&2; exit 2; }
[ -s "$tmp/vuln.json" ] || { echo "trivy fs wrote no report" >&2; exit 2; }
vulns=$(jq -e '[.Results[]?.Vulnerabilities[]?] | length' "$tmp/vuln.json") || { echo "trivy fs report is not valid" >&2; exit 2; }

trivy config --quiet --severity "$trivy_severity" \
  --format json --output "$tmp/config.json" "$repo" >/dev/null 2>&1 \
  || { echo "trivy config did not run" >&2; exit 2; }
[ -s "$tmp/config.json" ] || { echo "trivy config wrote no report" >&2; exit 2; }
misconfigs=$(jq -e '[.Results[]?.Misconfigurations[]? | select(.Status == "FAIL")] | length' "$tmp/config.json") || { echo "trivy config report is not valid" >&2; exit 2; }

echo "== security gate: $repo (threshold $threshold) =="
echo "gitleaks: $secrets"
echo "bandit: $code"
echo "trivy-vuln: $vulns"
echo "trivy-config: $misconfigs"

if [ $((secrets + code + vulns + misconfigs)) -eq 0 ]; then
  echo "RESULT: PASS"
  exit 0
fi
echo "RESULT: FAIL"
exit 1
