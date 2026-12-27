#!/usr/bin/env bash
# setup.sh: prepare a fresh escbash VM for "Security Monitoring and Detection".
#
# Runs on: the learner's linux-devops-basic VM, as root.
#
#   curl -fsSL https://raw.githubusercontent.com/Esc-Bash/project-init-scripts/main/security-monitoring/setup.sh | bash
#   curl -fsSL .../setup.sh | bash -s -- <mode>
#
# Modes:
#   logs       (default) the training logs of web-01 for 2026-12-14:
#              /var/log/lab/auth.log, /var/log/lab/access.log,
#              /root/smon/intel/ (threat feed and samples), /root/smon/tests/
#   aide       installs AIDE from Ubuntu apt and the lab helper
#              /usr/local/sbin/smon-change-files
#   suricata   installs Suricata from Ubuntu apt (service left stopped, no rule
#              downloads) and records /root/smon/pcap/web-traffic.pcap from
#              requests sent to the local nginx
#   project-1  the training logs plus /root/smon/bin/simulate-attack.sh
#   project-2  the capstone logs of shop-02 for 2026-12-21 in /var/log/lab/capstone/
#
# Safe to run again. It rewrites the lab logs and the input files in
# /root/smon/intel and /root/smon/tests, and never touches your own files.
# Every log line is made up: IPs from RFC 5737, domains from RFC 2606.
set -euo pipefail

BASE="${SMON_BASE:-https://raw.githubusercontent.com/Esc-Bash/project-init-scripts/main/security-monitoring}"
GEN_SHA256="844b2dfe289369b312c3150669f23a4d21902caceffbd103753521949a4e59fb"
TRAINING_SHA256="
6b6ca1b1cb064355da76f0cccf1da49b5320dd0f9ea2662ce7b780ca769cf523  access.log
9eff5c245b8fe82a1e6f85180c3e528435630b20083f56e33284ea233a42c0c2  auth.log
04efc8121df0d0773be4167b026cb0973beec484a0b8a84ba65176dd05f21e84  ioc-feed.csv
ec5fe100db6952035645aabf81b6574bf7d32f87c9169beb915374ae3d786104  known-bad.log
377a6588f52f691af75940047994a61f6049e04a14a2dc804f398af0f4d16294  known-good.log
679eac24ee202d2ad32604dcf795ea3d3f914882ba7952326f2fadcf82ac374a  samples/invoice-2026-12.txt
85c9ac60dee9447b09dfba4a664de9bfcb2addd7db23505cb03a2cc3263f1be3  samples/notes.txt
fc4c5d59bfbabc484dc7094e1615948d92d4cf085122271826c5982b9e617158  samples/sys-updater.sh
"
CAPSTONE_SHA256="
b8a0251f1d5cd00adfb28502b7ddb5fd6add30ea2cee9326ee861447584e109e  access.log
b495825e0da9e02d5cad7725cae1efccf61e073d52d30019d93ff94b2bbc7b21  auth.log
919bf67a95b29c7846628290aedd18f26ac122ddb57e4cabf4fee67b1f9cd13e  oncall-note.txt
8ed3fba2d81c375bfa65ef857aa971abee3df2c1d9338e0491f50b471042c459  ps-snapshot.txt
a6180f5e7bf0603619ab34c172386c8a146c82f5f3871f76f6078b6c2c163054  ss-snapshot.txt
"
MODE="${1:-logs}"
LIB=/opt/smon-lab
WORK=/root/smon

[ "$(id -u)" -eq 0 ] || { echo "Run this as root." >&2; exit 1; }

get_generator() {
  mkdir -p "$LIB"
  if [ -n "${SMON_LOCAL:-}" ]; then
    cp "$SMON_LOCAL/generate_lab_data.py" "$LIB/generate_lab_data.py"
  else
    curl -fsSL "$BASE/generate_lab_data.py" -o "$LIB/generate_lab_data.py"
  fi
  echo "$GEN_SHA256  $LIB/generate_lab_data.py" | sha256sum -c --quiet - \
    || { echo "generate_lab_data.py checksum mismatch: refusing to run it" >&2; exit 1; }
}

# generate <scenario> <expected sha list>: prints the stage folder
generate() {
  local stage="$LIB/$1"
  rm -rf "$stage"
  mkdir -p "$stage"
  python3 "$LIB/generate_lab_data.py" --scenario "$1" --out "$stage" >/dev/null
  (cd "$stage" && printf '%s\n' "$2" | sed '/^$/d' | sha256sum -c --quiet -) \
    || { echo "the $1 lab data does not match its checksums" >&2; exit 1; }
  echo "$stage"
}

install_training() {
  local s
  s=$(generate training "$TRAINING_SHA256")
  install -d -m 0755 /var/log/lab
  install -m 0640 -o root -g adm "$s/auth.log" /var/log/lab/auth.log
  install -m 0644 "$s/access.log" /var/log/lab/access.log
  install -d "$WORK/intel/samples" "$WORK/tests"
  cp "$s/ioc-feed.csv" "$WORK/intel/ioc-feed.csv"
  cp "$s"/samples/* "$WORK/intel/samples/"
  cp "$s/known-good.log" "$s/known-bad.log" "$WORK/tests/"
  echo "==> Training logs ready: /var/log/lab/auth.log ($(wc -l < /var/log/lab/auth.log) lines), /var/log/lab/access.log ($(wc -l < /var/log/lab/access.log) lines)"
}

apt_install() {
  # Do not let the package start its service during the install.
  printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d
  chmod 755 /usr/sbin/policy-rc.d
  trap 'rm -f /usr/sbin/policy-rc.d' EXIT
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq --no-install-recommends "$@" >/dev/null
  rm -f /usr/sbin/policy-rc.d
  trap - EXIT
}

mkdir -p "$WORK"

case "$MODE" in
  logs)
    get_generator
    install_training
    ;;

  aide)
    if ! command -v aide >/dev/null 2>&1; then
      echo "==> Installing AIDE from Ubuntu's package repository"
      apt_install aide
    fi
    # The package's daily full-disk check would be slow on a 1 CPU lab machine.
    systemctl disable --now dailyaidecheck.timer >/dev/null 2>&1 || true
    install -d "$WORK/aide"
    cat > /usr/local/sbin/smon-change-files <<'EOF'
#!/bin/sh
# escbash lab helper: makes three small, harmless changes that look like
# the work of an intruder, so that your AIDE check has something to find.
set -e
cat > /usr/local/bin/sys-update <<'EOS'
#!/bin/sh
# escbash lab file: harmless, it only prints one line.
echo "sys-update: nothing to do"
EOS
chmod 755 /usr/local/bin/sys-update
grep -q 'updates.example.com' /etc/hosts || echo '203.0.113.77 updates.example.com' >> /etc/hosts
cat > /etc/cron.d/sys-update <<'EOS'
# escbash lab file
17 * * * * root /usr/local/bin/sys-update >/dev/null 2>&1
EOS
chmod 644 /etc/cron.d/sys-update
echo "smon-change-files: changed 3 files. Run your AIDE check now."
EOF
    chmod 755 /usr/local/sbin/smon-change-files
    echo "==> Ready: $(aide --version 2>&1 | head -n 1) and /usr/local/sbin/smon-change-files"
    ;;

  suricata)
    if ! command -v suricata >/dev/null 2>&1; then
      echo "==> Installing Suricata from Ubuntu's package repository (about 30 s)"
      apt_install suricata
    fi
    # We only use offline pcap mode: keep the live service off.
    systemctl disable --now suricata >/dev/null 2>&1 || true
    curl -s -o /dev/null --max-time 5 http://127.0.0.1/ \
      || { echo "nginx does not answer on port 80; start it with: systemctl start nginx" >&2; exit 1; }
    install -d "$WORK/pcap"
    pcap="$WORK/pcap/web-traffic.pcap"
    rm -f "$pcap"
    tcpdump -i lo -U -s 0 -w "$pcap" 'tcp port 80' >/dev/null 2>&1 &
    tpid=$!
    sleep 2
    ff="Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0"
    ch="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    req() { curl -s -o /dev/null --max-time 5 --path-as-is -A "$1" "http://127.0.0.1$2" || true; sleep 0.3; }
    req "$ff" "/"
    req "$ch" "/products?id=5"
    req "$ff" "/search?q=select+office+chair"
    req "$ch" "/static/app.js"
    req "$ff" "/download?file=catalog.pdf"
    req "lb-healthcheck/1.0" "/health"
    req "curl/8.5.0" "/download?file=../../../../etc/passwd"
    req "curl/8.5.0" "/download?file=..%2F..%2F..%2Fetc%2Fshadow"
    req "sqlmap/1.8.2#stable (https://sqlmap.org)" "/products?id=1%27%20OR%20%271%27%3D%271"
    req "sqlmap/1.8.2#stable (https://sqlmap.org)" "/products?id=1%20UNION%20SELECT%20NULL%2CNULL--"
    req "Mozilla/5.00 (Nikto/2.5.0) (Evasions:None) (Test:000001)" "/.env"
    req "$ch" "/search?q=union+jack+mug"
    sleep 1
    kill "$tpid" 2>/dev/null || true
    wait "$tpid" 2>/dev/null || true
    [ -s "$pcap" ] || { echo "the capture is empty" >&2; exit 1; }
    echo "==> Ready: $(suricata -V 2>/dev/null | head -n 1) and $pcap ($(stat -c %s "$pcap") bytes)"
    ;;

  project-1)
    get_generator
    install_training
    install -d "$WORK/bin"
    cat > "$WORK/bin/simulate-attack.sh" <<'EOF'
#!/bin/sh
# escbash lab helper: appends a NEW attack to the lab logs, with the current
# time: 15 failed SSH passwords for root and 25 web requests that get a 404,
# all from 198.51.100.250. Nothing is attacked: it only writes log lines.
set -e
ip=198.51.100.250
pid=$(( 30000 + $(date +%S) ))
i=1
while [ "$i" -le 15 ]; do
  ts=$(date -u +%Y-%m-%dT%H:%M:%S)
  printf '%s.%06d+00:00 web-01 sshd[%d]: Failed password for root from %s port %d ssh2\n' \
    "$ts" "$((i * 1000))" "$pid" "$ip" "$((40000 + i))" >> /var/log/lab/auth.log
  i=$((i + 1))
done
web_ts=$(date -u +%d/%b/%Y:%H:%M:%S)
for p in .env .git/config wp-login.php admin.php backup.zip db.sql config.php phpinfo.php \
         server-status .aws/credentials id_rsa test.php old/ dev/ private/ logs/ debug/ \
         console/ pma/ shell.php upload.php info.php dump.sql secrets.yml .htpasswd; do
  printf '%s - - [%s +0000] "GET /%s HTTP/1.1" 404 153 "-" "Mozilla/5.0 zgrab/0.x"\n' \
    "$ip" "$web_ts" "$p" >> /var/log/lab/access.log
done
mkdir -p /var/lib/smon
date -u +%Y-%m-%dT%H:%M:%SZ > /var/lib/smon/simulate-attack.done
echo "simulate-attack: added 15 SSH failures and 25 web 404s from $ip"
EOF
    chmod 755 "$WORK/bin/simulate-attack.sh"
    echo "==> Ready: $WORK/bin/simulate-attack.sh"
    ;;

  project-2)
    get_generator
    s=$(generate capstone "$CAPSTONE_SHA256")
    install -d -m 0755 /var/log/lab/capstone
    install -m 0640 -o root -g adm "$s/auth.log" /var/log/lab/capstone/auth.log
    install -m 0644 "$s/access.log" "$s/ps-snapshot.txt" "$s/ss-snapshot.txt" "$s/oncall-note.txt" /var/log/lab/capstone/
    install -d "$WORK/incident"
    echo "==> Capstone evidence ready in /var/log/lab/capstone/:"
    ls -1 /var/log/lab/capstone/
    ;;

  *)
    echo "unknown mode: $MODE (use logs, aide, suricata, project-1 or project-2)" >&2
    exit 1
    ;;
esac
