#!/usr/bin/env bash
# setup.sh: prepare a fresh escbash VM for "Linux Server Hardening".
#
# Runs on: the learner's linux-devops-basic VM, as root.
#
#   curl -fsSL https://raw.githubusercontent.com/Esc-Bash/project-init-scripts/main/linux-hardening/setup.sh | bash -s -- <topic>
#
# Topics:
#   patching    installs unattended-upgrades
#   firewall    installs ufw
#   fail2ban    installs fail2ban
#   auditing    installs lynis
#   project-1   installs ufw and unattended-upgrades, then builds the weak
#               server "web-11" with /usr/local/sbin/escbash-weaken
#   project-2   the same as project-1 (the capstone script fixes it)
#
# Everything is created on the VM by this file: there is no data download.
# Software comes only from Ubuntu's signed apt repository.
#
# Lab safety: this script never touches /etc/ssh/, root's password or keys,
# or port 22. escbash-weaken turns the firewall OFF (ufw reset), it never
# turns on a default deny. escbash-ufw-lab-safety tests which netfilter
# parts the lab kernel has (in a throwaway namespace) and turns off the ufw
# features it lacks, so "ufw enable" can never half-load and drop port 22.
set -euo pipefail

TOPIC="${1:-}"
WORK=/root/hardening

usage() {
  echo "usage: setup.sh patching|firewall|fail2ban|auditing|project-1|project-2" >&2
  exit 2
}

# Install Ubuntu packages that are missing. Try without "apt-get update"
# first: most images already have package lists, and it saves time.
apt_install() {
  export DEBIAN_FRONTEND=noninteractive NEEDRESTART_SUSPEND=1
  local missing=() p
  for p in "$@"; do
    dpkg-query -W -f='${Status}' "$p" 2>/dev/null | grep -q 'install ok installed' || missing+=("$p")
  done
  [ "${#missing[@]}" -eq 0 ] && return 0
  echo "==> Installing ${missing[*]} from Ubuntu's package repository"
  if ! apt-get -o DPkg::Lock::Timeout=120 install -y -qq "${missing[@]}" >/dev/null 2>&1; then
    apt-get -o DPkg::Lock::Timeout=120 update -qq
    apt-get -o DPkg::Lock::Timeout=120 install -y -qq "${missing[@]}" >/dev/null
  fi
}

write_ufw_safety() {
  cat > /usr/local/sbin/escbash-ufw-lab-safety <<'SAFETY'
#!/bin/sh
# escbash-ufw-lab-safety: make ufw safe on the lab's small microVM kernel.
#
# ufw sets the default DROP policy LAST, even when one of its rule files
# failed to load. If the kernel lacks a netfilter part that a rule file
# uses (LOG target, limit match, IPv6 rt/hl matches), "ufw enable" would
# drop everything, port 22 included. This script tests each part in a
# throwaway network namespace (never on the host's own firewall) and turns
# off what the kernel cannot load. Safe to run again.
ns=escbash-ufw-probe
ip netns del "$ns" 2>/dev/null
ip netns add "$ns" || exit 1
t() { ip netns exec "$ns" "$@" >/dev/null 2>&1; }
log_ok=no; limit_ok=no; recent_ok=no; v6_ok=no
t iptables -A INPUT -j LOG --log-prefix escbash-probe && log_ok=yes
t iptables -A INPUT -m limit --limit 3/min --limit-burst 10 -j ACCEPT && limit_ok=yes
t iptables -A INPUT -m conntrack --ctstate NEW -m recent --set && recent_ok=yes
t ip6tables -A INPUT -m rt --rt-type 0 -j DROP \
  && t ip6tables -A INPUT -p icmpv6 --icmpv6-type neighbor-solicitation -m hl --hl-eq 255 -j ACCEPT \
  && v6_ok=yes
ip netns del "$ns" 2>/dev/null

if [ "$log_ok" = no ]; then
  ufw logging off >/dev/null 2>&1 || sed -i 's/^LOGLEVEL=.*/LOGLEVEL=off/' /etc/ufw/ufw.conf
fi
if [ "$limit_ok" = no ]; then
  sed -i 's|^-A ufw-not-local -m limit --limit 3/min --limit-burst 10 -j ufw-logging-deny$|-A ufw-not-local -j ufw-logging-deny|' /etc/ufw/before.rules
fi
if [ "$v6_ok" = no ]; then
  sed -i 's/^IPV6=yes/IPV6=no/' /etc/default/ufw
fi

echo "ufw logging (LOG target): $( [ "$log_ok" = yes ] && echo supported || echo 'NOT supported by this lab kernel: logging is off, do not turn it on')"
echo "ufw limit (recent match): $( [ "$recent_ok" = yes ] && echo supported || echo 'not supported: ufw skips limit rules here')"
echo "ufw IPv6 rules: $( [ "$v6_ok" = yes ] && echo supported || echo 'not supported: IPV6=no in /etc/default/ufw')"
SAFETY
  chmod 0755 /usr/local/sbin/escbash-ufw-lab-safety
}

write_weaken() {
  cat > /usr/local/sbin/escbash-weaken <<'WEAKEN'
#!/usr/bin/env bash
# escbash-weaken: (re)builds the weak server "web-11" for the
# Linux Server Hardening projects. Installed by setup.sh.
# The capstone check runs it before it runs /root/hardening/harden.sh.
# Lab safety: never touches sshd, root's login, or port 22. It turns the
# firewall OFF; it never turns on a default deny.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive

# 1. A forgotten debug panel on port 8081, listening on every address.
mkdir -p /opt/debug-panel
cat > /opt/debug-panel/index.html <<'EOF'
<h1>web-11 debug panel</h1>
<p>Temporary, for the October launch. Remove afterwards.</p>
EOF
cat > /opt/debug-panel/.env <<'EOF'
# copied from the build server to debug the launch
AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE
AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
DB_PASSWORD=lab-only-not-a-real-password
EOF
cat > /usr/lib/systemd/system/debug-panel.service <<'EOF'
[Unit]
Description=web-11 debug panel (temporary)
After=network.target

[Service]
ExecStart=/usr/bin/python3 -m http.server 8081 --directory /opt/debug-panel
Restart=always

[Install]
WantedBy=multi-user.target
EOF
systemctl unmask debug-panel.service >/dev/null 2>&1 || true

# 2. No host firewall.
if command -v ufw >/dev/null 2>&1; then
  ufw --force reset >/dev/null 2>&1 || true
  rm -f /etc/ufw/*.rules.[0-9]* 2>/dev/null || true
  # reset restores ufw's default rule files, so adapt them to the lab kernel again
  /usr/local/sbin/escbash-ufw-lab-safety >/dev/null
fi

# 3. A SUID copy of env: "env /bin/sh -p" would give anyone a root shell.
install -m 4755 -o root -g root /usr/bin/env /usr/local/bin/support-env

# 4. /etc/shadow readable by every user.
chmod 0644 /etc/shadow

# 5. A root cron job that runs a script anyone can edit.
cat > /usr/local/bin/db-backup.sh <<'EOF'
#!/bin/sh
# Nightly backup of the shop files. Runs as root from /etc/cron.d/db-backup.
mkdir -p /var/backups/shop
tar -czf "/var/backups/shop/www-$(date +%F).tar.gz" -C /var/www html 2>/dev/null
EOF
chown root:root /usr/local/bin/db-backup.sh
chmod 0777 /usr/local/bin/db-backup.sh
echo '30 2 * * * root /usr/local/bin/db-backup.sh' > /etc/cron.d/db-backup
chmod 0644 /etc/cron.d/db-backup

# 6. Kernel settings from an old tuning guide.
cat > /etc/sysctl.d/60-legacy-tuning.conf <<'EOF'
# Copied from an old performance tuning guide (2019).
vm.swappiness = 10
kernel.kptr_restrict = 0
kernel.dmesg_restrict = 0
net.ipv4.conf.all.accept_redirects = 1
net.ipv4.conf.default.accept_redirects = 1
net.ipv4.conf.all.send_redirects = 1
net.ipv4.conf.default.send_redirects = 1
net.ipv4.tcp_syncookies = 0
EOF
rm -f /etc/sysctl.d/99-hardening.conf
sysctl -q -p /etc/sysctl.d/60-legacy-tuning.conf >/dev/null

# 7. Automatic security updates switched off.
cat > /etc/apt/apt.conf.d/20auto-upgrades <<'EOF'
APT::Periodic::Update-Package-Lists "0";
APT::Periodic::Unattended-Upgrade "0";
EOF

# 8. The journal is kept in memory only, so it is lost on every reboot.
mkdir -p /etc/systemd/journald.conf.d
printf '[Journal]\nStorage=volatile\n' > /etc/systemd/journald.conf.d/10-volatile.conf
rm -f /etc/systemd/journald.conf.d/50-hardening.conf
systemctl restart systemd-journald

# 9. report-api runs as root with no sandbox.
mkdir -p /opt/report-api /var/lib/report-api
cat > /opt/report-api/app.py <<'EOF'
#!/usr/bin/env python3
"""report-api: a tiny internal service. GET /health answers "ok" and
writes one line to /var/lib/report-api/requests.log."""
import datetime
import http.server

LOG = "/var/lib/report-api/requests.log"


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/health":
            self.send_error(404)
            return
        with open(LOG, "a") as f:
            f.write(datetime.datetime.now().isoformat(timespec="seconds") + " GET /health\n")
        body = b"ok\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        pass


http.server.ThreadingHTTPServer(("127.0.0.1", 8085), Handler).serve_forever()
EOF
chown -R root:root /var/lib/report-api
cat > /etc/systemd/system/report-api.service <<'EOF'
[Unit]
Description=report-api (internal reports service)
After=network.target

[Service]
ExecStart=/usr/bin/python3 /opt/report-api/app.py
Restart=on-failure

[Install]
WantedBy=multi-user.target
EOF
rm -rf /etc/systemd/system/report-api.service.d

systemctl daemon-reload
systemctl enable debug-panel.service report-api.service >/dev/null 2>&1
systemctl restart debug-panel.service report-api.service

for i in 1 2 3 4 5 6 7 8 9 10; do
  ss -tln | grep -q ':8081 ' && ss -tln | grep -q '127.0.0.1:8085 ' && break
  sleep 1
done
ss -tln | grep -q ':8081 ' || { echo "debug-panel did not start" >&2; exit 1; }
ss -tln | grep -q '127.0.0.1:8085 ' || { echo "report-api did not start" >&2; exit 1; }
echo "web-11 is weak again: 9 weaknesses planted"
WEAKEN
  chmod 0755 /usr/local/sbin/escbash-weaken
}

write_checklist() {
  cat > "$WORK/checklist.md" <<'EOF'
# web-11 hardening checklist (quarterly review, failed)

Fix every item. Do not change /etc/ssh/ or root's login.

1. Attack surface: debug-panel.service is stopped and masked; nothing listens on port 8081.
2. Firewall: ufw is active, denies incoming by default, allows 22/tcp (ALLOW, never LIMIT) and 80/tcp.
3. SUID: nothing in /usr/local has the SUID or SGID bit, including /usr/local/bin/support-env.
4. /etc/shadow: mode 640, owner root, group shadow.
5. Cron: /usr/local/bin/db-backup.sh is owned by root, not writable by group or others, and still executable.
6. Kernel: /etc/sysctl.d/99-hardening.conf wins over 60-legacy-tuning.conf and makes these live: kernel.kptr_restrict = 2, kernel.dmesg_restrict = 1, net.ipv4.conf.{all,default}.accept_redirects = 0, net.ipv4.conf.{all,default}.send_redirects = 0, net.ipv4.tcp_syncookies = 1. vm.swappiness stays 10.
7. Updates: unattended-upgrades runs every day (20auto-upgrades).
8. Logs: the journal is persistent (journald.conf.d/50-hardening.conf) and journald writes to /var/log/journal.
9. report-api: runs as user report-api, NoNewPrivileges=yes, ProtectSystem=strict, still answers /health.
10. (project 1 only) fail2ban protects sshd and never bans 127.0.0.1 or the platform address.
EOF
}

case "$TOPIC" in
  patching)  apt_install unattended-upgrades ;;
  firewall)
    apt_install ufw
    write_ufw_safety
    /usr/local/sbin/escbash-ufw-lab-safety
    ;;
  fail2ban)  apt_install fail2ban ;;
  auditing)  apt_install lynis ;;
  project-1|project-2)
    apt_install ufw unattended-upgrades
    mkdir -p "$WORK"
    write_ufw_safety
    /usr/local/sbin/escbash-ufw-lab-safety
    write_weaken
    write_checklist
    /usr/local/sbin/escbash-weaken
    ;;
  *) usage ;;
esac

mkdir -p "$WORK"
echo "==> Ready: $TOPIC (working folder $WORK)"
