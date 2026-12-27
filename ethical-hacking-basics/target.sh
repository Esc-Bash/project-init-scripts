#!/usr/bin/env bash
# target.sh: build the Ethical Hacking Basics lab on a fresh escbash VM.
#
# Runs on: the learner's linux-devops-basic VM, as root.
# Builds two things, all ours, all inside the machine:
#   1. A TARGET host in its own network namespace "ehbtarget":
#        - variant "main":     10.66.20.10  (reached from the VM at 10.66.20.1)
#        - variant "capstone": 10.66.21.10  (reached from the VM at 10.66.21.1)
#      A small Python web app on port 8080 (one planted command-injection bug
#      and an exposed backup file of password hashes) and a fake service
#      banner on port 9000 whose version maps to our advisory feed.
#   2. Local privilege-escalation set-ups on the VM for a low-privilege user
#      "intern": a sudo rule for find, a SUID copy of base64, a root cron job
#      that runs a world-writable script, and a root cron job with a writable
#      directory on its PATH. Each path to root reads one flag.
#
# Flags are /root/ehb-flags/flag-*.txt (and the web flag /opt/ehb-web/flag-web.txt),
# each filled with random content at first build. Checks compare what the
# learner saved with the real file, so the content never has to be guessed.
#
# Safe to run again: flags, users and the planted passwords are created only
# once, so your saved answers stay valid; the namespace and its services are
# always restarted. Nothing here connects out to the internet except the
# one-time download of our own advisory feed, which is checked by sha256.
#
# NOTE: every service here is ours and every target is inside this one machine.
# Never point these tools at anything outside 10.66.0.0/16 or 127.0.0.1.
set -euo pipefail

VARIANT="${1:-main}"
case "$VARIANT" in
  main)     NET=10.66.20; BANNER="AcmeFTP 2.3.1" ;;
  capstone) NET=10.66.21; BANNER="AcmeFTP 2.4.2" ;;
  *) echo "unknown variant '$VARIANT' (use 'main' or 'capstone')" >&2; exit 1 ;;
esac
TGT_IP="$NET.10"
HOST_IP="$NET.1"
NS=ehbtarget

BASE="${EHB_BASE:-https://raw.githubusercontent.com/Esc-Bash/project-init-scripts/main/ethical-hacking-basics}"
ADV=/root/ehb/advisories.txt
ADV_SHA256="f6165d50b17111a39124810ad1d2f14b929760aa5f7a069d2d86a84f3ad00e9a"
WEBROOT=/opt/ehb-web
WORDLIST=/root/ehb/wordlist.txt

mkflag() { printf 'EHB{%s}\n' "$(openssl rand -hex 8)"; }

mkdir -p /root/ehb /root/ehb/answers /root/ehb-flags "$WEBROOT/backup" /opt/ehb/bin

# ---------------------------------------------------------------------------
# 1. Our offline advisory feed (downloaded once, checked by sha256)
# ---------------------------------------------------------------------------
if [ ! -s "$ADV" ]; then
  echo "==> Fetching our advisory feed (advisories.txt)"
  curl -fsSL "$BASE/advisories.txt" -o "$ADV"
  echo "$ADV_SHA256  $ADV" | sha256sum -c --quiet - \
    || { echo "advisories.txt checksum mismatch: refusing to use it" >&2; exit 1; }
fi

# ---------------------------------------------------------------------------
# 2. A small wordlist for offline password cracking (all ours, plain text)
# ---------------------------------------------------------------------------
cat > "$WORDLIST" <<'WL'
summer2026
autumn2025
password1
acme2026
welcome1
dragon99
sunshine
letmein123
qwerty123
football7
monkey2024
trustno1
hunter2023
matrix101
shadow77
liverpool
princess12
superman8
starwars9
pokemon21
chocolate5
blizzard3
panther44
falcon2025
galaxy88
orange42
pepper99
cobalt77
maple2024
ranger12
WL

# ---------------------------------------------------------------------------
# 3. Users: a low-privilege "intern" and a service account for the web app
# ---------------------------------------------------------------------------
id ehbweb >/dev/null 2>&1 || useradd -r -s /usr/sbin/nologin ehbweb
if ! id intern >/dev/null 2>&1; then
  useradd -m -s /bin/bash intern
fi
mkdir -p /home/intern/loot
chown -R intern:intern /home/intern

# ---------------------------------------------------------------------------
# 4. The web app and the fake banner service (served inside the namespace)
# ---------------------------------------------------------------------------
cat > "$WEBROOT/app.py" <<'PYEOF'
#!/usr/bin/env python3
"""Acme Widgets internal tools - deliberately vulnerable lab web app."""
import os, pwd, subprocess, sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs

WEBROOT = "/opt/ehb-web"
HOME = """<!doctype html>
<html><head><title>Acme Widgets - Internal Tools</title></head>
<body>
<h1>Acme Widgets internal tools</h1>
<p>Welcome to the Acme Widgets internal operations portal.</p>
<ul>
  <li><a href="/ping?host=127.0.0.1">Network ping tool</a></li>
  <li><a href="/admin">Admin console</a></li>
</ul>
<!-- TODO(ops): remove the old /backup/ export before go-live -->
</body></html>
"""

class H(BaseHTTPRequestHandler):
    server_version = "AcmeHTTP/1.4"
    sys_version = ""

    def _send(self, code, body, ctype="text/html"):
        b = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def log_message(self, *a):
        pass

    def do_HEAD(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()

    def do_GET(self):
        u = urlparse(self.path)
        p = u.path
        if p in ("/", "/index.html"):
            return self._send(200, HOME)
        if p == "/robots.txt":
            return self._send(200, "User-agent: *\nDisallow: /backup/\nDisallow: /admin\n", "text/plain")
        if p == "/admin":
            return self._send(403, "<h1>403 Forbidden</h1><p>Admin console is restricted to the office VPN.</p>")
        if p == "/backup/users.bak":
            try:
                with open(os.path.join(WEBROOT, "backup", "users.bak"), "rb") as f:
                    return self._send(200, f.read(), "text/plain")
            except OSError:
                return self._send(404, "not found")
        if p == "/ping":
            host = parse_qs(u.query).get("host", [""])[0]
            if not host:
                return self._send(200, "<p>Add ?host=IP to ping a server.</p>")
            # BUG: the host value is passed straight to the shell (command injection).
            out = subprocess.run("ping -c 1 -W 1 " + host, shell=True,
                                 capture_output=True, text=True).stdout
            return self._send(200, "<pre>" + out + "</pre>")
        return self._send(404, "<h1>404 Not Found</h1>")

def drop(user):
    try:
        info = pwd.getpwnam(user)
        os.setgroups([])
        os.setgid(info.pw_gid)
        os.setuid(info.pw_uid)
    except Exception:
        pass

if __name__ == "__main__":
    host = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 8080
    httpd = HTTPServer((host, port), H)
    drop("ehbweb")
    httpd.serve_forever()
PYEOF

cat > "$WEBROOT/banner.py" <<'PYEOF'
#!/usr/bin/env python3
"""A fake service that only prints a version banner, for -sV practice."""
import socketserver, sys

HOST = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 9000
BANNER = sys.argv[3] if len(sys.argv) > 3 else "AcmeFTP 2.3.1"

class H(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            self.request.sendall(("220 " + BANNER + " ready\r\n").encode())
            self.request.settimeout(2)
            try:
                self.request.recv(1024)
            except Exception:
                pass
            self.request.sendall(b"221 Goodbye\r\n")
        except Exception:
            pass

class S(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

if __name__ == "__main__":
    S((HOST, PORT), H).serve_forever()
PYEOF

# The web flag (read through the command-injection bug, as the ehbweb user)
if [ ! -s "$WEBROOT/flag-web.txt" ]; then
  mkflag > "$WEBROOT/flag-web.txt"
fi
chown ehbweb:ehbweb "$WEBROOT/flag-web.txt"
chmod 0400 "$WEBROOT/flag-web.txt"
chmod 0755 "$WEBROOT" "$WEBROOT/backup"

# The exposed backup of password hashes. webadmin uses a word from our
# wordlist (crackable); the others use strong random passwords (not crackable).
if [ ! -s "$WEBROOT/backup/users.bak" ]; then
  pick="$(shuf -n1 "$WORDLIST")"
  h1="$(openssl passwd -6 -salt "$(openssl rand -hex 6)" "$pick")"
  h2="$(openssl passwd -6 -salt "$(openssl rand -hex 6)" "$(openssl rand -base64 18)")"
  h3="$(openssl passwd -6 -salt "$(openssl rand -hex 6)" "$(openssl rand -base64 18)")"
  cat > "$WEBROOT/backup/users.bak" <<EOF
# Acme Widgets user export - DO NOT COMMIT
# format: user:sha512crypt
webadmin:$h1
deploy:$h2
billing:$h3
EOF
fi
chmod 0644 "$WEBROOT/backup/users.bak"

# ---------------------------------------------------------------------------
# 5. Local privilege-escalation set-ups on the VM (for user intern)
# ---------------------------------------------------------------------------
# Flags only root can read directly.
for f in sudo suid cron path; do
  [ -s "/root/ehb-flags/flag-$f.txt" ] || mkflag > "/root/ehb-flags/flag-$f.txt"
done
chown root:root /root/ehb-flags/*.txt
chmod 0600 /root/ehb-flags/*.txt

# (a) sudo rule for a GTFOBins-style binary: find
echo 'intern ALL=(ALL) NOPASSWD: /usr/bin/find' > /etc/sudoers.d/ehb-intern
chmod 0440 /etc/sudoers.d/ehb-intern
visudo -cf /etc/sudoers.d/ehb-intern >/dev/null

# (b) a SUID-root copy of base64, renamed to look like an ops helper
cp -f /usr/bin/base64 /usr/local/bin/ehb-backup
chown root:root /usr/local/bin/ehb-backup
chmod 4755 /usr/local/bin/ehb-backup

# (c) a root cron job that runs a world-writable script
cat > /opt/ehb/maintenance.sh <<'EOF'
#!/bin/bash
# Nightly maintenance: clear old scratch files from /tmp.
find /tmp -maxdepth 1 -type f -name 'ehb-scratch-*' -mmin +60 -delete 2>/dev/null
EOF
chown root:root /opt/ehb/maintenance.sh
chmod 0777 /opt/ehb/maintenance.sh          # the bug: anyone can rewrite it
printf '* * * * * root /opt/ehb/maintenance.sh\n' > /etc/cron.d/ehb-maintenance
chmod 0644 /etc/cron.d/ehb-maintenance
chown root:root /etc/cron.d/ehb-maintenance

# (d) a root cron job whose PATH starts with a world-writable directory
cat > /opt/ehb/report.sh <<'EOF'
#!/bin/bash
# Collect a status report for the ops dashboard.
export PATH=/opt/ehb/bin:$PATH
ehb-collect >> /var/log/ehb-report.log 2>&1
EOF
chown root:root /opt/ehb/report.sh
chmod 0755 /opt/ehb/report.sh               # script itself is NOT writable
chown root:root /opt/ehb/bin
chmod 0777 /opt/ehb/bin                      # the bug: the PATH dir is writable
rm -f /opt/ehb/bin/ehb-collect              # starts missing; intern plants it
printf '* * * * * root /opt/ehb/report.sh\n' > /etc/cron.d/ehb-report
chmod 0644 /etc/cron.d/ehb-report
chown root:root /etc/cron.d/ehb-report

# ---------------------------------------------------------------------------
# 6. (Re)start the target namespace and its services
# ---------------------------------------------------------------------------
systemctl stop ehb-web ehb-banner 2>/dev/null || true
ip netns del "$NS" 2>/dev/null || true
ip link del ehb-veth 2>/dev/null || true

ip netns add "$NS"
ip link add ehb-veth type veth peer name ehb-veth-ns
ip link set ehb-veth-ns netns "$NS"
ip addr add "$HOST_IP/24" dev ehb-veth
ip link set ehb-veth up
ip netns exec "$NS" ip addr add "$TGT_IP/24" dev ehb-veth-ns
ip netns exec "$NS" ip link set lo up
ip netns exec "$NS" ip link set ehb-veth-ns up

systemd-run --collect --unit=ehb-web \
  ip netns exec "$NS" python3 "$WEBROOT/app.py" "$TGT_IP" 8080 >/dev/null
systemd-run --collect --unit=ehb-banner \
  ip netns exec "$NS" python3 "$WEBROOT/banner.py" "$TGT_IP" 9000 "$BANNER" >/dev/null

# ---------------------------------------------------------------------------
# 7. Verify the scene is ready (fail loudly if not)
# ---------------------------------------------------------------------------
for i in 1 2 3 4 5 6 7 8; do
  curl -s --max-time 2 "http://$TGT_IP:8080/robots.txt" | grep -q Disallow && break
  sleep 1
done
curl -s --max-time 3 "http://$TGT_IP:8080/robots.txt" | grep -q Disallow \
  || { echo "web target did not come up on $TGT_IP:8080" >&2; exit 1; }
id intern >/dev/null 2>&1 || { echo "user intern missing" >&2; exit 1; }
test -s /root/ehb-flags/flag-sudo.txt || { echo "flags missing" >&2; exit 1; }
test -s "$WEBROOT/backup/users.bak" || { echo "backup missing" >&2; exit 1; }

echo "==> Ready ($VARIANT): target $TGT_IP  web:8080  banner:9000  (banner: $BANNER)"
echo "==> User 'intern' and flags in /root/ehb-flags are set up. Advisory feed: $ADV"
