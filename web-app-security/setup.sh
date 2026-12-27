#!/usr/bin/env bash
# setup.sh: prepare a fresh escbash VM for "Web Application Security".
#
# Runs on: the learner's linux-devops-basic VM, as root.
# Touches: installs python3-flask and sqlite3 (Ubuntu apt), creates
#          /root/webapp/notes/ (the Notes app) and /root/webapp/internal/
#          (a pretend cloud metadata service), writes /usr/local/bin/notes-restart,
#          and runs two transient systemd units:
#            escbash-notes     the Notes app on 127.0.0.1:5000
#            escbash-metadata  the pretend metadata service on 127.0.0.1:5001
# Safe to run again: it never overwrites your changes to the app. Use --reset
# to throw the app folder away and install it fresh.
#
#   curl -fsSL https://raw.githubusercontent.com/Esc-Bash/project-init-scripts/main/web-app-security/setup.sh | bash
#   curl -fsSL .../setup.sh | bash -s -- v2          # Notes 2.0, for the projects
#   curl -fsSL .../setup.sh | bash -s -- --reset     # start over with a clean app
set -euo pipefail

BASE="${WAPP_BASE:-https://raw.githubusercontent.com/Esc-Bash/project-init-scripts/main/web-app-security}"
# sha256 of notes-app/SHA256SUMS and notes-app-v2/SHA256SUMS. Each SHA256SUMS
# file in turn lists the sha256 of every file of that app version.
V1_SUMS_SHA256="c01d1ac171c4a717f6c860d7072a746c887a37683d44e33c0e12e5cedb480d3d"
V2_SUMS_SHA256="4cd3bfdd3542cc23afcbd346460d28162907269b957ef3c608aa7b8ea05d5d54"

APP=/root/webapp/notes
INTERNAL=/root/webapp/internal
VERSION=v1
RESET=0
for arg in "$@"; do
  case "$arg" in
    v1|v2) VERSION="$arg" ;;
    --reset) RESET=1 ;;
    *) echo "usage: setup.sh [v1|v2] [--reset]" >&2; exit 2 ;;
  esac
done
if [ "$VERSION" = v1 ]; then SRC=notes-app; SUMS_SHA256="$V1_SUMS_SHA256"; else SRC=notes-app-v2; SUMS_SHA256="$V2_SUMS_SHA256"; fi

if ! python3 -c 'import flask' 2>/dev/null || ! command -v sqlite3 >/dev/null 2>&1; then
  echo "==> Installing python3-flask and sqlite3 from Ubuntu's package repository"
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq python3-flask sqlite3 >/dev/null
fi

if [ "$RESET" = 1 ]; then
  echo "==> --reset: removing $APP"
  systemctl stop escbash-notes 2>/dev/null || true
  rm -rf "$APP"
fi

if [ -f "$APP/VERSION" ] && [ "$(cat "$APP/VERSION")" != "$VERSION" ]; then
  echo "$APP holds Notes $(cat "$APP/VERSION"), not $VERSION. Run setup.sh with $VERSION --reset to replace it." >&2
  exit 1
fi

if [ ! -f "$APP/app.py" ]; then
  echo "==> Downloading Notes $VERSION and checking every file's sha256"
  tmp=$(mktemp -d)
  curl -fsSL "$BASE/$SRC/SHA256SUMS" -o "$tmp/SHA256SUMS"
  echo "$SUMS_SHA256  $tmp/SHA256SUMS" | sha256sum -c --quiet - \
    || { echo "SHA256SUMS checksum mismatch: refusing to install" >&2; exit 1; }
  while read -r _sum path; do
    mkdir -p "$tmp/$(dirname "$path")"
    curl -fsSL "$BASE/$SRC/$path" -o "$tmp/$path"
  done < "$tmp/SHA256SUMS"
  (cd "$tmp" && sha256sum -c --quiet SHA256SUMS) \
    || { echo "a file of the app has the wrong checksum: refusing to install" >&2; exit 1; }
  mkdir -p "$(dirname "$APP")"
  rm -rf "$APP"
  mv "$tmp" "$APP"
  chmod 755 "$APP"
  echo "$VERSION" > "$APP/VERSION"
fi

if [ "$VERSION" = v2 ] && [ ! -s "$APP/secret.key" ]; then
  openssl rand -hex 32 > "$APP/secret.key"
  chmod 600 "$APP/secret.key"
fi

if [ ! -s "$APP/notes.db" ]; then
  sqlite3 "$APP/notes.db" < "$APP/seed.sql"
fi

# A pretend cloud metadata service. On a real cloud VM this is 169.254.169.254
# and it hands out the machine's credentials. Here it is 127.0.0.1:5001, and
# the keys are the AWS documentation examples, not real keys.
mkdir -p "$INTERNAL/latest/meta-data/iam/security-credentials"
echo "notes-prod-01" > "$INTERNAL/latest/meta-data/hostname"
echo "notes-role" > "$INTERNAL/latest/meta-data/iam/security-credentials/index.html"
cat > "$INTERNAL/latest/meta-data/iam/security-credentials/notes-role" <<'EOF'
{
  "Code": "Success",
  "Type": "AWS-HMAC",
  "AccessKeyId": "AKIAIOSFODNN7EXAMPLE",
  "SecretAccessKey": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
  "Expiration": "2027-01-01T00:00:00Z"
}
EOF
if ! ss -tln | grep -q '127.0.0.1:5001 '; then
  systemctl reset-failed escbash-metadata 2>/dev/null || true
  systemd-run --quiet --collect --unit=escbash-metadata \
    /usr/bin/python3 -m http.server 5001 --bind 127.0.0.1 --directory "$INTERNAL"
fi

cat > /usr/local/bin/notes-restart <<'EOF'
#!/usr/bin/env bash
# notes-restart: (re)start the Notes app after you change it.
# Checks app.py for Python errors first, then restarts the escbash-notes unit
# and waits until the app answers on http://127.0.0.1:5000.
cd /root/webapp/notes || { echo "/root/webapp/notes is missing: run the course setup script" >&2; exit 1; }
if ! python3 -m py_compile app.py; then
  echo "app.py has a Python error (see above). Fix it, then run notes-restart again." >&2
  exit 1
fi
systemctl stop escbash-notes 2>/dev/null
systemctl reset-failed escbash-notes 2>/dev/null
systemd-run --quiet --collect --unit=escbash-notes \
  --property=WorkingDirectory=/root/webapp/notes /usr/bin/python3 /root/webapp/notes/app.py
for _ in $(seq 1 20); do
  if curl -s -o /dev/null http://127.0.0.1:5000/login; then
    echo "Notes is running on http://127.0.0.1:5000"
    exit 0
  fi
  sleep 0.5
done
echo "Notes did not start. The last lines of its log:" >&2
journalctl -u escbash-notes -n 20 --no-pager >&2
exit 1
EOF
chmod 755 /usr/local/bin/notes-restart

/usr/local/bin/notes-restart
echo "==> Ready: Notes $VERSION in $APP, $(python3 -c 'import importlib.metadata as m; print("Flask", m.version("flask"))')"
