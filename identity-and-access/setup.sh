#!/usr/bin/env bash
# setup.sh: prepare a fresh escbash VM for "Identity and Access Management".
#
# Runs on: the learner's linux-devops-basic VM, as root.
#
#   curl -fsSL https://raw.githubusercontent.com/Esc-Bash/project-init-scripts/main/identity-and-access/setup.sh | bash -s project-2
#
# Scenes:
#   project-2  The capstone: a server with seven account problems for the
#              learner to find and fix. It creates users and groups, two
#              sudoers.d drop-ins (validated with visudo first), lab SSH keys
#              in /root/iam/laptop/, a root cron job and the HR list.
#
# Safety (see skills/identity-and-access/LAB-CONTRACT.md):
#   - never touches /etc/ssh/, root's authorized_keys, root's password or shell;
#   - the extra UID 0 account is appended AFTER root and has its own home;
#   - every sudoers file is checked with visudo -cf before it is installed;
#   - a marker file makes a second run print the Ready line and change nothing,
#     so it never undoes the learner's fixes.
set -euo pipefail

SCENE="${1:-}"
LAPTOP=/root/iam/laptop
AUDIT=/root/iam/audit

die() { echo "setup.sh: $*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "run me as root"

add_user() { # name comment shell [groups]
  id "$1" >/dev/null 2>&1 || useradd -m -c "$2" -s "$3" "$1"
  if [ -n "${4:-}" ]; then usermod -aG "$4" "$1"; fi
}

lab_key() { # name -> /root/iam/laptop/<name>_ed25519(.pub), no passphrase (lab only)
  [ -s "$LAPTOP/$1_ed25519.pub" ] || ssh-keygen -q -t ed25519 -N '' -C "$1@laptop" -f "$LAPTOP/$1_ed25519"
}

give_keys() { # account key-name...
  local u=$1; shift
  local home; home=$(getent passwd "$u" | cut -d: -f6)
  install -d -m 700 -o "$u" -g "$u" "$home/.ssh"
  : > "$home/.ssh/authorized_keys"
  for k in "$@"; do cat "$LAPTOP/${k}_ed25519.pub" >> "$home/.ssh/authorized_keys"; done
  chown "$u:$u" "$home/.ssh/authorized_keys"
  chmod 600 "$home/.ssh/authorized_keys"
}

sudoers_dropin() { # file content
  local t; t=$(mktemp)
  printf '%s\n' "$2" > "$t"
  visudo -cf "$t" >/dev/null || { rm -f "$t"; die "sudoers text for $1 is invalid"; }
  install -m 0440 "$t" "/etc/sudoers.d/$1"
  rm -f "$t"
}

scene_project_2() {
  local marker=/root/iam/.scene-project-2
  mkdir -p "$LAPTOP" "$AUDIT" /root/iam/archive
  chmod 700 "$LAPTOP"
  if [ -e "$marker" ]; then
    echo "==> The project-2 server was already set up; nothing changed."
    return
  fi

  echo "==> Creating teams and staff accounts"
  for g in payments web support; do groupadd -f "$g"; done
  add_user alice  "Alice Rao (payments)"  /bin/bash payments,sudo
  add_user bob    "Bob Mensah (support)"  /bin/bash support
  add_user nina   "Nina Patel (web)"      /bin/bash web,sudo
  add_user intern "Sam Ortiz (intern)"    /bin/bash web,sudo
  add_user kim    "Kim Lee (web)"         /bin/bash web,sudo
  add_user deploy "shared deploy account" /bin/bash
  id webadmin >/dev/null 2>&1 || useradd --system -m -d /var/lib/webadmin -s /usr/sbin/nologin -c "reloads nginx after config deploys" webadmin
  id guest >/dev/null 2>&1 || useradd -m -s /bin/bash -c "guest (old demo account)" guest
  passwd -d guest >/dev/null

  echo "==> Lab SSH keys (the private keys stand for the users' laptops)"
  for k in nina kim leo; do lab_key "$k"; done
  give_keys nina nina
  give_keys kim kim
  give_keys deploy nina leo

  echo "==> sudo rules"
  sudoers_dropin 40-webadmin "webadmin ALL=(root) NOPASSWD: /usr/bin/systemctl reload nginx"
  sudoers_dropin 99-debug "# added while debugging the nginx reload, 2026-03-02
webadmin ALL=(ALL) NOPASSWD: ALL"

  echo "==> Root cron job"
  cat > /usr/local/bin/cleanup.sh <<'SCRIPT'
#!/bin/sh
# Weekly cleanup of old temp files. Run by root from /etc/cron.d/cleanup.
find /tmp -maxdepth 1 -name '*.tmp' -mtime +7 -delete
SCRIPT
  chmod 0777 /usr/local/bin/cleanup.sh
  printf '# weekly temp cleanup\n30 3 * * 0 root /usr/local/bin/cleanup.sh\n' > /etc/cron.d/cleanup
  chmod 0644 /etc/cron.d/cleanup

  echo "==> An old maintenance account"
  if ! grep -q '^toor:' /etc/passwd; then
    mkdir -p /home/toor
    echo 'toor:x:0:0:maintenance:/home/toor:/bin/bash' >> /etc/passwd
    echo "toor:$(openssl passwd -6 'lab-only-maintenance-2026'):20000:0:99999:7:::" >> /etc/shadow
  fi

  echo "==> HR and service account lists"
  cat > "$AUDIT/hr-active-staff.txt" <<'TXT'
# Active staff on pay-01, exported from HR on 2026-12-20.
# Only engineers may be in the sudo group.
# account  name         team      role
alice      Alice Rao    payments  engineer
bob        Bob Mensah   support   support-agent
nina       Nina Patel   web       engineer
intern     Sam Ortiz    web       intern
TXT
  cat > "$AUDIT/service-accounts.txt" <<'TXT'
# Service accounts on pay-01 and their owners.
# account   owner  purpose
deploy      nina   shared deploy account; keys of active web engineers only
webadmin    nina   reloads nginx after a config deploy, nothing else
TXT

  touch "$marker"
}

case "$SCENE" in
  project-2) scene_project_2 ;;
  *) die "usage: setup.sh project-2" ;;
esac

visudo -c >/dev/null || die "sudoers check failed"
[ "$(awk -F: '$1 == "root" {print $3; exit}' /etc/passwd)" = 0 ] || die "root entry changed"
echo "==> Ready: the pay-01 audit scene is in place. Start with: cat $AUDIT/hr-active-staff.txt"
