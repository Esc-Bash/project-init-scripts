#!/usr/bin/env bash
# setup.sh: prepare a fresh escbash VM for "Database Fundamentals for DevOps".
#
# Runs on: the learner's linux-devops-basic VM, as root.
# Touches: installs the sqlite3 package (Ubuntu apt), creates /root/db/,
#          /root/db/answers/ and /root/db/ops.db.
# Safe to run again: it never deletes your work. Use --reset to rebuild
# ops.db from the seed (this throws away changes you made inside ops.db).
#
#   curl -fsSL https://raw.githubusercontent.com/Esc-Bash/project-init-scripts/main/database-fundamentals/setup.sh | bash
set -euo pipefail

BASE="${DBF_BASE:-https://raw.githubusercontent.com/Esc-Bash/project-init-scripts/main/database-fundamentals}"
SEED_SHA256="35c5ba11a330947c1d6c452d228c3b9b5e2c3d5a2e76e86966dd997d55e503fe"
DB_DIR=/root/db
DB="$DB_DIR/ops.db"

if ! command -v sqlite3 >/dev/null 2>&1; then
  echo "==> Installing sqlite3 from Ubuntu's package repository"
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq sqlite3 >/dev/null
fi

mkdir -p "$DB_DIR/answers"

if [ "${1:-}" = "--reset" ]; then
  rm -f "$DB"
fi

if [ ! -s "$DB" ]; then
  echo "==> Downloading the sample data (ops-seed.sql)"
  curl -fsSL "$BASE/ops-seed.sql" -o "$DB_DIR/ops-seed.sql"
  echo "$SEED_SHA256  $DB_DIR/ops-seed.sql" | sha256sum -c --quiet - \
    || { echo "ops-seed.sql checksum mismatch: refusing to load it" >&2; exit 1; }
  sqlite3 "$DB" < "$DB_DIR/ops-seed.sql"
fi

echo "==> Ready: $(sqlite3 --version | cut -d' ' -f1) and $DB"
sqlite3 "$DB" "SELECT 'tables: ' || count(*) FROM sqlite_schema WHERE type = 'table';"
