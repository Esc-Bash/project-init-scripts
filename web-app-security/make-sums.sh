#!/usr/bin/env bash
# make-sums.sh: author-only. Rebuild notes-app/SHA256SUMS and
# notes-app-v2/SHA256SUMS after you change any app file, and write their
# sha256 into setup.sh. Publish setup.sh and both app folders together.
set -euo pipefail
cd "$(dirname "$0")"
for dir in notes-app notes-app-v2; do
  (cd "$dir" && find . -type f ! -name SHA256SUMS ! -name '*.pyc' ! -path '*/__pycache__/*' \
     ! -name notes.db ! -name security.log ! -name secret.key ! -name VERSION \
     | sed 's|^\./||' | LC_ALL=C sort | xargs sha256sum > SHA256SUMS)
done
v1=$(sha256sum notes-app/SHA256SUMS | cut -d' ' -f1)
v2=$(sha256sum notes-app-v2/SHA256SUMS | cut -d' ' -f1)
sed -i -E "s/^V1_SUMS_SHA256=\"[^\"]*\"/V1_SUMS_SHA256=\"$v1\"/; s/^V2_SUMS_SHA256=\"[^\"]*\"/V2_SUMS_SHA256=\"$v2\"/" setup.sh
echo "V1_SUMS_SHA256=$v1"
echo "V2_SUMS_SHA256=$v2"
