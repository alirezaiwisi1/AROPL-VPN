#!/usr/bin/env bash
# Prints a release's notes: README.md's download table and the Android line
# under it (which APK to take), as the README has them. Its links are
# releases/latest/download/<fixed name>, so the table on every release, old
# ones included, fetches the newest files.
#
#   bash scripts/release-notes.sh
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

echo "## Download"
echo
# The table alone, from <table> to </table>.
awk '/^<table>/ { p = 1 } p { print } /^<\/table>/ && p { exit }' "$root/README.md"
echo
# The Android line of "Which file should I download?": processor-specific
# APKs first, and Universal does not install over one of them.
android="$(grep -m1 '^- \*\*Android:\*\*' "$root/README.md" || true)"
if [ -z "$android" ]; then
  echo "release-notes.sh: README.md has no '- **Android:**' line" >&2
  exit 1
fi
echo "$android"
