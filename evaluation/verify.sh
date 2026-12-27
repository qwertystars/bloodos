#!/bin/sh
# Shell-only policy and frozen-evidence checks for evaluation/.
# The Python evaluation harness is retired (see README.md); the Blood harness
# migration is pending. This check makes no writes and uses no Python.
set -eu

here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
cd "$here"

status=0

active_py=$(find . -type f \( -name '*.py' -o -name '*.pyc' \) -print)
if [ -n "$active_py" ]; then
  echo "FAIL: active Python files present under evaluation/:" >&2
  printf '%s\n' "$active_py" >&2
  status=1
else
  echo "PASS: no active Python files under evaluation/"
fi

pycache=$(find . -type d -name '__pycache__' -print)
if [ -n "$pycache" ]; then
  echo "FAIL: Python cache directories present under evaluation/:" >&2
  printf '%s\n' "$pycache" >&2
  status=1
else
  echo "PASS: no __pycache__ directories under evaluation/"
fi

if (cd results && sha256sum -c FROZEN_MANIFEST.sha256 >/dev/null); then
  echo "PASS: frozen manifest checksum verified"
else
  echo "FAIL: frozen manifest checksum verification failed" >&2
  status=1
fi

expected=$(awk -F': *' '
  /"file_count":/ { gsub(/,/, "", $2); print $2; exit }
' results/FROZEN_MANIFEST.json)
manifest_lines=$(awk '
  /"path":/ { p = $0; sub(/.*"path": *"/, "", p); sub(/".*/, "", p) }
  /"sha256":/ { h = $0; sub(/.*"sha256": *"/, "", h); sub(/".*/, "", h); if (p != "") { print h "  " p; p = "" } }
' results/FROZEN_MANIFEST.json | wc -l)
if [ -n "$expected" ] && [ "$manifest_lines" -eq "$expected" ]; then
  echo "PASS: frozen manifest lists $manifest_lines files"
else
  echo "FAIL: frozen manifest lists $manifest_lines files (expected ${expected:-unknown})" >&2
  status=1
fi

if awk '
  /"path":/ { p = $0; sub(/.*"path": *"/, "", p); sub(/".*/, "", p) }
  /"sha256":/ { h = $0; sub(/.*"sha256": *"/, "", h); sub(/".*/, "", h); if (p != "") { print h "  " p; p = "" } }
' results/FROZEN_MANIFEST.json | (cd results && sha256sum -c - >/dev/null); then
  echo "PASS: frozen manifest file hashes verified"
else
  echo "FAIL: frozen manifest file hash verification failed" >&2
  status=1
fi

exit "$status"
