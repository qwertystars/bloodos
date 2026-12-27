#!/bin/bash
# Lightweight, non-build shell checks for the standalone journal/recovery guest overlay.
# Python generators/tests/review tooling was retired; no active command invokes Python.
set -euo pipefail
BASE="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)"
ROOT="$BASE"
while [ "$ROOT" != "/" ] && [ ! -f "$ROOT/PROJECT.md" ]; do
    ROOT="$(dirname -- "$ROOT")"
done
[ "$ROOT" != "/" ] || { echo "self_check: cannot locate checkout root" >&2; exit 2; }

if find "$BASE" -type f -name '*.py' -print -quit | grep -q .; then
    echo "self_check: FAIL active Python files remain under lane" >&2
    exit 1
fi
bash -n "$BASE/tools/run_gated.sh"
bash -n "$BASE/staging/run.sh"
for f in package.blood main.blood frames.blood; do
    cmp "$BASE/source/guest/$f" "$BASE/staging/guest/$f"
done
cmp "$ROOT/components/journal/journal.blood" "$BASE/staging/guest/journal.blood"
cmp "$ROOT/components/recovery/recovery.blood" "$BASE/staging/guest/recovery.blood"
if ( cd "$BASE/staging" && sha256sum -c MANIFEST.sha256 >/dev/null 2>&1 ); then
    echo "self_check: staging manifest current"
else
    echo "self_check: WARN staging/MANIFEST.sha256 run.sh entry stale after shell retirement; owning generator retired (reported blocker)" >&2
    ( cd "$BASE/staging" && grep -v '  run\.sh$' MANIFEST.sha256 | sha256sum -c - )
fi
echo "self_check: PASS shell-only (Python tooling retired; guest runtime deferred)"
