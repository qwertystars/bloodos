#!/bin/bash
# Reproducible portable lightweight runner for the opt-in boot/task-guest-v1
# scheduler/IPC overlay. No compiler/emitter build, QEMU, heavy scope, network,
# Git writes, or external scratch. Scratch stays under checkout
# .bloodos/work/team-task-integration and is removed on exit.
set -euo pipefail

BASE_REL="boot/task-guest-v1"
SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)"
ROOT="$(CDPATH= cd -- "$SCRIPT_DIR/../.." && pwd -P)"
BASE="$ROOT/$BASE_REL"
SCRATCH="$ROOT/.bloodos/work/team-task-integration"
[ "$SCRIPT_DIR" = "$BASE" ] || {
    echo "task-guest-v1: unexpected lane directory" >&2
    exit 2
}
[ ! -L "$SCRIPT_DIR" ] || { echo "task-guest-v1: symlinked lane refused" >&2; exit 2; }
for p in "$ROOT/.bloodos" "$ROOT/.bloodos/work" "$SCRATCH"; do
    [ ! -L "$p" ] || { echo "task-guest-v1: symlinked scratch path refused: $p" >&2; exit 2; }
done
case "$SCRATCH/" in
    "$ROOT/.bloodos/private/"*) echo "task-guest-v1: private scratch refused" >&2; exit 2;;
esac

mkdir -p "$SCRATCH"
rm -rf "$SCRATCH/tmp" "$SCRATCH/cache"
mkdir -p -m 0700 "$SCRATCH/tmp" "$SCRATCH/cache"
export TMPDIR="$SCRATCH/tmp" TMP="$SCRATCH/tmp" TEMP="$SCRATCH/tmp"
export XDG_CACHE_HOME="$SCRATCH/cache"
export PYTHONDONTWRITEBYTECODE=1
unset BLOOD_CACHE_DIR BLOOD_PKG_CACHE 2>/dev/null || true
cleanup() {
    rm -rf "$SCRATCH"
    rm -rf "$BASE/__pycache__" "$BASE/tools/__pycache__" "$BASE/tests/__pycache__"
}
trap cleanup EXIT

python3 -B "$BASE/verify_lightweight.py"
echo "task-guest-v1: PASS evidence/lightweight.txt"
