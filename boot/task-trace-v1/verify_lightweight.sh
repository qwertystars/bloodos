#!/bin/bash
# Lightweight static verification only for boot/task-trace-v1: no compiler,
# build, QEMU, GDB, heavy scopes, external scratch, or Git writes. Scratch
# stays under checkout .bloodos/work/team-trace-integration and is cleaned.
set -euo pipefail
SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)"
ROOT="$(CDPATH= cd -- "$SCRIPT_DIR/../.." && pwd -P)"
BASE="$ROOT/boot/task-trace-v1"
WORK="$ROOT/.bloodos/work/team-trace-integration"
[ "$SCRIPT_DIR" = "$BASE" ] || {
    echo "task-trace-v1: unexpected lane directory" >&2
    exit 2
}
[ ! -L "$SCRIPT_DIR" ] || { echo "task-trace-v1: symlinked lane refused" >&2; exit 2; }
for p in "$ROOT/.bloodos" "$ROOT/.bloodos/work" "$WORK"; do
    [ ! -L "$p" ] || { echo "task-trace-v1: symlinked scratch path refused: $p" >&2; exit 2; }
done
case "$WORK/" in
    "$ROOT/.bloodos/private/"*) echo "task-trace-v1: private scratch refused" >&2; exit 2;;
esac
exec python3 -B "$BASE/verify_lightweight.py" "$@"
