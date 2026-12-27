#!/bin/bash
# Retired deferred gated runner for boot/task-trace-v1.
# The lane's Python build/capture/audit tooling was removed under the
# no-Python-files rule. This script fails closed and invokes no interpreter,
# heavy gate, compiler, QEMU, or GDB. Frozen pre-retirement runtime evidence
# remains under ../evidence/runtime/; a Blood replacement runner is pending.
set -euo pipefail

BASE_REL="boot/task-trace-v1"
WORK_REL=".bloodos/work/team-trace-integration"
SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)"
ROOT="$(CDPATH= cd -- "$SCRIPT_DIR/../../.." && pwd -P)"
BASE="$ROOT/$BASE_REL"
LABEL="${1:-gated}"
case "$LABEL" in *[!A-Za-z0-9._-]*|''|.|..|*..*) echo "task-trace-v1: invalid label" >&2; exit 2;; esac
[ "$SCRIPT_DIR" = "$BASE/runner" ] || {
    echo "task-trace-v1: unexpected runner directory" >&2
    exit 2
}
[ ! -L "$BASE" ] && [ ! -L "$BASE/runner" ] || {
    echo "task-trace-v1: symlinked lane/runner refused" >&2
    exit 2
}
for p in "$ROOT/.bloodos" "$ROOT/.bloodos/work" "$ROOT/$WORK_REL"; do
    [ ! -L "$p" ] || {
        echo "task-trace-v1: symlinked scratch path refused" >&2
        exit 2
    }
done
case "$ROOT/$WORK_REL/" in
    "$ROOT/.bloodos/private/"*) echo "task-trace-v1: private scratch refused" >&2; exit 2;;
esac
echo "task-trace-v1: retired; Python gated-run tooling was removed and no active runner exists" >&2
exit 2
