#!/bin/bash
# Retired entry point for boot/task-trace-v1.
# The lane's Python verifier was removed under the no-Python-files rule. This
# script remains fail-closed and invokes no interpreter or external tool.
# Frozen pre-retirement evidence remains under evidence/; a Blood replacement
# verifier has not been written.
set -euo pipefail
SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)"
ROOT="$(CDPATH= cd -- "$SCRIPT_DIR/../.." && pwd -P)"
BASE="$ROOT/boot/task-trace-v1"
[ "$SCRIPT_DIR" = "$BASE" ] || {
    echo "task-trace-v1: unexpected lane directory" >&2
    exit 2
}
[ ! -L "$SCRIPT_DIR" ] || { echo "task-trace-v1: symlinked lane refused" >&2; exit 2; }
echo "task-trace-v1: retired; Python verification tooling was removed and no active verifier exists" >&2
exit 2
