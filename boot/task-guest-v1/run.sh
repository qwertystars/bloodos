#!/bin/bash
# Retired reproducible lightweight runner for boot/task-guest-v1.
# The lane's Python verifier, generators, and tests were removed under the
# no-Python-files rule. This script fails closed and invokes no interpreter.
# Frozen pre-retirement evidence remains under evidence/; a Blood replacement
# runner has not been written.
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
echo "task-guest-v1: retired; Python verification tooling was removed and no active verifier exists" >&2
exit 2
