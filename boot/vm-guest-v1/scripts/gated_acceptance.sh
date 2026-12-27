#!/bin/bash
# Retired gated acceptance control for boot/vm-guest-v1.
# The lane's Python lightweight and evidence verifiers were removed under the
# no-Python-files rule. This script fails closed and invokes no interpreter,
# heavy gate, compiler, or QEMU. Frozen pre-retirement evidence remains; a
# Blood replacement acceptance path is pending.
set -euo pipefail

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)"
OVERLAY="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd -P)"
ROOT="$(CDPATH= cd -- "$SCRIPT_DIR/../../.." && pwd -P)"
[ "$SCRIPT_DIR" = "$ROOT/boot/vm-guest-v1/scripts" ] || {
    echo "vm-guest-v1: unexpected script location" >&2; exit 2; }
for d in "$ROOT/.bloodos" "$ROOT/.bloodos/work"; do
    [ ! -L "$d" ] || { echo "vm-guest-v1: refusing symlinked scratch path $d" >&2; exit 2; }
done
echo "vm-guest-v1: retired; Python gated-acceptance tooling was removed and no active acceptance path exists" >&2
exit 2
