#!/bin/bash
# Retired isolated gated runner for boot/vm-guest-v1.
# The lane's Python provenance, staging, review, fixture, evidence, and status
# helpers were removed under the no-Python-files rule. This script fails closed
# and invokes no interpreter, heavy gate, compiler, QEMU, or external helper.
# Blood sources and frozen pre-retirement evidence remain; a Blood replacement
# runner is pending.
set -euo pipefail

OVERLAY="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)"
ROOT="$(CDPATH= cd -- "$OVERLAY/../.." && pwd -P)"
[ "$OVERLAY" = "$ROOT/boot/vm-guest-v1" ] || {
    echo "vm-guest-v1: unexpected overlay location" >&2; exit 2; }
for d in "$ROOT/.bloodos" "$ROOT/.bloodos/work"; do
    [ ! -L "$d" ] || { echo "vm-guest-v1: refusing symlinked scratch path $d" >&2; exit 2; }
done
echo "vm-guest-v1: retired; Python gated-run tooling was removed and no active runner exists" >&2
exit 2
