#!/bin/bash
# Retired deferred gated acceptance runner (pre-retirement staging copy).
# All active lane Python provenance/staging/geometry/disassembly/inspection/
# QEMU/evidence helpers were removed under the no-Python-files rule and
# preserved under .bloodos/work/python-retired/vfs-lanes/. This script fails
# closed and invokes no interpreter, heavy gate, compiler, or QEMU. Blood
# sources, fixtures, staged Blood copies, and frozen pre-retirement evidence
# remain intact; a Blood-native gated replacement is pending.
set -euo pipefail

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)"
OVERLAY="$(CDPATH= cd -- "$SCRIPT_DIR/../.." && pwd -P)"
ROOT="$(CDPATH= cd -- "$OVERLAY/../.." && pwd -P)"
[ "$SCRIPT_DIR" = "$ROOT/boot/vfs-guest-v1/staging/scripts" ] || {
    echo "vfs-guest-v1: unexpected staged script location" >&2; exit 2; }
[ "$OVERLAY" = "$ROOT/boot/vfs-guest-v1" ] || {
    echo "vfs-guest-v1: staged overlay outside checkout boot/vfs-guest-v1" >&2; exit 2; }
[ -f "$ROOT/PROJECT.md" ] || {
    echo "vfs-guest-v1: checkout root marker missing" >&2; exit 2; }
for d in "$ROOT/.bloodos" "$ROOT/.bloodos/work"; do
    [ ! -L "$d" ] || { echo "vfs-guest-v1: refusing symlinked scratch path $d" >&2; exit 2; }
done

echo "vfs-guest-v1: retired staged runner; Python gated-run tooling was removed and no active gated runner exists" >&2
exit 2
