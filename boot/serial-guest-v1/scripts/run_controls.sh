#!/usr/bin/env bash
# Retired serial-guest-v1 control runner.
# The lane's Python synthetic-negative generator and serial-readiness helper
# were removed under the no-Python-files rule. This script fails closed and
# invokes no interpreter, compiler, emitter, or QEMU. Frozen pre-retirement
# control evidence remains in the lane; a Blood replacement is pending.
set -euo pipefail
HERE="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)"
BASE="$(CDPATH= cd -- "$HERE/.." && pwd -P)"
ROOT="$(CDPATH= cd -- "$BASE/../.." && pwd -P)"
for d in "$ROOT/.bloodos" "$ROOT/.bloodos/tmp"; do
  [ ! -L "$d" ] || { echo "serial-guest-v1: refusing symlinked scratch path $d" >&2; exit 2; }
done
echo "serial-guest-v1: retired; Python control tooling was removed and no active control command exists" >&2
exit 2
