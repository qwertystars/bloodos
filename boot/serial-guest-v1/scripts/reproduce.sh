#!/usr/bin/env bash
# Retired heavy-gated reproduction/acceptance entry point for
# boot/serial-guest-v1. The lane's Python staging, arm-extraction, source,
# evidence, and cross-version verifiers were removed under the no-Python-files
# rule, and the overlay boot/test.sh copy is a fail-closed retirement stub.
# This script invokes no interpreter, heavy gate, compiler, or QEMU. Frozen
# pre-retirement evidence and provenance remain in the lane; a Blood
# replacement reproduction path is pending.
set -euo pipefail
HERE="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)"
BASE="$(CDPATH= cd -- "$HERE/.." && pwd -P)"
ROOT="$(CDPATH= cd -- "$BASE/../.." && pwd -P)"
for d in "$ROOT/.bloodos" "$ROOT/.bloodos/tmp"; do
  [ ! -L "$d" ] || { echo "serial-guest-v1: refusing symlinked scratch path $d" >&2; exit 2; }
done
echo "serial-guest-v1: retired; Python reproduction tooling was removed and no active reproduction command exists" >&2
exit 2
