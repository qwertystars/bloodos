#!/bin/bash
# Retired overlay boot/test.sh for toolchain/guest-decoder-v1.
# The overlay's Python evaluation copies and the package's Python verification
# and fixture helpers were removed under the no-Python-files rule. This entry
# point fails closed and invokes no interpreter, compiler, QEMU, heavy gate, or
# helper that depends on Python. Blood overlay sources and frozen pre-retirement
# evidence remain in the package; a Blood replacement verification gate is
# pending.
set -euo pipefail
SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)"
printf 'boot/test (guest-decoder-v1 overlay): retired; Python-backed verification was removed and no active gate exists (dir=%s)\n' "$SCRIPT_DIR" >&2
exit 2
