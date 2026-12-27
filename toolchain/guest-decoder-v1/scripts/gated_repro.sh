#!/bin/bash
# Retired deferred gated reproduction entry point for toolchain/guest-decoder-v1.
# The package's Python verification, discovery, regression, overlay, and
# regeneration scripts were removed under the no-Python-files rule and
# preserved under .bloodos/work/python-retired/toolchain/. This script fails
# closed and invokes no interpreter, compiler, QEMU, heavy gate, or helper.
# Blood sources and frozen pre-retirement evidence remain; a Blood replacement
# verification/gated runner is pending.
set -euo pipefail
SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)"
LANE="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd -P)"
printf 'gated_repro: retired; Python verification tooling was removed and no active gated runner exists (dir=%s)\n' "$LANE" >&2
exit 2
