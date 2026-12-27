#!/bin/bash
# Retired overlay boot/test.sh for boot/serial-guest-v1.
# The overlay's Python hardening, serial-readiness, fixture, namespace, and
# artifact helpers were removed under the no-Python-files rule. This entry
# point fails closed and invokes no interpreter, compiler, QEMU, or helper that
# depends on Python. Blood sources and frozen evidence remain in the lane; a
# Blood replacement verification gate is pending.
set -euo pipefail
SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)"
echo "boot/test (serial-guest-v1 overlay): retired; Python-backed verification was removed and no active gate exists (dir=$SCRIPT_DIR)" >&2
exit 2
