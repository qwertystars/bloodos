#!/usr/bin/env bash
# RETIRED single-use reduced-bootstrap wrapper.
# The Python watchdog and its Landlock/cgroup/PSI enforcement were removed with
# the Python retirement. No Blood-native replacement exists, so this script
# fails closed before any attempt/scratch/compiler action.
set -euo pipefail
printf 'reduced-bootstrap: RETIRED: Python watchdog removed; no Blood-native watchdog is available; refusing before any attempt action (reduced coverage; see verification/boot/compiler-memory/README.md)\n' >&2
exit 2
