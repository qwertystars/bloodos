#!/usr/bin/env bash
# RETIRED single-use phase probe wrapper.
# The Python watchdog and its Landlock/cgroup/PSI enforcement were removed with
# the Python retirement. No Blood-native replacement exists, so this script
# fails closed before any probe/scratch/compiler action.
set -euo pipefail
printf 'phase-probe: RETIRED: Python watchdog removed; no Blood-native watchdog is available; refusing before any probe action (reduced coverage; see verification/boot/compiler-memory/README.md)\n' >&2
exit 2
