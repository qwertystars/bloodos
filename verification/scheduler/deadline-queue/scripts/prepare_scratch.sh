#!/bin/bash
# Portable lane-local gated scratch preparation with strict private modes and
# fail-closed ownership/mode/symlink/path-containment guards before invocation.
set -euo pipefail

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)"
# shellcheck disable=SC1091
. "$SCRIPT_DIR/cache_guard.sh"

SCR="${1:-}"
LANE="${2:-}"
LEAF="${3:-.gated-scratch}"
[ -n "$SCR" ] && [ -n "$LANE" ] || {
    cache_guard_fail "usage: prepare_scratch.sh <scratch> <lane> [leaf]"; exit 2
}
case "$LEAF" in
    ""|*/*|.|..) cache_guard_fail "scratch leaf invalid: $LEAF"; exit 2;;
esac

cache_guard_canonical_dir "$LANE" lane || exit 2
EXPECTED="$LANE/$LEAF"
[ "$SCR" = "$EXPECTED" ] || {
    cache_guard_fail "unexpected scratch path: $SCR (expected $EXPECTED)"; exit 2
}

if [ -L "$SCR" ]; then
    # Remove only the leaf symlink; never follow it into its target.
    rm -- "$SCR"
elif [ -e "$SCR" ]; then
    [ -d "$SCR" ] || { cache_guard_fail "scratch leaf is not a directory: $SCR"; exit 2; }
    cache_guard_private_dir "$SCR" scratch || exit 2
    rm -rf -- "$SCR"
fi
[ ! -e "$SCR" ] && [ ! -L "$SCR" ] || { cache_guard_fail "stale scratch remains"; exit 2; }

umask 077
mkdir -p -m 0700 -- "$SCR/work/tmp" "$SCR/work/.git" "$SCR/work/db" \
    "$SCR/work/workspace/scripts" "$SCR/cache/pkgcache" "$SCR/cache/xdg" \
    "$SCR/home" "$SCR/art"
chmod 700 -- "$SCR" "$SCR/work" "$SCR/work/tmp" "$SCR/work/.git" "$SCR/work/db" \
    "$SCR/work/workspace" "$SCR/work/workspace/scripts" "$SCR/cache" \
    "$SCR/cache/pkgcache" "$SCR/cache/xdg" "$SCR/home" "$SCR/art"

cache_guard_scratch_tree "$SCR" "$LANE" "$LEAF"
