#!/bin/bash
# Prepare lane-local gated scratch with strict private modes (regression for
# external compiler cache fallback caused by a 0775 intermediate cache dir).
set -euo pipefail
SCR="$1"
case "$SCR" in
    */<scratch>) ;;
    *) printf 'prepare_scratch: unexpected scratch path: %s\n' "$SCR" >&2; exit 2;;
esac
umask 077
if [ -e "$SCR" ] || [ -L "$SCR" ]; then rm -rf "$SCR"; fi
mkdir -p -m 0700 "$SCR/work/tmp" "$SCR/work/.git" "$SCR/work/db" \
    "$SCR/work/workspace/scripts" "$SCR/cache/pkgcache" "$SCR/cache/xdg" \
    "$SCR/home" "$SCR/art"
chmod 700 "$SCR" "$SCR/work" "$SCR/work/tmp" "$SCR/work/.git" "$SCR/work/db" \
    "$SCR/work/workspace" "$SCR/work/workspace/scripts" "$SCR/cache" \
    "$SCR/cache/pkgcache" "$SCR/cache/xdg" "$SCR/home" "$SCR/art"
[ "$(stat -c %a "$SCR")" = "700" ]
[ "$(stat -c %a "$SCR/cache")" = "700" ]
[ "$(stat -c %a "$SCR/cache/pkgcache")" = "700" ]
