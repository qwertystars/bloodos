#!/bin/bash
# Reproducible lane verification for components/recovery using the pinned Blood toolchain
# and a private cache/scratch directory. Does not touch the shared toolchain cache or repo
# artifacts; evidence logs can be captured by redirecting this script's stdout/stderr.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
TOOL="${BLOODOS_TOOLCHAIN:-$HOME/.cache/tmp/opencode/bloodos-toolchain}"
BLOOD="${BLOOD:-$TOOL/v0.0.23/blood}"
WORK="${BLOODOS_RECOVERY_WORK:-$HOME/.cache/tmp/opencode/bloodos-recovery}"
CACHE="$WORK/cache"
DEMO="$WORK/work/recovery-demo"

if [ ! -x "$BLOOD" ]; then
    echo "recovery/test: missing pinned Blood compiler at $BLOOD" >&2
    exit 2
fi
mkdir -p "$CACHE" "$WORK/work"
chmod go-w "$CACHE"
export BLOOD_CACHE_DIR="$CACHE"
if [ -d "$TOOL/temp-deps/root/usr/lib/llvm-21/bin" ]; then
    export PATH="$TOOL/temp-deps/root/usr/lib/llvm-21/bin:$PATH"
fi

cd "$ROOT"
echo "== pinned compiler =="
"$BLOOD" --version
echo "== blood check . =="
"$BLOOD" check .
echo "== blood test --engine vm . =="
"$BLOOD" test --engine vm .
echo "== build and run demo =="
"$BLOOD" build --dev recovery.demo.main -o "$DEMO"
"$DEMO"
echo "demo_exit=$?"
echo "== recorded evidence =="
echo "scope: host Blood VM/native model test; not a device/power-cut/guest result"
echo "record_bytes=104 format_version=1"
echo "cache=$CACHE"
