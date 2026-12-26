#!/bin/bash
# Reproducible verification for components/memory (host-process tests + standalone direct-x64
# build/run). This does not boot a guest; guest handoff is documented in README.md.
set -eu

ROOT="$(cd "$(dirname "$0")" && pwd)"
TOOL="${BLOODOS_TOOLCHAIN:-$HOME/.cache/tmp/opencode/bloodos-toolchain}"
if [ -f "$TOOL/env.sh" ]; then
    # shellcheck disable=SC1090
    . "$TOOL/env.sh"
fi
BLOOD="${BLOOD:-$TOOL/v0.0.23/blood}"
WORK="${BLOODOS_MEMORY_WORK:-$HOME/.cache/tmp/opencode/bloodos-memory-lane/test}"
rm -rf "$WORK"
mkdir -p "$WORK"
cleanup() { rm -rf "$WORK"; }
trap cleanup EXIT

if [ ! -x "$BLOOD" ]; then
    echo "memory/test: missing Blood compiler at $BLOOD" >&2
    exit 2
fi

cd "$ROOT"

echo "== Blood check (pinned $( "$BLOOD" --version 2>/dev/null || echo unknown )) =="
"$BLOOD" check .
echo "PASS blood check"

echo "== Blood tests (VM engine, pure package caps: []) =="
"$BLOOD" test --engine vm .
echo "PASS blood test"

echo "== Standalone direct-x64 build without Clang on PATH =="
if PATH="/usr/bin:/bin" command -v clang >/dev/null 2>&1; then
    echo "memory/test: clang unexpectedly on stripped PATH" >&2
    exit 1
fi
PATH="/usr/bin:/bin" BLOOD_DEV_BACKEND=x64 BLOOD_DEV_STANDALONE=1 \
    "$BLOOD" build --dev memory.demo.main -o "$WORK/memory-demo-x64"
test -x "$WORK/memory-demo-x64"
echo "PASS standalone build"

echo "== Standalone binary properties and run =="
file "$WORK/memory-demo-x64"
readelf -d "$WORK/memory-demo-x64"
readelf -l "$WORK/memory-demo-x64"
set +e
ldd "$WORK/memory-demo-x64" 2>&1
ldd_rc=$?
"$WORK/memory-demo-x64"
run_rc=$?
set -e
echo "ldd_exit=$ldd_rc"
echo "standalone_run_exit=$run_rc"
test "$run_rc" -eq 0
if ! file "$WORK/memory-demo-x64" | grep -q "statically linked"; then
    echo "memory/test: standalone binary is not static" >&2
    exit 1
fi
if ! readelf -d "$WORK/memory-demo-x64" | grep -qi "no dynamic section"; then
    echo "memory/test: standalone binary has a dynamic section" >&2
    exit 1
fi
if readelf -l "$WORK/memory-demo-x64" | grep -q "LOAD.*RW"; then
    echo "memory/test: standalone binary has a writable load segment" >&2
    exit 1
fi
if strings -a "$WORK/memory-demo-x64" | grep -Eiq 'libc\.so|ld-linux|glibc'; then
    echo "memory/test: standalone binary contains foreign libc strings" >&2
    exit 1
fi
sha256sum "$WORK/memory-demo-x64"
echo "PASS standalone run and guest-core binary checks"
echo "memory/test: all checks passed"
