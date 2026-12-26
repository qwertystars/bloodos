#!/bin/bash
# Reproducible lane verification for components/elf. Uses a private compiler cache/scratch
# under ~/.cache/tmp/opencode/bloodos-elf-lane and cleans it on exit. Does not execute Ubuntu
# payloads or package maintainer scripts; fixture preparation is static and hash-verified.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
TOOL="${BLOODOS_TOOLCHAIN:-$HOME/.cache/tmp/opencode/bloodos-toolchain}"
BLOOD="${BLOOD:-$TOOL/v0.0.23/blood}"
WORK="${BLOODOS_ELF_WORK:-$HOME/.cache/tmp/opencode/bloodos-elf-lane}"
CACHE="$WORK/cache"
DB="$WORK/db"
DEMO="$WORK/work/elf-demo-x64"

if [ ! -x "$BLOOD" ]; then
    echo "elf/test: missing pinned Blood compiler at $BLOOD" >&2
    exit 2
fi
rm -rf "$WORK"
mkdir -p "$CACHE" "$DB" "$WORK/work"
chmod 700 "$WORK" "$CACHE" "$DB"
cleanup() { rm -rf "$WORK"; }
trap cleanup EXIT
export BLOOD_CACHE_DIR="$CACHE"
if [ -d "$TOOL/temp-deps/root/usr/lib/llvm-21/bin" ]; then
    export PATH="$TOOL/temp-deps/root/usr/lib/llvm-21/bin:$PATH"
fi

cd "$ROOT"

echo "== static fixture hash verification (no package code execution) =="
python3 -B scripts/extract_fixtures.py --check
echo "PASS fixture verification"

echo "== fixture extractor tests (Python stdlib, private byte handling) =="
python3 -B -m unittest discover -s tests -v
echo "PASS fixture tests"

echo "== Blood check (pinned $("$BLOOD" --version 2>/dev/null || echo unknown)) =="
"$BLOOD" --db "$DB" check .
echo "PASS blood check"

echo "== Blood lint =="
"$BLOOD" --db "$DB" lint .
echo "PASS blood lint"

echo "== Blood tests (VM engine, pure package caps: []) =="
timeout 120 "$BLOOD" --db "$DB" test --engine vm .
echo "PASS blood test"

echo "== Standalone direct-x64 build without Clang on PATH =="
if PATH="/usr/bin:/bin" command -v clang >/dev/null 2>&1; then
    echo "elf/test: clang unexpectedly on stripped PATH" >&2
    exit 1
fi
PATH="/usr/bin:/bin" BLOOD_CACHE_DIR="$CACHE" BLOOD_DEV_BACKEND=x64 BLOOD_DEV_STANDALONE=1 \
    "$BLOOD" --db "$DB" build --dev elf.demo.main -o "$DEMO"
test -x "$DEMO"
echo "PASS standalone build"

echo "== Standalone binary properties and host-run demo =="
file "$DEMO"
readelf -d "$DEMO"
readelf -l "$DEMO"
set +e
ldd "$DEMO" 2>&1
ldd_rc=$?
"$DEMO"
run_rc=$?
set -e
echo "ldd_exit=$ldd_rc"
echo "standalone_run_exit=$run_rc"
test "$run_rc" -eq 0
if ! file "$DEMO" | grep -q "statically linked"; then
    echo "elf/test: standalone binary is not static" >&2
    exit 1
fi
if ! readelf -d "$DEMO" | grep -qi "no dynamic section"; then
    echo "elf/test: standalone binary has a dynamic section" >&2
    exit 1
fi
if readelf -l "$DEMO" | grep -q "LOAD.*RW"; then
    echo "elf/test: standalone binary has a writable load segment" >&2
    exit 1
fi
if strings -a "$DEMO" | grep -Eiq 'libc\.so|ld-linux|glibc'; then
    echo "elf/test: standalone binary contains foreign libc strings" >&2
    exit 1
fi
echo "PASS standalone host-run and guest-core binary checks"
echo "elf/test: all checks passed"
