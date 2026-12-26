#!/bin/bash
# Independent verification harness for components/recovery/.
#
# Uses only verification/recovery/ inputs plus the preserved cached Blood v0.0.23
# compiler. All compiler cache, cloned sources, and demo output live in a private
# scratch directory under ~/.cache/tmp/opencode/bloodos-recovery-verify/ and are
# removed on exit. The shared bloodos-toolchain cache and components/recovery/
# files are never modified.
set -euo pipefail

REPO="$(cd "$(dirname "$0")/../.." && pwd)"
TOOL="${BLOODOS_TOOLCHAIN:-$HOME/.cache/tmp/opencode/bloodos-toolchain}"
BLOOD="${BLOOD:-$TOOL/v0.0.23/blood}"
SCRATCH_PARENT="$HOME/.cache/tmp/opencode/bloodos-recovery-verify"
WORK="$SCRATCH_PARENT/run"
CACHE="$WORK/cache"

if [ ! -x "$BLOOD" ]; then
    echo "verification/recovery: missing cached Blood compiler at $BLOOD" >&2
    exit 2
fi

case "$SCRATCH_PARENT" in
    "$HOME/.cache/tmp/opencode/"*) ;;
    *)
        echo "verification/recovery: scratch root escaped approved cache path" >&2
        exit 2
        ;;
esac

cleanup() {
    rm -rf -- "$WORK"
    rmdir -- "$SCRATCH_PARENT" 2>/dev/null || true
}
trap cleanup EXIT

rm -rf -- "$WORK"
mkdir -p "$WORK/pkg" "$WORK/work" "$CACHE"
chmod go-w "$CACHE"
export BLOOD_CACHE_DIR="$CACHE"
if [ -d "$TOOL/temp-deps/root/usr/lib/llvm-21/bin" ]; then
    export PATH="$TOOL/temp-deps/root/usr/lib/llvm-21/bin:$PATH"
fi

echo "== pinned compiler =="
"$BLOOD" --version

echo "== component source hashes =="
sha256sum \
    "$REPO/components/recovery/recovery.blood" \
    "$REPO/components/recovery/recovery_tests.blood" \
    "$REPO/components/recovery/demo.blood" \
    "$REPO/components/recovery/package.blood" \
    "$REPO/components/recovery/evidence/test-run.log" \
    "$REPO/components/recovery/evidence/independent-probe.log"

echo "== preserved historical verification artifacts =="
sha256sum \
    "$REPO/verification/recovery/REPORT.md" \
    "$REPO/verification/recovery/evidence/test-run.log" \
    "$REPO/verification/recovery/RECHECK.md" \
    "$REPO/verification/recovery/evidence/recheck-test-run.log" \
    "$REPO/verification/recovery/probes/check_replay_ambiguous_conformance.blood" \
    "$REPO/verification/recovery/probes/explicit_recovery_conformance.blood"

echo "== verification probe hashes =="
sha256sum \
    "$REPO/verification/recovery/probes/check_replay_ambiguous_conformance.blood" \
    "$REPO/verification/recovery/probes/explicit_recovery_conformance.blood"

echo "== static boundary scan =="
if grep -nE 'std\.os\.Libc|\bextern\b|\bffi\b|\basm\b' \
    "$REPO/components/recovery/recovery.blood" \
    "$REPO/components/recovery/demo.blood" \
    "$REPO/components/recovery/package.blood"; then
    echo "verification/recovery: forbidden foreign/libc/asm/ffi pattern in source" >&2
    exit 1
fi
grep -n 'caps: \[\]' "$REPO/components/recovery/package.blood"

echo "== baseline component harness (private scratch override) =="
(
    cd "$REPO"
    BLOODOS_TOOLCHAIN="$TOOL" BLOOD="$BLOOD" \
        BLOODOS_RECOVERY_WORK="$WORK/baseline" \
        ./components/recovery/test.sh
)

echo "== independent adversarial package (component sources + verification tests only) =="
cp "$REPO/components/recovery/recovery.blood" "$WORK/pkg/"
cp "$REPO/components/recovery/demo.blood" "$WORK/pkg/"
cp "$REPO/components/recovery/package.blood" "$WORK/pkg/"
cp "$REPO"/verification/recovery/tests/*.blood "$WORK/pkg/"
(
    cd "$WORK/pkg"
    "$BLOOD" check .
    "$BLOOD" test --list .
    "$BLOOD" test --engine vm .
    "$BLOOD" build --dev recovery.demo.main -o "$WORK/work/independent-demo"
)
"$WORK/work/independent-demo"
echo "independent_demo_exit=$?"

echo "== independent conformance probe D1 (must pass) =="
D1_PROBE_PKG="$WORK/probe-d1"
mkdir -p "$D1_PROBE_PKG"
cp "$REPO/components/recovery/recovery.blood" "$D1_PROBE_PKG/"
cp "$REPO/components/recovery/demo.blood" "$D1_PROBE_PKG/"
cp "$REPO/components/recovery/package.blood" "$D1_PROBE_PKG/"
cp "$REPO/verification/recovery/probes/check_replay_ambiguous_conformance.blood" "$D1_PROBE_PKG/"
(
    cd "$D1_PROBE_PKG"
    "$BLOOD" check .
    "$BLOOD" test --engine vm .
)
echo "d1_conformance_probe_exit=0"

echo "== independent conformance probe D2 (must pass) =="
D2_PROBE_PKG="$WORK/probe-d2"
mkdir -p "$D2_PROBE_PKG"
cp "$REPO/components/recovery/recovery.blood" "$D2_PROBE_PKG/"
cp "$REPO/components/recovery/demo.blood" "$D2_PROBE_PKG/"
cp "$REPO/components/recovery/package.blood" "$D2_PROBE_PKG/"
cp "$REPO/verification/recovery/probes/explicit_recovery_conformance.blood" "$D2_PROBE_PKG/"
(
    cd "$D2_PROBE_PKG"
    "$BLOOD" check .
)
set +e
(
    cd "$D2_PROBE_PKG"
    "$BLOOD" test --engine vm .
)
d2_rc=$?
set -e
echo "d2_conformance_probe_exit=$d2_rc"
if [ "$d2_rc" -ne 0 ]; then
    echo "verification/recovery: D2 conformance probe failed; recheck D2 regression" >&2
    exit 1
fi

echo "== public I3-facing surface (grep from source) =="
grep -nE '^pub (fn|enum|struct|const)' "$REPO/components/recovery/recovery.blood"

echo "== recorded evidence =="
echo "scope: deterministic host Blood VM/native model over serialized bytes"
echo "not_claimed: block device/filesystem/journal/fsync, QEMU/guest boot, hardware power cut, G4"
echo "record_bytes=104 format_version=1"
echo "private_cache=$CACHE (removed on exit)"
