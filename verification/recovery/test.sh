#!/bin/bash
# Independent verification harness for components/recovery/.
#
# Uses only verification/recovery/ inputs plus the preserved cached Blood v0.0.23
# compiler. All compiler cache, cloned sources, and demo output live in a private
# scratch directory under .bloodos/tmp/bloodos-recovery-verify/ and are
# removed on exit. The shared bloodos-toolchain cache and components/recovery/
# files are never modified.
#
# The retired Python coordination heavy-job gate and its marker acceptance were removed
# with the public Python tree. No reviewed Blood-native gate replacement exists yet, so
# this entry point fails closed unconditionally with exit 77 before any scratch write or
# external tool invocation. There is no environment-variable or marker bypass; the
# underlying verification suite below is preserved unchanged for a future reviewed gate.
set -euo pipefail

printf '%s\n' 'verification/recovery/test: heavy gate retired; no reviewed Blood-native replacement; refusing to run (exit 77)' >&2
exit 77

BLOODOS_LABEL="${BLOODOS_LABEL:-bloodos-script}"
bloodos_checkout_root() {
    local d best="" p
    d="$(CDPATH= cd -- "$1" && pwd -P)" || return 1
    p="$d"
    while [ -n "$p" ] && [ "$p" != "/" ]; do
        if [ -d "$p/.bloodos" ]; then best="$p"; fi
        p="$(dirname -- "$p")"
    done
    [ -n "$best" ] || return 1
    printf '%s\n' "$best"
}
BLOODOS_CHECKOUT_ROOT="$(bloodos_checkout_root "$(dirname -- "${BASH_SOURCE[0]:-$0}")")" || {
    echo "$BLOODOS_LABEL: cannot locate checkout .bloodos root" >&2
    exit 2
}
bloodos_validate_workspace_root() {
    local cand="$1" root="$2"
    case "$cand" in /*) ;; *) return 1;; esac
    case "/$cand/" in *"/../"*|*"/./"*) return 1;; esac
    [ -d "$cand" ] && [ ! -L "$cand" ] || return 1
    [ "$(realpath -e -- "$cand")" = "$cand" ] || return 1
    [ -n "$root" ] || return 1
    if [ "$cand" = "$root" ]; then return 0; fi
    case "$cand" in
        "$root/.bloodos"|"$root/.bloodos/"|"$root/.bloodos/private"|"$root/.bloodos/private/"*) return 1;;
        "$root/.bloodos/"*) return 0;;
        *) return 1;;
    esac
}
bloodos_resolve_workspace() {
    local cand="$1" root="$2"
    if ! bloodos_validate_workspace_root "$cand" "$root"; then
        echo "$BLOODOS_LABEL: invalid BLOODOS_WORKSPACE_ROOT (must be checkout root or isolated checkout under .bloodos, not private/symlink/traversal): $cand" >&2
        exit 2
    fi
    printf '%s\n' "$cand"
}
bloodos_norm_path() {
    local val="$1" root="$2" path rp
    [ -n "$val" ] || return 1
    case "$val" in
        /*) path="$val" ;;
        *) case "/$val/" in *"/../"*|*"/./"*) return 1;; esac; path="$root/$val" ;;
    esac
    case "/$path/" in *"/../"*|*"/./"*) return 1;; esac
    rp="$(realpath -m -- "$path")" || return 1
    [ "$rp" = "$path" ] || return 1
    case "$rp" in
        "$root/.bloodos"|"$root/.bloodos/"|"$root/.bloodos/private"|"$root/.bloodos/private/"*) return 1;;
        "$root/.bloodos/"*) printf '%s\n' "$rp"; return 0;;
        *) return 1;;
    esac
}
bloodos_resolve_override() {
    local name="$1" val="$2" root="$3" out
    if ! out="$(bloodos_norm_path "$val" "$root")"; then
        echo "$BLOODOS_LABEL: invalid $name (must be inside checkout .bloodos tree, not private/symlink/traversal/external): $val" >&2
        exit 2
    fi
    printf '%s\n' "$out"
}

_bloodos_default="$(CDPATH= cd -- "$(dirname "$0")/../.." && pwd -P)"
REPO="$(bloodos_resolve_workspace "${BLOODOS_WORKSPACE_ROOT:-$_bloodos_default}" "$BLOODOS_CHECKOUT_ROOT")"
for _d in "$REPO/.bloodos" "$REPO/.bloodos/tmp" "$REPO/.bloodos/cache" "$REPO/.bloodos/toolchains"; do
    [ ! -L "$_d" ] || { echo "verification/recovery: refusing symlinked private path $_d" >&2; exit 2; }
done
TMP_BASE="$REPO/.bloodos/tmp"
CACHE_BASE="$REPO/.bloodos/cache"
mkdir -p -m 0700 "$TMP_BASE" "$CACHE_BASE"
[ "$(CDPATH= cd -- "$TMP_BASE" && pwd -P)" = "$TMP_BASE" ] || { echo "verification/recovery: tmp path escaped checkout" >&2; exit 2; }
[ "$(CDPATH= cd -- "$CACHE_BASE" && pwd -P)" = "$CACHE_BASE" ] || { echo "verification/recovery: cache path escaped checkout" >&2; exit 2; }
TOOL="$(bloodos_resolve_override BLOODOS_TOOLCHAIN "${BLOODOS_TOOLCHAIN:-$REPO/.bloodos/toolchains/bloodos-toolchain}" "$BLOODOS_CHECKOUT_ROOT")"
export TMPDIR="$TMP_BASE" TMP="$TMP_BASE" TEMP="$TMP_BASE"
BLOOD="${BLOOD:-$TOOL/v0.0.23/blood}"
SCRATCH_PARENT="$TMP_BASE/bloodos-recovery-verify-$$"
WORK="$SCRATCH_PARENT/run"
CACHE="$CACHE_BASE/bloodos-recovery-verify-$$"
case "$WORK" in "$TMP_BASE"/*) ;; *) echo "verification/recovery: scratch escaped checkout tmp" >&2; exit 2;; esac
[ ! -L "$WORK" ] && [ ! -L "$CACHE" ] || { echo "verification/recovery: refusing symlinked scratch/cache" >&2; exit 2; }

if [ ! -x "$BLOOD" ]; then
    echo "verification/recovery: missing cached Blood compiler at $BLOOD" >&2
    exit 2
fi

cleanup() {
    rm -rf -- "$WORK" "$SCRATCH_PARENT" "$CACHE"
}
trap cleanup EXIT

rm -rf -- "$WORK" "$SCRATCH_PARENT" "$CACHE"
mkdir -p "$WORK/pkg" "$WORK/work" "$WORK/tmp" "$CACHE"
chmod 700 "$WORK" "$WORK/tmp" "$SCRATCH_PARENT"
chmod go-w "$CACHE"
[ "$(CDPATH= cd -- "$WORK" && pwd -P)" = "$WORK" ] || { echo "verification/recovery: scratch symlink escape" >&2; exit 2; }
export TMPDIR="$WORK/tmp" TMP="$WORK/tmp" TEMP="$WORK/tmp"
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
    BLOODOS_WORKSPACE_ROOT="$REPO" BLOODOS_TOOLCHAIN="$TOOL" BLOOD="$BLOOD" \
        BLOODOS_RECOVERY_WORK="$WORK/baseline" \
        BLOODOS_RECOVERY_CACHE="$CACHE/baseline" \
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
