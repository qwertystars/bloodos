#!/bin/bash
# Independent verification harness for components/vfs/.
#
# Uses only verification/vfs/ inputs plus the preserved cached Blood v0.0.23
# compiler (when the single heavy slot is authorized). All compiler cache and
# staged workspace live in checkout-private .bloodos/{tmp,cache}/bloodos-vfs-verify-*/
# and are removed on exit. No component, verification evidence, real Git
# metadata, or shared toolchain cache is modified. The independent suite uses
# only in-memory bounded VFS fixtures and performs no host filesystem probes.
set -euo pipefail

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

HERE="$(CDPATH= cd -- "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
_bloodos_default="$(CDPATH= cd -- "$HERE/../.." && pwd -P)"
REPO="$(bloodos_resolve_workspace "${BLOODOS_WORKSPACE_ROOT:-$_bloodos_default}" "$BLOODOS_CHECKOUT_ROOT")"
for _d in "$REPO/.bloodos" "$REPO/.bloodos/tmp" "$REPO/.bloodos/cache" "$REPO/.bloodos/toolchains"; do
    [ ! -L "$_d" ] || { echo "verification/vfs: refusing symlinked private path $_d" >&2; exit 2; }
done
TMP_BASE="$REPO/.bloodos/tmp"
CACHE_BASE="$REPO/.bloodos/cache"
mkdir -p -m 0700 "$TMP_BASE" "$CACHE_BASE"
[ "$(CDPATH= cd -- "$TMP_BASE" && pwd -P)" = "$TMP_BASE" ] || { echo "verification/vfs: tmp path escaped checkout" >&2; exit 2; }
[ "$(CDPATH= cd -- "$CACHE_BASE" && pwd -P)" = "$CACHE_BASE" ] || { echo "verification/vfs: cache path escaped checkout" >&2; exit 2; }
TOOL="$(bloodos_resolve_override BLOODOS_TOOLCHAIN "${BLOODOS_TOOLCHAIN:-$REPO/.bloodos/toolchains/bloodos-toolchain}" "$BLOODOS_CHECKOUT_ROOT")"
BLOOD="${BLOOD:-$TOOL/v0.0.23/blood}"
WORK="$(bloodos_resolve_override BLOODOS_VFS_VERIFY_WORK "${BLOODOS_VFS_VERIFY_WORK:-$TMP_BASE/bloodos-vfs-verify-$$}" "$BLOODOS_CHECKOUT_ROOT")"
CACHE="$(bloodos_resolve_override BLOODOS_VFS_VERIFY_CACHE "${BLOODOS_VFS_VERIFY_CACHE:-$CACHE_BASE/bloodos-vfs-verify-$$}" "$BLOODOS_CHECKOUT_ROOT")"
STAGE="$WORK/workspace"
for _f in \
    "$REPO/components/vfs/vfs.blood" \
    "$REPO/components/vfs/package.blood" \
    "$REPO/components/vfs/demo.blood" \
    "$REPO/components/vfs/blood-lint.json" \
    "$REPO/components/vfs/scripts/static_check.py" \
    "$REPO/verification/vfs/tests/independent_tests.blood" \
    "$REPO/verification/vfs/scripts/check_suite.py"; do
    [ -f "$_f" ] || { echo "verification/vfs: missing input $_f" >&2; exit 2; }
done

cleanup() { rm -rf -- "$WORK" "$CACHE"; }
trap cleanup EXIT
rm -rf -- "$WORK" "$CACHE"
mkdir -p -m 0700 "$WORK" "$WORK/tmp" "$WORK/db" "$WORK/.git" "$WORK/workspace" "$CACHE" "$CACHE/pkgcache"
chmod go-w "$CACHE"
[ "$(CDPATH= cd -- "$WORK" && pwd -P)" = "$WORK" ] || { echo "verification/vfs: scratch symlink escape" >&2; exit 2; }
export TMPDIR="$WORK/tmp" TMP="$WORK/tmp" TEMP="$WORK/tmp"
export BLOOD_CACHE_DIR="$CACHE" BLOOD_PKG_CACHE="$CACHE/pkgcache"

cd "$REPO"

echo "== independent suite static audit =="
python3 -B verification/vfs/scripts/check_suite.py
echo "== component lightweight static check =="
(
    cd "$REPO/components/vfs"
    python3 -B scripts/static_check.py
)

if [ "${BLOODOS_VFS_VERIFY_STATIC_ONLY:-0}" = "1" ]; then
    echo "verification/vfs: static-only requested; compiler checks skipped"
    exit 0
fi

if [ ! -x "$BLOOD" ]; then
    echo "verification/vfs: missing cached Blood compiler at $BLOOD" >&2
    exit 2
fi
if [ -d "$TOOL/temp-deps/root/usr/lib/llvm-21/bin" ]; then
    export PATH="$TOOL/temp-deps/root/usr/lib/llvm-21/bin:$PATH"
fi

echo "== pinned compiler =="
"$BLOOD" --version

echo "== source and independent-test hashes =="
sha256sum \
    "$REPO/components/vfs/AGENTS.md" \
    "$REPO/components/vfs/README.md" \
    "$REPO/components/vfs/vfs.blood" \
    "$REPO/components/vfs/vfs_tests.blood" \
    "$REPO/components/vfs/package.blood" \
    "$REPO/components/vfs/demo.blood" \
    "$REPO/components/vfs/blood-lint.json" \
    "$REPO/verification/vfs/tests/independent_tests.blood" \
    "$REPO/verification/vfs/scripts/check_suite.py" \
    "$REPO/verification/vfs/test.sh"

cp "$REPO/components/vfs/vfs.blood" "$REPO/components/vfs/package.blood" \
    "$REPO/components/vfs/demo.blood" "$REPO/components/vfs/blood-lint.json" "$STAGE/"
cp "$REPO/verification/vfs/tests/independent_tests.blood" "$STAGE/"

echo "== blood check staged component plus independent tests =="
(
    cd "$STAGE"
    "$BLOOD" --db "$WORK/db" check .
)
echo "== blood test --list independent tests =="
(
    cd "$STAGE"
    "$BLOOD" --db "$WORK/db" test --list .
)
echo "== blood test --engine vm independent tests =="
(
    cd "$STAGE"
    timeout 240 "$BLOOD" --db "$WORK/db" test --engine vm .
)

echo "== recorded evidence =="
echo "scope: deterministic host Blood VM model tests against published components/vfs; bounded in-memory fixtures only; not kernel, syscall ABI, host filesystem, concurrency, booted-OS, or security-enforcement evidence"
echo "covered: root boundary, symlink/magic budgets, nested mounts, trailing separators, handle reuse, denial atomicity, typed errors, policy flags"
echo "private_work=$WORK (removed on exit)"
echo "private_cache=$CACHE (removed on exit)"
