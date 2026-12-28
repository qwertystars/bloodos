#!/bin/bash
# Independent conformance harness for components/scheduler/.
#
# Uses only verification/scheduler/ inputs plus the preserved cached Blood
# v0.0.23 compiler. All compiler cache and staged workspace live in private
# scratch under checkout .bloodos/{tmp,cache}/verification-scheduler-*/ and are
# removed on exit. No component, verification evidence, or shared toolchain
# cache is modified.
#
# The retired Python coordination heavy-job gate and its marker acceptance were removed
# with the public Python tree. No reviewed Blood-native gate replacement exists yet, so
# this entry point fails closed unconditionally with exit 77 before any scratch write or
# external tool invocation. There is no environment-variable or marker bypass; the
# underlying verification suite below is preserved unchanged for a future reviewed gate.
set -euo pipefail

printf '%s\n' 'verification/scheduler/test: heavy gate retired; no reviewed Blood-native replacement; refusing to run (exit 77)' >&2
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

HERE="$(CDPATH= cd -- "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
_bloodos_default="$(CDPATH= cd -- "$HERE/../.." && pwd -P)"
REPO="$(bloodos_resolve_workspace "${BLOODOS_WORKSPACE_ROOT:-$_bloodos_default}" "$BLOODOS_CHECKOUT_ROOT")"
for _d in "$REPO/.bloodos" "$REPO/.bloodos/tmp" "$REPO/.bloodos/cache" "$REPO/.bloodos/toolchains"; do
    [ ! -L "$_d" ] || { echo "verification/scheduler: refusing symlinked private path $_d" >&2; exit 2; }
done
TMP_BASE="$REPO/.bloodos/tmp"
CACHE_BASE="$REPO/.bloodos/cache"
mkdir -p -m 0700 "$TMP_BASE" "$CACHE_BASE"
[ "$(CDPATH= cd -- "$TMP_BASE" && pwd -P)" = "$TMP_BASE" ] || { echo "verification/scheduler: tmp path escaped checkout" >&2; exit 2; }
[ "$(CDPATH= cd -- "$CACHE_BASE" && pwd -P)" = "$CACHE_BASE" ] || { echo "verification/scheduler: cache path escaped checkout" >&2; exit 2; }
TOOL="$(bloodos_resolve_override BLOODOS_TOOLCHAIN "${BLOODOS_TOOLCHAIN:-$REPO/.bloodos/toolchains/bloodos-toolchain}" "$BLOODOS_CHECKOUT_ROOT")"
export TMPDIR="$TMP_BASE" TMP="$TMP_BASE" TEMP="$TMP_BASE"
BLOOD="${BLOOD:-$TOOL/v0.0.23/blood}"
WORK="$(bloodos_resolve_override BLOODOS_SCHEDULER_VERIFY_WORK "${BLOODOS_SCHEDULER_VERIFY_WORK:-$TMP_BASE/bloodos-scheduler-verify-$$}" "$BLOODOS_CHECKOUT_ROOT")"
CACHE="$(bloodos_resolve_override BLOODOS_SCHEDULER_VERIFY_CACHE "${BLOODOS_SCHEDULER_VERIFY_CACHE:-$CACHE_BASE/bloodos-scheduler-verify-$$}" "$BLOODOS_CHECKOUT_ROOT")"
STAGE="$WORK/workspace"
if [ ! -x "$BLOOD" ]; then
    echo "verification/scheduler: missing cached Blood compiler at $BLOOD" >&2
    exit 2
fi
for _f in \
    "$REPO/components/scheduler/scheduler.blood" \
    "$REPO/components/scheduler/package.blood" \
    "$REPO/components/scheduler/demo.blood" \
    "$REPO/components/scheduler/blood-lint.json" \
    "$REPO/verification/scheduler/tests/conformance_tests.blood"; do
    [ -f "$_f" ] || { echo "verification/scheduler: missing input $_f" >&2; exit 2; }
done

cleanup() { rm -rf -- "$WORK" "$CACHE"; }
trap cleanup EXIT
rm -rf -- "$WORK" "$CACHE"
mkdir -p "$WORK/work" "$WORK/tmp" "$STAGE/scheduler" "$WORK/.git" "$CACHE"
chmod 700 "$WORK" "$WORK/tmp" "$WORK/.git"
chmod go-w "$CACHE"
[ "$(CDPATH= cd -- "$WORK" && pwd -P)" = "$WORK" ] || { echo "verification/scheduler: scratch symlink escape" >&2; exit 2; }
export TMPDIR="$WORK/tmp" TMP="$WORK/tmp" TEMP="$WORK/tmp"
export BLOOD_CACHE_DIR="$CACHE"
if [ -d "$TOOL/temp-deps/root/usr/lib/llvm-21/bin" ]; then
    export PATH="$TOOL/temp-deps/root/usr/lib/llvm-21/bin:$PATH"
fi

echo "== pinned compiler =="
"$BLOOD" --version

echo "== source and conformance hashes =="
(
    cd "$REPO"
    sha256sum \
        components/scheduler/scheduler.blood \
        components/scheduler/package.blood \
        components/scheduler/demo.blood \
        verification/scheduler/tests/conformance_tests.blood
)

echo "== static boundary scan =="
if grep -nE 'std\.os\.Libc|\bextern\b|\bffi\b|\basm\b' \
    "$REPO/components/scheduler/scheduler.blood" \
    "$REPO/components/scheduler/demo.blood" \
    "$REPO/components/scheduler/package.blood" \
    "$REPO/verification/scheduler/tests/conformance_tests.blood"; then
    echo "verification/scheduler: forbidden foreign/libc/asm/ffi pattern" >&2
    exit 1
fi
grep -n 'caps: \[\]' "$REPO/components/scheduler/package.blood"

cp "$REPO/components/scheduler/scheduler.blood" "$REPO/components/scheduler/package.blood" \
    "$REPO/components/scheduler/demo.blood" "$REPO/components/scheduler/blood-lint.json" "$STAGE/scheduler/"
cp "$REPO/verification/scheduler/tests/conformance_tests.blood" "$STAGE/scheduler/"
cat > "$STAGE/workspace.blood" <<'EOF'
Workspace { members: ["scheduler"] }
EOF
cp "$REPO/components/scheduler/blood-lint.json" "$STAGE/blood-lint.json"

echo "== blood check staged actual scheduler plus conformance tests =="
(
    cd "$STAGE"
    "$BLOOD" check .
)
echo "== blood test --list conformance =="
(
    cd "$STAGE"
    "$BLOOD" test --list .
)
echo "== blood test --engine vm conformance =="
(
    cd "$STAGE"
    "$BLOOD" test --engine vm .
)

echo "== recorded evidence =="
echo "scope: deterministic host Blood VM logical-clock model tests over scheduler public API; not kernel/preemption/latency/guest result"
echo "covered: bounded wakeup credit and preservation, cancellation reuse/stale handles, prolonged CPU skew and starvation override, finite config/overflow counters, bounded runnable progress"
echo "private_cache=removed_on_exit"
