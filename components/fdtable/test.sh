#!/bin/bash
# Verification for the portable fdtable candidate. Lightweight static/model
# checks run first (no compiler); compiler check/lint, VM tests, and the
# standalone direct-x64 build/run follow only through the mandatory heavy gate.
set -eu

BLOODOS_LABEL="${BLOODOS_LABEL:-bloodos-fdtable}"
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

ROOT="$(CDPATH= cd -- "$(dirname "$0")" && pwd -P)"
_bloodos_default="$BLOODOS_CHECKOUT_ROOT"
WORKSPACE_ROOT="$(bloodos_resolve_workspace "${BLOODOS_WORKSPACE_ROOT:-$_bloodos_default}" "$BLOODOS_CHECKOUT_ROOT")"
for _d in "$WORKSPACE_ROOT/.bloodos" "$WORKSPACE_ROOT/.bloodos/tmp" "$WORKSPACE_ROOT/.bloodos/cache" "$WORKSPACE_ROOT/.bloodos/toolchains"; do
    [ ! -L "$_d" ] || { echo "fdtable/test: refusing symlinked private path $_d" >&2; exit 2; }
done
TMP_BASE="$WORKSPACE_ROOT/.bloodos/tmp"
CACHE_BASE="$WORKSPACE_ROOT/.bloodos/cache"
mkdir -p -m 0700 "$TMP_BASE" "$CACHE_BASE"
[ "$(CDPATH= cd -- "$TMP_BASE" && pwd -P)" = "$TMP_BASE" ] || { echo "fdtable/test: tmp path escaped checkout" >&2; exit 2; }
[ "$(CDPATH= cd -- "$CACHE_BASE" && pwd -P)" = "$CACHE_BASE" ] || { echo "fdtable/test: cache path escaped checkout" >&2; exit 2; }
TOOL="$(bloodos_resolve_override BLOODOS_TOOLCHAIN "${BLOODOS_TOOLCHAIN:-$WORKSPACE_ROOT/.bloodos/toolchains/bloodos-toolchain}" "$BLOODOS_CHECKOUT_ROOT")"
if [ -f "$TOOL/env.sh" ]; then
    # shellcheck disable=SC1090
    . "$TOOL/env.sh"
fi
BLOOD="${BLOOD:-$TOOL/v0.0.23/blood}"
WORK="$(bloodos_resolve_override BLOODOS_FDTABLE_WORK "${BLOODOS_FDTABLE_WORK:-$TMP_BASE/bloodos-fdtable-lane-$$}" "$BLOODOS_CHECKOUT_ROOT")"
CACHE="$(bloodos_resolve_override BLOODOS_FDTABLE_CACHE "${BLOODOS_FDTABLE_CACHE:-$CACHE_BASE/bloodos-fdtable-lane-$$}" "$BLOODOS_CHECKOUT_ROOT")"
rm -rf "$WORK" "$CACHE"
mkdir -p "$WORK/tmp" "$WORK/db" "$WORK/.git" "$WORK/workspace" "$CACHE/pkgcache"
chmod 700 "$WORK" "$WORK/tmp" "$WORK/db" "$WORK/.git" "$WORK/workspace" "$CACHE" "$CACHE/pkgcache"
[ "$(CDPATH= cd -- "$WORK" && pwd -P)" = "$WORK" ] || { echo "fdtable/test: scratch symlink escape" >&2; exit 2; }
export TMPDIR="$WORK/tmp" TMP="$WORK/tmp" TEMP="$WORK/tmp"
export BLOOD_CACHE_DIR="$CACHE" BLOOD_PKG_CACHE="$CACHE/pkgcache"
cleanup() { rm -rf "$WORK" "$CACHE"; }
trap cleanup EXIT
run_captured() {
    local log="$1"; shift
    set +e
    "$@" > "$log" 2>&1
    local rc=$?
    set -e
    cat "$log"
    return "$rc"
}

cd "$ROOT"

echo "== Lightweight static/model checks (no compiler, cheapest first) =="
python3 -B scripts/make_pins.py --check
python3 -B scripts/preserve_inputs.py --check
python3 -B scripts/stage.py --verify-only
python3 -B scripts/static_check.py
python3 -B scripts/compile_conventions.py
python3 -B scripts/unused_bindings_check.py
python3 -B scripts/demo_contract.py
python3 -B scripts/native_assertions.py
python3 -B scripts/standalone_glue.py
python3 -B scripts/make_standalone_reference.py --check
python3 -B scripts/check_heavy.py selftest
python3 -B scripts/make_reference.py --check
python3 -B scripts/reconcile_runtime.py
echo "PASS static/model checks"

if [ "${BLOODOS_FDTABLE_STATIC_ONLY:-0}" = "1" ]; then
    echo "fdtable/test: static-only requested; compiler checks skipped"
    exit 0
fi

if [ ! -x "$BLOOD" ]; then
    echo "fdtable/test: missing Blood compiler at $BLOOD" >&2
    exit 2
fi
if [ -d "$TOOL/temp-deps/root/usr/lib/llvm-21/bin" ]; then
    export PATH="$TOOL/temp-deps/root/usr/lib/llvm-21/bin:$PATH"
fi

# The pinned compiler refuses a cache inside its detected checkout. Stage lane
# sources in private .bloodos/tmp scratch with an empty scratch .git boundary
# marker; the cache remains under checkout .bloodos/cache, outside the staged
# checkout. Nothing is written to the real repository Git metadata.
STAGE="$WORK/workspace"
cp "$ROOT/stage/fdtable.blood" "$ROOT/stage/fdtable_tests.blood" \
    "$ROOT/stage/demo.blood" "$ROOT/stage/package.blood" \
    "$ROOT/stage/blood-lint.json" "$ROOT/stage/vfs.blood" "$STAGE/"
cd "$STAGE"

echo "== Blood check and lint (pinned $( "$BLOOD" --version 2>/dev/null || echo unknown )) =="
run_captured "$WORK/check.log" "$BLOOD" --db "$WORK/db" check .
python3 -B "$ROOT/scripts/check_heavy.py" check "$WORK/check.log"
run_captured "$WORK/lint.log" "$BLOOD" --db "$WORK/db" lint .
python3 -B "$ROOT/scripts/check_heavy.py" lint "$WORK/lint.log"
echo "PASS blood check/lint"

echo "== Blood test identities (--list) =="
run_captured "$WORK/test-list.log" "$BLOOD" --db "$WORK/db" test --list .
python3 -B "$ROOT/scripts/check_heavy.py" list "$WORK/test-list.log"

echo "== Blood tests (VM engine, pure package caps: []) =="
run_captured "$WORK/vm.log" "$BLOOD" --db "$WORK/db" test --engine vm .
python3 -B "$ROOT/scripts/check_heavy.py" vm "$WORK/vm.log"
echo "PASS blood tests"

echo "== Standalone direct-x64 build without Clang on PATH =="
if PATH="/usr/bin:/bin" command -v clang >/dev/null 2>&1; then
    echo "fdtable/test: clang unexpectedly on stripped PATH" >&2
    exit 1
fi
PATH="/usr/bin:/bin" BLOOD_DEV_STRICT=1 BLOOD_DEV_BACKEND=x64 BLOOD_DEV_STANDALONE=1 \
    "$BLOOD" --db "$WORK/db" build --dev fdtable.demo.main -o "$WORK/fdtable-demo-x64"
test -x "$WORK/fdtable-demo-x64"
echo "PASS standalone build"

echo "== Standalone direct-x64 deterministic rebuild hash check =="
PATH="/usr/bin:/bin" BLOOD_DEV_STRICT=1 BLOOD_DEV_BACKEND=x64 BLOOD_DEV_STANDALONE=1 \
    "$BLOOD" --db "$WORK/db" build --dev fdtable.demo.main \
    -o "$WORK/fdtable-demo-x64-rebuild"
test -x "$WORK/fdtable-demo-x64-rebuild"
demo_hash="$(sha256sum "$WORK/fdtable-demo-x64" | cut -d" " -f1)"
rebuild_hash="$(sha256sum "$WORK/fdtable-demo-x64-rebuild" | cut -d" " -f1)"
test "$demo_hash" = "$rebuild_hash"
echo "PASS standalone rebuild binary hash matched: $demo_hash"

echo "== Standalone binary properties and run =="
set +e
(
    cd "$WORK"
    file fdtable-demo-x64
    readelf -d fdtable-demo-x64
    readelf -l fdtable-demo-x64
    set +e
    ldd fdtable-demo-x64 2>&1
    ldd_rc=$?
    ./fdtable-demo-x64
    run_rc=$?
    set -e
    echo "ldd_exit=$ldd_rc"
    echo "standalone_run_exit=$run_rc"
    test "$run_rc" -eq 0
    if ! file fdtable-demo-x64 | grep -q "statically linked"; then
        echo "fdtable/test: standalone binary is not static" >&2
        exit 1
    fi
    if ! readelf -d fdtable-demo-x64 | grep -qi "no dynamic section"; then
        echo "fdtable/test: standalone binary has a dynamic section" >&2
        exit 1
    fi
    if readelf -l fdtable-demo-x64 | grep -q "LOAD.*RW"; then
        echo "fdtable/test: standalone binary has a writable load segment" >&2
        exit 1
    fi
    if strings -a fdtable-demo-x64 | grep -Eiq 'libc\.so|ld-linux|glibc'; then
        echo "fdtable/test: standalone binary contains foreign libc strings" >&2
        exit 1
    fi
    sha256sum fdtable-demo-x64
) > "$WORK/demo.log" 2>&1
demo_rc=$?
set -e
cat "$WORK/demo.log"
if [ "$demo_rc" -ne 0 ]; then
    exit "$demo_rc"
fi
python3 -B "$ROOT/scripts/check_heavy.py" demo "$WORK/demo.log" --binary "$WORK/fdtable-demo-x64"
echo "PASS standalone run and guest-core binary checks"
echo "scope: host VM/static descriptor-table model tests and host-run standalone demo; no kernel/syscall/ABI, concurrency, filesystem, or guest boot"
echo "fdtable/test: all checks passed"
