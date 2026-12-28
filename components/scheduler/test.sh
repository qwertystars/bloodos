#!/bin/bash
# Reproducible lane verification for components/scheduler: lightweight shell checks, Blood
# check/lint, VM model tests, and the standalone direct-x64 no-std demo. This is host-process
# evidence only; it does not integrate or boot a kernel scheduler.
#
# The retired Python coordination heavy-job gate and its marker acceptance were removed
# with the public Python tree. No reviewed Blood-native gate replacement exists yet, so
# this entry point fails closed unconditionally with exit 77 before any compiler/toolchain
# or heavy execution. There is no environment-variable or marker bypass; the underlying
# verification suite below is preserved unchanged for a future reviewed gate.
set -euo pipefail

printf '%s\n' 'scheduler/test: heavy gate retired; no reviewed Blood-native replacement; refusing to run (exit 77)' >&2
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

ROOT="$(CDPATH= cd -- "$(dirname "$0")" && pwd -P)"
_bloodos_default="$(CDPATH= cd -- "$ROOT/../.." && pwd -P)"
WORKSPACE_ROOT="$(bloodos_resolve_workspace "${BLOODOS_WORKSPACE_ROOT:-$_bloodos_default}" "$BLOODOS_CHECKOUT_ROOT")"
for _d in "$WORKSPACE_ROOT/.bloodos" "$WORKSPACE_ROOT/.bloodos/tmp" "$WORKSPACE_ROOT/.bloodos/cache" "$WORKSPACE_ROOT/.bloodos/toolchains"; do
    [ ! -L "$_d" ] || { echo "scheduler/test: refusing symlinked private path $_d" >&2; exit 2; }
done
TMP_BASE="$WORKSPACE_ROOT/.bloodos/tmp"
CACHE_BASE="$WORKSPACE_ROOT/.bloodos/cache"
mkdir -p -m 0700 "$TMP_BASE" "$CACHE_BASE"
[ "$(CDPATH= cd -- "$TMP_BASE" && pwd -P)" = "$TMP_BASE" ] || { echo "scheduler/test: tmp path escaped checkout" >&2; exit 2; }
[ "$(CDPATH= cd -- "$CACHE_BASE" && pwd -P)" = "$CACHE_BASE" ] || { echo "scheduler/test: cache path escaped checkout" >&2; exit 2; }
TOOL="$(bloodos_resolve_override BLOODOS_TOOLCHAIN "${BLOODOS_TOOLCHAIN:-$WORKSPACE_ROOT/.bloodos/toolchains/bloodos-toolchain}" "$BLOODOS_CHECKOUT_ROOT")"
if [ -f "$TOOL/env.sh" ]; then
    # shellcheck disable=SC1090
    . "$TOOL/env.sh"
fi
BLOOD="${BLOOD:-$TOOL/v0.0.23/blood}"
WORK="$(bloodos_resolve_override BLOODOS_SCHEDULER_WORK "${BLOODOS_SCHEDULER_WORK:-$TMP_BASE/bloodos-scheduler-lane-$$}" "$BLOODOS_CHECKOUT_ROOT")"
CACHE="$(bloodos_resolve_override BLOODOS_SCHEDULER_CACHE "${BLOODOS_SCHEDULER_CACHE:-$CACHE_BASE/bloodos-scheduler-lane-$$}" "$BLOODOS_CHECKOUT_ROOT")"
DB="$WORK/db"
STAGE="$WORK/workspace"
DEMO="$WORK/scheduler-demo-x64"
LN="${BLOODOS_LABEL:-scheduler}"

cd "$ROOT"
echo "== lightweight shell static checks (no compiler) =="
for _f in package.blood scheduler.blood scheduler_tests.blood demo.blood blood-lint.json; do
    [ -f "$_f" ] && [ ! -L "$_f" ] || { echo "scheduler/test: missing/symlinked required file $_f" >&2; exit 2; }
done
if find . -type f -name '*.py' | grep -q .; then
    echo "scheduler/test: unexpected Python file in retired lane" >&2; exit 2
fi
grep -q 'caps: \[\]' package.blood || { echo "scheduler/test: package caps must remain []" >&2; exit 2; }
echo "PASS shell static checks"

if [ ! -x "$BLOOD" ]; then
    echo "scheduler/test: missing Blood compiler at $BLOOD" >&2
    exit 2
fi
rm -rf "$WORK" "$CACHE"
mkdir -p "$WORK/tmp" "$WORK/db" "$WORK/.git" "$STAGE" "$CACHE/pkgcache"
chmod 700 "$WORK" "$WORK/tmp" "$WORK/db" "$WORK/.git" "$STAGE" "$CACHE" "$CACHE/pkgcache"
[ "$(CDPATH= cd -- "$WORK" && pwd -P)" = "$WORK" ] || { echo "scheduler/test: scratch symlink escape" >&2; exit 2; }
export TMPDIR="$WORK/tmp" TMP="$WORK/tmp" TEMP="$WORK/tmp"
export BLOOD_CACHE_DIR="$CACHE" BLOOD_PKG_CACHE="$CACHE/pkgcache"
cleanup() { rm -rf "$WORK" "$CACHE"; }
trap cleanup EXIT

# The pinned compiler refuses a cache inside its detected checkout. Stage lane sources in
# private .bloodos/tmp scratch with an empty scratch .git boundary marker; the cache remains
# under checkout .bloodos/cache and is therefore outside the staged checkout. Nothing is
# written to the real repository's Git metadata.
cp "$ROOT/package.blood" "$ROOT/scheduler.blood" "$ROOT/scheduler_tests.blood" \
    "$ROOT/demo.blood" "$ROOT/blood-lint.json" "$STAGE/"
cd "$STAGE"

echo "== Blood check (pinned $("$BLOOD" --version 2>/dev/null || echo unknown)) =="
"$BLOOD" --db "$DB" check .
echo "PASS blood check"

echo "== Blood lint =="
"$BLOOD" --db "$DB" lint .
echo "PASS blood lint"

echo "== Blood tests (VM engine, pure package caps: []) =="
"$BLOOD" --db "$DB" test --engine vm .
echo "PASS blood test"

echo "== Standalone direct-x64 build without Clang on PATH =="
if PATH="/usr/bin:/bin" command -v clang >/dev/null 2>&1; then
    echo "$LN/test: clang unexpectedly on stripped PATH" >&2
    exit 1
fi
PATH="/usr/bin:/bin" BLOOD_DEV_STRICT=1 BLOOD_DEV_BACKEND=x64 BLOOD_DEV_STANDALONE=1 \
    "$BLOOD" --db "$DB" build --dev scheduler.demo.main -o "$DEMO"
test -x "$DEMO"
echo "PASS standalone build"

echo "== Standalone binary properties and run =="
(
    cd "$WORK"
    file scheduler-demo-x64
    readelf -d scheduler-demo-x64
    readelf -l scheduler-demo-x64
    set +e
    ldd scheduler-demo-x64 2>&1
    ldd_rc=$?
    ./scheduler-demo-x64
    run_rc=$?
    set -e
    echo "ldd_exit=$ldd_rc"
    echo "standalone_run_exit=$run_rc"
    test "$run_rc" -eq 0
    if ! file scheduler-demo-x64 | grep -q "statically linked"; then
        echo "$LN/test: standalone binary is not static" >&2
        exit 1
    fi
    if ! readelf -d scheduler-demo-x64 | grep -qi "no dynamic section"; then
        echo "$LN/test: standalone binary has a dynamic section" >&2
        exit 1
    fi
    if readelf -l scheduler-demo-x64 | grep -q "LOAD.*RW"; then
        echo "$LN/test: standalone binary has a writable load segment" >&2
        exit 1
    fi
    if strings -a scheduler-demo-x64 | grep -Eiq 'libc\.so|ld-linux|glibc'; then
        echo "$LN/test: standalone binary contains foreign libc strings" >&2
        exit 1
    fi
    sha256sum scheduler-demo-x64
)
echo "PASS standalone run and no-heap/static binary checks"
echo "scope: host Blood VM/native model and host standalone demo only; not booted/kernel scheduler evidence"
echo "scheduler/test: all checks passed"
