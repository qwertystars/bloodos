#!/bin/bash
# Verification for the components/pipe public candidate. Lightweight static checks run first; compiler check/
# lint, VM tests, and the standalone direct-x64 build/run follow through the heavy gate.
set -eu

BLOODOS_LABEL="${BLOODOS_LABEL:-bloodos-pipe}"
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
    [ ! -L "$_d" ] || { echo "pipe/test: refusing symlinked private path $_d" >&2; exit 2; }
done
TMP_BASE="$WORKSPACE_ROOT/.bloodos/tmp"
CACHE_BASE="$WORKSPACE_ROOT/.bloodos/cache"
mkdir -p -m 0700 "$TMP_BASE" "$CACHE_BASE"
[ "$(CDPATH= cd -- "$TMP_BASE" && pwd -P)" = "$TMP_BASE" ] || { echo "pipe/test: tmp path escaped checkout" >&2; exit 2; }
[ "$(CDPATH= cd -- "$CACHE_BASE" && pwd -P)" = "$CACHE_BASE" ] || { echo "pipe/test: cache path escaped checkout" >&2; exit 2; }
TOOL="$(bloodos_resolve_override BLOODOS_TOOLCHAIN "${BLOODOS_TOOLCHAIN:-$WORKSPACE_ROOT/.bloodos/toolchains/bloodos-toolchain}" "$BLOODOS_CHECKOUT_ROOT")"
if [ -f "$TOOL/env.sh" ]; then
    # shellcheck disable=SC1090
    . "$TOOL/env.sh"
fi
BLOOD="${BLOOD:-$TOOL/v0.0.23/blood}"
WORK="$(bloodos_resolve_override BLOODOS_PIPE_WORK "${BLOODOS_PIPE_WORK:-$TMP_BASE/bloodos-pipe-lane-$$}" "$BLOODOS_CHECKOUT_ROOT")"
CACHE="$(bloodos_resolve_override BLOODOS_PIPE_CACHE "${BLOODOS_PIPE_CACHE:-$CACHE_BASE/bloodos-pipe-lane-$$}" "$BLOODOS_CHECKOUT_ROOT")"
rm -rf "$WORK" "$CACHE"
mkdir -p "$WORK/tmp" "$WORK/db" "$WORK/.git" "$WORK/workspace" "$CACHE/pkgcache"
chmod 700 "$WORK" "$WORK/tmp" "$WORK/db" "$WORK/.git" "$WORK/workspace" "$CACHE" "$CACHE/pkgcache"
[ "$(CDPATH= cd -- "$WORK" && pwd -P)" = "$WORK" ] || { echo "pipe/test: scratch symlink escape" >&2; exit 2; }
export TMPDIR="$WORK/tmp" TMP="$WORK/tmp" TEMP="$WORK/tmp"
export BLOOD_CACHE_DIR="$CACHE" BLOOD_PKG_CACHE="$CACHE/pkgcache"
cleanup() { rm -rf "$WORK" "$CACHE"; }
trap cleanup EXIT

cd "$ROOT"

echo "== Lightweight static source checks (no compiler) =="
python3 -B scripts/static_check.py
echo "PASS static checks"

if [ "${BLOODOS_PIPE_STATIC_ONLY:-0}" = "1" ]; then
    echo "pipe/test: static-only requested; compiler checks skipped"
    exit 0
fi

if [ ! -x "$BLOOD" ]; then
    echo "pipe/test: missing Blood compiler at $BLOOD" >&2
    exit 2
fi
if [ -d "$TOOL/temp-deps/root/usr/lib/llvm-21/bin" ]; then
    export PATH="$TOOL/temp-deps/root/usr/lib/llvm-21/bin:$PATH"
fi

# The pinned compiler refuses a cache inside its detected checkout. Stage lane sources in
# private .bloodos/tmp scratch with an empty scratch .git boundary marker; the cache remains
# under checkout .bloodos/cache and is therefore outside the staged checkout. Nothing is
# written to the real repository's Git metadata.
STAGE="$WORK/workspace"
cp "$ROOT/package.blood" "$ROOT/pipe.blood" "$ROOT/pipe_tests.blood" "$ROOT/demo.blood" \
    "$ROOT/blood-lint.json" "$STAGE/"
cp "$ROOT/stage/ipc.blood" "$STAGE/ipc.blood"
cd "$STAGE"

echo "== Blood check and lint (pinned $( "$BLOOD" --version 2>/dev/null || echo unknown )) =="
"$BLOOD" --db "$WORK/db" check .
"$BLOOD" --db "$WORK/db" lint .
echo "PASS blood check/lint"

echo "== Blood tests (VM engine, pure package caps: []) =="
"$BLOOD" --db "$WORK/db" test --engine vm .
echo "PASS blood tests"

echo "== Standalone direct-x64 build without Clang on PATH =="
if PATH="/usr/bin:/bin" command -v clang >/dev/null 2>&1; then
    echo "pipe/test: clang unexpectedly on stripped PATH" >&2
    exit 1
fi
PATH="/usr/bin:/bin" BLOOD_DEV_STRICT=1 BLOOD_DEV_BACKEND=x64 BLOOD_DEV_STANDALONE=1 \
    "$BLOOD" --db "$WORK/db" build --dev pipe.demo.main -o "$WORK/pipe-demo-x64"
test -x "$WORK/pipe-demo-x64"
echo "PASS standalone build"

echo "== Standalone binary properties and run =="
(
    cd "$WORK"
    file pipe-demo-x64
    readelf -d pipe-demo-x64
    readelf -l pipe-demo-x64
    set +e
    ldd pipe-demo-x64 2>&1
    ldd_rc=$?
    ./pipe-demo-x64
    run_rc=$?
    set -e
    echo "ldd_exit=$ldd_rc"
    echo "standalone_run_exit=$run_rc"
    test "$run_rc" -eq 0
    if ! file pipe-demo-x64 | grep -q "statically linked"; then
        echo "pipe/test: standalone binary is not static" >&2
        exit 1
    fi
    if ! readelf -d pipe-demo-x64 | grep -qi "no dynamic section"; then
        echo "pipe/test: standalone binary has a dynamic section" >&2
        exit 1
    fi
    if readelf -l pipe-demo-x64 | grep -q "LOAD.*RW"; then
        echo "pipe/test: standalone binary has a writable load segment" >&2
        exit 1
    fi
    if strings -a pipe-demo-x64 | grep -Eiq 'libc\.so|ld-linux|glibc'; then
        echo "pipe/test: standalone binary contains foreign libc strings" >&2
        exit 1
    fi
    sha256sum pipe-demo-x64
)
echo "PASS standalone run and guest-core binary checks"
echo "pipe/test: all checks passed"
