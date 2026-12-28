#!/bin/bash
# Reproducible lane verification for components/introspection using the pinned Blood toolchain
# and a private cache/scratch workspace. The staged workspace contains the unmodified real
# components/sessions sources, so no policy model is duplicated in this lane.
#
# The retired Python coordination heavy-job gate and its marker acceptance were removed
# with the public Python tree. No reviewed Blood-native gate replacement exists yet, so
# this entry point fails closed unconditionally with exit 77 before any compiler/toolchain
# or heavy execution. There is no environment-variable or marker bypass; the underlying
# verification suite below is preserved unchanged for a future reviewed gate.
set -euo pipefail

printf '%s\n' 'introspection/test: heavy gate retired; no reviewed Blood-native replacement; refusing to run (exit 77)' >&2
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
REPO="$(bloodos_resolve_workspace "${BLOODOS_WORKSPACE_ROOT:-$_bloodos_default}" "$BLOODOS_CHECKOUT_ROOT")"
for _d in "$REPO/.bloodos" "$REPO/.bloodos/tmp" "$REPO/.bloodos/cache" "$REPO/.bloodos/toolchains"; do
    [ ! -L "$_d" ] || { echo "introspection/test: refusing symlinked private path $_d" >&2; exit 2; }
done
TMP_BASE="$REPO/.bloodos/tmp"
CACHE_BASE="$REPO/.bloodos/cache"
mkdir -p -m 0700 "$TMP_BASE" "$CACHE_BASE"
[ "$(CDPATH= cd -- "$TMP_BASE" && pwd -P)" = "$TMP_BASE" ] || { echo "introspection/test: tmp path escaped checkout" >&2; exit 2; }
[ "$(CDPATH= cd -- "$CACHE_BASE" && pwd -P)" = "$CACHE_BASE" ] || { echo "introspection/test: cache path escaped checkout" >&2; exit 2; }
TOOL="$(bloodos_resolve_override BLOODOS_TOOLCHAIN "${BLOODOS_TOOLCHAIN:-$REPO/.bloodos/toolchains/bloodos-toolchain}" "$BLOODOS_CHECKOUT_ROOT")"
export TMPDIR="$TMP_BASE" TMP="$TMP_BASE" TEMP="$TMP_BASE"
BLOOD="${BLOOD:-$TOOL/v0.0.23/blood}"
WORK="$(bloodos_resolve_override BLOODOS_INTROSPECTION_WORK "${BLOODOS_INTROSPECTION_WORK:-$TMP_BASE/bloodos-introspection-work-$$}" "$BLOODOS_CHECKOUT_ROOT")"
CACHE="$(bloodos_resolve_override BLOODOS_INTROSPECTION_CACHE "${BLOODOS_INTROSPECTION_CACHE:-$CACHE_BASE/bloodos-introspection-work-$$/cache}" "$BLOODOS_CHECKOUT_ROOT")"
PKGCACHE="$(bloodos_resolve_override BLOODOS_INTROSPECTION_PKGCACHE "${BLOODOS_INTROSPECTION_PKGCACHE:-$CACHE_BASE/bloodos-introspection-work-$$/pkgcache}" "$BLOODOS_CHECKOUT_ROOT")"
WS="$WORK/ws"
DB="$WORK/db"
ARTIFACTS="$WORK/artifacts"

if [ ! -x "$BLOOD" ]; then
    echo "introspection/test: missing pinned Blood compiler at $BLOOD" >&2
    exit 2
fi
if [ ! -f "$REPO/components/sessions/sessions.blood" ]; then
    echo "introspection/test: missing real sessions source at $REPO/components/sessions" >&2
    exit 2
fi

rm -rf "$WORK" "$CACHE" "$PKGCACHE"
mkdir -p "$WS/introspection" "$WS/sessions" "$WORK/tmp" "$CACHE" "$DB" "$PKGCACHE" "$ARTIFACTS"
chmod 700 "$WORK" "$WORK/tmp" "$CACHE" "$DB" "$PKGCACHE" "$ARTIFACTS"
chmod go-w "$CACHE" "$DB" "$PKGCACHE"
[ "$(CDPATH= cd -- "$WORK" && pwd -P)" = "$WORK" ] || { echo "introspection/test: scratch symlink escape" >&2; exit 2; }
export TMPDIR="$WORK/tmp" TMP="$WORK/tmp" TEMP="$WORK/tmp"
cleanup() { rm -rf "$WORK" "$CACHE" "$PKGCACHE"; }
trap cleanup EXIT

# Stage the isolated workspace: lane sources + unmodified real sessions package copied in.
cp "$ROOT"/*.blood "$ROOT/blood-lint.json" "$WS/introspection/"
cp "$REPO/components/sessions"/*.blood "$REPO/components/sessions/blood-lint.json" "$WS/sessions/"
printf 'Workspace { members: ["introspection", "sessions"] }\n' > "$WS/workspace.blood"
# Workspace lint reads workspace-level config; keep the same scoped lane allowances.
cp "$ROOT/blood-lint.json" "$WS/blood-lint.json"

export BLOOD_CACHE_DIR="$CACHE"
export BLOOD_PKG_CACHE="$PKGCACHE"
if [ -d "$TOOL/temp-deps/root/usr/lib/llvm-21/bin" ]; then
    export PATH="$TOOL/temp-deps/root/usr/lib/llvm-21/bin:$PATH"
fi

cd "$WS/introspection"
echo "== pinned compiler =="
"$BLOOD" --version
echo "== authoritative sessions source hashes (copied unmodified into scratch workspace) =="
( cd "$REPO/components/sessions" && sha256sum package.blood sessions.blood sessions_tests.blood demo.blood )
echo "== lane source hashes =="
( cd "$ROOT" && sha256sum package.blood introspection.blood introspection_tests.blood demo.blood )
echo "== blood check . =="
"$BLOOD" --db "$DB" check .
echo "== blood lint . =="
"$BLOOD" --db "$DB" lint .
echo "== blood test --engine vm . =="
"$BLOOD" --db "$DB" test --engine vm .
echo "== blood test --engine native . =="
"$BLOOD" --db "$DB" test --engine native .
echo "== build and run demo =="
"$BLOOD" --db "$DB" build --dev introspection.demo.main -o "$ARTIFACTS/introspection-demo"
"$ARTIFACTS/introspection-demo"
echo "demo_exit=$?"
echo "== recorded scope =="
echo "scope: host Blood VM/native structured-query policy-model prototype over real sessions model"
echo "not an OS enforcement, booted guest, auth, secret-broker, durable-audit, or I5/G3/G6 result"
echo "scratch=$WORK"
