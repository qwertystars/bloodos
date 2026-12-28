#!/bin/bash
# Reproducible lane verification for components/journal using the pinned Blood toolchain.
# Stages the actual journal + recovery component sources into a private workspace under
# checkout .bloodos/tmp so the package dependency resolves without duplicating recovery code.
# Does not touch the shared toolchain cache, recovery lane, or repo artifacts.
#
# The retired Python coordination heavy-job gate and its marker acceptance were removed
# with the public Python tree. No reviewed Blood-native gate replacement exists yet, so
# this entry point fails closed unconditionally with exit 77 before any compiler/toolchain
# or heavy execution. There is no environment-variable or marker bypass; the underlying
# verification suite below is preserved unchanged for a future reviewed gate.
set -euo pipefail

printf '%s\n' 'journal/test: heavy gate retired; no reviewed Blood-native replacement; refusing to run (exit 77)' >&2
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
    [ ! -L "$_d" ] || { echo "journal/test: refusing symlinked private path $_d" >&2; exit 2; }
done
TMP_BASE="$WORKSPACE_ROOT/.bloodos/tmp"
CACHE_BASE="$WORKSPACE_ROOT/.bloodos/cache"
mkdir -p -m 0700 "$TMP_BASE" "$CACHE_BASE"
[ "$(CDPATH= cd -- "$TMP_BASE" && pwd -P)" = "$TMP_BASE" ] || { echo "journal/test: tmp path escaped checkout" >&2; exit 2; }
[ "$(CDPATH= cd -- "$CACHE_BASE" && pwd -P)" = "$CACHE_BASE" ] || { echo "journal/test: cache path escaped checkout" >&2; exit 2; }
TOOL="$(bloodos_resolve_override BLOODOS_TOOLCHAIN "${BLOODOS_TOOLCHAIN:-$WORKSPACE_ROOT/.bloodos/toolchains/bloodos-toolchain}" "$BLOODOS_CHECKOUT_ROOT")"
BLOOD="${BLOOD:-$TOOL/v0.0.23/blood}"
WORK="$(bloodos_resolve_override BLOODOS_JOURNAL_WORK "${BLOODOS_JOURNAL_WORK:-$TMP_BASE/bloodos-journal-$$}" "$BLOODOS_CHECKOUT_ROOT")"
CACHE="$(bloodos_resolve_override BLOODOS_JOURNAL_CACHE "${BLOODOS_JOURNAL_CACHE:-$CACHE_BASE/bloodos-journal-$$}" "$BLOODOS_CHECKOUT_ROOT")"
RECOVERY="$ROOT/../recovery"
STAGE="$WORK/workspace"
DEMO="$WORK/work/journal-demo"

if [ ! -x "$BLOOD" ]; then
    echo "journal/test: missing pinned Blood compiler at $BLOOD" >&2
    exit 2
fi
[ -f "$RECOVERY/recovery.blood" ] || { echo "journal/test: missing actual recovery component at $RECOVERY" >&2; exit 2; }
rm -rf "$WORK" "$CACHE"
mkdir -p "$CACHE" "$WORK/work" "$WORK/tmp" "$STAGE/journal" "$STAGE/recovery" "$WORK/.git"
chmod 700 "$WORK" "$WORK/tmp" "$WORK/.git"
chmod go-w "$CACHE"
[ "$(CDPATH= cd -- "$WORK" && pwd -P)" = "$WORK" ] || { echo "journal/test: scratch symlink escape" >&2; exit 2; }
export TMPDIR="$WORK/tmp" TMP="$WORK/tmp" TEMP="$WORK/tmp"
export BLOOD_CACHE_DIR="$CACHE"
cleanup() { rm -rf "$WORK" "$CACHE"; }
trap cleanup EXIT
if [ -d "$TOOL/temp-deps/root/usr/lib/llvm-21/bin" ]; then
    export PATH="$TOOL/temp-deps/root/usr/lib/llvm-21/bin:$PATH"
fi

cp "$ROOT/package.blood" "$ROOT/journal.blood" "$ROOT/journal_tests.blood" "$ROOT/demo.blood" "$ROOT/blood-lint.json" "$STAGE/journal/"
cp "$RECOVERY/package.blood" "$RECOVERY/recovery.blood" "$RECOVERY/demo.blood" "$RECOVERY/blood-lint.json" "$STAGE/recovery/"
cat > "$STAGE/workspace.blood" <<'EOF'
Workspace { members: ["journal", "recovery"] }
EOF
cp "$ROOT/blood-lint.json" "$STAGE/blood-lint.json"

echo "== pinned compiler =="
"$BLOOD" --version
echo "== staged component source hashes (actual recovery reused, not duplicated) =="
for f in journal.blood journal_tests.blood demo.blood package.blood; do
    echo "$(sha256sum "$ROOT/$f" | cut -d' ' -f1)  components/journal/$f"
done
for f in recovery.blood demo.blood package.blood; do
    echo "$(sha256sum "$RECOVERY/$f" | cut -d' ' -f1)  components/recovery/$f"
done
echo "== blood check isolated workspace (journal package depends on actual recovery package) =="
cd "$STAGE"
"$BLOOD" check .
echo "== blood lint isolated workspace =="
"$BLOOD" lint .
echo "== blood test --engine vm isolated workspace =="
"$BLOOD" test --engine vm .
echo "== build and run demo =="
if ! "$BLOOD" build --dev journal.demo.main -o "$DEMO" > "$WORK/build.log" 2>&1; then
    cat "$WORK/build.log" >&2
    exit 1
fi
echo "ok: built journal.demo.main"
"$DEMO"
echo "demo_exit=$?"
echo "== recorded evidence =="
echo "scope: host Blood VM/native byte model over actual serialized recovery frames; not durable storage/power-cut/guest result"
echo "journal_layer: sequence ownership over components/recovery (no duplicated frame/selection/replay code)"
