#!/bin/bash
# Isolated gated build/QEMU harness for the standalone v3 journal/recovery guest experiment.
# Python tooling was retired (archived under ignored .bloodos/work/python-retired/boot-journal-map/);
# no Blood replacements for warm-cache/staging/bounds/evidence/QEMU-status checks exist yet, so
# this runner fails closed. It performs shell-only root/workspace/override validation and never
# invokes Python. Run only under a verified heavy scope.
set -euo pipefail

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)"
BASE="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd -P)"
[ "$SCRIPT_DIR" = "$BASE/staging" ] || { echo "journal-overlay: unexpected staging dir" >&2; exit 2; }
bloodos_is_ancestor() {
    local ancestor="$1" child="$2"
    [ -n "$ancestor" ] || return 1
    case "$child/" in
        "$ancestor/"*) return 0;;
        *) return 1;;
    esac
}
ROOT="$BASE"
while [ "$ROOT" != "/" ] && ! { [ -f "$ROOT/PROJECT.md" ] && [ -f "$ROOT/components/journal/journal.blood" ] && [ -f "$ROOT/boot/expected-sha256sums.v3" ]; }; do
    ROOT="$(dirname -- "$ROOT")"
done
[ "$ROOT" != "/" ] || { echo "journal-overlay: cannot locate checkout root" >&2; exit 2; }
case "$BASE/" in
    "$ROOT/"*) ;;
    *) echo "journal-overlay: overlay must stay inside checkout root" >&2; exit 2;;
esac
# Refuse silent root-discovery escape from an isolated orchestration workspace.
if [ -n "${BLOODOS_WORKSPACE_ROOT:-}" ]; then
    _ws_in="$BLOODOS_WORKSPACE_ROOT"
    case "$_ws_in" in /*) ;; *) echo "journal-overlay: invalid BLOODOS_WORKSPACE_ROOT (must be absolute): $_ws_in" >&2; exit 2;; esac
    case "/$_ws_in/" in *"/../"*|*"/./"*) echo "journal-overlay: invalid BLOODOS_WORKSPACE_ROOT (traversal): $_ws_in" >&2; exit 2;; esac
    [ -d "$_ws_in" ] && [ ! -L "$_ws_in" ] || {
        echo "journal-overlay: invalid BLOODOS_WORKSPACE_ROOT (missing/symlink): $_ws_in" >&2; exit 2; }
    _ws="$(CDPATH= cd -- "$_ws_in" && pwd -P)" || {
        echo "journal-overlay: invalid BLOODOS_WORKSPACE_ROOT: $_ws_in" >&2; exit 2; }
    [ "$_ws" = "$_ws_in" ] || {
        echo "journal-overlay: invalid BLOODOS_WORKSPACE_ROOT (not canonical): $_ws_in" >&2; exit 2; }
    [ "$ROOT" = "$_ws" ] || {
        echo "journal-overlay: root discovery escaped BLOODOS_WORKSPACE_ROOT: root=$ROOT workspace=$_ws" >&2; exit 2; }
    bloodos_is_ancestor "$_ws" "$BASE" || {
        echo "journal-overlay: BLOODOS_WORKSPACE_ROOT must contain this overlay" >&2; exit 2; }
fi
[ "${BLOODOS_HEAVY_SERIAL:-}" = "1" ] || { echo "journal-overlay: must run under a verified heavy scope" >&2; exit 2; }
[ "${BLOODOS_BUILD_JOBS:-}" = "1" ] || { echo "journal-overlay: serial heavy env missing" >&2; exit 2; }

# Validate workspace overrides and keep every scratch/cache/temp path under checkout .bloodos.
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
    case "/$rp/" in *"/.bloodos/private/"*) return 1;; esac
    case "$rp" in
        "$root/.bloodos"|"$root/.bloodos/"|"$root/.bloodos/private"|"$root/.bloodos/private/"*) return 1;;
        "$root/.bloodos/"*) printf '%s\n' "$rp"; return 0;;
        *) return 1;;
    esac
}
bloodos_resolve_override() {
    local name="$1" val="$2" root="$3" out
    if ! out="$(bloodos_norm_path "$val" "$root")"; then
        echo "journal-overlay: invalid $name (must be inside checkout .bloodos tree, not private/symlink/traversal/external): $val" >&2
        exit 2
    fi
    printf '%s\n' "$out"
}
bloodos_norm_work_path() {
    local val="$1" root="$2" path rp rel
    [ -n "$val" ] || return 1
    case "$val" in
        /*) path="$val" ;;
        *) case "/$val/" in *"/../"*|*"/./"*) return 1;; esac; path="$root/$val" ;;
    esac
    case "/$path/" in *"/../"*|*"/./"*) return 1;; esac
    rp="$(realpath -m -- "$path")" || return 1
    [ "$rp" = "$path" ] || return 1
    [ ! -L "$rp" ] || return 1
    case "$rp" in
        "$root/.bloodos/tmp/"*|"$root/.bloodos/work/"*)
            rel="${rp#"$root/.bloodos/"}"
            case "$rel" in */*) ;; *) return 1;; esac
            case "/$rel/" in *"/.bloodos/"*|*"/.bloodos/private/"*) return 1;; esac
            ;;
        *) return 1;;
    esac
    printf '%s\n' "$rp"
}
bloodos_resolve_work_override() {
    local name="$1" val="$2" root="$3" out
    if ! out="$(bloodos_norm_work_path "$val" "$root")"; then
        echo "journal-overlay: invalid $name (must be a task scratch subdir under checkout .bloodos/tmp or .bloodos/work, not private/symlink/traversal/external): $val" >&2
        exit 2
    fi
    printf '%s\n' "$out"
}
bloodos_resolve_toolchain_override() {
    local name="$1" val="$2" root="$3" anchor="$4" out
    if out="$(bloodos_norm_path "$val" "$root")"; then
        printf '%s\n' "$out"
        return 0
    fi
    if [ -n "$anchor" ] && [ "$anchor" != "$root" ] && out="$(bloodos_norm_path "$val" "$anchor")"; then
        local rel="${out#"$anchor/.bloodos/"}"
        case "/$rel/" in
            *"/.bloodos/"*) ;;
            *) printf '%s\n' "$out"; return 0;;
        esac
    fi
    echo "journal-overlay: invalid $name (must be inside checkout .bloodos tree, not private/symlink/traversal/external): $val" >&2
    exit 2
}
if [ -n "${BLOODOS_WORKSPACE_ROOT:-}" ]; then
    BLOODOS_WORKSPACE_ROOT="$(CDPATH= cd -- "$BLOODOS_WORKSPACE_ROOT" && pwd -P)" || {
        echo "journal-overlay: invalid BLOODOS_WORKSPACE_ROOT" >&2; exit 2; }
    bloodos_validate_workspace_root "$BLOODOS_WORKSPACE_ROOT" "$ROOT" || {
        echo "journal-overlay: invalid BLOODOS_WORKSPACE_ROOT (must be checkout root or isolated checkout under .bloodos, not private/symlink/traversal): $BLOODOS_WORKSPACE_ROOT" >&2
        exit 2
    }
    case "$BASE/" in
        "$BLOODOS_WORKSPACE_ROOT/"*) ;;
        *) echo "journal-overlay: BLOODOS_WORKSPACE_ROOT must contain this overlay" >&2; exit 2;;
    esac
fi
for _d in "$ROOT/.bloodos" "$ROOT/.bloodos/tmp" "$ROOT/.bloodos/cache" "$ROOT/.bloodos/toolchains" "$ROOT/.bloodos/work"; do
    [ ! -L "$_d" ] || { echo "journal-overlay: refusing symlinked private path $_d" >&2; exit 2; }
done
TMP_BASE="$ROOT/.bloodos/tmp"
CACHE_BASE="$ROOT/.bloodos/cache"
mkdir -p -m 0700 "$TMP_BASE" "$CACHE_BASE"
[ "$(CDPATH= cd -- "$TMP_BASE" && pwd -P)" = "$TMP_BASE" ] || { echo "journal-overlay: tmp path escaped checkout" >&2; exit 2; }
[ "$(CDPATH= cd -- "$CACHE_BASE" && pwd -P)" = "$CACHE_BASE" ] || { echo "journal-overlay: cache path escaped checkout" >&2; exit 2; }

# Warm toolchain may live in the parent checkout .bloodos even when ROOT is an
# isolated workspace copy; scratch and work paths remain confined to ROOT.
ANCHOR="$BASE"
while [ "$ANCHOR" != "/" ] && [ ! -e "$ANCHOR/.git" ]; do
    ANCHOR="$(dirname -- "$ANCHOR")"
done
if [ "$ANCHOR" = "/" ]; then
    ANCHOR=""
    if [ -n "${GIT_DIR:-}" ]; then
        _git_parent="$(CDPATH= cd -- "${GIT_DIR%/}/.." 2>/dev/null && pwd -P)" || _git_parent=""
        if [ -n "$_git_parent" ] \
           && [ -f "$_git_parent/PROJECT.md" ] \
           && [ -f "$_git_parent/components/journal/journal.blood" ] \
           && [ -f "$_git_parent/boot/expected-sha256sums.v3" ] \
           && bloodos_is_ancestor "$_git_parent" "$BASE"; then
            ANCHOR="$_git_parent"
        fi
    fi
fi
[ -n "$ANCHOR" ] || ANCHOR="$ROOT"
TOOL="$(bloodos_resolve_toolchain_override BLOODOS_TOOLCHAIN "${BLOODOS_TOOLCHAIN:-$ROOT/.bloodos/toolchains/bloodos-toolchain}" "$ROOT" "$ANCHOR")"
export BLOODOS_TOOLCHAIN="$TOOL"
WORK="$(bloodos_resolve_work_override BLOODOS_JOURNAL_GUEST_WORK "${BLOODOS_JOURNAL_GUEST_WORK:-$TMP_BASE/journal-guest-v1-$$}" "$ROOT")"
LOG="$BASE/evidence/logs"
[ -d "$BASE/evidence" ] && [ ! -L "$BASE/evidence" ] && [ ! -L "$LOG" ] || {
    echo "journal-overlay: invalid evidence log path $LOG" >&2; exit 2; }

# Python-based warm-cache, staging, bounds, emitted-W^X, QEMU-status, and
# evidence-check helpers were retired with the lane's Python files. No Blood
# replacements exist yet; fail closed rather than invoking Python or skipping
# checks. Generated evidence and manifests remain frozen historical metadata.
echo "journal-overlay: blocked: Python-based gated checks retired; no Blood replacement; see README/PUBLICATION-HANDOFF blockers" >&2
exit 2
