#!/bin/bash
# Version-separated map-guest-v1 early-map guest acceptance (opt-in overlay).
# Additive: reads preserved v3/v2 sources and pins read-only, never writes
# boot/out/v3, boot/out/, boot/expected-sha256sums*, or any tracked file.
# Warm-only: reads pinned inputs and an already-verified warm freestanding cache
# read-only before staging/logs/work; never cold-provisions or writes the parent
# toolchain. Python tooling was retired (archived under ignored
# .bloodos/work/python-retired/boot-journal-map/); no Blood replacements for the
# warm-cache/staging/oracle/fixture/image/QEMU-status/evidence checks exist yet,
# so this script fails closed after shell-only containment checks and never
# invokes Python. Heavy gate markers without a verified fixed scope refuse nesting
# (exit 77) before any gate call.
set -u

BLOODOS_LABEL="${BLOODOS_LABEL:-map-guest-v1}"
bloodos_checkout_root() {
    local d p
    d="$(CDPATH= cd -- "$1" && pwd -P)" || return 1
    p="$d"
    while [ -n "$p" ] && [ "$p" != "/" ]; do
        if [ -d "$p/.bloodos" ]; then
            printf '%s\n' "$p"
            return 0
        fi
        p="$(dirname -- "$p")"
    done
    return 1
}
BLOODOS_CHECKOUT_ROOT="$(bloodos_checkout_root "$(dirname -- "${BASH_SOURCE[0]:-$0}")")" || {
    echo "$BLOODOS_LABEL: cannot locate checkout .bloodos root" >&2
    exit 2
}
bloodos_is_ancestor() {
    local ancestor="$1" child="$2"
    [ -n "$ancestor" ] || return 1
    case "$child/" in
        "$ancestor/"*) return 0;;
        *) return 1;;
    esac
}
bloodos_validate_workspace_root() {
    local cand="$1" root="$2" rel
    case "$cand" in /*) ;; *) return 1;; esac
    case "/$cand/" in *"/../"*|*"/./"*) return 1;; esac
    [ -d "$cand" ] && [ ! -L "$cand" ] || return 1
    [ "$(realpath -e -- "$cand")" = "$cand" ] || return 1
    [ -n "$root" ] || return 1
    if [ "$cand" = "$root" ]; then return 0; fi
    case "$cand" in
        "$root/.bloodos"|"$root/.bloodos/"|"$root/.bloodos/private"|"$root/.bloodos/private/"*) return 1;;
        "$root/.bloodos/"*)
            rel="${cand#"$root/.bloodos/"}"
            [ -n "$rel" ] || return 1
            case "/$rel/" in *"/private/"*|*"/.bloodos/"*) return 1;; esac
            return 0;;
        *) return 1;;
    esac
}
bloodos_norm_path() {
    local val="$1" root="$2" path rp rel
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
        "$root/.bloodos/"*) ;;
        *) return 1;;
    esac
    rel="${rp#"$root/.bloodos/"}"
    [ -n "$rel" ] || return 1
    case "/$rel/" in *"/private/"*|*"/.bloodos/"*) return 1;; esac
    printf '%s\n' "$rp"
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
        "$root/.bloodos/tmp/"*|"$root/.bloodos/work/"*) ;;
        *) return 1;;
    esac
    rel="${rp#"$root/.bloodos/"}"
    case "/$rel/" in *"/private/"*|*"/.bloodos/"*) return 1;; esac
    case "$rel" in */*) ;; *) return 1;; esac
    printf '%s\n' "$rp"
}
bloodos_resolve_toolchain_override() {
    local name="$1" val="$2" root="$3" anchor="$4" out rel
    if out="$(bloodos_norm_path "$val" "$root")"; then
        printf '%s\n' "$out"
        return 0
    fi
    if [ -n "$anchor" ] && [ "$anchor" != "$root" ] && out="$(bloodos_norm_path "$val" "$anchor")"; then
        rel="${out#"$anchor/.bloodos/"}"
        case "/$rel/" in
            *"/private/"*|*"/.bloodos/"*) ;;
            *) printf '%s\n' "$out"; return 0;;
        esac
    fi
    echo "$BLOODOS_LABEL: invalid $name (must stay inside task .bloodos scratch, not private/symlink/traversal/external)" >&2
    exit 2
}
bloodos_resolve_work_override() {
    local name="$1" val="$2" root="$3" out
    if ! out="$(bloodos_norm_work_path "$val" "$root")"; then
        echo "$BLOODOS_LABEL: invalid $name (must be a task scratch subdir under checkout .bloodos/tmp or .bloodos/work, not private/symlink/traversal/external)" >&2
        exit 2
    fi
    printf '%s\n' "$out"
}
bloodos_display_path() {
    local p="$1"
    case "$p" in
        "$BASE"|"$BASE/") printf '<overlay>\n';;
        "$BASE/"*) printf '<overlay>/%s\n' "${p#"$BASE/"}";;
        "$TOOL"|"$TOOL/") printf '<toolchain>\n';;
        "$TOOL/"*) printf '<toolchain>/%s\n' "${p#"$TOOL/"}";;
        "$ROOT/.bloodos"|"$ROOT/.bloodos/") printf '<checkout-scratch>\n';;
        "$ROOT/.bloodos/"*) printf '<checkout-scratch>/%s\n' "${p#"$ROOT/.bloodos/"}";;
        "$ROOT"|"$ROOT/") printf '<checkout>\n';;
        "$ROOT/"*) printf '<checkout>/%s\n' "${p#"$ROOT/"}";;
        "$ANCHOR"|"$ANCHOR/") printf '<parent-checkout>\n';;
        "$ANCHOR/"*) printf '<parent-checkout>/%s\n' "${p#"$ANCHOR/"}";;
        *) printf '<path>\n';;
    esac
}

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)"
OVERLAY="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd -P)"
BASE="$OVERLAY"
_bloodos_default="$(CDPATH= cd -- "$SCRIPT_DIR/../../.." && pwd -P)"
if [ -n "${BLOODOS_WORKSPACE_ROOT:-}" ]; then
    _ws_in="$BLOODOS_WORKSPACE_ROOT"
    case "$_ws_in" in /*) ;; *) echo "$BLOODOS_LABEL: invalid BLOODOS_WORKSPACE_ROOT" >&2; exit 2;; esac
    case "/$_ws_in/" in *"/../"*|*"/./"*) echo "$BLOODOS_LABEL: invalid BLOODOS_WORKSPACE_ROOT" >&2; exit 2;; esac
    if [ ! -d "$_ws_in" ] || [ -L "$_ws_in" ]; then
        echo "$BLOODOS_LABEL: invalid BLOODOS_WORKSPACE_ROOT" >&2; exit 2
    fi
    _ws="$(CDPATH= cd -- "$_ws_in" && pwd -P)" || {
        echo "$BLOODOS_LABEL: invalid BLOODOS_WORKSPACE_ROOT" >&2; exit 2; }
    if [ "$_ws" != "$_ws_in" ] || [ "$_ws" != "$_bloodos_default" ]; then
        echo "$BLOODOS_LABEL: root discovery escaped BLOODOS_WORKSPACE_ROOT" >&2; exit 2
    fi
    ROOT="$_ws"
else
    ROOT="$_bloodos_default"
fi
if [ ! -f "$ROOT/PROJECT.md" ]; then
    echo "$BLOODOS_LABEL: root discovery escaped or missing PROJECT.md" >&2
    exit 2
fi
if ! bloodos_validate_workspace_root "$ROOT" "$BLOODOS_CHECKOUT_ROOT"; then
    echo "$BLOODOS_LABEL: invalid workspace root (must be checkout root or isolated copy under checkout .bloodos, not private/symlink/traversal/external)" >&2
    exit 2
fi
if [ "$OVERLAY" != "$ROOT/boot/map-guest-v1" ]; then
    echo "$BLOODOS_LABEL: unexpected overlay location" >&2
    exit 2
fi
for _d in "$ROOT/.bloodos" "$ROOT/.bloodos/tmp" "$ROOT/.bloodos/cache" "$ROOT/.bloodos/toolchains"; do
    [ ! -L "$_d" ] || { echo "$BLOODOS_LABEL: refusing symlinked private path" >&2; exit 2; }
done
TMP_BASE="$ROOT/.bloodos/tmp"
CACHE_BASE="$ROOT/.bloodos/cache"
mkdir -p -m 0700 "$TMP_BASE" "$CACHE_BASE"

# Read-only parent checkout anchor and toolchain resolution. A parent checkout's
# .bloodos toolchain may be read by an isolated workspace only; scratch stays in ROOT.
ANCHOR="$OVERLAY"
while [ "$ANCHOR" != "/" ] && [ ! -e "$ANCHOR/.git" ]; do
    ANCHOR="$(dirname -- "$ANCHOR")"
done
if [ "$ANCHOR" = "/" ]; then
    ANCHOR=""
    if [ -n "${GIT_DIR:-}" ]; then
        _git_parent="$(CDPATH= cd -- "${GIT_DIR%/}/.." 2>/dev/null && pwd -P)" || _git_parent=""
        if [ -n "$_git_parent" ] \
           && [ -f "$_git_parent/PROJECT.md" ] \
           && [ -f "$_git_parent/boot/map-guest-v1/kernel/early.blood" ] \
           && [ -f "$_git_parent/boot/expected-sha256sums.v3" ] \
           && bloodos_is_ancestor "$_git_parent" "$OVERLAY"; then
            ANCHOR="$_git_parent"
        fi
    fi
fi
[ -n "$ANCHOR" ] || ANCHOR="$ROOT"
if ! TOOL="$(bloodos_resolve_toolchain_override BLOODOS_TOOLCHAIN "${BLOODOS_TOOLCHAIN:-$ROOT/.bloodos/toolchains/bloodos-toolchain}" "$ROOT" "$ANCHOR")"; then
    exit 2
fi
export TMPDIR="$TMP_BASE" TMP="$TMP_BASE" TEMP="$TMP_BASE"
QEMU="${QEMU:-qemu-system-x86_64}"

# Validate the run scratch path without creating/deleting it yet; the warm
# precondition below must fail closed before any logs/work writes.
SCRATCH_ROOT="$ROOT/.bloodos/work/team-map-final"
for _d in "$ROOT/.bloodos/work" "$SCRATCH_ROOT"; do
    [ ! -L "$_d" ] || { echo "$BLOODOS_LABEL: refusing symlinked scratch path" >&2; exit 2; }
done
if ! RUN="$(bloodos_resolve_work_override BLOODOS_MAP_GUEST_WORK "${BLOODOS_MAP_GUEST_WORK:-$SCRATCH_ROOT/run}" "$ROOT")"; then
    exit 2
fi
if [ -L "$RUN" ]; then
    echo "$BLOODOS_LABEL: refusing symlinked run dir $(bloodos_display_path "$RUN")" >&2; exit 2
fi

heavy_gate_verified() {
    [ "${BLOODOS_HEAVY_SERIAL:-}" = "1" ] || return 1
    [ "${BLOODOS_BUILD_JOBS:-}" = "1" ] || return 1
    local uid rel cg base
    uid="$(id -u)"
    rel="$(sed -n 's/^0:://p' /proc/self/cgroup 2>/dev/null | head -n 1)"
    [ -n "$rel" ] || return 1
    base="${rel##*/}"
    [ "$base" = "bloodos-heavy-${uid}.scope" ] || return 1
    cg="/sys/fs/cgroup/${rel#/}"
    [ -d "$cg" ] || return 1
    [ "$(cat "$cg/memory.max" 2>/dev/null)" = "4294967296" ] || return 1
    [ "$(cat "$cg/memory.high" 2>/dev/null)" = "3221225472" ] || return 1
    [ "$(cat "$cg/memory.swap.max" 2>/dev/null)" = "0" ] || return 1
    [ "$(cat "$cg/pids.max" 2>/dev/null)" = "256" ] || return 1
    return 0
}
# Refuse nested heavy-gate markers without a verified fixed scope before any
# warm-cache probe, scratch/log/work creation, or heavy gate invocation.
if ! heavy_gate_verified && \
   { [ "${BLOODOS_HEAVY_SERIAL:-}" = "1" ] || [ "${BLOODOS_BUILD_JOBS:-}" = "1" ]; }; then
    echo "$BLOODOS_LABEL: nested heavy gate refused; invoke only under one verified heavy scope" >&2
    exit 77
fi

# Python-based warm-cache, staging, oracle, fixture, image, QEMU-status and
# evidence-check tooling was retired with the lane's Python files. No Blood
# replacements exist yet; fail closed without invoking Python or skipping checks.
if ! heavy_gate_verified; then
    echo "$BLOODOS_LABEL: blocked: Python-based heavy gate and lane checks retired; no Blood replacement; run only under a verified heavy scope" >&2
    exit 2
fi
echo "$BLOODOS_LABEL: blocked: Python-based gated checks retired; no Blood replacement; see README blockers" >&2
exit 2
