#!/bin/bash
# Isolated gated build/QEMU harness for the standalone v3 journal/recovery guest experiment.
# NOT RUN in the lightweight source pass. Run only after authorization through:
#   python3 -B coordination/scripts/heavy_job.py run -- boot/journal-guest-v1/staging/run.sh
# It stages/checks pinned published inputs, reuses the hash-verified warm freestanding
# toolchain, and keeps all build scratch inside checkout .bloodos/tmp with sanitized logs.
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
[ "${BLOODOS_HEAVY_SERIAL:-}" = "1" ] || { echo "journal-overlay: must run under heavy_job.py" >&2; exit 2; }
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

# Read-only precondition BEFORE staging: pinned provision inputs and an
# already-verified warm freestanding cache must exist under allowed .bloodos.
WARM_CACHE="$(python3 -B "$BASE/tools/check_warm_cache.py" \
    --root "$ROOT" --base "$BASE" --anchor "$ANCHOR" --tool "$TOOL")" || exit 2
[ -d "$WARM_CACHE" ] && [ ! -L "$WARM_CACHE" ] || {
    echo "journal-overlay: invalid verified warm freestanding cache" >&2; exit 2; }

sanitize_logs() {
    [ -d "$LOG" ] || return 0
    local f base_r tool_r scratch_r root_r anchor_r
    base_r="$(printf '%s' "$BASE" | sed 's/[\\&|]/\\&/g')"
    tool_r="$(printf '%s' "$TOOL" | sed 's/[\\&|]/\\&/g')"
    scratch_r="$(printf '%s' "$ROOT/.bloodos" | sed 's/[\\&|]/\\&/g')"
    root_r="$(printf '%s' "$ROOT" | sed 's/[\\&|]/\\&/g')"
    anchor_r="$(printf '%s' "$ANCHOR" | sed 's/[\\&|]/\\&/g')"
    for f in "$LOG"/*; do
        [ -f "$f" ] || continue
        local args=(
            -e "s|$base_r|<overlay>|g"
            -e "s|$tool_r|<toolchain>|g"
            -e "s|$scratch_r|<checkout-scratch>|g"
            -e "s|$root_r|<checkout>|g"
        )
        if [ -n "$ANCHOR" ]; then
            args+=(-e "s|$anchor_r|<parent-checkout>|g")
        fi
        sed -i "${args[@]}" "$f"
    done
}
cleanup() {
    sanitize_logs || true
    rm -rf -- "$WORK"
}
trap cleanup EXIT
STAGE="$WORK/guest"
EMIT="$WORK/emit"
CACHE="$WORK/cache"
TMP="$WORK/tmp"
XDG="$WORK/xdg-cache"
DB="$WORK/db"
DB_EMIT="$WORK/db-emit"
ART="$WORK/artifacts"
rm -rf -- "$WORK" "$LOG"
mkdir -p -m 0700 "$STAGE" "$STAGE/guest" "$EMIT" "$CACHE" "$TMP" \
    "$XDG" "$DB" "$DB_EMIT" "$ART" "$LOG"
mkdir -p -m 0700 "$STAGE/.git"
# Isolated read-only view of the verified warm cache: even a misbehaving
# provision helper cannot create a cold build in the parent toolchain.
SAFE_OUT="$WORK/toolchain-cache"
mkdir -p -m 0700 "$SAFE_OUT"
ln -s "$WARM_CACHE" "$SAFE_OUT/$(basename -- "$WARM_CACHE")"
export TMPDIR="$TMP" TMP="$TMP" TEMP="$TMP"
export XDG_CACHE_HOME="$XDG"
unset BLOOD_CACHE_DIR
export BLOOD_JOBS=1 BLOOD_THREADS=1

# Verify published pins, own source, staging manifest, and staged byte identity.
python3 -B "$BASE/tools/stage.py" --check --root "$ROOT" \
    > "$LOG/stage-check.log" 2>&1
( cd "$BASE/staging" && sha256sum -c MANIFEST.sha256 ) > "$LOG/manifest-check.log" 2>&1
cmp "$ROOT/components/journal/journal.blood" "$BASE/staging/guest/journal.blood"
cmp "$ROOT/components/recovery/recovery.blood" "$BASE/staging/guest/recovery.blood"

# Canonical checkout-relative/canonical-overlay input hash keys shared with the checker.
python3 -B "$BASE/tools/record_inputs.py" --root "$ROOT" --base "$BASE" \
    --out "$LOG/input-sha256.txt" > "$LOG/record-inputs.log" 2>&1

# Static bounded stack/storage/layout checks against published v3 and own source.
python3 -B "$BASE/tools/check_bounds.py" --check --root "$ROOT" --base "$BASE" \
    > "$LOG/bounds-check.log" 2>&1

# Reuse only the already hash-verified warm patched freestanding compiler/std-store.
PROV_LOG="$LOG/provision.log"
if ! PROV="$( BLOODOS_PATCHED_TOOLCHAIN="$SAFE_OUT" \
    "$ROOT/toolchain/scripts/provision_patched_toolchain.sh" 2> "$PROV_LOG" )"; then
    sanitize_logs || true
    [ -s "$PROV_LOG" ] && cat "$PROV_LOG" >&2
    exit 2
fi
PATCHED_BLOOD="$(printf '%s\n' "$PROV" | sed -n 's/^BLOOD=//p')"
PATCHED_STD_STORE="$(printf '%s\n' "$PROV" | sed -n 's/^BLOOD_STD_STORE=//p')"
[ -x "$PATCHED_BLOOD" ] && [ -r "$PATCHED_STD_STORE/sysroot.k2" ] || {
    echo "journal-overlay: invalid patched toolchain" >&2; exit 2; }
export BLOOD_STD_STORE="$PATCHED_STD_STORE"
export PATH="$TOOL/temp-deps/root/usr/lib/llvm-21/bin:$PATH"

cp "$BASE/staging/guest/package.blood" "$BASE/staging/guest/main.blood" \
   "$BASE/staging/guest/frames.blood" "$BASE/staging/guest/journal.blood" \
   "$BASE/staging/guest/recovery.blood" "$STAGE/guest/"
cp "$ROOT/toolchain/boot_emit/package.blood" "$ROOT/toolchain/boot_emit/main.blood" "$EMIT/"

# Cheapest first: type/check, then freestanding build and emitter build.
( cd "$STAGE/guest" && "$PATCHED_BLOOD" --db "$DB" check . ) > "$LOG/check-guest.log" 2>&1
( cd "$EMIT" && "$PATCHED_BLOOD" --db "$DB_EMIT" check . ) > "$LOG/check-emit.log" 2>&1

( cd "$STAGE/guest" && BLOOD_DEV_STRICT=1 BLOOD_DEV_BACKEND=x64 BLOOD_DEV_STANDALONE=freestanding \
    "$PATCHED_BLOOD" --db "$DB" build --dev guest.journal.main -o "$ART/guest-journal-payload.elf" ) \
    > "$LOG/build-guest.log" 2>&1
( cd "$EMIT" && "$PATCHED_BLOOD" --db "$DB_EMIT" build --dev boot.emit.main -o "$ART/boot-emit" ) \
    > "$LOG/build-emit.log" 2>&1
[ -x "$ART/boot-emit" ] || { echo "journal-overlay: emitter missing" >&2; exit 2; }

"$ART/boot-emit" "$ART/guest-journal-payload.elf" "$ART/guest-journal-image.elf" \
    > "$LOG/emit-guest.log" 2>&1
( cd "$ROOT" && python3 -B boot/tests/hardening/check_emitted_wx.py \
    "$ART/guest-journal-image.elf" ) > "$LOG/wx-check.log" 2>&1
( cd "$ART" && sha256sum guest-journal-payload.elf guest-journal-image.elf boot-emit ) \
    > "$LOG/artifact-sha256.txt"

QEMU="${QEMU:-qemu-system-x86_64}"
QVER="$("$QEMU" --version | head -n 1)"
case "$QVER" in
    "QEMU emulator version 10.2.1"*) ;;
    *) echo "journal-overlay: QEMU not pinned 10.2.1: $QVER" >&2; exit 2;;
esac
run_one() {
    local label="$1" mem="$2"
    local out
    out="$(python3 -B "$ROOT/boot/tests/hardening/qemu_status.py" 8 \
        "$LOG/qemu-$label.err" "$QEMU" -m "$mem" -kernel "$ART/guest-journal-image.elf" \
        -display none -serial none \
        -device isa-debug-exit,iobase=0x501,iosize=0x04 -no-reboot)"
    printf '%s %s\n' "$label" "$out"
}
{
    printf 'qemu_version %s\n' "$QVER"
    run_one guest64a 64M
    run_one guest64b 64M
    run_one guest128 128M
} > "$LOG/qemu-status.txt"

python3 -B "$BASE/tools/check_evidence.py" "$BASE" "$WORK" > "$LOG/check-evidence.log" 2>&1
sanitize_logs
rm -rf -- "$WORK"
echo "journal-overlay: gated run completed"
