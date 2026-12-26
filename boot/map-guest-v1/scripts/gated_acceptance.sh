#!/bin/bash
# Version-separated map-guest-v1 early-map guest acceptance (opt-in overlay).
# Additive: reads preserved v3/v2 sources and pins read-only, never writes
# boot/out/v3, boot/out/, boot/expected-sha256sums*, or any tracked file.
# Warm-only: reads pinned inputs and an already-verified warm freestanding cache
# read-only before staging/logs/work; never cold-provisions or writes the parent
# toolchain. Direct invocation self-gates through coordination/scripts/heavy_job.py;
# inside the verified heavy-job scope it continues without nesting. Heavy gate
# markers without a verified fixed scope refuse nesting (exit 77) before any gate call.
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
# warm-cache probe, scratch/log/work creation, or heavy_job.py invocation.
if ! heavy_gate_verified && \
   { [ "${BLOODOS_HEAVY_SERIAL:-}" = "1" ] || [ "${BLOODOS_BUILD_JOBS:-}" = "1" ]; }; then
    echo "$BLOODOS_LABEL: nested heavy gate refused; invoke directly or via one heavy_job.py run" >&2
    exit 77
fi

# Read-only precondition BEFORE any scratch/log creation or provisioning:
# pinned provision inputs and an already-verified warm freestanding cache must
# exist under an allowed root/parent .bloodos tree. Never cold-build.
WARM_CACHE="$(python3 -B "$OVERLAY/scripts/check_warm_cache.py" \
    --root "$ROOT" --base "$OVERLAY" --anchor "$ANCHOR" --tool "$TOOL")" || exit 2
if [ ! -d "$WARM_CACHE" ] || [ -L "$WARM_CACHE" ]; then
    echo "$BLOODOS_LABEL: invalid verified warm freestanding cache" >&2
    exit 2
fi

if ! heavy_gate_verified; then
    HEAVY_GATE="$ROOT/coordination/scripts/heavy_job.py"
    if [ ! -f "$HEAVY_GATE" ]; then
        echo "$BLOODOS_LABEL: missing heavy-job gate at $(bloodos_display_path "$HEAVY_GATE"); refusing direct heavy run" >&2
        exit 2
    fi
    exec python3 -B "$HEAVY_GATE" run -- "$ROOT/boot/map-guest-v1/scripts/gated_acceptance.sh" "$@"
fi

RUN_PARENT="$(dirname -- "$RUN")"
for _d in "$RUN_PARENT" "$RUN"; do
    [ ! -L "$_d" ] || { echo "$BLOODOS_LABEL: refusing symlinked scratch path" >&2; exit 2; }
done
mkdir -p -m 0700 "$RUN_PARENT"
if [ "$(CDPATH= cd -- "$RUN_PARENT" && pwd -P)" != "$RUN_PARENT" ] || [ -L "$RUN" ]; then
    echo "$BLOODOS_LABEL: scratch path escaped containment" >&2; exit 2
fi
rm -rf -- "$RUN"
STAGE="$RUN/stage"
CACHE="$RUN/cache"
TMP="$RUN/tmp"
XDG="$RUN/xdg-cache"
DB="$RUN/db"
DB_EMIT="$RUN/db-emit"
ART="$RUN/artifacts"
FIXTURES_RUN="$RUN/fixtures"
LOGS="$RUN/logs"
EVIDENCE="$RUN/evidence"
SAFE_OUT="$RUN/toolchain-cache"
mkdir -p -m 0700 "$CACHE" "$TMP" "$XDG" "$DB" "$DB_EMIT" "$ART" "$FIXTURES_RUN" "$LOGS" "$EVIDENCE" "$SAFE_OUT"
chmod 700 "$CACHE" "$TMP" "$XDG" "$DB" "$DB_EMIT" "$FIXTURES_RUN"
for d in "$RUN" "$CACHE" "$TMP" "$XDG" "$DB" "$DB_EMIT" "$ART" "$FIXTURES_RUN" "$LOGS" "$EVIDENCE" "$SAFE_OUT"; do
    [ ! -L "$d" ] || { echo "$BLOODOS_LABEL: symlink in run scratch" >&2; exit 2; }
done
ln -s "$WARM_CACHE" "$SAFE_OUT/$(basename -- "$WARM_CACHE")" || {
    echo "$BLOODOS_LABEL: cannot create isolated warm-cache view" >&2; exit 2; }
export BLOODOS_TOOLCHAIN="$TOOL"
export TMPDIR="$TMP" TMP="$TMP" TEMP="$TMP"
export XDG_CACHE_HOME="$XDG"
unset BLOOD_CACHE_DIR BLOOD_PKG_CACHE BLOOD_OBJ_CACHE
export BLOOD_JOBS=1 BLOOD_THREADS=1
export PATH="$TOOL/temp-deps/root/usr/lib/llvm-21/bin:$PATH"

bloodos_sed_escape() { printf '%s' "$1" | sed 's/[\\&|]/\\&/g'; }
sanitize_logs() {
    [ -d "$LOGS" ] || return 0
    local f base_r tool_r scratch_r root_r anchor_r home_r
    base_r="$(bloodos_sed_escape "$BASE")"
    tool_r="$(bloodos_sed_escape "$TOOL")"
    scratch_r="$(bloodos_sed_escape "$ROOT/.bloodos")"
    root_r="$(bloodos_sed_escape "$ROOT")"
    anchor_r="$(bloodos_sed_escape "$ANCHOR")"
    for f in "$LOGS"/*; do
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
        if [ -n "${HOME:-}" ] && [ "$HOME" != "/" ]; then
            home_r="$(bloodos_sed_escape "$HOME")"
            args+=(-e "s|$home_r|<home>|g")
        fi
        sed -i "${args[@]}" "$f"
    done
}
cleaned=0
cleanup() {
    [ "$cleaned" -eq 1 ] && return
    cleaned=1
    sanitize_logs || true
    rm -rf -- "$STAGE" "$CACHE" "$TMP" "$XDG" "$DB" "$DB_EMIT" "$SAFE_OUT"
}
trap cleanup EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM
trap 'cleanup; exit 129' HUP

pass=0
fail=0
ok() { pass=$((pass + 1)); printf 'PASS %s\n' "$1"; }
bad() {
    fail=$((fail + 1)); printf 'FAIL %s\n' "$1"
    shift || true
    sanitize_logs || true
    for f in "$@"; do
        [ -f "$f" ] || continue
        if [ -s "$f" ]; then cat "$f" >&2; fi
    done
    printf 'gated_acceptance: %d passed, %d failed\n' "$pass" "$fail"
    printf 'stopped_at_first_failure log_dir=%s\n' "$(bloodos_display_path "$LOGS")" >&2
    exit 1
}
expect_eq() {
    label="$1"; got="$2"; want="$3"
    if [ "$got" = "$want" ]; then ok "$label (exit $got)"; else bad "$label (got $got, want $want)"; fi
}
expect_status() {
    label="$1"; got="$2"; want="$3"
    if [ "$got" = "exit:$want" ]; then
        ok "$label (exit $want)"
    else
        bad "$label (status $got, want exit:$want)"
    fi
}
expect_pin() {
    label="$1"; rel="$2"; want="$3"
    got="$(sha256sum "$ROOT/$rel" 2>/dev/null | awk '{print $1}')"
    if [ "$got" = "$want" ]; then ok "$label"; else bad "$label (got $got, want $want)"; fi
}
run_qemu_mem() {
    local label="$1" image="$2" mem="$3" got
    got="$(python3 -B "$OVERLAY/scripts/qemu_status.py" 8 \
        "$LOGS/qemu-$label.err" "$QEMU" -m "$mem" -kernel "$image" \
        -display none -serial none \
        -device isa-debug-exit,iobase=0x501,iosize=0x04 -no-reboot)"
    printf '%s %s\n' "$label" "$got" >> "$LOGS/qemu-status.txt"
    printf '%s\n' "$got"
}

# 1. Pin QEMU version.
if [ ! -x "$QEMU" ] && ! command -v "$QEMU" >/dev/null 2>&1; then
    echo "$BLOODOS_LABEL: missing QEMU at $(bloodos_display_path "$QEMU")" >&2
    exit 2
fi
qver="$("$QEMU" --version | head -n 1)"
printf 'qemu_version %s\n' "$qver" > "$LOGS/qemu-status.txt"
case "$qver" in
    "QEMU emulator version 10.2.1"*) ok "QEMU version pinned ($qver)" ;;
    *) bad "QEMU version is not pinned 10.2.1 (got: $qver)" ;;
esac

# 2. Preserve tracked v3 and v2 pins/artifacts/sources byte-for-byte (read-only).
if [ "$(sha256sum "$ROOT/boot/expected-sha256sums.v3" | awk '{print $1}')" \
    = "321f39c9804e4aa9f41e1f9ce32a5cfac2c793468242b38b2f8d936f58355790" ] \
    && ( cd "$ROOT/boot/out/v3" && sha256sum -c "$ROOT/boot/expected-sha256sums.v3" >/dev/null 2>&1 ) \
    && cmp -s "$ROOT/boot/out/v3/SHA256SUMS" "$ROOT/boot/expected-sha256sums.v3"; then
    ok "preserved v3 artifact pins unchanged"
else
    bad "preserved v3 artifact pins changed or invalid"
fi
if [ "$(sha256sum "$ROOT/boot/expected-sha256sums" | awk '{print $1}')" \
    = "101e3b3b046b09c5eaaf6e1911b891bf732d42b42c9c14657efba507c57844f6" ] \
    && ( cd "$ROOT/boot/out" && sha256sum -c "$ROOT/boot/expected-sha256sums" >/dev/null 2>&1 ) \
    && cmp -s "$ROOT/boot/out/SHA256SUMS" "$ROOT/boot/expected-sha256sums"; then
    ok "preserved v2 artifact pins unchanged"
else
    bad "preserved v2 artifact pins changed or invalid"
fi
expect_pin "preserved v3 boot/test.sh pin unchanged" \
    "boot/test.sh" "70dcd9f53b467179e51875d44bc136769932f2a6c51dd41d316bbdec67bf6f6e"
expect_pin "preserved v3 boot/kernel/main.blood pin unchanged" \
    "boot/kernel/main.blood" "928e69a82c09ca1a5deb65f9eee18cc3cda8a95127862150c4863738a7f71ba3"
expect_pin "preserved v3 boot/kernel/memory.blood pin unchanged" \
    "boot/kernel/memory.blood" "8ec4dc1f604be66ed940e603aa453ed261751b9b42adafbef9d2ed28fc96e125"
expect_pin "preserved v3 toolchain/boot_emit/main.blood pin unchanged" \
    "toolchain/boot_emit/main.blood" "66a66480d8d4253321181264582ae48616cf7cac231b6abc492632cfef611abf"
expect_pin "preserved v3 early_map_cases.json pins map unchanged" \
    "boot/hardening-fixtures/early_map_cases.json" "1462401c069ac66a20e3eecde12b99a7f46d681b6d627e42187f20b13fde149b"

# 3. Lightweight static checks (cheapest first, before provisioning).
if python3 -B "$ROOT/boot/hardening-fixtures/validate_fixtures.py" >"$LOGS/fixtures.log" 2>&1; then
    ok "tracked hardening fixtures static validation"
else
    bad "tracked hardening fixtures static validation" "$LOGS/fixtures.log"
fi
if python3 -B "$OVERLAY/tests/hardening/generate_early_guest_tests.py" --check \
        >"$LOGS/generator-check.log" 2>&1; then
    ok "map-guest-v1 generator --check (21 sources, 21 blobs, 20 QEMU fixtures)"
else
    bad "map-guest-v1 generator --check" "$LOGS/generator-check.log"
fi
if python3 -B "$OVERLAY/tests/hardening/early_guest_fixture_tests.py" \
        "$OVERLAY/hardening-fixtures" "$ROOT" >"$LOGS/map-guest-static.log" 2>&1; then
    ok "map-guest-v1 fixture sources/blobs/manifest/emitter/runner static validation"
else
    bad "map-guest-v1 fixture static validation" "$LOGS/map-guest-static.log"
fi
if python3 -B "$OVERLAY/oracle.py" "$OVERLAY/hardening-fixtures" "$ROOT" \
        >"$LOGS/oracle.log" 2>&1; then
    ok "independent negative oracle (present guards, unique exits, live control)"
else
    bad "independent negative oracle" "$LOGS/oracle.log"
fi
if bash -n "$OVERLAY/scripts/gated_acceptance.sh" >"$LOGS/bash.log" 2>&1; then
    ok "map-guest-v1 runner bash syntax"
else
    bad "map-guest-v1 runner bash syntax" "$LOGS/bash.log"
fi
if python3 -B "$OVERLAY/scripts/qemu_status_regression.py" \
        >"$LOGS/qemu-status-regression.log" 2>&1; then
    ok "signal-safe QEMU status regression (exit/signal/timeout distinct)"
else
    bad "signal-safe QEMU status regression" "$LOGS/qemu-status-regression.log"
fi

# 4. Clean staging from tracked/overlay public inputs; byte-identical runtime tree.
# Overlay layout mirrors boot/map-guest-v1/tests/early_map at $STAGE/tests/early_map.
if python3 -B "$OVERLAY/scripts/stage.py" --root "$ROOT" --stage-dir "$STAGE" \
        >"$LOGS/stage.log" 2>&1; then
    ok "clean byte-identical map-guest-v1 staging"
else
    bad "clean map-guest-v1 staging" "$LOGS/stage.log"
fi
if [ -r "$STAGE/kernel/memory.blood" ] \
    && cmp -s "$ROOT/components/memory/memory.blood" "$STAGE/kernel/memory.blood" \
    && cmp -s "$ROOT/components/memory/memory.blood" "$OVERLAY/kernel/memory.blood"; then
    ok "staged and overlay memory.blood byte-identical to components/memory"
else
    bad "map-guest-v1 memory.blood mirror mismatch"
fi

# 5. Reuse only the already-verified warm patched freestanding compiler/std-store.
# Provisioning sees only an isolated runner-scratch symlink view of the verified
# warm cache, so it never cold-builds or writes into the parent toolchain.
PROV_LOG="$LOGS/provision.log"
if ! PROV="$( BLOODOS_PATCHED_TOOLCHAIN="$SAFE_OUT" \
    "$ROOT/toolchain/scripts/provision_patched_toolchain.sh" 2> "$PROV_LOG" )"; then
    bad "provision patched freestanding toolchain" "$PROV_LOG"
fi
PATCHED_BLOOD="$(printf '%s\n' "$PROV" | sed -n 's/^BLOOD=//p')"
PATCHED_STD_STORE="$(printf '%s\n' "$PROV" | sed -n 's/^BLOOD_STD_STORE=//p')"
if [ -x "$PATCHED_BLOOD" ] && [ -r "$PATCHED_STD_STORE/sysroot.k2" ]; then
    ok "provisioned patched freestanding compiler and std-store"
else
    bad "provisioned compiler/std-store paths are invalid"
fi
export BLOOD_STD_STORE="$PATCHED_STD_STORE"

# 6. Cheapest-first Blood checks for the staged overlay tree.
if ( cd "$STAGE/kernel" && "$PATCHED_BLOOD" check . >"$LOGS/check-kernel.log" 2>&1 ); then
    ok "blood check staged map-guest-v1 kernel"
else
    bad "blood check staged map-guest-v1 kernel" "$LOGS/check-kernel.log"
fi
if ( cd "$STAGE/tests/early_map" && "$PATCHED_BLOOD" check . >"$LOGS/check-early.log" 2>&1 ); then
    ok "blood check staged map-guest-v1 tests/early_map"
else
    bad "blood check staged map-guest-v1 tests/early_map" "$LOGS/check-early.log"
fi
if ( cd "$STAGE/emitter" && "$PATCHED_BLOOD" check . >"$LOGS/check-emit.log" 2>&1 ); then
    ok "blood check staged map-guest-v1 emitter"
else
    bad "blood check staged map-guest-v1 emitter" "$LOGS/check-emit.log"
fi

# 7. Build live kernel payload + emitter; verify freestanding purity.
if (
    cd "$STAGE/kernel" &&
    BLOOD_DEV_BACKEND=x64 BLOOD_DEV_STANDALONE=freestanding \
        "$PATCHED_BLOOD" build --dev boot.kernel.main -o "$ART/kernel-payload.elf" \
        >"$LOGS/build-kernel.log" 2>&1
); then ok "build map-guest-v1 freestanding Blood kernel payload"; else bad "build map-guest-v1 freestanding Blood kernel payload" "$LOGS/build-kernel.log"; fi
if (
    cd "$STAGE/emitter" &&
    "$PATCHED_BLOOD" build --dev boot.emit.main -o "$ART/boot-emit" \
        >"$LOGS/build-emit.log" 2>&1
); then ok "build map-guest-v1 Blood image emitter"; else bad "build map-guest-v1 Blood image emitter" "$LOGS/build-emit.log"; fi
if [ -f "$ART/kernel-payload.elf" ] && python3 - "$ART/kernel-payload.elf" <<'PY'
import struct, sys
b = open(sys.argv[1], 'rb').read()
assert b[:4] == b'\x7fELF' and b[4] == 2 and b[5] == 1
assert struct.unpack_from('<H', b, 16)[0] == 2
phoff = struct.unpack_from('<Q', b, 32)[0]
phent, phnum = struct.unpack_from('<HH', b, 54)
for i in range(phnum):
    off = phoff + i * phent
    p_type, p_flags, p_off, _, _, p_filesz = struct.unpack_from('<IIQQQQ', b, off)
    if p_type == 1 and (p_flags & 1):
        assert b'\x0f\x05' not in b[p_off:p_off + p_filesz], 'syscall opcode in map-guest-v1 payload'
PY
then ok "map-guest-v1 kernel payload ELF64 static without Linux syscall opcode"; else bad "map-guest-v1 kernel payload purity"; fi
if [ -f "$ART/kernel-payload.elf" ] && readelf -d "$ART/kernel-payload.elf" 2>&1 | grep -qi 'no dynamic section'; then
    ok "map-guest-v1 kernel payload has no dynamic section"
else
    bad "map-guest-v1 kernel payload has an unexpected dynamic section"
fi
if [ -f "$ART/kernel-payload.elf" ] && ! strings -a "$ART/kernel-payload.elf" | grep -Eiq 'libc\.so|ld-linux|glibc'; then
    ok "map-guest-v1 kernel payload has no foreign libc strings"
else
    bad "map-guest-v1 kernel payload contains foreign libc strings"
fi

# 8. Live valid multiboot control: plain emitted image returns 42 -> QEMU exit 85
# at all three RAM sizes, independent of the synthetic fixture present maps.
if [ -x "$ART/boot-emit" ] && "$ART/boot-emit" "$ART/kernel-payload.elf" "$ART/boot-image.elf" \
        >"$LOGS/emit-live.log" 2>&1; then
    ok "emit map-guest-v1 live multiboot boot image"
else
    bad "emit map-guest-v1 live multiboot boot image" "$LOGS/emit-live.log"
fi
for mem in 64M 96M 128M; do
    got="$(run_qemu_mem "live-$mem" "$ART/boot-image.elf" "$mem")"
    expect_status "map-guest-v1 live positive memory-handoff QEMU boot (-m $mem)" "$got" 85
done

# 9. Version-separated early-map fixture manifest: 20 QEMU cases (5 accept -> 97,
# 15 distinct rejection classes -> 161..191 except unreachable InfoInvalid 181).
if [ -r "$STAGE/hardening-fixtures/early_guest/manifest.tsv" ]; then
    while IFS=$'\t' read -r case_id expected_exit build_target fixture_blob; do
        [ -n "$case_id" ] || continue
        payload="$FIXTURES_RUN/$case_id-payload.elf"
        image="$FIXTURES_RUN/$case_id-image.elf"
        if ( cd "$STAGE/tests/early_map" && BLOOD_DEV_BACKEND=x64 BLOOD_DEV_STANDALONE=freestanding \
            "$PATCHED_BLOOD" build --dev "$build_target" -o "$payload" \
                >"$LOGS/$case_id-build.log" 2>&1 ); then
            ok "build map-guest-v1 early-map fixture $case_id"
        else
            bad "build map-guest-v1 early-map fixture $case_id" "$LOGS/$case_id-build.log"
        fi
        if "$ART/boot-emit" "$payload" "$image" --early-fixture "$ROOT/$fixture_blob" \
                >"$LOGS/$case_id-emit.log" 2>&1 \
            && python3 -B "$OVERLAY/tests/hardening/check_early_guest_image.py" \
                "$image" "$ROOT/$fixture_blob" >"$LOGS/$case_id-image.log" 2>&1; then
            ok "emit/static-check map-guest-v1 early-map fixture image $case_id"
        else
            bad "emit/static-check map-guest-v1 early-map fixture image $case_id" "$LOGS/$case_id-emit.log" "$LOGS/$case_id-image.log"
        fi
        for mem in 64M 96M; do
            got="$(run_qemu_mem "fixture-$case_id-$mem" "$image" "$mem")"
            expect_status "map-guest-v1 early-map guest fixture $case_id (-m $mem)" "$got" "$expected_exit"
        done
    done < "$STAGE/hardening-fixtures/early_guest/manifest.tsv"
else
    bad "missing map-guest-v1 early-map guest fixture manifest"
fi

if [ "$fail" -eq 0 ]; then
    ( cd "$ART" && sha256sum boot-image.elf kernel-payload.elf boot-emit ) \
        > "$LOGS/artifact-sha256.txt"
    ( cd "$ROOT" && sha256sum \
        boot/expected-sha256sums.v3 boot/expected-sha256sums \
        boot/out/v3/SHA256SUMS boot/out/SHA256SUMS \
        boot/out/v3/boot-image.elf boot/out/v3/kernel-payload.elf \
        boot/out/boot-image.elf boot/out/kernel-payload.elf \
        boot/test.sh boot/kernel/main.blood boot/kernel/memory.blood \
        boot/kernel/package.blood boot/hardening-fixtures/early_map_cases.json \
        toolchain/boot_emit/main.blood toolchain/boot_emit/package.blood \
        toolchain/patches/blood-freestanding.patch \
        toolchain/scripts/provision_patched_toolchain.sh \
        boot/tests/hardening/qemu_status.py \
        boot/tests/hardening/qemu_status_regression.py \
        boot/tests/hardening/check_emitted_wx.py \
        coordination/scripts/heavy_job.py \
        components/memory/memory.blood \
        boot/map-guest-v1/workspace.blood \
        boot/map-guest-v1/kernel/early.blood boot/map-guest-v1/kernel/main.blood \
        boot/map-guest-v1/kernel/memory.blood boot/map-guest-v1/kernel/package.blood \
        boot/map-guest-v1/oracle.py \
        boot/map-guest-v1/scripts/gated_acceptance.sh \
        boot/map-guest-v1/scripts/check_warm_cache.py \
        boot/map-guest-v1/scripts/qemu_status.py \
        boot/map-guest-v1/scripts/qemu_status_regression.py \
        boot/map-guest-v1/STAGE_MANIFEST.json boot/map-guest-v1/STAGE_SHA256SUMS \
        boot/map-guest-v1/PROVENANCE.json ) > "$LOGS/input-sha256.txt"
    ( cd "$FIXTURES_RUN" && sha256sum *-payload.elf *-image.elf ) \
        > "$LOGS/fixture-sha256.txt"
    sanitize_logs || true
    if python3 -B "$OVERLAY/scripts/check_evidence.py" --run-dir "$RUN" \
            >"$LOGS/check-evidence.log" 2>&1; then
        ok "gated runtime evidence validation"
    else
        bad "gated runtime evidence validation" "$LOGS/check-evidence.log"
    fi
    printf 'map-guest-v1 candidate boot-image.elf sha256 %s\n' \
        "$(sha256sum "$ART/boot-image.elf" | awk '{print $1}')"
    printf 'map-guest-v1 candidate kernel-payload.elf sha256 %s\n' \
        "$(sha256sum "$ART/kernel-payload.elf" | awk '{print $1}')"
fi
printf 'gated_acceptance: %d passed, %d failed\n' "$pass" "$fail"
if [ "$fail" -ne 0 ]; then exit 1; fi
