#!/bin/bash
# Prepared isolated gated runtime verification for integrated boot v3.
# DO NOT RUN until a sole user-wide heavy-job slot is available.
#
# Self-gates through coordination/scripts/heavy_job.py when invoked outside a
# verified scope. Inside the verified scope it snapshots the current worktree's
# boot/toolchain/memory inputs into checkout .bloodos/work/, runs boot/test.sh
# there with BLOODOS_BOOT_KEEP_WORK=1, then independently boots/checks the v3
# artifacts using Python subprocess return codes (signals are negative, not
# aliased to isa-debug-exit 0..255). The source checkout is never modified.
set -euo pipefail

SELF_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)"
SCRIPT="$SELF_DIR/$(basename -- "$0")"
CHECKOUT="$(CDPATH= cd -- "$SELF_DIR/../../.." && pwd -P)"
GATE="$CHECKOUT/coordination/scripts/heavy_job.py"
LABEL="${BLOODOS_LABEL:-bloodos-verification-v3-runtime}"

if [ ! -d "$CHECKOUT/.bloodos" ]; then
    echo "$LABEL: checkout .bloodos missing; refusing" >&2
    exit 2
fi

verified_scope() {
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

if ! verified_scope; then
    [ -f "$GATE" ] || { echo "$LABEL: missing heavy-job gate $GATE" >&2; exit 2; }
    exec python3 -B "$GATE" run -- "$SCRIPT" "$@"
fi

# Workspace-only isolated snapshot under checkout .bloodos/work (no symlinks).
mkdir -p -m 0700 "$CHECKOUT/.bloodos/work"
ISO="$(mktemp -d "$CHECKOUT/.bloodos/work/v3-independent-runtime-XXXXXX")"
ISO="$(realpath -e "$ISO")"
case "$ISO" in
    "$CHECKOUT/.bloodos/work/"*) ;;
    *) echo "$LABEL: isolated path escaped checkout .bloodos" >&2; exit 2;;
esac

cleanup() {
    if [ "${BLOODOS_V3_KEEP:-0}" = "1" ]; then
        echo "$LABEL: kept isolated snapshot at $ISO" >&2
    else
        rm -rf "$ISO"
    fi
}
trap cleanup EXIT

# Snapshot only inputs needed by boot/test.sh and the runtime checker.
for item in boot toolchain components/memory/memory.blood coordination/scripts/heavy_job.py; do
    mkdir -p "$ISO/$(dirname "$item")"
    cp -a "$CHECKOUT/$item" "$ISO/$item"
done
mkdir -p -m 0700 "$ISO/.bloodos/tmp" "$ISO/.bloodos/cache" "$ISO/.bloodos/toolchains"
# cp -a of boot/out may carry v2/v3 artifacts; preserve for expected hash checks.
test -f "$ISO/boot/expected-sha256sums.v3"

# Outer .bloodos warm toolchain is read-only input; verify it exists and is inside .bloodos.
TOOL="${BLOODOS_TOOLCHAIN:-$CHECKOUT/.bloodos/toolchains/bloodos-toolchain}"
case "$(realpath -e "$TOOL")" in
    "$CHECKOUT/.bloodos/"*)
        [ -d "$TOOL" ] || { echo "$LABEL: missing warm toolchain" >&2; exit 2; }
        ;;
    *) echo "$LABEL: toolchain override outside checkout .bloodos" >&2; exit 2;;
esac
export BLOODOS_WORKSPACE_ROOT="$ISO"
export BLOODOS_TOOLCHAIN="$TOOL"
export BLOODOS_BOOT_WORK="$ISO/.bloodos/work/boot-keep"
export BLOODOS_BOOT_KEEP_WORK=1
export PYTHONDONTWRITEBYTECODE=1
rm -rf "$BLOODOS_BOOT_WORK"

# Run v3 acceptance inside the already-verified scope; test.sh detects the scope and
# continues without nesting. Source checkout remains untouched.
set +e
bash "$ISO/boot/test.sh" > "$ISO/boot-test.log" 2>&1
bt_rc=$?
set -e
cat "$ISO/boot-test.log"
[ "$bt_rc" -eq 0 ] || { echo "$LABEL: boot/test.sh failed rc=$bt_rc" >&2; exit 1; }
grep -Eq 'boot/test: [0-9]+ passed, 0 failed' "$ISO/boot-test.log"
if grep -q '^FAIL ' "$ISO/boot-test.log"; then
    echo "$LABEL: FAIL line in boot/test.log" >&2
    exit 1
fi

# boot/test.sh keeps its per-run scratch at $BLOODOS_BOOT_WORK/run-<pid>.
shopt -s nullglob
KEPT_RUNS=("$BLOODOS_BOOT_WORK"/run-*)
shopt -u nullglob
[ "${#KEPT_RUNS[@]}" -eq 1 ] || {
    echo "$LABEL: expected one kept boot-test run dir, got ${#KEPT_RUNS[@]}" >&2
    exit 1
}

# Independent signal-aware runtime checks on the isolated outputs/kept probes.
python3 -B "$CHECKOUT/verification/boot/v3/runtime_check.py" \
    "$ISO" "${KEPT_RUNS[0]}" "$ISO/boot/expected-sha256sums.v3"
