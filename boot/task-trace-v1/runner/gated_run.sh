#!/bin/bash
# EXACT DEFERRED GATED RUNNER (prepared, NOT executed in boot/task-trace-v1).
# From checkout root, after preflight:
#   python3 -B coordination/scripts/heavy_job.py preflight
#   python3 -B coordination/scripts/heavy_job.py run -- \
#     ./boot/task-trace-v1/runner/gated_run.sh <label>
#
# Single heavy scope only (never nest). Read-only warm-only preflight rejects missing or
# stale pinned compiler/std-store/cache before any writes; no cold provisioning is invoked.
# Builds the integrated strict emitter and trace-instrumented guest/guard + real-allocator
# reservation fixture from this lane's stage (published task-guest-v1 + guest-decoder-v1
# bases), verifies both scratch and trace handoff reservations before first use, preserves
# W^X/guards/UNKNOWN static stack, captures the bounded 50-event trace via pinned QEMU
# 10.2.1 -S/GDB with stale-output and artifact-substitution refusal, compares against the
# frozen oracle, and expects guest raw exit 179 (guest status 89), guard 135, reservation
# fixture raw 201 (guest status 100). Scratch/evidence stay only under checkout
# .bloodos/work/team-trace-integration; no tracked files/Git writes.
set -euo pipefail

BASE_REL="boot/task-trace-v1"
WORK_REL=".bloodos/work/team-trace-integration"
SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)"
ROOT="$(CDPATH= cd -- "$SCRIPT_DIR/../../.." && pwd -P)"
BASE="$ROOT/$BASE_REL"
WORK="$ROOT/$WORK_REL"
LABEL="${1:-gated}"
case "$LABEL" in *[!A-Za-z0-9._-]*|''|.|..|*..*) echo "task-trace-v1: invalid label" >&2; exit 2;; esac
[ "$SCRIPT_DIR" = "$BASE/runner" ] || {
    echo "task-trace-v1: unexpected runner directory" >&2
    exit 2
}
[ ! -L "$BASE" ] && [ ! -L "$BASE/runner" ] || {
    echo "task-trace-v1: symlinked lane/runner refused" >&2
    exit 2
}
for p in "$ROOT/.bloodos" "$ROOT/.bloodos/work" "$WORK"; do
    [ ! -L "$p" ] || {
        echo "task-trace-v1: symlinked scratch path refused" >&2
        exit 2
    }
done
case "$WORK/" in
    "$ROOT/.bloodos/private/"*) echo "task-trace-v1: private scratch refused" >&2; exit 2;;
esac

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
if ! heavy_gate_verified; then
    echo "task-trace-v1: refusing direct heavy run; exact gate commands:" >&2
    echo "  python3 -B coordination/scripts/heavy_job.py preflight" >&2
    echo "  python3 -B coordination/scripts/heavy_job.py run -- ./boot/task-trace-v1/runner/gated_run.sh $LABEL" >&2
    exit 2
fi

PINS="$BASE/pins.json"
STAGE="$BASE/stage"
SCR="$WORK/run-$LABEL"
EVID="$WORK/evidence/$LABEL"
LOG="$EVID/logs"
ART="$EVID/artifacts"

# Refuse pre-existing symlinked/redirected scratch or evidence paths before any rm/mkdir.
for p in "$WORK/evidence" "$EVID" "$LOG" "$ART" "$SCR"; do
    if [ -L "$p" ]; then
        echo "task-trace-v1: symlinked scratch/evidence path refused: $p" >&2; exit 2
    fi
    if [ -e "$p" ] && [ ! -d "$p" ]; then
        echo "task-trace-v1: non-directory scratch/evidence path refused: $p" >&2; exit 2
    fi
done

# 0. Read-only preflight BEFORE any scratch/evidence write: missing published inputs,
# historical provenance, or missing/tampered warm compiler/std-store or QEMU/GDB must
# fail closed (no cold build).
python3 -B "$BASE/make_pins.py" --root "$ROOT" --lane "$BASE" --check >/dev/null
PROV="$(python3 -B "$BASE/tools/warm_preflight.py" --root "$ROOT" --lane "$BASE")"
PATCHED_BLOOD="$(printf '%s\n' "$PROV" | sed -n 's/^BLOOD=//p')"
PATCHED_STD_STORE="$(printf '%s\n' "$PROV" | sed -n 's/^BLOOD_STD_STORE=//p')"
[ -n "$PATCHED_BLOOD" ] && [ -x "$PATCHED_BLOOD" ] || {
    echo "task-trace-v1: missing warm patched compiler" >&2; exit 2;
}
[ -n "$PATCHED_STD_STORE" ] && [ -r "$PATCHED_STD_STORE/sysroot.k2" ] || {
    echo "task-trace-v1: missing warm patched std-store" >&2; exit 2;
}
QEMU="${QEMU:-qemu-system-x86_64}"
GDB="${GDB:-gdb}"
command -v "$QEMU" >/dev/null 2>&1 || {
    echo "task-trace-v1: missing QEMU" >&2; exit 2;
}
QVER="$("$QEMU" --version | head -n 1)"
QVER_RE='^QEMU emulator version 10\.2\.1( |$)'
if [[ ! "$QVER" =~ $QVER_RE ]]; then
    echo "task-trace-v1: QEMU not pinned 10.2.1: $QVER" >&2; exit 2
fi
command -v "$GDB" >/dev/null 2>&1 || {
    echo "task-trace-v1: missing GDB" >&2; exit 2;
}

rm -rf "$SCR" "$EVID"
mkdir -p -m 0700 "$SCR/cache/pkgcache" "$SCR/tmp" "$SCR/xdg-cache" "$LOG" "$ART"
export TMPDIR="$SCR/tmp" TMP="$SCR/tmp" TEMP="$SCR/tmp"
export XDG_CACHE_HOME="$SCR/xdg-cache"
export BLOOD_CACHE_DIR="$SCR/cache" BLOOD_PKG_CACHE="$SCR/cache/pkgcache"
export BLOOD_JOBS=1 BLOOD_THREADS=1 PYTHONDONTWRITEBYTECODE=1
cleanup() { rm -rf "$SCR"; }
trap cleanup EXIT

# 1. Pins + source-only isolated stage + cheapest static audit/refusal checks.
python3 -B "$BASE/make_pins.py" --root "$ROOT" --lane "$BASE" --check \
    > "$LOG/pins-check.log" 2>&1
python3 -B "$BASE/stage.py" --root "$ROOT" --lane "$BASE" \
    > "$LOG/stage.log" 2>&1
python3 -B "$BASE/stage.py" --root "$ROOT" --lane "$BASE" --verify-only \
    > "$LOG/stage-verify.log" 2>&1
python3 -B "$BASE/tools/source_audit.py" --root "$ROOT" --pins "$PINS" \
    > "$LOG/source-audit.log" 2>&1
python3 -B "$BASE/tools/reservation_check.py" \
    > "$LOG/reservation-check.log" 2>&1
python3 -B "$BASE/tools/preserve.py" --root "$ROOT" \
    > "$LOG/preserve-baseline.log" 2>&1
python3 -B -m unittest discover -s "$BASE/tests" -v \
    > "$LOG/static-tests.log" 2>&1

# 2. Reuse only the already hash-verified warm patched compiler/std-store.
readarray -t TC < <(python3 -B - "$PINS" <<'PY'
import json, sys
t = json.load(open(sys.argv[1]))["expectations"]["toolchain"]
print(t["patched_blood_sha256"])
print(t["patched_std_store_k2_sha256"])
print(t["fixed_x86_decode_tests_sha256"])
PY
)
[ "$(sha256sum "$PATCHED_BLOOD" | awk '{print $1}')" = "${TC[0]}" ] || {
    echo "task-trace-v1: patched compiler hash mismatch" >&2; exit 2;
}
[ "$(sha256sum "$PATCHED_STD_STORE/sysroot.k2" | awk '{print $1}')" = "${TC[1]}" ] || {
    echo "task-trace-v1: patched std-store hash mismatch" >&2; exit 2;
}
[ -f "$STAGE/toolchain/boot_emit/x86_decode_tests.blood" ] || {
    echo "task-trace-v1: staged decoder tests missing" >&2; exit 2;
}
[ "$(sha256sum "$STAGE/toolchain/boot_emit/x86_decode_tests.blood" | awk '{print $1}')" = "${TC[2]}" ] || {
    echo "task-trace-v1: decoder tests hash mismatch" >&2; exit 2;
}
export BLOOD_STD_STORE="$PATCHED_STD_STORE"
TOOL="$ROOT/.bloodos/toolchains/bloodos-toolchain"
export PATH="$TOOL/temp-deps/root/usr/lib/llvm-21/bin:$PATH"

# 3. Type-check integrated strict emitter, guest, guard, reservation fixture.
( cd "$STAGE/toolchain/boot_emit" && "$PATCHED_BLOOD" --db "$SCR/db-emit-check" check . ) \
    > "$LOG/check-emit.log" 2>&1
( cd "$STAGE/guest" && "$PATCHED_BLOOD" --db "$SCR/db-guest" check . ) \
    > "$LOG/check-guest.log" 2>&1
( cd "$STAGE/guard" && "$PATCHED_BLOOD" --db "$SCR/db-guard" check . ) \
    > "$LOG/check-guard.log" 2>&1
( cd "$STAGE/reservation/guest" && "$PATCHED_BLOOD" --db "$SCR/db-reservation" check . ) \
    > "$LOG/check-reservation.log" 2>&1

# 4. Targeted decoder unit tests (exact 13/13 passing strict source).
( cd "$STAGE/toolchain/boot_emit" && timeout 300 "$PATCHED_BLOOD" \
    --db "$SCR/db-emit-check" test --engine vm . ) > "$LOG/test-emit.log" 2>&1
grep -q 'ok listed=0 picked=13 executed=13 passed=13 failed=0 skipped=0 refused=0' \
    "$LOG/test-emit.log" || {
    echo "task-trace-v1: strict decoder tests did not pass 13/13" >&2; exit 1;
}

# 5. Build integrated strict emitter twice byte-identically.
( cd "$STAGE/toolchain/boot_emit" && "$PATCHED_BLOOD" --db "$SCR/db-emit-a" \
    build --dev boot.emit.main -o "$ART/boot-emit-build1" ) > "$LOG/build-emit1.log" 2>&1
( cd "$STAGE/toolchain/boot_emit" && "$PATCHED_BLOOD" --db "$SCR/db-emit-b" \
    build --dev boot.emit.main -o "$ART/boot-emit-build2" ) > "$LOG/build-emit2.log" 2>&1
[ -x "$ART/boot-emit-build1" ] && [ -x "$ART/boot-emit-build2" ] || {
    echo "task-trace-v1: emitter build missing" >&2; exit 1;
}
cmp -s "$ART/boot-emit-build1" "$ART/boot-emit-build2" || {
    echo "task-trace-v1: emitter rebuilds differ; refusing" >&2; exit 1;
}
{
    printf 'build1 %s\n' "$(sha256sum "$ART/boot-emit-build1" | awk '{print $1}')"
    printf 'build2 %s\n' "$(sha256sum "$ART/boot-emit-build2" | awk '{print $1}')"
} > "$LOG/boot-emit-build-sha256.txt"
mv "$ART/boot-emit-build1" "$ART/boot-emit"
rm -f "$ART/boot-emit-build2"
python3 -B "$BASE/stage.py" --root "$ROOT" --lane "$BASE" --verify-only \
    > "$LOG/stage-post-build.log" 2>&1

# 6. Build freestanding guest/guard/reservation payloads and emit fresh images.
( cd "$STAGE/guest" && BLOOD_DEV_STRICT=1 BLOOD_DEV_BACKEND=x64 \
    BLOOD_DEV_STANDALONE=freestanding "$PATCHED_BLOOD" --db "$SCR/db-guest" \
    build --dev guest.tasks.main -o "$ART/guest-tasks-payload.elf" ) \
    > "$LOG/build-guest.log" 2>&1
( cd "$STAGE/guard" && BLOOD_DEV_STRICT=1 BLOOD_DEV_BACKEND=x64 \
    BLOOD_DEV_STANDALONE=freestanding "$PATCHED_BLOOD" --db "$SCR/db-guard" \
    build --dev guest.guard.main -o "$ART/guest-guard-payload.elf" ) \
    > "$LOG/build-guard.log" 2>&1
( cd "$STAGE/reservation/guest" && BLOOD_DEV_STRICT=1 BLOOD_DEV_BACKEND=x64 \
    BLOOD_DEV_STANDALONE=freestanding "$PATCHED_BLOOD" --db "$SCR/db-reservation" \
    build --dev guest.reservation.main -o "$ART/reservation-payload.elf" ) \
    > "$LOG/build-reservation.log" 2>&1
"$ART/boot-emit" "$ART/guest-tasks-payload.elf" "$ART/guest-tasks-image.elf" \
    > "$LOG/emit-guest.log" 2>&1
"$ART/boot-emit" "$ART/guest-guard-payload.elf" "$ART/guest-guard-image.elf" \
    > "$LOG/emit-guard.log" 2>&1
"$ART/boot-emit" "$ART/reservation-payload.elf" "$ART/reservation-image.elf" \
    > "$LOG/emit-reservation.log" 2>&1

# 7. Conservative static stack check must remain honest UNKNOWN (exit 2), never PASS.
set +e
python3 -B "$ROOT/boot/task-guest-v1/tools/stackcheck.py" \
    "$ART/guest-tasks-payload.elf" \
    --layout "$BASE/overlay/stack/v3-guest.json" \
    --expect-sha256 "$(sha256sum "$ART/guest-tasks-payload.elf" | awk '{print $1}')" \
    --json "$EVID/stack.json" > "$LOG/stackcheck.log" 2>&1
STACK_RC=$?
set -e
[ "$STACK_RC" -eq 2 ] || {
    echo "task-trace-v1: static stackcheck expected honest UNKNOWN exit 2, got $STACK_RC" >&2
    exit 1
}
# 8. Fresh-artifact W^X/guard/trace-RW+NX + both handoff reservations + stack-UNKNOWN check.
python3 -B - "$BASE" "$ART" "$EVID/stack.json" <<'PY' > "$LOG/fresh-preserve.log" 2>&1
import json, sys
from pathlib import Path
lane, art, stack = map(Path, sys.argv[1:4])
sys.path.insert(0, str(lane / "tools"))
import preserve, trace_lib
abi = trace_lib.load_abi()
preserve.validate_abi_reservations(abi)
res = preserve.verify_built_artifacts(
    abi, art / "guest-tasks-image.elf", art / "guest-tasks-payload.elf",
    art / "guest-guard-image.elf", art / "guest-guard-payload.elf", stack)
for key in ("wx_preserved", "guard_pages_preserved_absent", "trace_region_preserved_rw_nx"):
    if res.get(key) is not True:
        raise SystemExit(f"fresh preservation failed: {key}")
if res.get("static_stack", {}).get("status") != "UNKNOWN" or \
        res.get("static_stack", {}).get("full_stack_safety_pass") is not False:
    raise SystemExit("fresh static stack not UNKNOWN/false")
print(json.dumps(res, indent=2, sort_keys=True))
PY
# 9. Pinned QEMU 10.2.1 + GDB deterministic trace capture with artifact binding and
# stale-output refusal; submitted image sha must match the fresh built artifact.
IMG_SHA="$(sha256sum "$ART/guest-tasks-image.elf" | awk '{print $1}')"
python3 -B "$BASE/tools/capture_trace.py" capture --root "$ROOT" --pins "$PINS" \
    --image "$ART/guest-tasks-image.elf" --out-dir "$EVID/capture" \
    --qemu "$QEMU" --gdb "$GDB" --timeout 8 \
    --expect-image-sha256 "$IMG_SHA" > "$LOG/capture.log" 2>&1
python3 -B - "$EVID/capture/capture.json" "$IMG_SHA" <<'PY' > "$LOG/capture-verify.log" 2>&1
import json, sys
r = json.load(open(sys.argv[1]))
img_sha = sys.argv[2]
assert r["raw_qemu_exit"] == 179 and r["guest_status"] == 89, r
assert r["raw_exit_token"] == "exit:179", r["raw_exit_token"]
assert r["trace"]["observed_events"] == 50 and r["trace"]["expected_events"] == 50
assert r["trace"]["comparison"]["match"] is True
assert r["artifact"]["image_sha256"] == img_sha, r["artifact"]
assert r["artifact_substitution_refused"] is True
p = r["preservation"]
assert p["wx_preserved"] and p["guard_pages_preserved_absent"]
tr = p["trace_reservation"]
assert tr["overlap_free"] and tr["scratch_and_trace_handoff_reserved"]
assert tr["scratch_handoff_base"] == "0x2008000" and tr["trace_handoff_base"] == "0x200c000"
assert tr["disjoint_ranges_checked"] == 7, tr
assert p["static_stack"]["status"] == "UNKNOWN" and p["static_stack"]["full_stack_safety_pass"] is False
assert p["static_stack"]["runtime_trace_resolves_static_unknown"] is False
print("capture: PASS raw_qemu_exit=179 guest_status=89 events=50/50 stack=UNKNOWN")
PY
# 10. Guard absent-stack exit and real-allocator scratch+trace reservation fixture QEMU checks.
run_status() {
    local label="$1" image="$2" want="$3"
    local out rc
    set +e
    out="$(timeout 8 "$QEMU" -m 64M -kernel "$image" -display none -serial none \
        -device isa-debug-exit,iobase=0x501,iosize=0x04 -no-reboot \
        2> "$LOG/qemu-$label.err")"
    rc=$?
    set -e
    [ "$rc" -eq "$want" ] || {
        echo "task-trace-v1: QEMU $label raw exit $rc != $want" >&2; exit 1;
    }
    [ ! -s "$LOG/qemu-$label.err" ] || {
        echo "task-trace-v1: QEMU $label stderr not empty" >&2; exit 1;
    }
    printf '%s exit:%s\n' "$label" "$rc"
}
{
    printf 'qemu_version %s\n' "$QVER"
    run_status guard64 "$ART/guest-guard-image.elf" 135
    run_status reservation64 "$ART/reservation-image.elf" 201
} > "$LOG/qemu-status.txt"
# 11. Sanitize logged checkout paths, record artifact hashes, require no stale run scratch.
for f in "$LOG"/*; do
    [ -f "$f" ] || continue
    sed -i "s|$ROOT|<checkout>|g" "$f"
done
( cd "$ART" && sha256sum guest-tasks-payload.elf guest-tasks-image.elf \
    guest-guard-payload.elf guest-guard-image.elf reservation-payload.elf \
    reservation-image.elf boot-emit ) > "$LOG/artifact-sha256.txt"
rm -rf "$SCR"
echo "task-trace-v1: PASS label=$LABEL capture=$EVID/capture/capture.json static_stack=UNKNOWN"
