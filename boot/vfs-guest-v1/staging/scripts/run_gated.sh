#!/bin/bash
# Deferred warm-only gated acceptance runner for the tracked standalone
# boot/vfs-guest-v1 overlay. NOT executed in the lightweight pass.
# Run only through the mandatory heavy gate from the checkout root:
#   python3 -B coordination/scripts/heavy_job.py preflight
#   python3 -B coordination/scripts/heavy_job.py run -- ./boot/vfs-guest-v1/scripts/run_gated.sh
set -euo pipefail

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)"
OVERLAY="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd -P)"
ROOT="$(CDPATH= cd -- "$OVERLAY/../.." && pwd -P)"
[ "$SCRIPT_DIR" = "$ROOT/boot/vfs-guest-v1/scripts" ] || {
    echo "vfs-guest-v1: unexpected script location" >&2; exit 2; }
[ "$OVERLAY" = "$ROOT/boot/vfs-guest-v1" ] || {
    echo "vfs-guest-v1: overlay outside checkout boot/vfs-guest-v1" >&2; exit 2; }
[ -f "$ROOT/PROJECT.md" ] && [ -f "$ROOT/components/vfs/vfs.blood" ] && \
    [ -f "$ROOT/coordination/scripts/heavy_job.py" ] || {
    echo "vfs-guest-v1: checkout root markers missing" >&2; exit 2; }
[ "${BLOODOS_HEAVY_SERIAL:-}" = "1" ] && [ "${BLOODOS_BUILD_JOBS:-}" = "1" ] || {
    echo "vfs-guest-v1: must run under heavy_job.py serial scope" >&2; exit 2; }

# Warm-only precondition (read-only, path-safe, before scratch/staging/log writes).
# Refuses with exit 2 and writes nothing if pinned inputs or the warm freestanding
# cache/stamp/compiler/std-store hashes are missing or invalid; never cold-builds.
PROV="$(python3 -B "$OVERLAY/scripts/check_warm_cache.py" --print-env)" || {
    echo "vfs-guest-v1: warm-only toolchain precondition failed; refusing before staging" >&2
    exit 2
}
PATCHED_BLOOD="$(printf '%s\n' "$PROV" | sed -n 's/^BLOOD=//p')"
PATCHED_STD_STORE="$(printf '%s\n' "$PROV" | sed -n 's/^BLOOD_STD_STORE=//p')"
CLANG_BIN="$(printf '%s\n' "$PROV" | sed -n 's/^CLANG_BIN=//p')"
[ -n "$PATCHED_BLOOD" ] && [ -x "$PATCHED_BLOOD" ] && [ -r "$PATCHED_STD_STORE/sysroot.k2" ] && \
    [ -n "$CLANG_BIN" ] && [ -d "$CLANG_BIN" ] && [ ! -L "$CLANG_BIN" ] && \
    [ -x "$CLANG_BIN/clang" ] && [ -x "$CLANG_BIN/lld" ] && [ -e "$CLANG_BIN/ld.lld" ] || {
    echo "vfs-guest-v1: invalid warm patched toolchain result" >&2; exit 2; }

# Fail-closed provenance/source-audit checks before creating scratch logs.
python3 -B "$OVERLAY/scripts/write_provenance.py" --check
python3 -B "$OVERLAY/scripts/check_prior_evidence.py" >/dev/null

SCRATCH="$ROOT/.bloodos/work/vfs-guest-v1"
for d in "$ROOT/.bloodos" "$ROOT/.bloodos/work" "$SCRATCH"; do
    [ ! -L "$d" ] || { echo "vfs-guest-v1: refusing symlinked scratch path" >&2; exit 2; }
done
mkdir -p -m 0700 "$SCRATCH"
[ "$(CDPATH= cd -- "$SCRATCH" && pwd -P)" = "$SCRATCH" ] || {
    echo "vfs-guest-v1: scratch path escaped containment" >&2; exit 2; }
RUN="$SCRATCH/run"
[ ! -L "$RUN" ] || { echo "vfs-guest-v1: refusing symlinked run directory" >&2; exit 2; }
rm -rf "$RUN"
STAGE="$RUN/stage"
CACHE="$RUN/cache"
TMP="$RUN/tmp"
XDG="$RUN/xdg-cache"
HOME_DIR="$RUN/home"
DB_GUEST="$RUN/db-guest"
DB_HOST="$RUN/db-host"
DB_EMIT="$RUN/db-emit"
ART="$RUN/artifacts"
LOG="$RUN/evidence/logs"
EMIT_BUILD="$RUN/build/emit"
mkdir -p -m 0700 "$STAGE" "$CACHE" "$TMP" "$XDG" "$HOME_DIR" \
    "$DB_GUEST" "$DB_HOST" "$DB_EMIT" "$ART" "$LOG" "$EMIT_BUILD"
for d in "$RUN" "$STAGE" "$CACHE" "$TMP" "$XDG" "$HOME_DIR" \
    "$DB_GUEST" "$DB_HOST" "$DB_EMIT" "$ART" "$LOG" "$EMIT_BUILD"; do
    [ ! -L "$d" ] || { echo "vfs-guest-v1: symlink in run scratch" >&2; exit 2; }
done
[ "$(CDPATH= cd -- "$ART" && pwd -P)" = "$ART" ] || {
    echo "vfs-guest-v1: artifact path escaped containment" >&2; exit 2; }

cleanup_transient() {
    rm -rf "$STAGE" "$CACHE" "$TMP" "$XDG" "$HOME_DIR" \
        "$DB_GUEST" "$DB_HOST" "$DB_EMIT" "$EMIT_BUILD"
}
trap cleanup_transient EXIT

export TMPDIR="$TMP" TMP="$TMP" TEMP="$TMP"
export XDG_CACHE_HOME="$XDG"
export HOME="$HOME_DIR"
unset BLOOD_CACHE_DIR BLOOD_PKG_CACHE BLOOD_OBJ_CACHE
export BLOOD_JOBS=1 BLOOD_THREADS=1
export BLOOD_STD_STORE="$PATCHED_STD_STORE"
export PATH="$CLANG_BIN:$PATH"

status_log="$LOG/stage-status.log"
: > "$status_log"

# Fail-closed pins before staging any source or invoking the compiler.
( cd "$ROOT" && sha256sum -c "$OVERLAY/source/published-vfs.sha256" ) > "$LOG/pin-check.log" 2>&1
( cd "$ROOT" && sha256sum -c "$OVERLAY/source/v3-pins.sha256" ) >> "$LOG/pin-check.log" 2>&1
echo "pins=PASS" >> "$status_log"

# Clean byte-identical staging (overlay source + published owners + parity manifest).
python3 -B "$OVERLAY/scripts/stage.py" --stage-dir "$STAGE" > "$LOG/stage.log" 2>&1
[ -f "$STAGE/MANIFEST.sha256" ] && [ ! -L "$STAGE/MANIFEST.sha256" ] || {
    echo "vfs-guest-v1: staged manifest missing" >&2; exit 2; }

# Record input hashes from the staged byte-verified copies (canonical keys).
python3 -B - "$ROOT" "$STAGE" "$OVERLAY" > "$LOG/input-sha256.txt" <<'PY'
import sys
from pathlib import Path
root, stage, overlay = map(Path, sys.argv[1:4])
sys.path.insert(0, str(overlay / "scripts"))
from overlay_common import sha_file
overlay_rel = "boot/vfs-guest-v1"
overlay_rel_files = [
    "source/vfs.blood", "source/guest/main.blood", "source/guest/package.blood",
    "source/guest/vfs.blood", "source/host/vfs_tests.blood",
    "source/host/package.blood", "source/host/blood-lint.json",
    "source/published-vfs.sha256", "source/v3-pins.sha256",
    "fixtures/layout.json", "fixtures/workspace-cases.json",
    "fixtures/failure-paths.json", "fixtures/MANIFEST.sha256",
    "patches/vfs-inplace.patch", "scripts/check_disassembly.py",
    "scripts/check_evidence.py", "scripts/check_warm_cache.py",
    "scripts/gen_fixtures.py", "scripts/geometry.py",
    "scripts/inspect_generated.py", "scripts/overlay_common.py",
    "scripts/run_gated.sh",
]
owners = {
    "components/vfs/vfs.blood": root / "components/vfs/vfs.blood",
    "components/vfs/vfs_tests.blood": stage / "source/host/vfs_tests.blood",
    "components/vfs/demo.blood": stage / "source/host/demo.blood",
    "components/vfs/package.blood": stage / "source/host/package.blood",
    "components/vfs/blood-lint.json": stage / "source/host/blood-lint.json",
    "toolchain/boot_emit/main.blood": stage / "emit/main.blood",
    "toolchain/boot_emit/package.blood": stage / "emit/package.blood",
}
for key, path in owners.items():
    print(f"{sha_file(path)}  {key}")
for rel in overlay_rel_files:
    print(f"{sha_file(stage / rel)}  {overlay_rel}/{rel}")
PY

# Lightweight suite (source/evidence/provenance/staging/negative fixture checks).
python3 -B "$OVERLAY/scripts/run_all.py" --out "$RUN/evidence/lightweight.txt" \
    > "$LOG/lightweight.log" 2>&1

# Cheapest first: host model check/lint/tests against the adapted in-place VFS and
# byte-identical published host test suite (preserved semantics proof).
( cd "$STAGE/host" && "$PATCHED_BLOOD" --db "$DB_HOST" check . ) > "$LOG/host-check.log" 2>&1
echo "host_check=PASS" >> "$status_log"
( cd "$STAGE/host" && "$PATCHED_BLOOD" --db "$DB_HOST" lint . ) > "$LOG/host-lint.log" 2>&1
echo "host_lint=PASS" >> "$status_log"
( cd "$STAGE/host" && timeout 180 "$PATCHED_BLOOD" --db "$DB_HOST" test --engine vm . ) \
    > "$LOG/host-test-vm.log" 2>&1
echo "host_test_vm=PASS" >> "$status_log"

# Guest freestanding check/build/emit.
( cd "$STAGE/guest" && "$PATCHED_BLOOD" --db "$DB_GUEST" check . ) > "$LOG/guest-check.log" 2>&1
echo "guest_check=PASS" >> "$status_log"
( cd "$STAGE/guest" && BLOOD_DEV_STRICT=1 BLOOD_DEV_BACKEND=x64 BLOOD_DEV_STANDALONE=freestanding \
    "$PATCHED_BLOOD" --db "$DB_GUEST" build --dev guest.vfs.main -o "$ART/guest-vfs-payload.elf" ) \
    > "$LOG/build-guest.log" 2>&1
echo "build_guest=PASS" >> "$status_log"

# Build the emitter from a scratch copy of the byte-identical staged tracked
# owner source; the strict raw-0f05-scan invariant stays enabled (no local
# relaxation). Decoded-instruction/raw-byte inspection independently verifies
# the emitted payload and pre-QEMU inspection checks W^X/stack/workspace.
cp "$STAGE/emit/main.blood" "$STAGE/emit/package.blood" "$EMIT_BUILD/"
cmp -s "$STAGE/emit/main.blood" "$ROOT/toolchain/boot_emit/main.blood" || {
    echo "vfs-guest-v1: staged emitter main differs from tracked owner" >&2; exit 2; }
cmp -s "$STAGE/emit/package.blood" "$ROOT/toolchain/boot_emit/package.blood" || {
    echo "vfs-guest-v1: staged emitter package differs from tracked owner" >&2; exit 2; }
( cd "$EMIT_BUILD" && sha256sum main.blood package.blood ) > "$LOG/emitter-source-sha256.txt"
( cd "$EMIT_BUILD" && "$PATCHED_BLOOD" --db "$DB_EMIT" check . ) > "$LOG/check-emit.log" 2>&1
( cd "$EMIT_BUILD" && "$PATCHED_BLOOD" --db "$DB_EMIT" build --dev boot.emit.main -o "$ART/boot-emit" ) \
    > "$LOG/build-emit.log" 2>&1
echo "build_emit=PASS" >> "$status_log"
[ -x "$ART/boot-emit" ] || { echo "vfs-guest-v1: emitter missing" >&2; exit 2; }
"$ART/boot-emit" "$ART/guest-vfs-payload.elf" "$ART/guest-vfs-image.elf" > "$LOG/emit-image.log" 2>&1
echo "emit_image=PASS" >> "$status_log"

# Static W^X, disassembly/copy/whole-Vfs/stack, then pre-QEMU bitmap/guard/workspace inspection.
( cd "$ROOT" && python3 -B boot/tests/hardening/check_emitted_wx.py \
    "$ART/guest-vfs-image.elf" ) > "$LOG/wx-check.log" 2>&1
echo "wx_check=PASS" >> "$status_log"
python3 -B "$OVERLAY/scripts/check_disassembly.py" \
    "$ART/guest-vfs-payload.elf" "$ART/disassembly.json" "$STAGE/fixtures/layout.json" \
    > "$LOG/disassembly-check.log" 2>&1
echo "disassembly_check=PASS" >> "$status_log"
python3 -B "$OVERLAY/scripts/inspect_generated.py" \
    "$STAGE" "$ART" "$ART/guest-vfs-payload.elf" "$ART/guest-vfs-image.elf" \
    "$ART/disassembly.json" > "$LOG/inspect-before-qemu.log" 2>&1
echo "inspect_generated=PASS" >> "$status_log"
( cd "$ART" && sha256sum guest-vfs-payload.elf guest-vfs-image.elf boot-emit disassembly.json ) \
    > "$LOG/artifact-sha256.txt"

# Pinned QEMU 10.2.1 repeated 64M/96M/128M runs for runtime stack measurement.
QEMU="${QEMU:-qemu-system-x86_64}"
QVER="$("$QEMU" --version | head -n 1)"
case "$QVER" in
    "QEMU emulator version 10.2.1"|"QEMU emulator version 10.2.1 "*|"QEMU emulator version 10.2.1("*) ;;
    *) echo "vfs-guest-v1: QEMU not pinned 10.2.1: $QVER" >&2; exit 2;;
esac
run_one() {
    local label="$1" mem="$2" out
    out="$(python3 -B "$ROOT/boot/tests/hardening/qemu_status.py" 8 \
        "$LOG/qemu-$label.err" "$QEMU" -m "$mem" -kernel "$ART/guest-vfs-image.elf" \
        -display none -serial none \
        -device isa-debug-exit,iobase=0x501,iosize=0x04 -no-reboot)"
    printf '%s %s\n' "$label" "$out"
}
{
    printf 'qemu_version %s\n' "$QVER"
    run_one guest64a 64M
    run_one guest64b 64M
    run_one guest96 96M
    run_one guest128 128M
} > "$LOG/qemu-status.txt"
echo "qemu=PASS" >> "$status_log"

# Post-run evidence validation writes results into scratch evidence only.
# Phase 1 validates everything before our own stage marker exists; the runner
# then appends the exact final marker; phase 2 requires the full 12-marker
# sequence plus phase-1 PASS log (so a missing final marker fails closed).
python3 -B "$OVERLAY/scripts/check_evidence.py" --pre-final \
    --bundle "$STAGE" --logs "$LOG" --artifacts "$ART" \
    --out "$RUN/evidence/results.json" > "$LOG/check-evidence.log" 2>&1
echo "check_evidence=PASS" >> "$status_log"
python3 -B "$OVERLAY/scripts/check_evidence.py" \
    --bundle "$STAGE" --logs "$LOG" --artifacts "$ART" \
    --out "$RUN/evidence/results.json" > "$LOG/check-evidence-final.log" 2>&1

# Sanitize logs (no absolute checkout/scratch/home paths retained).
for f in "$LOG"/*; do
    [ -f "$f" ] || continue
    sed -i "s|$RUN|<checkout-scratch>|g; s|$SCRATCH|<checkout-scratch>|g; s|$OVERLAY|<overlay>|g; s|$ROOT|<checkout>|g" "$f"
    if [ -n "${HOME:-}" ] && [ "$HOME" != "/" ]; then
        sed -i "s|$HOME|<home>|g" "$f"
    fi
done
# Keep logs/artifacts/results; transient stage, cache, tmp and work db dirs are
# removed by the EXIT trap above.
echo "vfs-guest-v1: gated run completed"
