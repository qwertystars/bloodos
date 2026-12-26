#!/bin/bash
# Isolated heavy-gate runner for the tracked boot/vm-guest-v1 guest mapping-plan experiment.
# Run only through the mandatory gate (prefer gated_acceptance.sh which runs lightweight
# checks first):
#   python3 -B coordination/scripts/heavy_job.py run -- ./boot/vm-guest-v1/scripts/gated_acceptance.sh
# This file is syntax/static-checked in the lightweight pass; it is NOT run there.
set -euo pipefail

OVERLAY="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)"
ROOT="$(CDPATH= cd -- "$OVERLAY/../.." && pwd -P)"
[ "$OVERLAY" = "$ROOT/boot/vm-guest-v1" ] || {
    echo "vm-guest-v1: unexpected overlay location" >&2; exit 2; }
[ "${BLOODOS_HEAVY_SERIAL:-}" = "1" ] && [ "${BLOODOS_BUILD_JOBS:-}" = "1" ] || {
    echo "vm-guest-v1: must run under heavy_job.py serial scope" >&2; exit 2; }

SCRATCH="$ROOT/.bloodos/work/team-vm-evidence-fix"
for d in "$ROOT/.bloodos" "$ROOT/.bloodos/work" "$SCRATCH"; do
    [ ! -L "$d" ] || { echo "vm-guest-v1: refusing symlinked scratch path $d" >&2; exit 2; }
done
mkdir -p -m 0700 "$SCRATCH"
[ "$(CDPATH= cd -- "$SCRATCH" && pwd -P)" = "$SCRATCH" ] || {
    echo "vm-guest-v1: scratch path escaped containment" >&2; exit 2; }

RUN_REL="run"
RUN_DIR="$SCRATCH/$RUN_REL"
case "$RUN_DIR" in
    "$SCRATCH"/run) ;;
    *) echo "vm-guest-v1: invalid run scratch path" >&2; exit 2;;
esac
if [ -L "$RUN_DIR" ]; then
    echo "vm-guest-v1: refusing symlinked run dir $RUN_DIR" >&2; exit 2
fi
rm -rf "$RUN_DIR"
STAGE="$RUN_DIR/stage"
CACHE="$RUN_DIR/cache"
TMP="$RUN_DIR/tmp"
XDG="$RUN_DIR/xdg-cache"
DB="$RUN_DIR/db"
DB_EMIT="$RUN_DIR/db-emit"
ART="$RUN_DIR/artifacts"
LOG="$RUN_DIR/evidence/logs"
mkdir -p -m 0700 "$CACHE" "$TMP" "$XDG" "$DB" "$DB_EMIT" "$ART" "$LOG"
chmod 700 "$CACHE" "$TMP" "$XDG" "$DB" "$DB_EMIT"
for d in "$RUN_DIR" "$STAGE" "$CACHE" "$TMP" "$XDG" "$DB" "$DB_EMIT" "$ART" "$LOG"; do
    [ ! -L "$d" ] || { echo "vm-guest-v1: symlink in run scratch $d" >&2; exit 2; }
done
# Fail closed on pinned source/overlay/provenance drift before staging/compiling,
# even when run.sh is invoked directly under the heavy gate.
python3 -B "$OVERLAY/scripts/write_provenance.py" --check > "$LOG/provenance-check.log" 2>&1
python3 -B "$OVERLAY/scripts/static_review.py" > "$LOG/static-review.log" 2>&1
export TMPDIR="$TMP" TMP="$TMP" TEMP="$TMP"
export XDG_CACHE_HOME="$XDG"
unset BLOOD_CACHE_DIR BLOOD_PKG_CACHE BLOOD_OBJ_CACHE
export BLOOD_JOBS=1 BLOOD_THREADS=1

TOOL="$ROOT/.bloodos/toolchains/bloodos-toolchain"
export PATH="$TOOL/temp-deps/root/usr/lib/llvm-21/bin:$PATH"

# Reuse only the already hash-verified warm patched freestanding compiler/std-store.
PROV="$( "$ROOT/toolchain/scripts/provision_patched_toolchain.sh" )"
PATCHED_BLOOD="$(printf '%s\n' "$PROV" | sed -n 's/^BLOOD=//p')"
PATCHED_STD_STORE="$(printf '%s\n' "$PROV" | sed -n 's/^BLOOD_STD_STORE=//p')"
[ -x "$PATCHED_BLOOD" ] && [ -r "$PATCHED_STD_STORE/sysroot.k2" ] || {
    echo "vm-guest-v1: invalid patched toolchain" >&2; exit 2; }
export BLOOD_STD_STORE="$PATCHED_STD_STORE"

# Stage published vm/elf/placement/memory owners plus v3 emitter byte-identically.
python3 -B "$OVERLAY/scripts/stage.py" --stage-dir "$RUN_REL/stage" > "$LOG/stage.log" 2>&1
cp "$STAGE/MANIFEST.sha256" "$LOG/stage-manifest.sha256"

# Record input hashes from the staged byte-verified copies, not a later repo re-read.
python3 -B - "$ROOT" "$STAGE" "$OVERLAY" > "$LOG/input-sha256.txt" <<'PY'
import sys
from pathlib import Path
root, stage, overlay = map(Path, sys.argv[1:4])
sys.path.insert(0, str(overlay / "scripts"))
from overlay_paths import (
    EMITTER_FILES, GUEST_FILES, INPUT_FILES, OVERLAY_REL, PUBLISHED, sha256_file,
)
mapping = {owner: stage / "pkg" / name for owner, name in PUBLISHED}
mapping.update({f"{OVERLAY_REL.as_posix()}/source/guest/{name}": stage / "pkg" / name
                for name in GUEST_FILES})
mapping.update({owner: stage / "emit" / name for owner, name in EMITTER_FILES})
for rel in INPUT_FILES:
    print(f"{sha256_file(mapping[rel])}  {rel}")
PY

# Cheapest first: check, host VM tests, then freestanding guest payload build.
( cd "$STAGE/pkg" && "$PATCHED_BLOOD" --db "$DB" check . ) > "$LOG/check-guest.log" 2>&1
( cd "$STAGE/pkg" && "$PATCHED_BLOOD" --db "$DB" test --engine vm . ) > "$LOG/host-tests.log" 2>&1
( cd "$STAGE/pkg" && BLOOD_DEV_STRICT=1 BLOOD_DEV_BACKEND=x64 BLOOD_DEV_STANDALONE=freestanding \
    "$PATCHED_BLOOD" --db "$DB" build --dev guest.map.main -o "$ART/guest-map-payload.elf" ) \
    > "$LOG/build-guest.log" 2>&1
( cd "$STAGE/emit" && "$PATCHED_BLOOD" --db "$DB_EMIT" build --dev boot.emit.main -o "$ART/boot-emit" ) \
    > "$LOG/build-emit.log" 2>&1
[ -x "$ART/boot-emit" ] || { echo "vm-guest-v1: emitter missing" >&2; exit 2; }

"$ART/boot-emit" "$ART/guest-map-payload.elf" "$ART/guest-map-image.elf" > "$LOG/emit.log" 2>&1
( cd "$ROOT" && python3 -B boot/tests/hardening/check_emitted_wx.py "$ART/guest-map-image.elf" ) \
    > "$LOG/wx-check.log" 2>&1
( cd "$ART" && sha256sum guest-map-payload.elf guest-map-image.elf boot-emit ) \
    > "$LOG/artifact-sha256.txt"

QEMU="${QEMU:-qemu-system-x86_64}"
QVER="$("$QEMU" --version | head -n 1)"
case "$QVER" in
    "QEMU emulator version 10.2.1"|"QEMU emulator version 10.2.1 "*) ;;
    *) echo "vm-guest-v1: QEMU not pinned 10.2.1: $QVER" >&2; exit 2;;
esac

run_one() {
    local label="$1" image="$2" mem="$3"
    local out
    out="$(python3 -B "$ROOT/boot/tests/hardening/qemu_status.py" 8 \
        "$LOG/qemu-$label.err" "$QEMU" -m "$mem" -kernel "$image" \
        -display none -serial none \
        -device isa-debug-exit,iobase=0x501,iosize=0x04 -no-reboot)"
    printf '%s %s\n' "$label" "$out"
}

{
    printf 'qemu_version %s\n' "$QVER"
    run_one guest64a "$ART/guest-map-image.elf" 64M
    run_one guest64b "$ART/guest-map-image.elf" 64M
    run_one guest128 "$ART/guest-map-image.elf" 128M
} > "$LOG/qemu-status.txt"

sanitize_logs() {
    local f
    for f in "$LOG"/*; do
        [ -f "$f" ] || continue
        sed -i "s|$ROOT|<checkout>|g" "$f"
        if [ -n "${HOME:-}" ] && [ "$HOME" != "/" ]; then
            sed -i "s|$HOME|<home>|g" "$f"
        fi
    done
}

sanitize_logs
python3 -B "$OVERLAY/scripts/check_evidence.py" --run-dir "$RUN_REL" \
    > "$LOG/check-evidence.log" 2>&1
sanitize_logs
python3 -B "$OVERLAY/scripts/verify_heavy_evidence.py" --run-dir "$RUN_REL" \
    > "$LOG/verify-heavy-evidence.log" 2>&1
sanitize_logs
rm -rf "$STAGE" "$CACHE" "$TMP" "$XDG" "$DB" "$DB_EMIT"
echo "vm-guest-v1: run completed"
