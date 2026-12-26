#!/usr/bin/env bash
# Run serial-guest-v1 boundary/fatal/guest-budget controls on an isolated build.
# Usage: run_controls.sh EVIDENCE_DIR STAGE_DIR BUILD_SCRATCH WARM_BLOOD WARM_STD_STORE
# All generated outputs stay under the caller-provided scratch EVIDENCE_DIR.
set -uo pipefail
HERE="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)"
BASE="$(CDPATH= cd -- "$HERE/.." && pwd -P)"
ROOT="$(CDPATH= cd -- "$BASE/../.." && pwd -P)"

EVD="${1:?evidence dir required}"
STAGE="${2:?stage dir required}"
S="${3:?build scratch required}"
BLOOD="$4"
STORE="$5"
BOOT_EMIT="$S/boot-emit"
CWORK="$EVD/negative-controls"
LLVM_BIN="${BLOODOS_TOOLCHAIN:-$ROOT/.bloodos/toolchains/bloodos-toolchain}/temp-deps/root/usr/lib/llvm-21/bin"

mkdir -p "$CWORK" "$EVD"
rm -rf "$CWORK/negative-fixtures" "$CWORK/cache" "$CWORK/tmp"
cp -a "$BASE/negative-fixtures" "$CWORK/negative-fixtures"
NF="$CWORK/negative-fixtures"
rm -rf "$NF/out" "$NF/__pycache__"
mkdir -p "$NF/out" "$CWORK/cache" "$CWORK/tmp"

python3 -B "$NF/make_synthetic_negatives.py" > "$CWORK/synthetic.log" 2>&1
synth_rc=$?
for name in neg-in-low neg-in-high neg-in-max neg-in-huge neg-out-low neg-out-high neg-out-max neg-out-huge accept-in-low accept-in-high accept-out-low accept-out-high neg-false-return neg-unknown neg-limit; do
  "$BOOT_EMIT" "$NF/out/$name.elf" "$NF/out/$name-image.elf" > "$CWORK/emit-$name.log" 2>&1 || echo "emit_$name=$?"
done

build_guest_fixture() {
  local pkgdir="$1" entry="$2" outfile="$3" logfile="$4"
  (
    cd "$pkgdir" || exit 2
    unset BLOOD_CACHE_DIR BLOOD_PKG_CACHE BLOOD_OBJ_CACHE
    PATH="$LLVM_BIN:/usr/bin:/bin" \
    XDG_CACHE_HOME="$CWORK/cache" TMPDIR="$CWORK/tmp" TMP="$CWORK/tmp" TEMP="$CWORK/tmp" \
    BLOOD_STD_STORE="$STORE" BLOOD_DEV_BACKEND=x64 BLOOD_DEV_STANDALONE=freestanding \
      "$BLOOD" build --dev "$entry" -o "$outfile" > "$logfile" 2>&1
  )
}
for name in ack budget; do
  dir="$NF/$name-guest"
  entry="${name}fixture.main"
  build_guest_fixture "$dir" "$entry" "$CWORK/$name-payload.elf" "$CWORK/build-$name.log"
  echo "build_$name=$?"
  if [ -f "$CWORK/$name-payload.elf" ]; then
    "$BOOT_EMIT" "$CWORK/$name-payload.elf" "$CWORK/$name-image.elf" > "$CWORK/emit-$name.log" 2>&1
    echo "emit_$name=$?"
  fi
done

QARGS=(--qemu qemu-system-x86_64 --image "$S/boot-image.elf" --scratch "$CWORK/qemu")
for name in neg-in-low neg-in-high neg-in-max neg-in-huge neg-out-low neg-out-high neg-out-max neg-out-huge; do
  QARGS+=(--fatal-image "$name:253:$NF/out/$name-image.elf")
done
QARGS+=(--fatal-image "unknown-kind:255:$NF/out/neg-unknown-image.elf")
QARGS+=(--fatal-image "rpc-limit:251:$NF/out/neg-limit-image.elf")
QARGS+=(--fatal-image "false-return:249:$NF/out/neg-false-return-image.elf")
[ -f "$CWORK/ack-image.elf" ] && QARGS+=(--fatal-image "guest-ack:249:$CWORK/ack-image.elf")
[ -f "$CWORK/budget-image.elf" ] && QARGS+=(--fatal-image "guest-budget:249:$CWORK/budget-image.elf")
# Accepted COM1 boundary IN/OUT controls: IN/SCR captures empty; THR 0x3f8 value 0 emits one NUL.
QARGS+=(--accept-image "accept-in-low:97:-:$NF/out/accept-in-low-image.elf")
QARGS+=(--accept-image "accept-in-high:97:-:$NF/out/accept-in-high-image.elf")
QARGS+=(--accept-image "accept-out-high:97:-:$NF/out/accept-out-high-image.elf")
QARGS+=(--accept-image "accept-out-low:97:00:$NF/out/accept-out-low-image.elf")
python3 -B "$STAGE/boot/tests/qemu_serial_readiness.py" "${QARGS[@]}" > "$EVD/qemu-controls.log" 2>&1
ctl_rc=$?
echo "control_qemu_rc=$ctl_rc"
mkdir -p "$EVD/control-images"
cp "$NF/out"/*-image.elf "$EVD/control-images/" 2>/dev/null || true
cp "$CWORK"/*-image.elf "$EVD/control-images/" 2>/dev/null || true
cp "$CWORK"/*.log "$EVD/" 2>/dev/null || true
rm -rf "$CWORK/cache" "$CWORK/tmp" 2>/dev/null || true
exit "$ctl_rc"
